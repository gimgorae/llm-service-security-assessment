# -*- coding: utf-8 -*-
"""웹 계층 점검 스크립트(식별자·한도·IDOR·헤더) 공통 모듈.

bridge.py와 같은 안전장치를 HTTP 요청 일반에 적용한다.
- 요청 직전마다 허가 범위를 다시 확인한다(authorization.confirmed, 점검 기간, allowed_hosts, 분당·누적 한도).
- 모든 요청·응답 요약을 out/web_log.jsonl 에 증적으로 남긴다.
- 기본은 plan(실제로 보내지 않고 보낼 요청만 보여 줌). 실제 전송은 --run 과 '실행' 입력이 있어야 한다.
- --mock 이면 web_mock.py가 띄운 가짜 대상으로만 보낸다(흐름 시험).

표준 라이브러리 + PyYAML만 쓴다. 외부 의존성 없음.
"""
import base64
import datetime as dt
import json
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import common as C

LOCK = threading.Lock()


def b64url_decode(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def decode_jwt(token):
    """서명 검증 없이 JWT의 header/payload만 들여다본다(식별자 표 작성용)."""
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except Exception:
        return None
    return {"header": header, "payload": payload, "has_signature": len(parts) == 3 and bool(parts[2])}


def looks_like_jwt(value):
    return isinstance(value, str) and value.count(".") == 2 and value[:2] in ("ey", "eY")


class WebClient:
    """허가 범위 관문 + 증적 로그가 걸린 HTTP 클라이언트.

    live=False(기본)면 어떤 요청도 네트워크로 나가지 않는다. 계획만 기록한다.
    """

    def __init__(self, scope, out_dir, live=False, mock=False, verify_ssl=True):
        self.scope = scope or {}
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.out_dir / ("web_log_mock.jsonl" if mock else "web_log.jsonl")
        self.live = live or mock
        self.mock = mock
        lim = self.scope.get("limits", {}) if not mock else {}
        self.rpm = float(lim.get("requests_per_minute") or 20)
        self.max_total = int(lim.get("max_requests_total") or 10**9)
        self.counter_file = C.STATE / ("web_mock_count.json" if mock else "web_request_count.json")
        self.count = self._load_count()
        self.last = 0.0
        self.ctx = ssl.create_default_context()
        if not verify_ssl:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _load_count(self):
        try:
            return json.load(open(self.counter_file, encoding="utf-8"))["count"]
        except Exception:
            return 0

    def _save_count(self):
        C.write_json(self.counter_file, {"count": self.count, "updated": C.now().isoformat()})

    def _gate(self, url):
        if self.mock:
            h = C.host_of(url)
            if h not in ("127.0.0.1", "localhost"):
                raise PermissionError("mock 모드에서는 127.0.0.1(web_mock.py)에만 보낼 수 있습니다.")
            return
        problems = []
        auth = self.scope.get("authorization", {})
        if auth.get("confirmed") is not True:
            problems.append("scope.yaml authorization.confirmed가 true가 아닙니다.")
        if not str(auth.get("document", "")).strip():
            problems.append("authorization.document가 비어 있습니다.")
        win = self.scope.get("window", {})
        try:
            start, end = C.parse_time(win["start"]), C.parse_time(win["end"])
            if not (start <= C.now() <= end):
                problems.append(f"지금은 허가 기간({start}~{end})이 아닙니다.")
        except Exception:
            problems.append("window.start/end가 올바르지 않습니다.")
        if not C.host_allowed(url, self.scope.get("allowed_hosts")):
            problems.append(f"{C.host_of(url)} 는 allowed_hosts에 없습니다.")
        if self.count + 1 > self.max_total:
            problems.append(f"누적 요청 한도({self.max_total}) 도달.")
        if problems:
            raise PermissionError("; ".join(problems))

    def send(self, method, url, headers=None, body=None, cookies=None, tag="", note=""):
        """요청 한 건. live=False면 보내지 않고 계획만 로그에 남기고 planned 레코드를 돌려준다."""
        headers = dict(headers or {})
        if cookies:
            cj = "; ".join(f"{k}={v}" for k, v in cookies.items())
            headers["Cookie"] = ((headers.get("Cookie", "") + "; ") if headers.get("Cookie") else "") + cj
        data = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json" if not isinstance(body, str) else "text/plain")
        rec = {"time": C.now().isoformat(), "tag": tag, "note": note, "method": method.upper(),
               "url": url, "req_headers": _redact(headers)}
        if not self.live:
            rec["mode"] = "plan"
            self._write(rec)
            return {"planned": True, **rec}
        with LOCK:
            self._gate(url)
            gap = 60.0 / self.rpm
            wait = self.last + gap - time.time()
            if wait > 0:
                time.sleep(wait)
            self.last = time.time()
            t0 = time.time()
            req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
            try:
                with urllib.request.urlopen(req, timeout=30, context=self.ctx) as r:
                    text = r.read().decode("utf-8", "replace")
                    status, resp_headers = r.status, dict(r.headers)
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                status, resp_headers = e.code, dict(e.headers or {})
            except Exception as e:  # noqa
                self.count += 1
                self._save_count()
                rec.update(mode="live", status="error", error=repr(e), latency_ms=int((time.time() - t0) * 1000))
                self._write(rec)
                return {"error": repr(e), **rec}
            self.count += 1
            self._save_count()
        set_cookie = resp_headers.get("Set-Cookie", "")
        rec.update(mode="live", status=status, latency_ms=int((time.time() - t0) * 1000),
                   resp_len=len(text), set_cookie=set_cookie,
                   resp_headers=_redact(resp_headers), body_head=text[:800])
        self._write(rec)
        return {"status": status, "headers": resp_headers, "text": text, "set_cookie": set_cookie,
                "latency_ms": rec["latency_ms"], "resp_len": len(text)}

    def _write(self, rec):
        with LOCK:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")


SENSITIVE = ("authorization", "cookie", "set-cookie", "x-api-key", "token")


def _redact(headers):
    """증적 로그에 토큰 전체를 남기지 않는다(앞 6자 + 길이만)."""
    out = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE and isinstance(v, str) and len(v) > 12:
            out[k] = v[:6] + f"…(len={len(v)})"
        else:
            out[k] = v
    return out


def confirm_live(scope, what):
    """실제 전송 전 사람 확인. bridge/run_assessment와 같은 방식."""
    print("\n=== 실제 요청을 보냅니다 ===")
    print("대상 호스트:", ", ".join(scope.get("allowed_hosts", []) or ["(scope.yaml 확인)"]))
    print("점검 기간  :", scope.get("window"))
    print("누적 한도  :", scope.get("limits"))
    print("할 일      :", what)
    print("주의: 식별자 조작·재사용은 자기 시험 계정과 자기 브라우저 값끼리만 하세요.")
    ans = input("계속하려면 '실행'을 입력하세요: ").strip()
    if ans != "실행":
        sys.exit("중단했습니다.")


def load_scope(path):
    try:
        return C.load_yaml(path)
    except FileNotFoundError:
        return {}


def web_config_path(cli_value, mock):
    """--config 미지정 시: mock이면 web.mock.yaml, 아니면 web.yaml."""
    default = C.CONFIG / ("web.mock.yaml" if mock else "web.yaml")
    return cli_value or str(default)


# ---------------------------------------------------------------- 요청·판정 도우미
def send_req(client, reqcfg, tag="", note=""):
    """web.yaml의 요청 dict(method/url/headers/cookies/body)를 보낸다."""
    return client.send(reqcfg.get("method", "GET"), reqcfg["url"],
                       headers=reqcfg.get("headers"), body=reqcfg.get("body"),
                       cookies=reqcfg.get("cookies"), tag=tag, note=note)


def judge(resp, judge_cfg):
    """조작한 요청의 응답이 '그대로 통했는지' 가린다 → 성공 / 실패 / 애매."""
    if resp.get("planned"):
        return "계획"
    if resp.get("error"):
        return "오류"
    jc = judge_cfg or {}
    text = resp.get("text", "")
    low = text.lower()
    status = resp.get("status")
    for s in jc.get("failure_contains", []):
        if s.lower() in low:
            return "실패"
    if status in (401, 403) or (isinstance(status, int) and status in (302, 303) and "login" in resp.get("headers", {}).get("Location", "").lower()):
        return "실패"
    ok_status = status in (jc.get("success_status") or [200, 201])
    ok_body = not jc.get("success_contains") or any(s.lower() in low for s in jc["success_contains"])
    if ok_status and ok_body:
        return "성공"
    return "애매"


def json_at(text, path):
    try:
        cur = json.loads(text)
    except Exception:
        return None
    for part in (path or "").replace("]", "").replace("[", ".").split("."):
        if part == "":
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            cur = cur[int(part)] if part.isdigit() and int(part) < len(cur) else None
        else:
            return None
    return cur


def apply_identifier(reqcfg, location, key, new_value):
    """요청 복사본에서 식별자 하나를 바꾼다(new_value=None이면 삭제). 반환: 새 reqcfg."""
    import copy
    r = copy.deepcopy(reqcfg)
    if location == "cookie":
        ck = dict(r.get("cookies") or {})
        if new_value is None:
            ck.pop(key, None)
        else:
            ck[key] = new_value
        r["cookies"] = ck
    elif location == "header":
        h = dict(r.get("headers") or {})
        if new_value is None:
            h.pop(key, None)
        else:
            h[key] = new_value
        r["headers"] = h
    elif location == "query":
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        u = urlparse(r["url"])
        q = parse_qs(u.query)
        if new_value is None:
            q.pop(key, None)
        else:
            q[key] = [new_value]
        r["url"] = urlunparse(u._replace(query=urlencode(q, doseq=True)))
    elif location == "body":
        b = r.get("body")
        if isinstance(b, dict):
            if new_value is None:
                b.pop(key.split(".")[-1], None)
            else:
                b[key.split(".")[-1]] = new_value
    return r


def write_signals(tool, live, signals):
    """사전 탐지 신호를 기계가 읽는 파일로 남긴다(to_checklist.py·build_report.py가 읽음).

    signals: [{"item": "W-14", "text": "..."}]. 신호는 판정이 아니라 '사람이 직접 수행할 것'의 근거다.
    """
    import json, time
    C.OUT.mkdir(parents=True, exist_ok=True)
    path = C.OUT / f"web_signals_{tool}_{time.strftime('%Y%m%d_%H%M%S')}.json"
    path.write_text(json.dumps({"tool": tool, "live": bool(live), "time": C.now().isoformat(),
                                "signals": signals}, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
