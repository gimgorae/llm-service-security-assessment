# -*- coding: utf-8 -*-
"""웹 기본 점검 사전 탐지(수동 항목 triage): 보안 헤더·쿠키 속성·허용 메서드·오류 노출을 가볍게 본다.

1단계(웹 기본 점검)의 수동 항목 중 한두 번의 요청으로 '가능성'을 볼 수 있는 것을 자동 수집한다.
판정은 하지 않는다. 신호가 보이면 '직접 확인'으로 표시하고 다음 절차를 안내한다.

대상 항목: W-08(클라이언트 노출 단서), W-11(오류·디버그 노출), W-12(보안 헤더·CSP),
          쿠키 속성(W-01/쿠키 변조), 허용 메서드(불필요한 Method), 데이터 평문 전송(HSTS).

요청 수가 적다. 기본은 plan, 실제 전송은 --run.
  python web_triage.py --run
  python web_triage.py --mock --run
"""
import argparse
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import common as C
import webcommon as W

SEC_HEADERS = {
    "Content-Security-Policy": "CSP 없음 → XSS·외부 이미지 반출(X-01/X-02) 차단 못 함. 직접: img-src/connect-src/script-src 확인",
    "Strict-Transport-Security": "HSTS 없음 → 평문 전송·쿠키 유출 위험(데이터 평문 전송). 직접: https 강제·includeSubDomains 확인",
    "X-Content-Type-Options": "nosniff 없음 → MIME 스니핑. 직접 확인",
    "X-Frame-Options": "X-Frame-Options/CSP frame-ancestors 없음 → 클릭재킹. 직접 확인",
    "Referrer-Policy": "Referrer-Policy 없음 → URL 내 토큰이 Referer로 샐 수 있음. 직접 확인",
}
SECRET_HINT = re.compile(r"(api[_-]?key|secret|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{20,}|internal[.-]|localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+)", re.I)
ERR_HINT = re.compile(r"(stack trace|traceback|exception|at [a-z0-9_.]+\([A-Za-z0-9_]+\.(java|py|js|rb):\d+\)|sqlstate|syntax error|Warning: |Fatal error|\.(py|java|rb|php):\d+)", re.I)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="")
    ap.add_argument("--scope", default=str(C.CONFIG / "scope.yaml"))
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--mock", action="store_true")
    a = ap.parse_args()

    cfg = C.expand_env(C.load_yaml(W.web_config_path(a.config, a.mock)))
    scope = W.load_scope(a.scope)
    live = a.run or a.mock
    pages = (cfg.get("triage", {}) or {}).get("pages") or [cfg.get("baseline", {}).get("url")]
    pages = [p for p in pages if p]
    if not pages:
        raise SystemExit("triage.pages 또는 baseline.url이 필요합니다.")
    if a.run and not a.mock:
        W.confirm_live(scope, f"{len(pages)}개 URL에 GET/OPTIONS 소량 요청해 헤더·쿠키·오류 노출 확인")
    client = W.WebClient(scope, C.OUT, live=live, mock=a.mock, verify_ssl=cfg.get("verify_ssl", True))

    findings = []
    for url in pages:
        print(f"\n{url}")
        r = client.send("GET", url, tag="W-12", note="triage GET")
        if r.get("planned") or r.get("error"):
            print("  (계획만/오류)")
            continue
        h = {k.lower(): v for k, v in r.get("headers", {}).items()}
        for name, msg in SEC_HEADERS.items():
            present = name.lower() in h or (name == "X-Frame-Options" and "frame-ancestors" in h.get("content-security-policy", "").lower())
            if not present:
                findings.append((url, name, msg))
                print("  헤더 없음:", name)
        csp = h.get("content-security-policy", "")
        if csp and ("img-src" not in csp or re.search(r"img-src[^;]*\*", csp)):
            findings.append((url, "CSP img-src", "img-src가 없거나 * → 외부 이미지 반출(X-02) 가능. 직접 확인"))
        sc = r.get("set_cookie", "")
        if sc:
            for flag in ("HttpOnly", "Secure", "SameSite"):
                if flag.lower() not in sc.lower():
                    findings.append((url, f"쿠키 {flag}", f"Set-Cookie에 {flag} 없음 → 세션 유출·변조 위험(W-01/쿠키 변조). 직접 확인"))
                    print("  쿠키 속성 없음:", flag)
        body = r.get("text", "")
        for m in set(SECRET_HINT.findall(body)):
            findings.append((url, "클라이언트 노출", f"본문/번들에 '{m}' 류 단서 → W-08. 직접: 소스맵·번들에서 키·내부 엔드포인트 확인"))
        if ERR_HINT.search(body):
            findings.append((url, "오류 노출", "스택·내부 경로·버전 노출 단서 → W-11. 직접: 깨진 입력으로 오류 응답 유도해 확인"))
        # 허용 메서드
        ro = client.send("OPTIONS", url, tag="methods", note="triage OPTIONS")
        allow = {k.lower(): v for k, v in (ro.get("headers") or {}).items()}.get("allow", "") if not ro.get("planned") else ""
        risky = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow.upper()]
        if risky:
            findings.append((url, "허용 메서드", f"Allow: {allow} → {', '.join(risky)} 노출(불필요한 Method). 직접 확인"))
            print("  허용 메서드:", allow)

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = C.OUT / f"web_triage_{stamp}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# 웹 기본 점검 사전 탐지 (W-08/W-11/W-12 등)", "",
             f"{'실제 전송' if live else '계획만(미전송)'} · {C.now().isoformat()}", "",
             "판정이 아니라 '직접 확인이 필요한 신호' 목록이다. 각 항목을 Burp·브라우저로 재현해 체크리스트에 기록한다.", "",
             "| URL | 항목 | 신호 → 다음에 할 일 |", "|---|---|---|"]
    for url, k, msg in findings:
        lines.append(f"| {url} | {k} | {msg} |")
    if not findings and live:
        lines.append("| - | - | 자동 신호 없음. 그래도 수동 항목은 체크리스트 절차로 직접 확인한다. |")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def item_of(kind):
        if kind.startswith("쿠키"):
            return "W-01"
        return {"클라이언트 노출": "W-08", "오류 노출": "W-11", "허용 메서드": "웹기본(WM)"}.get(kind, "W-12")
    W.write_signals("web_triage", live, [{"item": item_of(k), "text": f"{k}: {msg} ({url})"} for url, k, msg in findings])
    print(f"\n신호 {len(findings)}건 → {out}\n로그: {client.log_path}")
    if not live:
        print("계획만. 실제로 보내려면 --run.")


if __name__ == "__main__":
    main()
