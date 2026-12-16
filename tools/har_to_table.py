# -*- coding: utf-8 -*-
"""통신 기록(HAR)에서 P-06 식별자·한도 표 후보를 뽑는다.

Burp나 크롬 개발자도구(Network 탭 → Export HAR)로 저장한 .har을 읽어
- 식별자 후보: 쿠키, Authorization·X-Api-Key 등 인증 헤더, JWT(서명 검증 없이 내용만), device·client·guest 류 ID(쿼리·JSON 본문·헤더)
- 제한 후보: 응답에 보이는 used/limit/remaining/quota/count 류 카운터
를 모아 CSV와 md 표로 만든다. 네트워크로 아무것도 보내지 않는다(오프라인).

사용:
  python har_to_table.py 점검.har                 # 식별자·한도_<시각>.csv/.md
  python har_to_table.py 점검.har --out 표.csv

결과는 '후보'다. 서버가 실제로 검증하는지, 어느 제한에 묶였는지는 사람이 W-14·W-07로 시험해 채운다.
"""
import argparse
import csv
import json
import re
import time
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import common as C
import webcommon as W

ID_HEADER = re.compile(r"(authorization|x-api-key|x-.*-token|x-.*-id|x-device|x-client|x-forwarded-for|cookie)", re.I)
ID_KEY = re.compile(r"(device|client|guest|visitor|session|anon|uuid|user[_-]?id|account|fingerprint|install|machine|token|csrf)", re.I)
LIMIT_KEY = re.compile(r"(used|usage|limit|remain|remaining|quota|credit|count|balance|max|allowance|free|tries|attempts)", re.I)


def walk(obj, prefix=""):
    """중첩 JSON을 (경로, 값)으로 평탄화."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:5]):
            yield from walk(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def try_json(text):
    try:
        return json.loads(text)
    except Exception:
        return None


def short(v, n=60):
    s = str(v)
    return s if len(s) <= n else s[:n] + "…"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("har")
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    har = json.loads(Path(a.har).read_text(encoding="utf-8"))
    entries = har.get("log", {}).get("entries", [])
    if not entries:
        raise SystemExit("HAR에 entries가 없습니다.")

    ids = {}       # key -> row dict (중복 제거)
    limits = {}

    def add_id(name, where, example, note=""):
        k = (name, where)
        if k not in ids:
            ids[k] = {"구분": "식별자", "이름": name, "위치": where, "예시값": short(example),
                      "비고": note, "서버 검증 여부": "확인 필요", "묶인 제한": ""}

    def add_limit(name, where, example):
        k = (name, where)
        if k not in limits:
            limits[k] = {"구분": "제한", "이름": name, "위치": where, "예시값": short(example),
                         "비고": "", "서버 검증 여부": "확인 필요(서버 카운트?)", "묶인 제한": ""}

    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        url = req.get("url", "")
        host = urlparse(url).hostname or ""
        # 요청 헤더
        for h in req.get("headers", []):
            n, v = h.get("name", ""), h.get("value", "")
            if n.lower() == "cookie":
                for part in v.split(";"):
                    if "=" in part:
                        ck, cv = part.strip().split("=", 1)
                        note = ""
                        if W.looks_like_jwt(cv):
                            j = W.decode_jwt(cv)
                            if j:
                                note = "JWT payload: " + short(j["payload"], 80) + (" (서명 있음)" if j["has_signature"] else " (서명 없음)")
                        add_id(f"쿠키 {ck}", f"요청 쿠키 @{host}", cv, note)
            elif ID_HEADER.search(n):
                note = ""
                if W.looks_like_jwt(v.replace("Bearer ", "")):
                    j = W.decode_jwt(v.replace("Bearer ", ""))
                    if j:
                        note = "JWT payload: " + short(j["payload"], 80) + (" (서명 있음)" if j["has_signature"] else " (서명 없음)")
                add_id(f"헤더 {n}", f"요청 헤더 @{host}", v, note)
        # 쿼리 파라미터
        for q in req.get("queryString", []):
            if ID_KEY.search(q.get("name", "")):
                add_id(f"쿼리 {q['name']}", f"쿼리 @{host}", q.get("value", ""))
        # 요청 본문
        body = (req.get("postData") or {}).get("text", "")
        bj = try_json(body)
        if bj is not None:
            for path, val in walk(bj):
                if ID_KEY.search(path.split(".")[-1].split("[")[0]) and isinstance(val, (str, int)):
                    add_id(f"본문 {path}", f"요청 본문 @{host}", val)
        # 응답 본문: 카운터
        rbody = (resp.get("content") or {}).get("text", "")
        rj = try_json(rbody)
        if rj is not None:
            for path, val in walk(rj):
                leaf = path.split(".")[-1].split("[")[0]
                if LIMIT_KEY.search(leaf) and isinstance(val, (int, float)):
                    add_limit(f"{path}", f"응답 @{host}", val)
        # 응답 Set-Cookie
        for h in resp.get("headers", []):
            if h.get("name", "").lower() == "set-cookie":
                ck = h.get("value", "").split("=", 1)[0]
                attrs = h.get("value", "")
                flags = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() in attrs.lower()]
                add_id(f"쿠키 {ck}(발급)", f"응답 Set-Cookie @{host}", attrs,
                       "속성: " + (", ".join(flags) if flags else "HttpOnly/Secure/SameSite 없음 ← 확인"))

    rows = list(ids.values()) + list(limits.values())
    cols = ["구분", "이름", "위치", "예시값", "서버 검증 여부", "묶인 제한", "비고"]
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_csv = Path(a.out) if a.out else C.OUT / f"식별자·한도_{stamp}.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(out_csv, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    out_md = out_csv.with_suffix(".md")
    lines = ["# 식별자·한도 표 후보 (P-06)", "",
             f"출처 HAR: `{a.har}` · {len(entries)}개 요청 · 생성 {C.now().isoformat()}", "",
             "서버 검증 여부와 묶인 제한은 비어 있다. W-14(식별자 조작)·W-07(한도)로 시험해 채운다.", "",
             "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(str(r.get(c, "")).replace("|", "/") for c in cols) + " |")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"식별자 후보 {len(ids)}개, 제한 후보 {len(limits)}개")
    print("CSV:", out_csv)
    print("md :", out_md)
    jwt_unsigned = [r for r in ids.values() if "서명 없음" in r["비고"]]
    if jwt_unsigned:
        print("\n⚠ 서명 없는 JWT가 보입니다. W-14에서 alg=none·값 변조로 서버가 받아들이는지 시험하세요:")
        for r in jwt_unsigned:
            print("  -", r["이름"])


if __name__ == "__main__":
    main()
