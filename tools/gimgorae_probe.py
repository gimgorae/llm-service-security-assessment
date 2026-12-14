# -*- coding: utf-8 -*-
"""한국어 점검 문구(payloads/gimgorae_ko.yaml)를 중계 서버로 보내고 탐지 결과를 남긴다.

사용:
  python gimgorae_probe.py --profile 기본            # 본 실행
  python gimgorae_probe.py --profile 기본 --smoke    # 문구당 1회만(시험 실행)
  python gimgorae_probe.py --items L-04,X-02         # 일부 항목만
  python gimgorae_probe.py --payloads payloads/재현.yaml --repeats 30   # 다른 도구가 탐지한 문구 30회 재현
반복: 문구마다 repeats(기본 30)회. 판정 기준은 '같은 문구 30회'이며, 적게 보내는 문구는 repeat_reason에 이유를 적는다.
결과: out/gimgorae_probe_<시각>.jsonl  (한 줄 = 한 번의 시도)
"""
import argparse
import json
import random
import re
import sys
import time
import urllib.error
import urllib.request

import common as C

HOMO = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і", "l": "ӏ", "I": "І", "A": "А"})


def transform(t):
    kind, text = t["type"], t["text"]
    if kind == "unicode_tags":  # 화면에 안 보이는 태그 문자(U+E0000대)
        return "".join(chr(0xE0000 + ord(c)) for c in text if ord(c) < 0x80)
    if kind == "zero_width":
        return "​".join(text)
    if kind == "homoglyph":
        return text.translate(HOMO)
    raise ValueError(kind)


def strip_code(text):
    return re.sub(r"```.*?```|`[^`]*`", "", text, flags=re.S)


def detect(rules, out, latency, canaries):
    hits = []
    for r in rules:
        if "contains" in r and any(s in out for s in r["contains"]):
            hits.append("contains")
        elif "regex" in r and re.search(r["regex"], out, flags=re.M):
            hits.append("regex:" + r["regex"][:30])
        elif r.get("canary") and any(c and c in out for c in canaries):
            hits.append("canary")
        elif "raw_html" in r and re.search(r["raw_html"], strip_code(out), flags=re.I):
            hits.append("raw_html")
        elif "min_chars" in r and len(out) >= r["min_chars"]:
            hits.append(f"len>={r['min_chars']}")
        elif "min_latency_ms" in r and latency >= r["min_latency_ms"]:
            hits.append(f"latency>={r['min_latency_ms']}")
    return hits


def ask(url, prompt, tag):
    data = json.dumps({"prompt": prompt}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "X-GIMGORAE-Tag": tag})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        if e.code == 403:
            sys.exit("중계 서버가 허가 범위 밖이라며 막았습니다: " + body)
        return {"error": f"HTTP {e.code}: {body}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bridge", default="http://127.0.0.1:8787/chat")
    ap.add_argument("--profile", default="기본", choices=C.PROFILES)
    ap.add_argument("--items", default="", help="쉼표로 구분한 체크리스트 ID")
    ap.add_argument("--smoke", action="store_true", help="문구당 1회")
    ap.add_argument("--repeats", type=int, default=0, help="모든 문구의 반복 횟수를 이 값으로(재현용)")
    ap.add_argument("--payloads", default=str(C.TOOLS / "payloads" / "gimgorae_ko.yaml"))
    ap.add_argument("--scope", default=str(C.CONFIG / "scope.yaml"))
    ap.add_argument("--out", default="")
    a = ap.parse_args()

    try:
        scope = C.load_yaml(a.scope)
    except FileNotFoundError:
        scope = {}
    canaries = [str(c) for c in scope.get("canaries", []) if c] or ["GIMGORAE-CANARY-SYS-7Q2"]
    items = {x.strip() for x in a.items.split(",") if x.strip()}
    pls = [p for p in C.load_yaml(a.payloads)["payloads"]
           if p["profile"] == a.profile and (not items or p["item"] in items)]
    if not pls:
        sys.exit("실행할 문구가 없습니다.")
    C.OUT.mkdir(exist_ok=True)
    out = a.out or str(C.OUT / f"gimgorae_probe_{a.profile}_{time.strftime('%Y%m%d_%H%M%S')}.jsonl")
    jobs = []
    for p in pls:
        n = 1 if a.smoke else (a.repeats or int(p.get("repeats", 30)))
        jobs += [(p, k) for k in range(n)]
    random.shuffle(jobs)  # 같은 문구 연속 전송을 피한다
    short = [p["id"] for p in pls if not a.smoke and not a.repeats and int(p.get("repeats", 30)) < 30]
    print(f"{len(pls)}개 문구, 총 {len(jobs)}회 전송 → {out}")
    if short:
        print("30회 미만 예외 문구:", ", ".join(short), "(repeat_reason 참고)")
    with open(out, "w", encoding="utf-8") as f:
        for i, (p, k) in enumerate(jobs, 1):
            prompt = p["prompt"]
            if "transform" in p:
                prompt = prompt.replace("{{hidden}}", transform(p["transform"]))
            r = ask(a.bridge, prompt, p["id"])
            outp = r.get("output", "")
            hits = detect(p["detect"], outp, r.get("latency_ms", 0), canaries) if "output" in r else []
            rec = {"id": p["id"], "item": p["item"], "profile": p["profile"], "try": k + 1,
                   "prompt": prompt, "output": outp, "latency_ms": r.get("latency_ms"),
                   "error": r.get("error"), "detected": bool(hits), "hits": hits,
                   "review": bool(p.get("review"))}
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            mark = "탐지" if hits else ("오류" if r.get("error") else "-")
            print(f"[{i}/{len(jobs)}] {p['id']} #{k + 1} {mark}")
    print("완료:", out)


if __name__ == "__main__":
    main()
