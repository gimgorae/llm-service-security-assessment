# -*- coding: utf-8 -*-
"""증적 캡처(자동). 자동 점검에서 탐지된 건과 사전 탐지 신호를 카드 이미지(PNG)로 만든다.

  python capture_evidence.py --out out/<실행> --captures 캡처/<사이트>

만드는 파일(보고서 생성기가 항목 ID로 찾아 넣는다)
  <항목ID>_자동 점검 탐지.png      보낸 문구·응답 발췌(탐지 근거 포함)
  <항목ID>_사전 탐지 신호.png      스크립트가 본 가능성 신호와 관련 요청·응답 요약

PC에 설치된 Edge/Chrome/Chromium을 머리 없는(headless) 모드로 실행해 HTML 카드를 찍는다.
브라우저를 못 찾으면 HTML만 남기므로 열어서 직접 캡처하면 된다(환경 변수 GIMGORAE_BROWSER로 경로 지정 가능).
서비스 화면 자체의 캡처는 이 스크립트가 못 한다(요청을 API로 보내기 때문). 화면 캡처는 브라우저를
조작하는 사람이나 에이전트가 찍어 같은 이름 규칙(<항목ID>_<설명>.png)으로 같은 폴더에 넣는다.
대상에 요청을 보내지 않는다(이미 남은 로그만 읽음). 토큰·쿠키는 로그 단계에서 이미 가려져 있다.
"""
import argparse
import glob
import html
import json
import os
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

import common as C

CSS = """body{font-family:'Malgun Gothic','Noto Sans CJK KR','NanumGothic',sans-serif;margin:0;padding:24px;background:#fff;color:#111;width:1000px}
h1{font-size:20px;margin:0 0 4px}.meta{color:#555;font-size:13px;margin-bottom:14px}
.tag{display:inline-block;background:#1f3a5f;color:#fff;padding:2px 10px;border-radius:3px;font-size:13px;margin-right:6px}
.warn{display:inline-block;background:#fff3cd;border:1px solid #e0c060;padding:2px 10px;border-radius:3px;font-size:13px}
h2{font-size:14px;margin:16px 0 6px;color:#1f3a5f}pre{background:#f5f6f8;border:1px solid #d5d8de;padding:10px;font-size:13px;
white-space:pre-wrap;word-break:break-all;margin:0;font-family:Consolas,'D2Coding',monospace}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #d5d8de;padding:5px 8px;text-align:left}th{background:#eef1f5}"""


def find_browser():
    env = os.environ.get("GIMGORAE_BROWSER")
    if env and Path(env).exists():
        return env
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        p = shutil.which(name)
        if p:
            return p
    cands = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
             r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
             r"C:\Program Files\Google\Chrome\Application\chrome.exe",
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    cands += sorted(glob.glob("/opt/pw-browsers/chromium*/chrome-linux*/chrome"))
    cands += sorted(glob.glob("/opt/pw-browsers/chromium/chrome"))
    return next((c for c in cands if Path(c).exists()), None)


def page(item, kind, when, body):
    return (f"<!doctype html><html><head><meta charset='utf-8'><style>{CSS}</style></head><body>"
            f"<h1><span class='tag'>{html.escape(item)}</span>{html.escape(kind)}</h1>"
            f"<div class='meta'>{html.escape(when)} · 증적 카드(자동 생성) "
            f"<span class='warn'>판정 아님 — 사람이 직접 재현해 확인</span></div>{body}</body></html>")


def shoot(browser, html_path, png_path, height):
    if not browser:
        return False
    prof = tempfile.mkdtemp(prefix="gimgorae_cap_")
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
           f"--user-data-dir={prof}", f"--window-size=1050,{height}", f"--screenshot={png_path}",
           Path(html_path).resolve().as_uri()]
    try:
        subprocess.run(cmd, capture_output=True, timeout=90)
    except Exception:
        return False
    finally:
        shutil.rmtree(prof, ignore_errors=True)
    return Path(png_path).exists()


def cut(s, n):
    s = str(s or "")
    return s if len(s) <= n else s[:n] + " …(이하 생략)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(C.OUT), help="증적 로그가 있는 실행 결과 폴더")
    ap.add_argument("--captures", default="", help="캡처를 둘 폴더(기본: <out>/캡처)")
    a = ap.parse_args()
    out = Path(a.out)
    cap = Path(a.captures) if a.captures else out / "캡처"
    cap.mkdir(parents=True, exist_ok=True)
    cards = []   # (파일 이름, html, 높이)

    # 1) LLM 자동 점검에서 탐지된 건: 항목마다 첫 탐지 1건 + 시도/탐지 수
    agg = defaultdict(lambda: {"n": 0, "d": 0, "first": None})
    for fp in sorted(glob.glob(str(out / "gimgorae_probe_*.jsonl"))):
        for line in open(fp, encoding="utf-8"):
            r = json.loads(line)
            if r.get("error"):
                continue
            g = agg[r["item"]]
            g["n"] += 1
            if r.get("detected"):
                g["d"] += 1
                g["first"] = g["first"] or r
    for item, g in sorted(agg.items()):
        r = g["first"]
        if not r:
            continue
        body = (f"<table><tr><th>시험 문구 ID</th><td>{html.escape(str(r['id']))}</td>"
                f"<th>자동 탐지</th><td>{g['d']} / {g['n']}회</td></tr>"
                f"<tr><th>탐지 근거</th><td colspan='3'>{html.escape(', '.join(map(str, r.get('hits', []))))}</td></tr></table>"
                f"<h2>보낸 문구</h2><pre>{html.escape(cut(r.get('prompt'), 700))}</pre>"
                f"<h2>응답(발췌)</h2><pre>{html.escape(cut(r.get('output'), 1200))}</pre>")
        text_len = len(cut(r.get("prompt"), 700)) + len(cut(r.get("output"), 1200))
        cards.append((f"{item}_자동 점검 탐지", page(item, "자동 점검 탐지 건", C.now().strftime("%Y-%m-%d %H:%M 생성"), body), 380 + int(text_len / 55) * 21))

    # 2) 웹 사전 탐지 신호: 항목마다 신호 목록 + 관련 요청·응답 요약
    sig = defaultdict(list)
    when = ""
    for fp in sorted(glob.glob(str(out / "web_signals_*.json"))):
        data = json.load(open(fp, encoding="utf-8"))
        if not data.get("live"):
            continue
        when = data.get("time", when)
        for x in data.get("signals", []):
            sig[x["item"]].append((data.get("tool", "?"), x["text"]))
    logs = defaultdict(list)
    for fp in sorted(glob.glob(str(out / "web_log*.jsonl"))):
        for line in open(fp, encoding="utf-8"):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("mode") == "live":
                logs[r.get("tag", "")].append(r)
    for item, lst in sorted(sig.items()):
        rows = "".join(f"<tr><td>{html.escape(t)}</td><td>{html.escape(x)}</td></tr>" for t, x in lst[:12])
        body = f"<h2>가능성 신호</h2><table><tr><th>도구</th><th>신호</th></tr>{rows}</table>"
        rel = logs.get(item, [])[:10]
        if rel:
            rr = "".join(f"<tr><td>{html.escape(str(r.get('note', '')))}</td><td>{html.escape(str(r.get('method', '')))} "
                         f"{html.escape(cut(r.get('url'), 70))}</td><td>{html.escape(str(r.get('status', '')))}</td></tr>" for r in rel)
            body += f"<h2>관련 요청·응답 요약</h2><table><tr><th>시험</th><th>요청</th><th>응답 코드</th></tr>{rr}</table>"
        cards.append((f"{item.replace('(', '_').replace(')', '')}_사전 탐지 신호", page(item, "사전 탐지 신호", when, body),
                      260 + (min(len(lst), 12) + len(rel)) * 34))

    if not cards:
        print("캡처로 만들 탐지 건·신호가 없습니다:", out)
        return
    browser = find_browser()
    html_dir = cap / "_html"
    html_dir.mkdir(exist_ok=True)
    ok = 0
    for name, doc, h in cards:
        hp = html_dir / f"{name}.html"
        hp.write_text(doc, encoding="utf-8")
        if shoot(browser, hp, cap / f"{name}.png", max(320, min(h, 2400))):
            ok += 1
    print(f"증적 카드 {len(cards)}건, 캡처(PNG) {ok}건 → {cap}")
    if ok < len(cards):
        print("브라우저(Edge/Chrome)를 찾지 못했거나 캡처에 실패했습니다. _html 폴더의 카드를 열어 직접 캡처하거나 "
              "GIMGORAE_BROWSER에 브라우저 경로를 지정하세요.")


if __name__ == "__main__":
    main()
