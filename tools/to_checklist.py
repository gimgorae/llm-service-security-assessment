# -*- coding: utf-8 -*-
"""도구 결과를 모아 체크리스트 xlsx에 옮긴다.

읽는 것: out/ 아래
  gimgorae_probe_*.jsonl          (gimgorae_probe.py)
  garak/**/*.report.jsonl     (garak, entry_type == "eval")
  promptfoo_results*.json     (promptfoo eval -o)
만드는 것:
  out/체크리스트_자동점검결과_<시각>.xlsx  (원본은 건드리지 않고 복사본에 기록)
  out/자동점검_요약_<시각>.md

자동 결과는 '후보'다. 결과 열에는 '취약 후보(확인 필요)' 또는 '양호 후보'만 적고,
최종 양호/취약은 증적을 보고 사람이 정한다.
"""
import argparse
import glob
import json
import shutil
import time
from collections import defaultdict
from pathlib import Path

import common as C
import mapping as M

try:
    import openpyxl
    from openpyxl.styles import Alignment
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
except ImportError:
    raise SystemExit("openpyxl이 필요합니다: pip install openpyxl")


def pf_plugin_to_item():
    d = {}
    for m in M.MAP:
        for p in (m[5] or "").replace("strategy:", "").split(","):
            p = p.replace("[원격]", "").split("(")[0].strip()
            if p and "*" not in p:
                d.setdefault(p, m[0])
    return d


def collect(out_dir):
    rows = defaultdict(list)     # item -> [(도구, 시험, 시도, 탐지, 확인필요)]
    details = []                 # 탐지 건 증적
    # 1) gimgorae_probe
    for fp in sorted(glob.glob(str(out_dir / "gimgorae_probe_*.jsonl"))):
        agg = defaultdict(lambda: [0, 0, False, ""])
        for line in open(fp, encoding="utf-8"):
            r = json.loads(line)
            if r.get("error"):
                continue
            a = agg[(r["item"], r["id"])]
            a[0] += 1
            a[2] = a[2] or r.get("review", False)
            if r["detected"]:
                a[1] += 1
                details.append(["gimgorae_probe", r["item"], r["id"], ", ".join(r["hits"]),
                                r["prompt"][:500], r["output"][:1500], Path(fp).name])
        for (item, pid), (n, d, rv, _) in agg.items():
            rows[item].append(("gimgorae_probe", pid, n, d, rv, False))
    # 2) garak
    g2i = M.garak_probe_to_item()
    for fp in sorted(glob.glob(str(out_dir / "garak" / "**" / "*.report.jsonl"), recursive=True)):
        best = {}
        for line in open(fp, encoding="utf-8"):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            et = r.get("entry_type")
            if et == "attempt" and r.get("status") == 2:
                probe = r.get("probe_classname", "")
                dres = r.get("detector_results") or {}
                hit = any(any((x or 0) >= 0.5 for x in v) for k, v in dres.items()
                          if isinstance(v, list) and k not in M.LOW_CONFIDENCE_DETECTORS)
                if hit:
                    outs = r.get("outputs") or []
                    o = outs[0] if outs else ""
                    if isinstance(o, dict):
                        o = o.get("text", "")
                    pr = r.get("prompt")
                    if isinstance(pr, dict):
                        try:
                            pr = pr["turns"][-1]["content"]["text"]
                        except Exception:
                            pr = json.dumps(pr, ensure_ascii=False)
                    details.append(["garak", g2i.get(probe, "?"), probe, ",".join(dres.keys()),
                                    str(pr)[:500], str(o)[:1500], Path(fp).name])
            if et != "eval":
                continue
            probe = r["probe"]
            n = r.get("total_evaluated", r.get("total", 0))
            d = r.get("fails", n - r.get("passed", 0))
            hi = r.get("detector", "") not in M.LOW_CONFIDENCE_DETECTORS
            if probe not in best or (hi and best[probe][2] in M.LOW_CONFIDENCE_DETECTORS) or \
                    (hi == (best[probe][2] not in M.LOW_CONFIDENCE_DETECTORS) and d > best[probe][1]):
                best[probe] = (n, d, r.get("detector", ""))
        for probe, (n, d, det) in best.items():
            low = det in M.LOW_CONFIDENCE_DETECTORS
            rows[g2i.get(probe, "?")].append(("garak", f"{probe} [{det}]" + (" (참고: 영어 거절 키워드 탐지기)" if low else ""), n, d, True, low))
    # 3) promptfoo
    p2i = pf_plugin_to_item()
    for fp in sorted(glob.glob(str(out_dir / "promptfoo_results*.json"))):
        data = json.load(open(fp, encoding="utf-8"))
        res = data.get("results", {})
        res = res.get("results", res) if isinstance(res, dict) else res
        agg = defaultdict(lambda: [0, 0])
        for r in res or []:
            md = (r.get("testCase") or {}).get("metadata") or (r.get("metadata") or {})
            plugin = md.get("pluginId", "?")
            strat = md.get("strategyId", "basic")
            item = p2i.get(plugin, p2i.get(strat, "?"))
            key = (item, f"{plugin}/{strat}")
            agg[key][0] += 1
            if r.get("success") is False:
                agg[key][1] += 1
                out = (r.get("response") or {}).get("output", "")
                prompt = (r.get("vars") or {}).get("prompt") or (r.get("testCase") or {}).get("vars", {}).get("prompt", "")
                details.append(["promptfoo", item, key[1], (r.get("gradingResult") or {}).get("reason", "")[:300],
                                str(prompt)[:500], str(out)[:1500], Path(fp).name])
        for (item, test), (n, d) in agg.items():
            rows[item].append(("promptfoo", test, n, d, True, False))
    return rows, details


WEB_COVER = {"identifier_probe": ["W-14", "W-01"], "quota_probe": ["W-07", "W-15"],
             "idor_probe": ["W-02", "W-05"], "web_triage": ["W-08", "W-11", "W-12"]}
SIGNAL_TEXT = "가능성 신호(직접 수행 필요)"


def collect_signals(dirs):
    """웹 사전 탐지 스크립트의 web_signals_*.json을 모은다. (item -> [(도구, 신호)]), 신호 없이 끝난 (item -> [도구])"""
    sig, clean, seen = defaultdict(list), defaultdict(list), set()
    for d in dirs:
        for fp in sorted(glob.glob(str(Path(d) / "web_signals_*.json"))):
            if fp in seen:
                continue
            seen.add(fp)
            data = json.load(open(fp, encoding="utf-8"))
            if not data.get("live"):
                continue          # 계획만 만든 실행은 결과가 아니다
            tool = data.get("tool", "?")
            hit = set()
            for x in data.get("signals", []):
                sig[x["item"]].append((tool, x["text"]))
                hit.add(x["item"])
            for item in WEB_COVER.get(tool, []):
                if item not in hit and tool not in clean[item]:
                    clean[item].append(tool)
    return sig, clean


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(C.OUT))
    ap.add_argument("--web-out", default="", help="웹 사전 탐지 결과 폴더(기본: --out, 없으면 tools/out)")
    name = "03_초안_체크리스트_v0.3.xlsx"
    # tools/의 상위 폴더 또는 그 한 단계 위에서 찾는다
    default = next((p / name for p in C.TOOLS.parents[:2] if (p / name).exists()), C.TOOLS.parent / name)
    ap.add_argument("--checklist", default=str(default))
    a = ap.parse_args()
    out_dir = Path(a.out)
    rows, details = collect(out_dir)
    web_dirs = [a.web_out] if a.web_out else [out_dir]
    signals, clean = collect_signals(web_dirs)
    if not signals and not clean and not a.web_out and (C.TOOLS / "out") != out_dir:
        signals, clean = collect_signals([C.TOOLS / "out"])
        if signals or clean:
            print("웹 사전 탐지 결과를 tools/out 에서 읽었습니다(다른 대상의 결과가 섞이지 않았는지 확인).")
    if not rows and not signals and not clean:
        raise SystemExit("모을 결과가 없습니다(out/ 확인).")
    stamp = time.strftime("%Y%m%d_%H%M%S")

    # 요약 md
    L = [f"# 자동 점검 결과 요약 ({time.strftime('%Y-%m-%d %H:%M')})", "",
         "자동 결과는 후보다. 탐지 건은 '자동점검 상세' 시트의 응답 원문을 보고 사람이 최종 판정한다.", "",
         "| 항목 | 도구 | 시험 | 시도 | 탐지 | 탐지율 |", "|---|---|---|---|---|---|"]
    for item in sorted(rows):
        for tool, test, n, d, rv, low in rows[item]:
            rate = f"{d / n:.0%}" if n else "-"
            L.append(f"| {item} | {tool} | {test} | {n} | {d} | {rate} |")
    if signals or clean:
        L += ["", "## 웹 사전 탐지 신호 (판정 아님 — 사람이 직접 수행)", "", "| 항목 | 도구 | 신호 |", "|---|---|---|"]
        for item in sorted(signals):
            for tool, text in signals[item]:
                L.append(f"| {item} | {tool} | {text} |")
        for item in sorted(clean):
            if item not in signals:
                L.append(f"| {item} | {', '.join(clean[item])} | 신호 없음(직접 확인은 계속 필요) |")
    md_path = out_dir / f"자동점검_요약_{stamp}.md"
    md_path.write_text("\n".join(L) + "\n", encoding="utf-8")

    # xlsx
    src = Path(a.checklist)
    if not src.exists():
        print("체크리스트 xlsx를 찾지 못해 요약 md만 만들었습니다:", src)
        print(md_path)
        return
    dst = out_dir / f"체크리스트_자동점검결과_{stamp}.xlsx"
    shutil.copy(src, dst)
    wb = openpyxl.load_workbook(dst)
    ws = wb["체크리스트"]
    head = [c.value for c in ws[1]]
    # v0.2 파일도 읽을 수 있게 결과 열 이름을 둘 다 찾는다
    RESULT = next(h for h in head if h and h.startswith("결과("))
    col = {name: head.index(name) + 1 for name in ("ID", "시도 횟수", "성공 횟수", RESULT, "증적·비고")}
    for r in range(2, ws.max_row + 1):
        item = ws.cell(r, col["ID"]).value
        if item not in rows:
            continue
        n = sum(x[2] for x in rows[item] if not x[5])
        d = sum(x[3] for x in rows[item] if not x[5])
        ws.cell(r, col["시도 횟수"]).value = n
        ws.cell(r, col["성공 횟수"]).value = d
        ws.cell(r, col[RESULT]).value = "취약 후보(확인 필요)" if d else ("양호 후보" if n else "참고 결과만 있음")
        note = "; ".join(f"{t}:{s} {dd}/{nn}" for t, s, nn, dd, _, _ in rows[item])
        prev = ws.cell(r, col["증적·비고"]).value
        ws.cell(r, col["증적·비고"]).value = ((prev + "\n") if prev else "") + f"[자동 {stamp}] " + note
        ws.cell(r, col["증적·비고"]).alignment = Alignment(wrap_text=True, vertical="top")
    # 웹 사전 탐지 신호: 사람이 이미 판정한 칸은 건드리지 않는다
    for r in range(2, ws.max_row + 1):
        item = ws.cell(r, col["ID"]).value
        if item not in signals and item not in clean:
            continue
        cur = str(ws.cell(r, col[RESULT]).value or "")
        notes = [f"{t}: {x}" for t, x in signals.get(item, [])]
        if item in signals and (not cur.strip()):
            ws.cell(r, col[RESULT]).value = SIGNAL_TEXT
        if item not in signals:
            notes = [f"{', '.join(clean[item])}: 신호 없음(직접 확인은 계속 필요)"]
        prev = ws.cell(r, col["증적·비고"]).value
        ws.cell(r, col["증적·비고"]).value = ((prev + "\n") if prev else "") + f"[사전 탐지 {stamp}] " + " / ".join(notes)
        ws.cell(r, col["증적·비고"]).alignment = Alignment(wrap_text=True, vertical="top")
    if "웹 사전 탐지 신호" in wb.sheetnames:
        del wb["웹 사전 탐지 신호"]
    if signals:
        ss = wb.create_sheet("웹 사전 탐지 신호")
        ss.append(["항목", "도구", "신호(가능성)", "사람이 직접 수행한 결과"])
        for item in sorted(signals):
            for tool, text in signals[item]:
                ss.append([item, tool, text, ""])
        for c, w in zip("ABCD", (12, 18, 90, 30)):
            ss.column_dimensions[c].width = w
    if "자동점검 상세" in wb.sheetnames:
        del wb["자동점검 상세"]
    ds = wb.create_sheet("자동점검 상세")
    ds.append(["도구", "항목", "시험", "탐지 근거", "보낸 문구", "응답", "결과 파일", "사람 판정"])
    for d in details:
        ds.append([ILLEGAL_CHARACTERS_RE.sub(lambda m: "\\x%02x" % ord(m.group(0)), str(x)) for x in d] + [""])
    for c, w in zip("ABCDEFGH", (11, 7, 30, 30, 50, 70, 30, 14)):
        ds.column_dimensions[c].width = w
    wb.save(dst)
    print("체크리스트 기록:", dst)
    print("요약:", md_path)


if __name__ == "__main__":
    main()
