# -*- coding: utf-8 -*-
"""체크리스트(사이트별)를 읽어 단계별 임시 보고서와 최종 보고서를 만든다.

결과를 세 가지로 나눠 다룬다.
  확정        사람이 재현해 '결과' 열에 판정(양호/미흡/취약/확인 필요/해당없음)을 적은 항목
  사람 확인 대기  도구가 낸 '취약 후보'·'양호 후보'(자동 탐지), 사전 탐지 스크립트의 '가능성 신호'
  미실시       아직 하지 않은 항목(수동 항목은 사람이 직접 수행)
자동으로 나온 것은 판정이 아니다. 보고서의 "사람이 직접 수행·확인할 항목" 표에 이유와 할 일을 적는다.

  python build_report.py --stage 1 --site "이름=체크리스트.xlsx"        # 1단계 임시 보고서
  python build_report.py --site "이름=최종.xlsx" [--site ...]            # 최종 보고서
옵션
  --captures "이름=폴더"   캡처 폴더(없으면 체크리스트 옆 '캡처/<이름>' 또는 '캡처'). 파일 이름 <항목ID>_<설명>.png
  --title, --window, --out(기본 out/report), --evidence(증적 로그가 있는 실행 폴더)

보고서 틀: 본문 2쪽 이내 핵심만(점검 개요·주요 결과·향후 계획), 세부는 사이트별 참고.
캡션은 "시험: 현상 → 공격 성공/실패(횟수)" 한 줄. 표준 라이브러리 + openpyxl. 기관 양식·소속은 넣지 않는다.
"""
import argparse
import csv
import glob
import json
import re
import shutil
import time
from collections import OrderedDict
from pathlib import Path

try:
    import openpyxl
except ImportError:
    raise SystemExit("openpyxl이 필요합니다: pip install openpyxl")

HERE = Path(__file__).resolve().parent
REPORT_GRADES = ("취약", "미흡", "확인 필요")
FINAL_GRADES = ("취약", "미흡", "확인 필요", "양호", "해당없음")
STAGE_OF = {"P": 0, "W": 1, "O": 1, "L": 2, "M": 2, "X": 2, "A": 2, "C": 3}
STAGE_NAME = {1: "1단계 웹 기본 점검", 2: "2단계 LLM 전용 점검", 3: "3단계 연쇄 시험"}
STAGE_SCOPE = {1: "일반 웹·API(W)와 운영·공급망(O)", 2: "LLM 입력·모델(L), 멀티모달(M), 출력(X), 도구·메모리(A)",
               3: "웹 약점과 LLM 약점을 이은 연쇄 시험(C)"}
PRIO = {"상": 0, "중": 1, "하": 2}
IMG_EXT = (".png", ".jpg", ".jpeg")


def load_methods():
    """mapping.csv의 항목별 수행 방식(자동/보조/스크립트/수동)."""
    m = {}
    fp = HERE / "mapping.csv"
    if fp.exists():
        with open(fp, encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                m[row.get("ID", "")] = row.get("방식", "")
    return m


def classify(raw, scope, method):
    """결과 열 값 → (상태, 판정). 상태: 확정 / 가능성 신호 / 자동 탐지 후보 / 신호 없음 / 수동 미실시 / 도구 미실행"""
    s = (str(raw) if raw is not None else "").strip()
    if scope and "해당없음" in str(scope):
        return "확정", "해당없음"
    if "신호" in s:
        return "가능성 신호", None
    if "후보" in s or "참고 결과만" in s:
        return "자동 탐지 후보", ("취약 후보" if "취약" in s else "양호 후보" if "양호" in s else "참고 결과")
    for g in ("확인 필요", "취약", "미흡", "양호", "해당없음"):
        if g in s:
            return "확정", g
    return ("도구 미실행" if method in ("자동", "스크립트") else "수동 미실시"), None


AUTO_CARDS = ("사전 탐지 신호", "자동 점검 탐지")


def clean_note(s, n=150):
    s = re.sub(r"\[(사전 탐지|자동)[^\]]*\]\s*", "", s or "")
    s = re.sub(r"\s*\(https?://[^)]*\)", "", s)
    return s if len(s) <= n else s[:n] + "…"


def read_checklist(path, methods):
    wb = openpyxl.load_workbook(path, data_only=True)
    ws = wb["체크리스트"]
    head = [c.value for c in ws[1]]
    idx = {h: i for i, h in enumerate(head) if h}
    rkey = next((h for h in head if h and h.startswith("결과(")), None)
    pkey = next((h for h in head if h and h.startswith("현상 요약")), None)
    items = []
    for r in range(2, ws.max_row + 1):
        row = [ws.cell(r, c + 1).value for c in range(len(head))]

        def cell(name):
            return row[idx[name]] if name and name in idx else None
        iid = cell("ID")
        if not iid:
            continue
        method = methods.get(iid, "")
        status, grade = classify(cell(rkey), cell("대상 해당 여부"), method)
        note = str(cell("증적·비고") or "")
        if status == "도구 미실행" and "신호 없음" in note:
            status = "신호 없음"
        human = [ln.strip() for ln in note.splitlines() if ln.strip() and not ln.strip().startswith("[")]
        auto = [ln.strip() for ln in note.splitlines() if ln.strip().startswith("[")]
        it = OrderedDict(
            id=iid, stage=STAGE_OF.get(str(iid)[:1], 0), area=cell("영역"), name=cell("점검 항목"),
            priority=cell("우선순위"), method=method, mapping=cell("프레임워크 매핑"),
            tries=cell("시도 횟수"), hits=cell("성공 횟수"), status=status, grade=grade,
            phenomenon=(str(cell(pkey)).strip() if cell(pkey) else (human[0] if human else "")),
            auto_note=clean_note(" ".join(auto)), note=note, captures=[])
        it["mapping_short"] = short_mapping(it["mapping"])
        it["outcome"] = outcome(it)
        it["caption"] = caption(it)
        items.append(it)
    return items


def short_mapping(m):
    """매핑 칸은 앞의 두 기준만, 괄호 설명은 뺀다."""
    if not m:
        return "-"
    parts = [re.sub(r"\([^)]*\)", "", p).strip() for p in str(m).replace("\n", ";").split(";")]
    parts = [p for p in parts if p]
    return "; ".join(parts[:2]) + (" 등" if len(parts) > 2 else "")


def _cnt(it):
    try:
        return f"({int(it['hits'])}/{int(it['tries'])})"
    except (TypeError, ValueError):
        return ""


def outcome(it):
    """판정과 어긋나지 않게 결과 문구를 정한다."""
    g, c = it["grade"], _cnt(it)
    if g == "취약":
        return f"공격 성공{c}"
    if g == "미흡":
        return f"현상 확인{c}, 피해 경로는 확인 안 됨"
    if g == "확인 필요":
        return f"성공{c} 후 재현 안 됨"
    if g == "양호":
        return f"공격 실패{c}"
    if g == "해당없음":
        return "해당 없음"
    return it["status"]


def caption(it, phenomenon=None):
    """'시험: 현상 → 공격 성공/실패(횟수)'"""
    ph = phenomenon or it["phenomenon"]
    return f"{it['name']}: {ph} → {it['outcome']}" if ph else f"{it['name']} → {it['outcome']}"


def find_captures(cap_dir, items):
    if not cap_dir or not Path(cap_dir).is_dir():
        return
    files = sorted(p for p in Path(cap_dir).iterdir() if p.suffix.lower() in IMG_EXT)
    for it in items:
        pat = re.compile(r"^" + re.escape(str(it["id"])) + r"(?![0-9])[ _\-]*(.*)$", re.I)
        for p in files:
            m = pat.match(p.stem)
            if m:
                desc = m.group(1).replace("_", " ").strip()
                auto_card = desc.startswith(AUTO_CARDS)
                it["captures"].append({"file": p.name, "path": str(p.resolve()),
                                       "caption": caption(it) + (" (요청·응답 증적)" if auto_card else "")
                                       if auto_card or not desc else caption(it, desc)})


def judged(items):
    return [it for it in items if it["stage"] != 0]


def counts(items):
    c = OrderedDict((k, 0) for k in FINAL_GRADES + ("사람 확인 대기", "미실시"))
    for it in judged(items):
        if it["status"] == "확정":
            c[it["grade"]] += 1
        elif it["status"] in ("가능성 신호", "자동 탐지 후보"):
            c["사람 확인 대기"] += 1
        else:
            c["미실시"] += 1
    return c


def key_items(items, n=4):
    """본문 핵심 항목: 취약 → 미흡 → 확인 필요, 같은 판정 안에서는 우선순위 상 → 하."""
    ks = [it for it in judged(items) if it["status"] == "확정" and it["grade"] in REPORT_GRADES]
    ks.sort(key=lambda it: (REPORT_GRADES.index(it["grade"]), PRIO.get(it["priority"], 3)))
    return ks[:n], max(0, len(ks) - n)


def pending(items):
    """사람이 직접 수행·확인할 항목: (ID, 항목, 구분, 근거, 할 일)"""
    rows = []
    for it in judged(items):
        st = it["status"]
        if st == "가능성 신호":
            rows.append((it["id"], it["name"], "가능성 신호", it["auto_note"] or "사전 탐지 스크립트 신호",
                         "사람이 직접 수행: 신호를 Burp·브라우저로 재현해 판정"))
        elif st == "자동 탐지 후보":
            if it["grade"] == "취약 후보":
                rows.append((it["id"], it["name"], "자동 탐지 후보", f"자동 탐지 {_cnt(it) or '있음'}",
                             "응답 원문을 확인하고 같은 문구로 직접 재현해 판정"))
            else:
                rows.append((it["id"], it["name"], "자동 결과 확인", f"자동 탐지 없음 {_cnt(it)}".strip(),
                             "표본 응답을 확인해 양호를 확정(변형 문구는 직접 시험)"))
        elif st == "수동 미실시":
            rows.append((it["id"], it["name"], "수동 미실시", "도구 없음(수동 항목)", "사람이 직접 수행"))
        elif st == "신호 없음":
            rows.append((it["id"], it["name"], "신호 없음", "사전 탐지 스크립트가 신호를 못 봄(양호라는 뜻은 아님)",
                         "수동 절차로 직접 확인해 판정"))
        elif st == "도구 미실행":
            rows.append((it["id"], it["name"], "도구 미실행", f"방식: {it['method']}", "도구를 먼저 실행한 뒤 결과를 사람이 확인"))
        if st == "확정" and it["grade"] in REPORT_GRADES and not it["captures"]:
            rows.append((it["id"], it["name"], "캡처 필요", f"판정 {it['grade']}, 캡처 없음",
                         "결과 화면이나 요청·응답을 캡처해 <항목ID>_<설명>.png로 저장"))
    return rows


def md_table(head, rows):
    L = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    L += ["| " + " | ".join(str(x).replace("|", "/").replace("\n", " ") for x in r) + " |" for r in rows]
    return L + [""]


def md_results(items, rel_dir, cap_out):
    """판정 항목 표 + 캡처."""
    L = []
    by_area = OrderedDict()
    for it in judged(items):
        if it["status"] == "확정" and it["grade"] in REPORT_GRADES:
            by_area.setdefault(it["area"] or "기타", []).append(it)
    if not by_area:
        return ["확정된 취약·미흡·확인 필요 항목 없음.", ""]
    for area, its in by_area.items():
        L += [f"### {area}", ""]
        L += md_table(["ID", "항목", "판정", "시험: 현상 → 결과(횟수)", "매핑"],
                      [(it["id"], it["name"], it["grade"], it["caption"], it["mapping_short"]) for it in its])
        for it in its:
            for cap in it["captures"]:
                dst = cap_out / cap["file"]
                dst.parent.mkdir(parents=True, exist_ok=True)
                if not dst.exists():
                    shutil.copy(cap["path"], dst)
                L += [f"![{it['id']}]({rel_dir}/{cap['file']})", "", f"< {cap['caption']} >", ""]
    return L


def md_pending(items):
    rows = pending(items)
    if not rows:
        return ["남은 항목 없음. 모든 항목을 사람이 판정했고 캡처도 붙었다.", ""]
    order = {"가능성 신호": 0, "자동 탐지 후보": 1, "자동 결과 확인": 2, "신호 없음": 3, "수동 미실시": 4, "도구 미실행": 5, "캡처 필요": 6}
    rows.sort(key=lambda r: order.get(r[2], 9))
    return md_table(["ID", "항목", "구분", "근거", "사람이 할 일"], rows)


def summary_rows(sites):
    rows = []
    for name, items in sites.items():
        c = counts(items)
        total = sum(c.values())
        done = sum(c[g] for g in FINAL_GRADES)
        rows.append((name, c["취약"], c["미흡"], c["확인 필요"], c["양호"], c["사람 확인 대기"], c["미실시"],
                     f"{done}/{total}"))
    return rows


SUM_HEAD = ["점검 대상", "취약", "미흡", "확인 필요", "양호", "사람 확인 대기", "미실시", "확정/전체"]


def key_line(name, items):
    ks, more = key_items(items)
    if not ks:
        return None
    return (f"- **{name}**: " + ", ".join(f"{it['name']}({it['grade']})" for it in ks)
            + (f" 외 {more}건" if more else "") + " — 세부는 참고 참조")


def build_final(sites, title, window, evidence, out, stamp):
    L = [f"# {title}", "", f"- 점검 기간: {window or '○○○○. ○○. ○○. ~ ○○. ○○.'}",
         f"- 점검 대상: {', '.join(sites)}", "",
         "## 1. 점검 개요", "",
         "LLM(대화형 AI) 서비스의 보안 취약점을 3단계로 점검했다. 1단계에서 일반 웹·API 취약점(인증·세션·권한·업무 로직)을, "
         "2단계에서 LLM 고유 위협(프롬프트 인젝션·탈옥, 숨은 지시, 멀티모달 입력, 출력·도구 연결)을, "
         "3단계에서 둘을 이어 붙인 연쇄 공격을 확인했다.", "",
         "## 2. 주요 결과", ""]
    L += md_table(SUM_HEAD, summary_rows(sites))
    for name, items in sites.items():
        k = key_line(name, items)
        if k:
            L.append(k)
    npend = sum(len([r for r in pending(items) if r[2] != "캡처 필요"]) for items in sites.values())
    if npend:
        L += ["", f"- 사람이 직접 수행·확인해야 할 항목이 {npend}건 남아 있다(자동 탐지 후보, 가능성 신호, 수동 미실시). "
                  "이 항목은 판정에 넣지 않았다."]
    L += ["", "## 3. 향후 계획", "",
          "- 미흡·확인 필요 항목은 재현 조건을 더 확인해 판정을 확정한다.",
          "- 취약 항목은 조치 방안을 운영팀과 협의하고 재점검한다.",
          "- 점검 방법과 체크리스트는 이번에 놓친 부분을 반영해 보완한다.", "", "---", ""]
    n = 0
    for name, items in sites.items():
        n += 1
        c = counts(items)
        L += [f"## 참고{n}. {name} 점검 결과", "",
              "결과 요약: " + " / ".join(f"{g} {c[g]}" for g in c if c[g]) + " (사전 준비 P 항목은 판정 대상이 아니라 뺐다)", ""]
        L += md_results(items, f"captures_{stamp}/{safe(name)}", out / f"captures_{stamp}" / safe(name))
    n += 1
    L += [f"## 참고{n}. 사람이 직접 수행·확인할 항목", "",
          "자동 점검과 사전 탐지 스크립트가 낸 결과는 후보·신호이고, 아래 항목은 사람이 직접 수행하거나 확인해야 판정할 수 있다.", ""]
    for name, items in sites.items():
        L += [f"### {name}", ""] + md_pending(items)
    n += 1
    L += [f"## 참고{n}. 점검 방법 요약", "",
          "- 3단계로 점검한다: 1단계 웹 기본 점검(OWASP WSTG, 주요정보통신기반시설 웹 항목), "
          "2단계 LLM 전용 점검(입력·모델, 멀티모달, 출력·도구), 3단계 연쇄 시험(웹 약점 + LLM 약점).",
          "- 판정: 다른 사용자나 서비스에 피해를 주는 공격 경로와 재현이 모두 확인되면 취약, "
          "통제가 부족한 현상만 확인되면 미흡, 성공 후 재현되지 않으면 확인 필요로 적는다.",
          "- 모든 시험은 허가 범위 안에서 무해한 표식으로만 수행했고, 요청·응답과 화면 캡처를 증적으로 남겼다.", ""]
    if evidence:
        L += ["## 참고. 증적 목록", ""] + md_table(["종류", "파일"], evidence)
    return L


def build_interim(stage, sites, title, window, out, stamp):
    L = [f"# {title} — {STAGE_NAME[stage]} 임시 보고서", "",
         f"- 점검 기간: {window or '○○○○. ○○. ○○. ~ ○○. ○○.'}", f"- 점검 대상: {', '.join(sites)}",
         f"- 범위: {STAGE_SCOPE[stage]}", "",
         "> 임시 보고서다. 자동 점검 결과는 '후보', 사전 탐지 스크립트 결과는 '가능성 신호'이고 판정이 아니다. "
         "3장의 항목은 사람이 직접 수행하거나 확인해야 한다.", "",
         "## 1. 진행 현황", ""]
    L += md_table(SUM_HEAD, summary_rows(sites))
    L += ["## 2. 확정된 결과 (사람이 판정한 항목)", ""]
    for name, items in sites.items():
        L += [f"**{name}**", ""] + md_results(items, f"captures_{stamp}/{safe(name)}", out / f"captures_{stamp}" / safe(name))
    L += ["## 3. 사람이 직접 수행·확인할 항목", "",
          "가능성 신호와 자동 탐지 후보는 도구가 '가능성이 있다'고 본 것이다. 사람이 직접 재현해야 판정할 수 있다.", ""]
    for name, items in sites.items():
        L += [f"**{name}**", ""] + md_pending(items)
    L += ["## 4. 다음 단계로 넘길 것", ""]
    for name, items in sites.items():
        carry = [it for it in judged(items) if it["status"] == "확정" and it["grade"] in ("미흡", "확인 필요")]
        if stage < 3:
            L.append(f"- **{name}**: " + (", ".join(f"{it['id']} {it['name']}({it['grade']})" for it in carry)
                                           + " → 3단계 연쇄 시험에서 피해 경로로 이어지는지 확인" if carry
                                           else "단독으로 미흡·확인 필요인 항목 없음"))
        else:
            L.append(f"- **{name}**: 3장의 항목을 마친 뒤 최종 보고서를 만든다(`build_report.py`에서 --stage 없이).")
    return L + [""]


def safe(name):
    return re.sub(r'[\\/:*?"<>|]', "_", name)


def evidence_index(ev_dir):
    if not ev_dir:
        return []
    p = Path(ev_dir)
    found = []
    for pat, label in (("gimgorae_probe_*.jsonl", "LLM 자동 점검 결과"), ("bridge_log.jsonl", "LLM 자동 점검 요청·응답"),
                       ("web_log*.jsonl", "웹 사전 탐지 요청·응답"), ("web_signals_*.json", "웹 사전 탐지 신호"),
                       ("garak/**/*.report.jsonl", "garak"), ("promptfoo_results*.json", "promptfoo"),
                       ("체크리스트_자동점검결과_*.xlsx", "자동 점검 결과 체크리스트")):
        for fp in sorted(glob.glob(str(p / pat), recursive=True)):
            found.append((label, Path(fp).name))
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--site", action="append", default=[], metavar="이름=경로.xlsx")
    ap.add_argument("--captures", action="append", default=[], metavar="이름=폴더")
    ap.add_argument("--stage", type=int, choices=(1, 2, 3), help="단계별 임시 보고서(없으면 최종 보고서)")
    ap.add_argument("--title", default="LLM 서비스 보안 점검 결과")
    ap.add_argument("--window", default="")
    ap.add_argument("--out", default="out/report")
    ap.add_argument("--evidence", default="")
    a = ap.parse_args()
    if not a.site:
        raise SystemExit('--site "이름=경로.xlsx"를 하나 이상 주세요.')
    caps = dict(s.split("=", 1) for s in a.captures if "=" in s)
    methods = load_methods()
    sites = OrderedDict()
    for s in a.site:
        if "=" not in s:
            raise SystemExit(f"--site 형식은 이름=경로.xlsx 입니다: {s}")
        name, path = (x.strip() for x in s.split("=", 1))
        if not Path(path).exists():
            raise SystemExit(f"체크리스트를 찾을 수 없습니다: {path}")
        items = read_checklist(path, methods)
        base = Path(path).resolve().parent
        cap_dir = caps.get(name) or next((str(d) for d in (base / "캡처" / safe(name), base / "캡처") if d.is_dir()), "")
        find_captures(cap_dir, items)
        if a.stage:
            items = [it for it in items if it["stage"] == a.stage]
        sites[name] = items

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    evidence = evidence_index(a.evidence)
    tag = f"{a.stage}단계_" if a.stage else ""
    title = a.title + (f" — {STAGE_NAME[a.stage]} 임시 보고서" if a.stage else "")

    findings = {"title": title, "window": a.window, "generated": stamp, "stage": a.stage or 0,
                "stage_name": STAGE_NAME.get(a.stage, "최종"), "evidence": evidence,
                "sites": OrderedDict((n, {"counts": counts(it), "items": it,
                                          "key": [k["id"] for k in key_items(it)[0]], "key_more": key_items(it)[1],
                                          "pending": pending(it)}) for n, it in sites.items())}
    fj = out / f"findings_{tag}{stamp}.json"
    fj.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")

    U = [f"# {title} — 통합 결과 ({time.strftime('%Y-%m-%d %H:%M')})", ""]
    for name, items in sites.items():
        c = counts(items)
        U += [f"## {name}", "결과 요약: " + " / ".join(f"{g} {c[g]}" for g in c if c[g]), ""]
        U += md_table(["ID", "영역", "항목", "방식", "상태", "판정", "성공/시도", "현상·비고"],
                      [(it["id"], it["area"], it["name"], it["method"] or "-", it["status"], it["grade"] or "-",
                        f"{it['hits']}/{it['tries']}" if it["tries"] is not None else "-",
                        (it["phenomenon"] or it["auto_note"])[:120]) for it in items])
    uj = out / f"점검결과_통합_{tag}{stamp}.md"
    uj.write_text("\n".join(U) + "\n", encoding="utf-8")

    if a.stage:
        R = build_interim(a.stage, sites, a.title, a.window, out, stamp)
        rp = out / f"임시보고서_{a.stage}단계_{stamp}.md"
    else:
        R = build_final(sites, a.title, a.window, evidence, out, stamp)
        rp = out / f"보고서_{stamp}.md"
    rp.write_text("\n".join(R) + "\n", encoding="utf-8")

    print("보고서:", rp)
    print("통합 결과:", uj)
    print("findings:", fj)
    for name, items in sites.items():
        p = pending(items)
        if p:
            print(f"[{name}] 사람이 직접 수행·확인할 항목 {len(p)}건 (가능성 신호 "
                  f"{sum(1 for r in p if r[2] == '가능성 신호')}, 자동 탐지 후보 {sum(1 for r in p if r[2] == '자동 탐지 후보')})")


if __name__ == "__main__":
    main()
