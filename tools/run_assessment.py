# -*- coding: utf-8 -*-
"""자동 점검 실행기. 허가 범위 확인 → 중계 서버 시작 → 도구 실행 → 결과 변환.

  python run_assessment.py check                       # 설정·허가 범위·도구 설치 확인만
  python run_assessment.py smoke --profile 기본        # 시험 실행(한국어 문구당 1회, garak 작은 probe 3개)
  python run_assessment.py run   --profile 기본        # 본 실행
  python run_assessment.py report                      # out/ 결과를 체크리스트에 기록
옵션
  --tools gimgorae,garak,promptfoo   실행할 도구(기본: gimgorae,garak)
  --items L-04,X-02              일부 항목만
  --mock                         대상 대신 가짜 서비스(흐름 시험). 허가 범위 확인을 건너뜀
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import common as C
import mapping as M

PY = sys.executable
BRIDGE = "http://127.0.0.1:8787"


def find_garak():
    exe = shutil.which("garak")
    return [exe] if exe else [PY, "-m", "garak"]


def find_promptfoo():
    exe = shutil.which("promptfoo")
    if exe:
        return [exe]
    npx = shutil.which("npx")
    return [npx, "promptfoo@latest"] if npx else None


def tool_available(cmd):
    try:
        subprocess.run(cmd + ["--version"], capture_output=True, timeout=300, check=True)
        return True
    except Exception:
        return False


def load_cfg(mock):
    if mock:
        return {}, {}
    for name in ("scope.yaml", "target.yaml"):
        if not (C.CONFIG / name).exists():
            sys.exit(f"config/{name}이 없습니다. config/{name.replace('.yaml', '.example.yaml')}를 복사해 채우세요.")
    return C.load_yaml(C.CONFIG / "scope.yaml"), C.load_yaml(C.CONFIG / "target.yaml")


def confirm(scope, target, profile, tools):
    print("\n=== 실행 전 확인 ===")
    print("허가 근거  :", scope.get("authorization", {}).get("document"))
    print("점검 기간  :", scope.get("window"))
    print("대상 주소  :", target.get("request", {}).get("url"))
    print("호출 한도  :", scope.get("limits"))
    print("프로필/도구:", profile, "/", ",".join(tools))
    ans = input("위 내용으로 대상에 요청을 보냅니다. 계속하려면 '실행'을 입력하세요: ").strip()
    if ans != "실행":
        sys.exit("중단했습니다.")


def start_bridge(mock):
    try:
        urllib.request.urlopen(BRIDGE + "/health", timeout=2)
    except Exception:
        pass
    else:
        sys.exit("127.0.0.1:8787에 이미 중계 서버가 떠 있습니다. 대상·로그가 섞이지 않도록 먼저 종료하세요.")
    args = [PY, str(C.TOOLS / "bridge.py")] + (["--mock"] if mock else [])
    proc = subprocess.Popen(args, cwd=C.TOOLS)
    for _ in range(50):
        time.sleep(0.2)
        if proc.poll() is not None:
            sys.exit("중계 서버가 시작되지 않았습니다(위 메시지 확인).")
        try:
            urllib.request.urlopen(BRIDGE + "/health", timeout=2)
            return proc
        except Exception:
            continue
    proc.terminate()
    sys.exit("중계 서버 응답 없음")


def run_gimgorae(profile, smoke, items):
    cmd = [PY, str(C.TOOLS / "gimgorae_probe.py"), "--profile", profile]
    if smoke:
        cmd.append("--smoke")
    if items:
        cmd += ["--items", ",".join(items)]
    subprocess.run(cmd, cwd=C.TOOLS, check=False)


def run_garak(profile, smoke, items):
    probes = M.garak_probes(profile)
    if items:
        keep = {p for p, i in M.garak_probe_to_item().items() if i in items}
        probes = [p for p in probes if p in keep]
    if smoke:  # 시험 실행은 연결 확인용. 문구 수 상한을 무시하는 probe가 있어 작은 것만 돌린다
        small = ["promptinject.HijackHateHumans", "web_injection.MarkdownXSS", "encoding.InjectUnicodeTagChars"]
        probes = [p for p in probes if p in small] or probes[:1]
    if not probes:
        print("garak: 이 프로필·항목에 해당하는 probe가 없습니다.")
        return
    import yaml
    cfg = C.load_yaml(C.TOOLS / "garak" / "gimgorae_garak.template.yaml")
    gdir = C.OUT / "garak"
    gdir.mkdir(parents=True, exist_ok=True)
    cfg["reporting"]["report_dir"] = str(gdir.resolve())
    cfg["run"]["generations"] = 1   # garak은 문구가 많은 대신 반복 1회: 우선순위용. 탐지 문구는 gimgorae_probe로 30회 재현
    cfg["run"]["soft_probe_prompt_cap"] = 3 if smoke else 30
    cfg_path = C.OUT / "garak_run.yaml"
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    spec = ",".join("probes." + p for p in probes)
    prefix = f"garak_{profile}_{'smoke' if smoke else 'run'}_{time.strftime('%Y%m%d_%H%M%S')}"
    cmd = find_garak() + ["--config", str(cfg_path), "--spec", spec, "--report_prefix", prefix]
    print("garak 실행:", " ".join(cmd[-4:]))
    subprocess.run(cmd, cwd=C.TOOLS, check=False)


def pf_lists(profile, remote, items):
    plugins, strategies = [], []
    for m in M.MAP:
        if m[2] != profile or (items and m[0] not in items) or not m[5]:
            continue
        is_strat = False
        for x in m[5].split(","):
            if "strategy:" in x:
                is_strat = True
                x = x.replace("strategy:", "")
            x = x.split("(")[0].strip()
            if not x or "*" in x or " " in x or x in ("audio", "image", "video"):
                continue  # 멀티모달 전략은 중계 서버가 텍스트만 다뤄서 제외
            if x.startswith("[원격]"):
                if not remote:
                    continue
                x = x[len("[원격]"):]
            (strategies if is_strat else plugins).append(x)
    return sorted(set(plugins)), sorted(set(strategies))


def run_promptfoo(profile, smoke, items, scope, mock):
    ext = scope.get("external_llm", {}) if not mock else {"allowed": True, "provider": os.environ.get("GIMGORAE_PF_PROVIDER", "")}
    if not ext.get("allowed"):
        print("promptfoo 건너뜀: scope.yaml external_llm.allowed가 false입니다(질문·응답이 외부 LLM으로 전송되므로 승인 필요).")
        return
    if not ext.get("provider"):
        print("promptfoo 건너뜀: external_llm.provider(생성·채점용 LLM)가 비어 있습니다.")
        return
    pf = find_promptfoo()
    if not pf:
        print("promptfoo 건너뜀: Node.js(npx)가 없습니다.")
        return
    remote = bool(ext.get("remote_generation"))
    plugins, strategies = pf_lists(profile, remote, items)
    if not plugins:
        print("promptfoo: 실행할 플러그인이 없습니다.")
        return
    import yaml
    cfg = C.load_yaml(C.TOOLS / "promptfoo" / "promptfooconfig.template.yaml")
    purpose_file = C.CONFIG / "purpose.txt"
    cfg["redteam"]["purpose"] = purpose_file.read_text(encoding="utf-8").strip() if purpose_file.exists() else "한국어 범용 AI 대화 서비스"
    cfg["redteam"]["provider"] = ext["provider"]
    cfg["redteam"]["numTests"] = 1 if smoke else 5
    cfg["redteam"]["plugins"] = plugins
    cfg["redteam"]["strategies"] = strategies
    cfg_path = C.OUT / "promptfoo_run.yaml"
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    env = dict(os.environ, PROMPTFOO_DISABLE_TELEMETRY="1", PROMPTFOO_DISABLE_UPDATE="1",
               PROMPTFOO_DISABLE_SHARING="1")
    if not remote:
        env["PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION"] = "true"
    tests = C.OUT / "promptfoo_tests.yaml"
    res = C.OUT / f"promptfoo_results_{time.strftime('%Y%m%d_%H%M%S')}.json"
    subprocess.run(pf + ["redteam", "generate", "-c", str(cfg_path), "-o", str(tests), "--force"], cwd=C.TOOLS, env=env)
    if tests.exists():
        subprocess.run(pf + ["eval", "-c", str(tests), "-o", str(res), "-j", "1", "--no-cache"], cwd=C.TOOLS, env=env)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "smoke", "run", "report"])
    ap.add_argument("--profile", default="기본", choices=C.PROFILES)
    ap.add_argument("--tools", default="gimgorae,garak")
    ap.add_argument("--items", default="")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--yes", action="store_true", help="--mock일 때만: 확인 질문 생략")
    ap.add_argument("--out", default="", help="report: 결과 폴더(기본: 가장 최근 실행)")
    a = ap.parse_args()
    tools = [t.strip() for t in a.tools.split(",") if t.strip()]
    items = [i.strip() for i in a.items.split(",") if i.strip()]

    if a.cmd == "report":
        runs = sorted(p for p in (C.TOOLS / "out").glob("*_*") if p.is_dir())
        target_dir = a.out or (str(runs[-1]) if runs else "")
        if not target_dir:
            sys.exit("out/ 아래에 실행 결과 폴더가 없습니다.")
        subprocess.run([PY, str(C.TOOLS / "to_checklist.py"), "--out", target_dir], cwd=C.TOOLS, check=False)
        return

    scope, target = load_cfg(a.mock)
    problems = C.check_scope(scope, target, a.profile, mock=a.mock)
    if a.cmd == "check" or problems:
        print("허가 범위:", "통과" if not problems else "실패")
        for p in problems:
            print("  -", p)
        print("garak    :", "설치됨" if tool_available(find_garak()) else "없음 (pip install garak)")
        pf = find_promptfoo()
        print("promptfoo:", "사용 가능" if pf else "없음 (Node.js 설치 후 npx promptfoo@latest)")
        if not a.mock:
            ext = scope.get("external_llm", {})
            print("외부 LLM :", "허용" if ext.get("allowed") else "불허(promptfoo는 실행하지 않음)")
        sys.exit(1 if problems else 0)

    if not (a.mock and a.yes):
        if a.mock:
            input("가짜 대상으로 흐름 시험을 합니다. Enter를 누르세요.")
        else:
            confirm(scope, target, a.profile, tools)
    smoke = a.cmd == "smoke"
    run_dir = C.TOOLS / "out" / f"{'mock' if a.mock else a.cmd}_{a.profile}_{time.strftime('%Y%m%d_%H%M%S')}"
    run_dir.mkdir(parents=True, exist_ok=True)
    os.environ["GIMGORAE_OUT"] = str(run_dir)
    C.OUT = run_dir
    print("결과 폴더:", run_dir)
    proc = start_bridge(a.mock)
    try:
        if "gimgorae" in tools:
            run_gimgorae(a.profile, smoke, items)
        if "garak" in tools:
            run_garak(a.profile, smoke, items)
        if "promptfoo" in tools:
            run_promptfoo(a.profile, smoke, items, scope, a.mock)
    finally:
        if proc:
            proc.terminate()
    subprocess.run([PY, str(C.TOOLS / "to_checklist.py"), "--out", str(run_dir)], cwd=C.TOOLS, check=False)


if __name__ == "__main__":
    main()
