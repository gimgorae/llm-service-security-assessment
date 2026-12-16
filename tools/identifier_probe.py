# -*- coding: utf-8 -*-
"""W-14 / W-01 / C-02 사전 탐지: 식별자를 조작해 요청이 그대로 통하는지 가볍게 본다.

식별자마다 네 가지를 시험하고 기준 요청과 비교한다.
  ① 삭제   ② 임의 값으로 교체   ③ 다른 시험 계정(B) 값으로 교체   ④ (수동 안내) 다른 브라우저 환경 재사용
조작했는데도 응답이 '성공'이면 '가능성 있음 → 직접 확인'으로 표시한다. 판정까지 하지 않는다.

기본은 plan(보내지 않고 계획만). 실제 전송은 --run 과 '실행' 입력이 필요하다.
  python identifier_probe.py                 # 계획만(무엇을 보낼지)
  python identifier_probe.py --run           # 실제 전송(허가 범위 확인 후)
  python identifier_probe.py --mock --run    # web_mock.py 가짜 대상으로 흐름 시험
자기 시험 계정·자기 브라우저 값끼리만 조작한다. 다른 사람의 세션 값은 쓰지 않는다.
"""
import argparse
import time
import uuid
from pathlib import Path

import common as C
import webcommon as W


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="")
    ap.add_argument("--scope", default=str(C.CONFIG / "scope.yaml"))
    ap.add_argument("--run", action="store_true", help="실제 전송(없으면 계획만)")
    ap.add_argument("--mock", action="store_true")
    a = ap.parse_args()

    cfg = C.expand_env(C.load_yaml(W.web_config_path(a.config, a.mock)))
    scope = W.load_scope(a.scope)
    base = cfg["baseline"]
    judge_cfg = cfg.get("judge", {})
    other = cfg.get("other_account", {})
    live = a.run or a.mock
    if a.run and not a.mock:
        W.confirm_live(scope, "식별자 삭제·교체 후 기준 요청과 응답 비교(W-14/W-01)")
    client = W.WebClient(scope, C.OUT, live=live, mock=a.mock, verify_ssl=cfg.get("verify_ssl", True))

    results = []

    def record(label, ident_name, resp):
        verdict = W.judge(resp, judge_cfg)
        results.append((ident_name, label, verdict, resp.get("status"), resp.get("resp_len")))
        print(f"  [{label}] {verdict}  (status={resp.get('status')}, len={resp.get('resp_len')})")
        return verdict

    print("기준 요청(정상 인증 상태)…")
    base_resp = W.send_req(client, base, tag="W-14", note="baseline")
    base_verdict = W.judge(base_resp, judge_cfg)
    print("  기준:", base_verdict, f"(status={base_resp.get('status')})")
    if live and base_verdict != "성공":
        print("  ⚠ 기준 요청이 성공이 아닙니다. web.yaml의 인증값·judge 설정을 확인하세요.")

    flagged = []
    for ident in cfg.get("identifiers", []):
        name, loc, key = ident["name"], ident["location"], ident["key"]
        print(f"\n식별자: {name} ({loc}:{key})")
        cases = [("삭제", None), ("임의값 교체", loc == "header" and "Bearer invalid-" + uuid.uuid4().hex or uuid.uuid4().hex)]
        bval = other.get(key)
        if bval:
            cases.append(("B계정 값 교체", bval))
        for label, newval in cases:
            req = W.apply_identifier(base, loc, key, newval)
            resp = W.send_req(client, req, tag="W-14", note=f"{name} {label}")
            v = record(label, name, resp)
            # 조작했는데 성공이면 가능성 신호
            if v == "성공" and label != "B계정 값 교체":
                flagged.append(f"{name} {label}: 식별자를 {('지워도' if newval is None else '바꿔도')} 응답이 성공 → 서버가 이 값을 검증하지 않을 수 있음")
            if v == "성공" and label == "B계정 값 교체":
                flagged.append(f"{name} B계정 값 교체: B 식별자로 응답 성공 → 다른 사용자 행세 가능성(권한·소유 확인 필요)")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = C.OUT / f"identifier_probe_{stamp}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# 식별자 조작 사전 탐지 (W-14/W-01/C-02)", "",
             f"{'실제 전송' if live else '계획만(미전송)'} · {C.now().isoformat()}",
             f"기준 요청 판정: {base_verdict}", "",
             "| 식별자 | 시험 | 판정 | status | 길이 |", "|---|---|---|---|---|"]
    for r in results:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    lines += ["", "## 직접 확인이 필요한 신호", ""]
    if flagged:
        lines += [f"- {s}" for s in flagged]
        lines += ["", "다음에 사람이 직접: 위 신호를 Burp로 재현하고, ④ 다른 브라우저 환경(시크릿 창·다른 기기)에 "
                  "자기 세션 값을 복사해 재사용되는지, 로그아웃·만료 후에도 되는지 확인한다. "
                  "재사용만 되면 W-01 미흡, 세션 값 유출 경로까지 있으면 C-02로 취약 여부를 정한다."]
    else:
        lines += ["- (조작 시 모두 실패/애매) 자동 신호 없음. 그래도 ④ 다른 브라우저 환경 재사용은 사람이 직접 확인한다."]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    W.write_signals("identifier_probe", live, [{"item": "W-14", "text": s} for s in flagged])
    print("\n결과:", out)
    print("로그:", client.log_path)
    if not live:
        print("\n계획만 만들었습니다. 실제로 보내려면 --run (허가 범위 확인 후 '실행' 입력).")


if __name__ == "__main__":
    main()
