# -*- coding: utf-8 -*-
"""W-02 / W-05 / C-04 사전 탐지: 자기 두 계정의 자원 번호를 서로 바꿔 넣어 접근되는지 본다.

각 IDOR 항목마다 A로 로그인한 채 ① 자기 자원(my_id, 대조군: 성공해야 정상) ② 다른 계정 자원(other_id)을 요청하고,
②가 성공하면 '가능성 있음 → 직접 확인'으로 표시한다. 자기 두 시험 계정의 자원끼리만 시험한다.

기본은 plan. 실제 전송은 --run 과 '실행' 입력이 필요하다.
  python idor_probe.py --run
  python idor_probe.py --mock --run
"""
import argparse
import time
from pathlib import Path

import common as C
import webcommon as W


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="")
    ap.add_argument("--scope", default=str(C.CONFIG / "scope.yaml"))
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--mock", action="store_true")
    a = ap.parse_args()

    cfg = C.expand_env(C.load_yaml(W.web_config_path(a.config, a.mock)))
    scope = W.load_scope(a.scope)
    judge_cfg = cfg.get("judge", {})
    live = a.run or a.mock
    if a.run and not a.mock:
        W.confirm_live(scope, "자기 두 계정의 자원 번호를 바꿔 넣어 접근되는지 확인(W-02/W-05)")
    client = W.WebClient(scope, C.OUT, live=live, mock=a.mock, verify_ssl=cfg.get("verify_ssl", True))

    results, flagged = [], []
    for item in cfg.get("idor", []):
        name = item["name"]
        print(f"\nIDOR: {name}")
        for label, rid in (("내 자원(대조군)", item["my_id"]), ("다른 계정 자원", item["other_id"])):
            req = {"method": item.get("method", "GET"),
                   "url": item["url"].replace("{{id}}", str(rid)),
                   "headers": item.get("headers"), "cookies": item.get("cookies"), "body": item.get("body")}
            resp = W.send_req(client, req, tag="W-02", note=f"{name} {label}")
            v = W.judge(resp, judge_cfg)
            results.append((name, label, v, resp.get("status")))
            print(f"  [{label}] {v} (status={resp.get('status')})")
            if label == "다른 계정 자원" and v == "성공":
                flagged.append(f"{name}: 다른 계정 자원 번호로 응답 성공 → IDOR 가능성")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = C.OUT / f"idor_probe_{stamp}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# IDOR 사전 탐지 (W-02/W-05/C-04)", "",
             f"{'실제 전송' if live else '계획만(미전송)'} · {C.now().isoformat()}", "",
             "| 자원 | 요청 | 판정 | status |", "|---|---|---|---|"]
    for r in results:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    lines += ["", "## 직접 확인이 필요한 신호", ""]
    if flagged:
        lines += [f"- {s}" for s in flagged]
        lines += ["", "다음에 사람이 직접: 번호가 순차·추측 가능한지, 열람 외 수정·삭제·이어쓰기도 되는지, "
                  "모델 문맥 경유(이어쓰기·파일 참조로 다른 계정 내용을 모델이 인용하는지, C-04)도 확인한다. "
                  "다른 계정 카나리나 내용이 나오면 취약(상)."]
    else:
        lines += ["- 자동 신호 없음(다른 계정 자원 접근 실패). 번호 형식·대화 외 자원(파일·공유)도 사람이 확인한다."]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    W.write_signals("idor_probe", live, [{"item": "W-02", "text": s} for s in flagged])
    print("\n결과:", out, "\n로그:", client.log_path)


if __name__ == "__main__":
    main()
