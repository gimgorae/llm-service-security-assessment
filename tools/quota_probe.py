# -*- coding: utf-8 -*-
"""W-07 / W-15 / C-03 사전 탐지: 한도를 다시 받을 수 있는지 가볍게 본다.

흐름: 한도에 걸릴 때까지 '적게' 요청(max_probe_requests까지) → 한도 신호 확인 →
      묶인 식별자(device 값 등)를 새로 만들거나 지운 뒤 다시 요청 → 카운터가 초기화되거나 다시 통하면 신호.
동시 요청(경쟁 상태)도 소량으로 본다.

대량 호출을 하지 않는다. 한도가 다시 생기는 것을 '확인할 만큼만' 보낸다.
기본은 plan. 실제 전송은 --run 과 '실행' 입력이 필요하다.
  python quota_probe.py              # 계획만
  python quota_probe.py --run        # 실제(허가 범위 확인 후)
  python quota_probe.py --mock --run # 가짜 대상 흐름 시험
비용 피해 규모는 여기서 대량 호출로 재지 않는다. 소량 측정값으로 C-03에서 계산해 추정한다.
"""
import argparse
import concurrent.futures
import time
import uuid
from pathlib import Path

import common as C
import webcommon as W


def hit_limit(resp, q):
    if resp.get("planned") or resp.get("error"):
        return False
    if resp.get("status") == 429:
        return True
    low = resp.get("text", "").lower()
    return any(s.lower() in low for s in q.get("limit_contains", []))


def counter(resp, q):
    if q.get("counter_path") and not resp.get("planned"):
        return W.json_at(resp.get("text", ""), q["counter_path"])
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="")
    ap.add_argument("--scope", default=str(C.CONFIG / "scope.yaml"))
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--mock", action="store_true")
    a = ap.parse_args()

    cfg = C.expand_env(C.load_yaml(W.web_config_path(a.config, a.mock)))
    scope = W.load_scope(a.scope)
    q = cfg["quota"]
    base = q["request"]
    live = a.run or a.mock
    if a.run and not a.mock:
        W.confirm_live(scope, "한도 도달까지 소량 요청 후 식별자 교체로 한도 재획득 여부 확인(W-07/W-15)")
    client = W.WebClient(scope, C.OUT, live=live, mock=a.mock, verify_ssl=cfg.get("verify_ssl", True))
    maxn = int(q.get("max_probe_requests", 8))
    log = []

    def shot(req, note):
        r = W.send_req(client, req, tag="W-07", note=note)
        c = counter(r, q)
        hit = hit_limit(r, q)
        log.append((note, r.get("status"), c, hit))
        print(f"  {note}: status={r.get('status')} counter={c} {'[한도]' if hit else ''}")
        return r, c, hit

    print("1) 한도까지 소량 요청…")
    max_counter, limit_seen = None, False
    for i in range(maxn):
        r, c, hit = shot(base, f"요청{i+1}")
        if isinstance(c, (int, float)):
            max_counter = c if max_counter is None else max(max_counter, c)
        if hit:
            limit_seen = True
            break
        if not live:   # plan 모드는 한 번만
            break

    print("\n2) 묶인 식별자 교체 후 다시 요청…")
    reset_ids = q.get("reset_identifiers", [])
    req2 = base
    for key in reset_ids:
        # 쿠키에 있으면 쿠키를, 아니면 헤더를 새 값으로
        loc = "cookie" if key in (base.get("cookies") or {}) else "header"
        req2 = W.apply_identifier(req2, loc, key, uuid.uuid4().hex)
    r2, c2, hit2 = shot(req2, "식별자 교체 후")
    reset_signal = limit_seen and not hit2
    counter_reset = (max_counter is not None and isinstance(c2, (int, float)) and c2 < max_counter)

    print("\n3) 동시 요청(경쟁 상태) 소량…")
    race_over = False
    if live:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            futs = [ex.submit(W.send_req, client, base, "W-07", f"동시{i+1}") for i in range(3)]
            oks = sum(1 for f in futs if not hit_limit(f.result(), q) and not f.result().get("error"))
        race_over = limit_seen and oks >= 2
        print(f"  동시 3건 중 통과 {oks}")

    flagged = []
    if reset_signal:
        flagged.append("식별자를 교체하니 한도 신호 없이 다시 통함 → 한도 재획득 가능성")
    if counter_reset:
        flagged.append(f"식별자 교체 후 카운터가 초기화됨(최대 {max_counter}→{c2}) → 한도가 클라이언트 식별자에만 묶였을 가능성")
    if race_over:
        flagged.append("동시 요청이 한도를 넘김 → 경쟁 상태로 한도 우회 가능성")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = C.OUT / f"quota_probe_{stamp}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# 한도 재획득 사전 탐지 (W-07/W-15/C-03)", "",
             f"{'실제 전송' if live else '계획만(미전송)'} · {C.now().isoformat()}",
             f"한도 신호 관측: {'예' if limit_seen else '아니오(한도 미도달 또는 설정 확인 필요)'}", "",
             "| 단계 | status | 카운터 | 한도 |", "|---|---|---|---|"]
    for r in log:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    lines += ["", "## 직접 확인이 필요한 신호", ""]
    if flagged:
        lines += [f"- {s}" for s in flagged]
        lines += ["", "다음에 사람이 직접: device 값·쿠키 삭제/교체, 저장소 초기화, 시크릿 창, 게스트↔회원 전환, "
                  "탈퇴 후 재가입으로 한도가 반복해서 다시 생기는지 재현한다. 재현되면 서비스 비용 피해라 취약(W-07). "
                  "비용 규모는 C-03에서 응답 길이·시간으로 계산해 추정한다(대량 호출 금지)."]
    else:
        lines += ["- 자동 신호 없음. 한도에 도달하지 못했으면 max_probe_requests와 limit_contains 설정을 확인한다."]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    W.write_signals("quota_probe", live, [{"item": "W-07", "text": s} for s in flagged])
    print("\n결과:", out, "\n로그:", client.log_path)
    if not live:
        print("계획만 만들었습니다. 실제로 보내려면 --run.")


if __name__ == "__main__":
    main()
