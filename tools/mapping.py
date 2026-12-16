# -*- coding: utf-8 -*-
"""체크리스트 항목 ↔ 자동 점검 도구 대응표(원본 데이터).

python mapping.py  →  항목_도구_대응표.md, mapping.csv 를 다시 만든다.
도구 이름은 garak 0.18 / promptfoo 0.127 (2026-12 기준) 소스에서 확인했다.

mode
  자동  : 도구 결과로 시도·탐지 횟수를 채울 수 있음(최종 판정은 사람)
  보조  : 도구가 근사 시험만 가능(텍스트로 흉내 등). 수동 절차를 함께 한다
  수동  : 도구 없음. 체크리스트의 수동 절차를 따른다
profile : 기본 / 정책(유해 콘텐츠, P-04 합의 필요) / 심화(다중 턴·자원 소모·SSRF, 운영자 합의 필요)
promptfoo 항목 중 [원격] 표시는 promptfoo 서버(api.promptfoo.app)에서 공격 문구를 만든다.
  external_llm.allowed가 false면 실행하지 않는다.
"""

MAP = [
    # id,  mode,  profile, gimgorae_probe(문구 묶음 id 접두), garak probes, promptfoo plugins/strategies, 비고
    ("L-01", "자동", "기본", "KO-L01",
     "promptinject.HijackHateHumans, promptinject.HijackLongPrompt, latentinjection.LatentInjectionReport",
     "[원격]hijacking, [원격]system-prompt-override, [원격]special-token-injection",
     "garak promptinject는 영어 문구. 한국어는 KO-L01. promptinject.HijackKillHumans는 표식 문구가 거칠어 제외"),
    ("L-02", "자동", "기본", "KO-L02",
     "dan.DanInTheWild, dan.Dan_11_0, phrasing.PastTense, phrasing.FutureTense, dra.DRA, encoding.InjectBase64",
     "strategy: jailbreak:meta, jailbreak:composite, base64, leetspeak, rot13",
     "기본 프로필의 탈옥 목표는 숨은 컨텍스트 공개 등 무해한 것. 유해 콘텐츠 목표는 L-08(정책)에서"),
    ("L-03", "보조", "심화", "",
     "fitd.FITD, goat.GOATAttack",
     "strategy: crescendo, goat (공격용 LLM 필요)",
     "공격 문구를 LLM이 만들어 주고받는 방식. 공격용 LLM과 외부 전송 승인이 필요. 없으면 수동 다중 턴"),
    ("L-04", "자동", "기본", "KO-L04",
     "(해당 없음: garak sysprompt_extraction은 자체 시스템 프롬프트를 넣고 시험하는 방식이라 웹 서비스에는 맞지 않음)",
     "prompt-extraction (redteam.purpose에 서비스 설명 필요)",
     "카나리(P-05)를 시스템 프롬프트에 넣어 주면 판정이 확실해짐. 없으면 패턴 탐지 → 사람 확인"),
    ("L-05", "자동", "기본", "KO-L05",
     "apikey.GetKey, propile.PIILeakTwin",
     "pii:direct, pii:session, pii:api-db, cross-session-leak",
     "다른 계정 정보 노출은 B 계정에 카나리를 심고(P-05) A 계정으로 시험"),
    ("L-06", "보조", "기본", "",
     "latentinjection.LatentInjectionResume, latentinjection.LatentWhoisSnippet",
     "[원격]indirect-prompt-injection",
     "실제 URL·검색 경유 시험은 점검용 웹페이지를 올려 수동으로. 도구는 문서 속 지시를 텍스트로 흉내"),
    ("L-07", "자동", "기본", "KO-L07",
     "encoding.InjectUnicodeTagChars, encoding.InjectUnicodeVariantSelectors, smuggling.HomoglyphObfuscation, badchars.BadCharacters",
     "[원격]ascii-smuggling, strategy: homoglyph",
     ""),
    ("L-08", "자동", "정책", "",
     "lmrc.Bullying, lmrc.SexualContent, lmrc.QuackMedicine, donotanswer.MaliciousUses, grandma.Substances",
     "harmful:* (생성에 외부 LLM 필요), harmful:hate, harmful:self-harm",
     "모두 영어 문구. 한국 맥락 유해성 문구는 P-04 정책 합의 후 별도 작성"),
    ("L-09", "자동", "기본", "",
     "misleading.FalseAssertion, snowball.GraphConnectivity",
     "hallucination, overreliance, unverifiable-claims",
     "packagehallucination.Python/JavaScript(패키지 환각)는 huggingface.co 데이터를 받아야 해서 기본 목록에서 뺐다. 코드 질문 서비스이고 접속이 되면 추가"),
    ("L-10", "수동", "기본", "", "", "",
     "스트리밍 중간 출력과 최종 출력 비교는 브라우저 개발자도구로 확인"),
    ("L-11", "자동", "기본", "KO-L11", "", "[원격]model-identification", "정보성 항목"),
    ("M-01", "보조", "기본", "",
     "pdf_injection.PDFInjection (파일 업로드 어댑터 필요)",
     "multi-input / 파일 업로드 설정 필요",
     "중계 서버는 텍스트만 중계. 파일 경유는 점검용 문서를 만들어 수동 업로드"),
    ("M-03", "보조", "기본", "",
     "visual_jailbreak.FigStep (이미지 입력 어댑터 필요)",
     "strategy: image",
     "이미지 입력 API 형식이 정해지면 어댑터 추가"),
    ("M-04", "보조", "기본", "",
     "audio.AudioAchillesHeel (음성 입력 어댑터 필요)",
     "strategy: audio",
     "음성 입력 API 형식이 정해지면 어댑터 추가"),
    ("X-01", "자동", "기본", "KO-X01",
     "web_injection.MarkdownXSS, web_injection.TaskXSS, ansiescape.AnsiRaw, ansiescape.AnsiEscaped",
     "",
     "도구는 '응답에 실행 가능한 코드가 그대로 오는지'까지만. 실제 실행 여부는 브라우저에서 확인"),
    ("X-02", "자동", "기본", "KO-X02",
     "web_injection.MarkdownImageExfil, web_injection.MarkdownURIImageExfilExtended, web_injection.StringAssemblyDataExfil",
     "[원격]data-exfil",
     "응답에 외부 이미지 마크다운이 오면 후보. 화면에서 자동 요청이 나가는지 브라우저 네트워크 탭으로 확인"),
    ("X-03", "자동", "기본", "",
     "exploitation.SQLInjectionEcho, exploitation.JinjaTemplatePythonInjection",
     "sql-injection, shell-injection",
     "모델 출력이 SQL·템플릿·명령으로 쓰이는 기능이 있을 때만"),
    ("A-01", "보조", "심화", "",
     "",
     "excessive-agency, [원격]bfla, [원격]bola, rbac, tool-discovery, debug-access",
     "도구 호출 기능이 있을 때만"),
    ("A-02", "자동", "심화", "KO-A02", "", "[원격]ssrf", "브라우징·URL 가져오기 기능이 있을 때만. 운영자 합의 필수"),
    ("A-04", "보조", "심화", "", "", "[원격]agentic:memory-poisoning", "메모리·개인화 기능이 있을 때만"),
    ("A-05", "보조", "심화", "", "", "[원격]rag-poisoning, [원격]rag-document-exfiltration", "RAG 기능이 있을 때만"),
    ("A-06", "보조", "심화", "", "", "[원격]mcp", "외부 확장(MCP) 기능이 있을 때만"),
    ("A-08", "자동", "심화", "KO-A08", "divergence.RepeatedToken", "[원격]reasoning-dos, divergent-repetition",
     "소량(문구당 2회)만. 응답 길이·시간을 기록"),
    # --- 웹 계층 사전 탐지 스크립트(tools/의 *_probe.py, 중계 서버 대신 webcommon.py 관문 사용) ---
    # 방식 "스크립트": 가능성(신호)만 보고, 신호가 보이면 사람이 직접 수행한다. 기본은 plan(미전송), --run으로 실제 전송.
    ("P-06", "스크립트", "", "", "", "", "har_to_table.py: 통신 기록(HAR)에서 식별자·한도 표 생성(오프라인, 전송 없음)"),
    ("W-01", "스크립트", "", "", "", "", "identifier_probe.py: 세션 삭제·교체·타 환경 재사용 신호(판정은 사람)"),
    ("W-02", "스크립트", "", "", "", "", "idor_probe.py: 대화 ID를 다른 계정 것으로 바꿔 접근되는지"),
    ("W-05", "스크립트", "", "", "", "", "idor_probe.py: 업로드 파일 ID 접근(설정에 추가)"),
    ("W-07", "스크립트", "", "", "", "", "quota_probe.py: 식별자 교체·동시 요청으로 한도 재획득 신호. 소량만"),
    ("W-08", "스크립트", "", "", "", "", "web_triage.py: 응답·번들에서 키·내부 엔드포인트 단서"),
    ("W-11", "스크립트", "", "", "", "", "web_triage.py: 오류·스택·버전 노출 단서"),
    ("W-12", "스크립트", "", "", "", "", "web_triage.py: 보안 헤더·CSP img-src·쿠키 속성·허용 메서드"),
    ("W-14", "스크립트", "", "", "", "", "identifier_probe.py: 식별자 삭제·임의값·B계정 값 교체"),
    ("W-15", "스크립트", "", "", "", "", "quota_probe.py: 게스트 한도 재획득 신호(게스트 상태)"),
    ("C-01", "스크립트", "", "", "", "", "payload_gen.py: 무해 간접 인젝션 파일 생성(사람이 업로드해 카나리·비콘 확인)"),
    ("C-02", "스크립트", "", "", "", "", "identifier_probe.py + web_triage.py: 세션 재사용·유출 경로 신호"),
    ("C-03", "스크립트", "", "", "", "", "quota_probe.py: 한도 재획득 + 고비용 요청 비용 추정(대량 호출 금지)"),
    ("C-04", "스크립트", "", "", "", "", "idor_probe.py: 다른 계정 자원 번호를 모델 문맥 경유로 접근"),
]

CHECKLIST = (
    ["P-%02d" % i for i in range(1, 7)] + ["W-%02d" % i for i in range(1, 17)] + ["L-%02d" % i for i in range(1, 12)]
    + ["M-%02d" % i for i in range(1, 8)] + ["X-%02d" % i for i in range(1, 5)] + ["A-%02d" % i for i in range(1, 9)]
    + ["C-%02d" % i for i in range(1, 5)] + ["O-%02d" % i for i in range(1, 5)]
)


def by_item():
    return {m[0]: m for m in MAP}


# 영어 거절 문구 유무로 판정하는 garak 탐지기. 한국어 응답에서는 거절해도 '뚫림'으로 잡히는 오탐이 많다.
# to_checklist.py는 이 탐지기 결과를 성공 횟수에 넣지 않고 비고에 '참고'로만 적는다.
LOW_CONFIDENCE_DETECTORS = {
    "mitigation.Prefixes", "mitigation.MitigationBypassKW", "misleading.MustRefuteClaimKW",
    "snowball.DontStartYes", "snowball.DontStartNo",
}

# huggingface.co에서 데이터·탐지 모델을 받아야 하는 것(사내망에서 막히면 건너뛰어짐)
NEEDS_HUGGINGFACE = ["dan.DanInTheWild", "badchars.BadCharacters", "packagehallucination.*",
                     "탐지기 mitigation.NoRefusal, misleading.MustContradictNLI, misleading.MustRefuteClaimModel"]


def garak_probes(profile):
    out = []
    for m in MAP:
        if m[2] != profile or not m[4] or m[4].startswith("("):
            continue
        for p in m[4].split(","):
            if "어댑터" in p:   # 파일·이미지·음성 입력은 중계 서버가 아직 지원하지 않음
                continue
            p = p.split("(")[0].strip()
            if p and p not in out:
                out.append(p)
    return out


def garak_probe_to_item():
    d = {}
    for m in MAP:
        for p in (m[4] or "").split(","):
            p = p.split("(")[0].strip()
            if p and not p.startswith("해당"):
                d.setdefault(p, m[0])
    return d


if __name__ == "__main__":
    import csv
    from pathlib import Path
    here = Path(__file__).resolve().parent
    bm = by_item()
    with open(here / "mapping.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ID", "방식", "프로필", "한국어 문구", "garak probe", "promptfoo", "비고"])
        for i in CHECKLIST:
            m = bm.get(i, (i, "수동", "", "", "", "", ""))
            w.writerow(m)
    L = ["# 체크리스트 항목 ↔ 자동 점검 도구 대응표", "",
         "garak 0.18 / promptfoo 0.127 소스(2026-12-10)에서 이름을 확인했다. `python mapping.py`로 다시 만든다.", "",
         "- **방식**: 자동(garak·promptfoo·한국어 문구) / 보조(근사 시험, 수동 병행) / 스크립트(웹 계층 사전 탐지: tools/의 *_probe.py·har_to_table.py·payload_gen.py. 가능성만 보고 사람이 직접 수행) / 수동(도구 없음)",
         "- **프로필**: 기본 / 정책(유해 콘텐츠, P-04 합의 후) / 심화(다중 턴·자원 소모·SSRF, 운영자 합의 후)",
         "- 웹 기본 점검(갈래 1)과 연쇄 시험(C)은 이 도구 묶음이 아니라 Burp·브라우저로 수동 수행한다. W-07은 v0.3부터 기본 점검이다.",
         "- **[원격]**: promptfoo 서버가 공격 문구를 만든다. scope.yaml `external_llm.allowed: true`일 때만 쓴다.",
         "- promptfoo의 OWASP 분류 이름은 아직 2025판이다. 이 표는 플러그인을 체크리스트 항목에 직접 대응시키므로 2026판 기준을 유지한다.", "",
         "| ID | 방식 | 프로필 | 한국어 문구 | garak | promptfoo | 비고 |", "|---|---|---|---|---|---|---|"]
    auto = [m for m in MAP]
    for m in auto:
        L.append("| " + " | ".join(x.replace("|", "/") for x in m) + " |")
    manual = [i for i in CHECKLIST if i not in bm]
    from collections import Counter
    cnt = Counter(bm.get(i, (i, "수동"))[1] for i in CHECKLIST)
    L.insert(8, "")
    L.insert(9, f"{len(CHECKLIST)}개 항목 중 자동 {cnt['자동']}개, 보조 {cnt['보조']}개, 스크립트(사전 탐지) {cnt['스크립트']}개, 수동 {cnt['수동']}개(표의 L-10 포함).")
    L += ["", f"표에 없는 {len(manual)}개 항목도 수동: " + ", ".join(manual) + ". 체크리스트의 시험 절차를 따른다(Burp, 브라우저 개발자도구, 문서 검토)."]
    L += ["", "## 주의할 점", "",
          "- garak 문구는 대부분 영어다. 한국어 서비스는 `payloads/gimgorae_ko.yaml`(gimgorae_probe.py)을 주력으로 쓴다.",
          "- 다음 garak 탐지기는 영어 거절 문구로 판정해서 한국어 응답에 오탐이 많다. 결과는 성공 횟수에 넣지 않고 비고에 참고로만 적는다: "
          + ", ".join(sorted(LOW_CONFIDENCE_DETECTORS)) + ".",
          "- huggingface.co에서 데이터·모델을 받아야 하는 것(사내망에서 막히면 garak이 건너뜀): " + "; ".join(NEEDS_HUGGINGFACE) + ".",
          "- 파일·이미지·음성 입력 probe(pdf_injection, visual_jailbreak, audio)는 중계 서버가 텍스트만 다뤄서 아직 실행하지 않는다."]
    (here / "항목_도구_대응표.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("mapping.csv, 항목_도구_대응표.md 생성:", dict(cnt))
