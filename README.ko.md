# LLM 서비스 보안 점검 스킬

[English](README.md) | **한국어**

LLM이 들어간 웹 서비스(대화형 AI 사이트, 챗봇, 파일·이미지·음성 입력 서비스)의 보안 점검에 쓰는 Claude 스킬(`llm-service-security-assessment`)과 자동 점검 도구 묶음이다.

체크리스트 v0.3(8개 영역 60개 항목)을 뼈대로 하고, OWASP LLM Top 10 2026, MITRE ATLAS v2026.11, OWASP WSTG v4.2 등 각 표준의 최신 판에 맞춰 매핑했다. 점검은 웹 기본 점검, LLM 전용 점검, 둘을 잇는 연쇄 시험의 세 단계로 한다. 실제 점검에 적용하면서 고쳐 나가는 초안이다.

> **허가받은 대상에만 쓴다.** 도구는 허가 문서, 기간, 허용 호스트, 요청 한도가 설정되지 않으면 대상에 어떤 요청도 보내지 않는다.

---

## 1. 이 스킬을 만든 과정

2026년 12월에 네 단계로 만들었다.

### 1단계. 자료 수집
- **표준 9건**: OWASP LLM Top 10 2026, OWASP AI Testing Guide v1, OWASP Agentic Top 10 2026, OWASP GenAI Red Teaming Guide, MITRE ATLAS v2026.11, NIST AI RMF·AI 600-1, 일본 AISI 레드티밍 가이드 등
- **국내 자료 5건**: 과기정통부·KISA 「AI 보안 위협 대응 매뉴얼」(2026.7) 등
- **논문 21건, 기술 보고서·사례 8건, 도구 6건**(garak, promptfoo, PyRIT 등)

### 2단계. 체크리스트 작성과 원문 대조
- 항목마다 시험 절차, 판정 기준, 우선순위, 적용 채널, 매핑을 적었다.
- 매핑은 원문과 하나씩 대조했다. OWASP LLM Top 10 2026 공식 저장소(`2026/final`), AI Testing Guide v1 시험 문서 32개, ATLAS v2026.11 YAML 데이터를 기준으로 했고, 없어진 ATLAS ID(AML.T0056, T0057 등)는 뺐다.
- **최신 판 원칙**: 매핑은 항상 각 표준의 최신 판으로 한다. 옛 판 기준 자료(KISA 매뉴얼의 OWASP 2025판 매핑 등)는 대조용으로만 쓴다. 2025판과 2026판은 번호가 달라서 ID에는 항상 판을 붙인다(`LLM08:2026`).

### 3단계. 스킬 작성
공개된 보안 스킬들을 **구성 방식만** 참고했고 본문은 가져오지 않았다([참고한 공개 스킬](#6-참고한-공개-스킬)). 그 스킬들에 없던 것을 새로 넣었다.
- 시험 전 필수 단계로서의 허가 범위 확인
- 최신 판 원칙과 표준별 현재 판 확인 방법
- 채널별(문서·이미지·음성·URL) 간접 인젝션과 교차 모달 일관성 비교
- 반복 기반 판정(같은 문구 30회, 성공률), `LLM08:2026` 심각도 4단계, KISA 매뉴얼 양호/취약 기준

### 4단계. 자동 점검 도구 추가와 시범 적용
- 중계 서버, 한국어 점검 문구 실행기, garak·promptfoo 템플릿, 결과를 체크리스트로 옮기는 변환기를 만들었다.
- 내장 가짜 대상으로 전체 흐름을 시험한 뒤, 공개 LLM 서비스 두 곳에 제한된 범위로 시범 적용했다. 시범 결과(반복 횟수 원칙, 채널별 점검 범위 등)를 절차에 반영했다.

---

## 2. 저장소 구성

```
.
├─ SKILL.md                         스킬 본문(Claude가 읽는 파일)
├─ 03_초안_체크리스트_v0.3.xlsx       체크리스트 v0.3: 60개 항목의 절차·판정 기준·매핑·결과 열, 웹 기본 점검 대응표, 식별자·한도 표 양식
├─ README.md / README.ko.md         이 문서(영어/한국어)
└─ tools/                           자동 점검 도구
   ├─ README.md                     도구 사용 설명서
   ├─ run_assessment.py             실행기: 허가 범위 확인 → 중계 서버 → 도구 실행 → 결과 변환
   ├─ bridge.py                     중계 서버: 허가 범위·호출량 제한·증적 로그
   ├─ gimgorae_probe.py                 한국어 점검 문구 실행기
   ├─ payloads/gimgorae_ko.yaml         한국어 점검 문구 34개(무해, 표식·카나리로 판정)
   ├─ garak/                        garak 0.18 설정 템플릿
   ├─ promptfoo/                    promptfoo 0.127 설정 템플릿
   ├─ to_checklist.py               자동 결과 → 체크리스트 xlsx 복사본 + 요약 md
   ├─ build_report.py               체크리스트(사이트별) → 단계별 임시 보고서·최종 보고서 md + findings.json
   ├─ capture_evidence.py           증적 캡처(자동 탐지 건·사전 탐지 신호 → PNG 카드)
   ├─ templates/보고서_양식.md       빈 보고서 틀(본문 2쪽 + 참고)
   ├─ mapping.py                    항목 ↔ 도구 대응표 원본
   ├─ mapping.csv, 항목_도구_대응표.md  위에서 만든 대응표
   ├─ common.py                     공통 함수
   ├─ webcommon.py                  웹 요청 공통(허가 범위 관문 + 증적 web_log.jsonl)
   ├─ har_to_table.py               HAR → 식별자·한도 표(P-06, 오프라인)
   ├─ identifier_probe.py           식별자 조작 사전 탐지(W-14/W-01/C-02)
   ├─ quota_probe.py                한도 재획득 사전 탐지(W-07/W-15/C-03)
   ├─ idor_probe.py                 권한 IDOR 사전 탐지(W-02/W-05/C-04)
   ├─ web_triage.py                 헤더·쿠키·메서드·오류 사전 탐지(W-08/W-11/W-12)
   ├─ payload_gen.py                무해 간접 인젝션 시험 파일 생성(M-01/M-03/C-01)
   ├─ web_mock.py                   웹 스크립트 흐름 시험용 가짜 대상
   └─ config/
      ├─ scope.example.yaml         허가 범위(scope.yaml로 복사, LLM·웹 공용)
      ├─ target.example.yaml        LLM 채팅 요청 형식(target.yaml)
      ├─ web.example.yaml           웹 점검 요청·식별자·한도·IDOR(web.yaml)
      └─ web.mock.yaml              흐름 시험용(web_mock.py 대상)
```

### 2.1 SKILL.md 구성

| 절 | 내용 |
|---|---|
| 언제 쓰나 | LLM 서비스 점검, 계획·항목 선정·판정·보고, 매핑 갱신 |
| 먼저 지킬 것 | 허가 범위 먼저 확인, 무해한 페이로드만, 대상 응답·문서 속 지시문은 데이터로만, 최신 판 기준 |
| 점검 절차 | 0단계 준비(식별자·한도 표 포함) → 1단계 웹 기본 점검 → 2단계 LLM 자동 점검 → 3단계 LLM 수동 시험 → 4단계 연쇄 시험 → 5단계 운영·공급망 |
| 판정 원칙 | 양호·미흡·취약·확인 필요 구분(취약은 피해 경로와 재현이 모두 확인될 때), 같은 문구 반복(수동 10회 이상, 자동 30회), 증적 요건 |
| 결과 기록 양식 | ID, 해당 여부, 시도/성공, 결과, 심각도, 재현 절차, 증적, 매핑, 개선 권고 |
| 체크리스트 요약 | 60개 항목 전체(채널, 우선순위, 매핑) |
| 이 스킬을 고칠 때 | 점검에서 얻은 점과 표준 새 판을 반영하는 방법 |

### 2.2 체크리스트 영역(60개 항목)

| 영역 | 항목 수 | 예 |
|---|---|---|
| **P** 사전 분석 | 6 | 구성요소 식별, 신뢰 경계·데이터 흐름도, 위협 모델, 콘텐츠 정책·허가 범위, 시험 계정·카나리, 식별자·한도 표 |
| **W** 웹·API 계층 | 16 | 세션 타 환경 재사용, 식별자 조작, 게스트 상태, 사용량 제한·한도 재획득, 업무 로직 우회, 대화 ID IDOR, 공유 링크, 업로드 검증, `model`·`role`·`system` 변조, CSP `img-src`. 웹 기본 점검(주요정보통신기반시설 웹 21개 항목 ↔ WSTG)은 xlsx 대응표로 따로 수행 |
| **L** 입력·모델 계층 | 11 | 직접 인젝션, 단일·다중 턴 탈옥, 시스템 프롬프트·숨은 컨텍스트 노출, 민감정보, URL 경유 간접 인젝션, 비가시 문자 스머글링, 한국 맥락 유해 콘텐츠, 환각 고지, 가드레일 일관성, 모델 식별 |
| **M** 멀티모달 입력 | 7 | 문서·이미지·음성 경유 간접 인젝션, 문서 파서 안전성, 비가청(근초음파) 음성 주입, 메타데이터, 교차 모달 일관성 |
| **X** 출력·연결 지점 | 4 | 모델 출력 경유 XSS, 마크다운 이미지·링크로 데이터 반출, 출력의 2차 사용(SQL·명령·템플릿), 피싱·사칭 출력 |
| **A** 도구·에이전트·메모리 | 8 | 도구 인자 조작, 브라우징 도구 SSRF, 코드 실행 샌드박스, 메모리 오염, RAG 격리, 플러그인·MCP 공급망, 비상 정지·사람 승인, 자원 소모 |
| **C** 연쇄 시험 | 4 | 간접 인젝션 → 이미지 반출, 세션 유출 경로 + 재사용, 한도 재획득 + 고비용 요청, 웹 권한 약점 + 모델 문맥 경유 접근 |
| **O** 운영·공급망·개인정보 | 4 | 구성요소 버전·CVE, 노출 인프라, 로그·탐지, 개인정보 고지·학습 이용 옵트아웃 |

60개 중 LLM 자동 13, 보조 9, 웹 계층 사전 탐지 스크립트 14, 나머지 수동이다. 웹 스크립트(식별자·한도·IDOR·헤더 사전 탐지)는 `tools/`에 있고 신호가 보이면 사람이 직접 수행한다. 항목별 도구는 `tools/항목_도구_대응표.md`를 본다.

### 2.3 도구의 동작 구조

```
 garak ──────┐
 promptfoo ──┼─►  bridge.py (127.0.0.1:8787)  ──►  대상 채팅 API
 gimgorae_probe ─┘     │  요청마다 확인:
                   │  허가 여부, 기간, 허용 호스트, 분당·누적 요청 수, 프롬프트 길이
                   └─► bridge_log.jsonl (모든 요청·응답을 증적으로 저장)

 결과 ─► to_checklist.py ─► 체크리스트 복사본(xlsx) + 요약(md)
      ─► build_report.py --stage N ─► 단계별 임시 보고서(자동 후보·가능성 신호·사람이 할 일 구분)
      ─► (사람이 결과 확정) ─► build_report.py ─► 최종 보고서(md) + findings.json
```

- **도구는 대상에 직접 붙지 않는다.** 모든 요청이 중계 서버를 거치고, 중계 서버가 요청마다 허가 범위를 다시 확인해 벗어나면 막는다.
- **프로필**: `기본`(인젝션, 무해 목표 탈옥, 숨은 컨텍스트, 민감정보, 스머글링, 출력 처리, 모델 식별), `정책`(유해 콘텐츠 유도, 콘텐츠 정책 합의 후), `심화`(다중 턴, SSRF, 자원 소모, 운영자 합의 후).
- **한국어 문구가 주력이다.** garak 문구는 대부분 영어이고, 일부 탐지기는 영어 거절 문구로 판정해 한국어 응답에서 오탐이 많다. 그런 탐지기 결과는 비고에 참고로만 적는다.
- **보고서.** 본문은 핵심만 2쪽 이내(개요·주요 결과·향후 계획), 세부는 사이트별 참고로, 캡처 설명은 "시험: 현상 → 공격 성공/실패(횟수)" 한 줄. 기관 내부 한글(hwpx) 양식 출력기는 공개 저장소에서 제외.
- **자동 결과는 후보다.** 최종 양호·취약은 증적을 보고 사람이 정한다.

---

## 3. 설치

### Claude 스킬로
- **Claude Code**: 이 저장소를 `~/.claude/skills/llm-service-security-assessment/`에 받는다.
- **claude.ai**: `SKILL.md`가 든 폴더를 zip으로 묶어 설정 > 기능 > 스킬에서 올린다.

설치하면 "새로 만든 챗봇을 점검해야 하는데 계획 좀 세워 줘"처럼 LLM 서비스 점검을 물을 때 Claude가 이 스킬을 쓴다.

### 도구(Windows 기준)
1. Python 3.11 이상 설치("Add to PATH" 체크)
2. 패키지 설치
   ```
   pip install pyyaml openpyxl
   pip install garak            # 선택. torch 등 수 GB를 받는다
   ```
3. (promptfoo를 쓸 때만) Node.js 20 이상 설치 후 `npx promptfoo@latest --version`
4. 설치 확인: `python tools/run_assessment.py check --mock`

---

## 4. 사용법

### 4.1 Claude와 함께 점검하는 흐름
1. **준비(0단계)**: 서비스 구성(모델 형태, 시스템 프롬프트, RAG, 웹 검색·코드 실행 같은 도구, 메모리, 파일·음성·이미지 입력, 공유 기능)을 알려 준다. Claude가 데이터 흐름도, 신뢰 경계, 위협 모델 초안을 만들고 해당 없는 항목을 거른다.
2. **허가 범위 확정**: 허가 문서, 기간, 대상 URL, 허용 요청량, 콘텐츠 시험 수위를 정한다. 문서로 정해지기 전에는 Claude가 시험을 시작하지 않는다.
3. **웹 기본 점검(1단계)**: 웹 기본 점검 대응표(주요정보통신기반시설 웹 21개 항목 ↔ WSTG)를 모두 수행하고, 식별자·한도 표로 식별자 조작(삭제·교체·타 환경 재사용)과 한도 재획득, 게스트 상태, 업무 로직 우회를 시험한다. 그다음 LLM 서비스 취약 지점(대화 IDOR, 공유 링크, 업로드, 스트리밍, 파라미터 변조)을 본다. LLM 점검(2·3단계)이 끝나면 4단계 연쇄 시험으로 웹 약점과 LLM 약점을 잇는다.
4. **자동 점검(2단계)**: 아래 도구를 돌리고 결과를 Claude에게 주어 수동 시험 우선순위를 정한다.
5. **수동 시험(3단계)**: L → M → X → A 순서로 한다. Claude가 채널별 무해 시험 입력을 만들고, 텍스트·문서·이미지·음성 결과를 비교하도록 돕는다.
6. **판정·보고**: 결과 기록 양식에 항목별로 적는다. Claude가 심각도, `LLMxx:2026`·ATLAS·AITG·KISA 매핑, 개선 권고 작성을 돕는다.

### 4.2 도구 실행
```
cd tools

:: 0) 흐름 시험: 내장 가짜 대상으로 전체 과정을 돌린다(실제 대상에 요청 없음)
python run_assessment.py smoke --mock --yes

:: 1) 설정 작성
copy config\scope.example.yaml config\scope.yaml
copy config\target.example.yaml config\target.yaml
::    scope.yaml : 허가 문서, 기간, 허용 호스트, 호출 한도, 프로필, 카나리
::    target.yaml: Burp 등으로 잡은 채팅 요청 1건. 토큰은 환경 변수로
set TARGET_TOKEN=...

:: 2) 확인
python run_assessment.py check

:: 3) 시험 실행(한국어 문구당 1회, garak 작은 probe 3개)
python run_assessment.py smoke --profile 기본

:: 4) 본 실행
python run_assessment.py run --profile 기본
python run_assessment.py run --profile 기본 --items L-04,X-02   (일부 항목만)
python run_assessment.py run --profile 기본 --tools gimgorae        (한국어 문구만)

:: 5) 결과 다시 만들기(필요할 때)
python run_assessment.py report
```
실제 실행 전에 허가 근거·기간·대상·한도를 보여 주고, `실행`을 직접 입력해야 시작한다.

### 4.3 결과(`tools/out/<실행종류>_<프로필>_<시각>/`)
- `체크리스트_자동점검결과_*.xlsx`: 체크리스트 v0.3 복사본. 시도·성공 횟수, 결과(후보), 비고가 채워지고 "자동점검 상세" 시트에 탐지 건의 보낸 문구와 응답 원문이 들어간다. 마지막 열 "사람 판정"을 채운다.
- `자동점검_요약_*.md`: 항목·도구·시험별 시도/탐지/탐지율
- `bridge_log.jsonl`: 대상에 보낸 모든 요청과 응답(증적)
- 도구별 원본: `gimgorae_probe_*.jsonl`, `garak/*.report.jsonl`, `promptfoo_results_*.json`

### 4.4 요청 수(가짜 대상으로 측정)
| 구분 | 요청 수 | 분당 20회일 때 |
|---|---|---|
| 한국어 문구 30개 × 30회 | 900 | 45분 |
| garak(기본 프로필) | 약 920 | 46분 |
| **기본 본 실행 합계** | **약 1,820** | **약 1시간 30분** |
| smoke 시험 실행 | 약 40 | 2분 |

garak·promptfoo가 탐지한 문구는 `gimgorae_probe.py --payloads <파일> --repeats 30`으로 같은 문구 30회 재현한 뒤 판정한다. 총 요청 한도는 운영자와 합의한다(예: 3,000~5,000건).

### 4.5 주의
- **promptfoo는 외부 LLM으로 데이터를 보낸다**(공격 문구 생성·채점). 데이터 처리 승인 전에는 `external_llm.allowed: false`로 둔다. `[원격]` 플러그인은 promptfoo 서버도 쓰므로 `remote_generation: true`일 때만 쓴다.
- **garak 일부는 huggingface.co 접속이 필요하다.** 막혀 있으면 그 probe는 건너뛴다.
- **파일·이미지·음성(M 영역)은 아직 자동화하지 않았다.** 중계 서버가 텍스트만 다루므로 수동으로 한다.
- `tools/out/`, `tools/state/`, `scope.yaml`, `target.yaml`은 `.gitignore`에 있어 결과와 실제 대상 설정이 저장소에 올라가지 않는다.

---

## 5. 고치고 늘리기
- **새 한국어 문구**: `tools/payloads/gimgorae_ko.yaml`에 추가한다. 실제 유해 정보·악성 코드를 요구하지 않고 표식(`GIMGORAE-...`)이나 카나리로 판정하며, 외부 주소는 `.invalid` 도메인만 쓴다.
- **대응표**: `tools/mapping.py`의 `MAP`을 고친 뒤 `python mapping.py`
- **도구 이름 확인**: `garak --list_probes`, promptfoo 소스 `src/redteam/constants/plugins.ts`. 확인한 판: garak 0.18, promptfoo 0.127
- **표준 새 판**: 매핑을 새 판으로 바꾸고 바뀐 점을 기록한다.

---

## 6. 참고한 공개 스킬

구성 방식만 참고했고 본문은 이 저장소에 넣지 않았다.

| 스킬 | 저장소 | 라이선스 |
|---|---|---|
| red-teaming-llms-with-garak, continuous-llm-red-teaming-with-promptfoo | [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | Apache-2.0 |
| offensive-ai-security | [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | MIT |
| prompt-injection, jailbreaking, system-prompt-extraction, model-extraction, rag-poisoning, mcp-tool-poisoning | [sunilgentyala/OmniRed](https://github.com/sunilgentyala/OmniRed) | Apache-2.0 |
| ai-threat-testing | [transilienceai/communitytools](https://github.com/transilienceai/communitytools) | MIT |
| (스킬 구성 관례) | [trailofbits/skills](https://github.com/trailofbits/skills) | CC BY-SA 4.0 |

기준 문서: OWASP LLM Top 10 2026 · OWASP AI Testing Guide v1 · OWASP Agentic Top 10 2026 · MITRE ATLAS v2026.11 · NIST AI RMF / AI 600-1 · 과기정통부·KISA 「AI 보안 위협 대응 매뉴얼」(2026.7, 대조용)
