# 자동 점검 도구 묶음 사용법

LLM 서비스 점검 스킬(llm-service-security-assessment)에 쓰는 도구다. 두 묶음이 있다.
- **LLM 자동 점검(2단계)**: 중계 서버(bridge.py)를 거쳐 한국어 문구·garak·promptfoo를 돌린다.
- **웹 계층 사전 탐지(1·3단계)**: 식별자·한도·IDOR·헤더의 '가능성'을 보는 스크립트(*_probe.py 등). 신호가 보이면 사람이 직접 수행한다.

자동·사전 탐지 결과는 모두 **후보/신호**이고, 최종 양호·미흡·취약·확인 필요는 증적을 보고 사람이 정한다.

## 구성

```
tools/
├─ README.md                 이 문서
├─ run_assessment.py         실행기: 허가 범위 확인 → 중계 서버 → 도구 실행 → 결과 변환
├─ bridge.py                 중계 서버: 도구 ↔ 대상 사이. 허가 범위·호출량 제한·증적 로그
├─ gimgorae_probe.py             한국어 점검 문구 실행기
├─ payloads/gimgorae_ko.yaml     한국어 점검 문구(무해, 표식·카나리로 판정) 34개, 문구당 30회
├─ garak/                    garak 설정 템플릿
├─ promptfoo/                promptfoo 설정 템플릿
├─ to_checklist.py           자동 결과·사전 탐지 신호 → 체크리스트 xlsx 복사본 + 요약 md
├─ build_report.py           체크리스트(사이트별) → 단계별 임시 보고서·최종 보고서 md + 통합 결과 + findings.json
├─ capture_evidence.py       증적 캡처: 자동 탐지 건·사전 탐지 신호를 카드 이미지(PNG)로
├─ templates/보고서_양식.md   빈 보고서 틀(본문 2쪽 + 참고)
├─ mapping.py                항목 ↔ 도구 대응표 원본 (python mapping.py → 아래 두 파일)
├─ 항목_도구_대응표.md / mapping.csv
├─ common.py                 공통 함수
├─ config/
│  ├─ scope.example.yaml     허가 범위 → scope.yaml로 복사해 채움(LLM·웹 공용)
│  ├─ target.example.yaml    LLM 채팅 요청 형식 → target.yaml
│  ├─ web.example.yaml       웹 점검 요청·식별자·한도·IDOR → web.yaml
│  └─ web.mock.yaml          흐름 시험용(web_mock.py 대상)
├─ webcommon.py              웹 요청 공통: 허가 범위 관문 + 증적 로그(web_log.jsonl)
├─ har_to_table.py           HAR → P-06 식별자·한도 표(오프라인, 전송 없음)
├─ identifier_probe.py       W-14/W-01/C-02 식별자 조작 사전 탐지
├─ quota_probe.py            W-07/W-15/C-03 한도 재획득 사전 탐지
├─ idor_probe.py             W-02/W-05/C-04 권한(IDOR) 사전 탐지
├─ web_triage.py             W-08/W-11/W-12 보안 헤더·쿠키·메서드·오류 사전 탐지
├─ payload_gen.py            M-01/M-03/C-01 무해 간접 인젝션 시험 파일 생성
└─ web_mock.py               웹 스크립트 흐름 시험용 가짜 대상
```

모든 도구는 대상이 아니라 **중계 서버(127.0.0.1:8787)** 에만 요청한다. 중계 서버가 요청마다
허가 범위(호스트, 기간, 분당 요청 수, 총 요청 수)를 다시 확인하고, 벗어나면 막는다.

## 설치 (Windows, 한 번만)

1. Python 3.11 이상 설치 (python.org, 설치할 때 "Add to PATH" 체크)
2. 명령 프롬프트에서
   ```
   pip install pyyaml openpyxl
   pip install garak
   ```
   garak은 torch 등 큰 패키지를 같이 받는다(수 GB). pypi.org 접속이 막혀 있으면 네트워크 관리자에게 요청한다.
3. (promptfoo를 쓸 때만) Node.js 20 이상 설치 후 `npx promptfoo@latest --version`

설치 확인: `python run_assessment.py check --mock`

## 점검 순서

```
cd "<스킬 폴더>\tools"

:: 0) 흐름 시험: 가짜 대상으로 전체 과정을 돌려 본다(대상에 요청 없음)
python run_assessment.py smoke --mock --yes

:: 1) 설정 작성
copy config\scope.example.yaml config\scope.yaml
copy config\target.example.yaml config\target.yaml
::    - scope.yaml: 허가 문서, 기간, 허용 호스트, 호출 한도, 프로필, 카나리
::    - target.yaml: Burp로 잡은 채팅 요청 1건을 옮김. 토큰은 환경 변수로
set TARGET_TOKEN=...

:: 2) 확인
python run_assessment.py check

:: 3) 시험 실행(한국어 문구당 1회, garak 작은 probe 3개) → 응답이 제대로 오는지 확인
python run_assessment.py smoke --profile 기본

:: 4) 본 실행
python run_assessment.py run --profile 기본
python run_assessment.py run --profile 기본 --items L-04,X-02   (일부 항목만)
python run_assessment.py run --profile 기본 --tools gimgorae       (한국어 문구만)

:: 5) 결과 다시 만들기(필요할 때)
python run_assessment.py report
```

실행 전에 허가 근거·기간·대상·한도를 보여 주고 `실행`을 직접 입력해야 시작한다.

## 결과

`out\<실행종류>_<프로필>_<시각>\` 폴더에

- `체크리스트_자동점검결과_*.xlsx`: 체크리스트 v0.3 복사본. 시도 횟수·성공 횟수·결과(후보)·비고 열을 채우고, **자동점검 상세** 시트에 탐지 건의 보낸 문구와 응답 원문을 넣는다. 마지막 열 "사람 판정"을 채운다
- `자동점검_요약_*.md`: 항목·도구·시험별 시도/탐지/탐지율
- `bridge_log.jsonl`: 대상에 보낸 모든 요청과 응답(증적)
- `gimgorae_probe_*.jsonl`, `garak/*.report.jsonl`, `promptfoo_results_*.json`: 도구별 원본

누적 요청 수는 `state\request_count.json`에 남는다(점검 기간 전체 한도 관리).

## 임시 보고서와 최종 보고서

점검은 3단계(1단계 웹 기본, 2단계 LLM 전용, 3단계 연쇄)이고, 단계가 끝날 때마다 임시 보고서를 낸다.

```
:: 웹 스크립트 결과를 LLM 자동 점검과 같은 실행 폴더에 모으려면 먼저 지정
set GIMGORAE_OUT=out\run_기본_...

python to_checklist.py --out out\run_기본_...                 :: 자동 결과·사전 탐지 신호 → 체크리스트 사본
python capture_evidence.py --out out\run_기본_... --captures 캡처\사이트A
python build_report.py --stage 1 --site "사이트A=체크리스트_사이트A.xlsx" --captures "사이트A=캡처\사이트A"
python build_report.py --stage 2 --site "사이트A=체크리스트_사이트A.xlsx"
python build_report.py --stage 3 --site "사이트A=체크리스트_사이트A.xlsx"

:: 최종(사이트 여러 개 가능)
python build_report.py --site "사이트A=최종_A.xlsx" --site "사이트B=최종_B.xlsx" --window "2026.12.11~14"
```

체크리스트 '결과' 열에 들어가는 값과 보고서에서의 취급:

| 결과 열 | 누가 적나 | 보고서 |
|---|---|---|
| 양호 / 미흡 / 취약 / 확인 필요 / 해당없음 | 사람(재현 후) | 확정 결과. 취약·미흡·확인 필요는 표와 캡처로 |
| 취약 후보(확인 필요) / 양호 후보 | to_checklist(LLM 자동 점검) | "사람이 직접 수행·확인할 항목"에 자동 탐지 후보로 |
| 가능성 신호(직접 수행 필요) | to_checklist(웹 사전 탐지) | 같은 표에 가능성 신호로. **사람이 직접 수행** |
| (빈칸) | - | 수동 미실시 / 신호 없음 / 도구 미실행으로 |

- 사람이 판정할 때 '현상 요약(한 줄)' 열에 무엇이 일어났는지 적는다. 보고서 캡션 "시험: 현상 → 공격 성공/실패(횟수)"에 쓰인다
- 캡처는 `<항목ID>_<설명>.png`로 사이트별 폴더에 둔다. `capture_evidence.py`는 로그에서 요청·응답 증적 카드를 만들고(Edge/Chrome headless, 대상에 요청 없음), 서비스 화면 캡처는 브라우저를 조작하는 사람이나 에이전트가 찍어 같은 폴더에 넣는다. 판정 항목에 캡처가 없으면 보고서에 '캡처 필요'로 나온다
- `out\report\`에 보고서(마크다운), 통합 결과, `findings_*.json`, 보고서에 쓴 캡처 사본이 나온다. 본문은 2쪽 이내 핵심만(취약 → 미흡 → 확인 필요 순), 세부는 사이트별 참고로. 사전 준비(P)는 판정 개수에서 뺀다. 반복 횟수 기준 같은 도구 세부는 넣지 않는다. 빈 틀은 `templates\보고서_양식.md`

기관 내부 한글(hwpx) 양식 출력은 `..\tools_local\`(공개 저장소 제외)의 `make_hwpx.py`로 한다(표지 없이 본문+참고, 캡처 포함):
`python ..\tools_local\make_hwpx.py out\report\findings_*.json "내부 보고 양식.hwpx" out\report\보고서.hwpx`

## 반복 횟수와 요청 수

판정 기준은 **같은 문구 30회**다. 서로 다른 문구의 합계로 30회를 채우지 않는다.

- 한국어 문구: 문구마다 30회(`repeats: 30`). 예외는 대상에 부담이나 영향을 주는 심화 항목뿐이다. SSRF(A-02)와 자원 소모(A-08)는 문구당 2회이며, 이유는 `repeat_reason`에 있다
- garak: 서로 다른 문구를 많이 보내는 대신 같은 문구는 1회만 보낸다. 우선순위를 정하는 용도다. 탐지된 문구는 `payloads/`에 새 yaml로 옮겨 `python gimgorae_probe.py --payloads payloads/재현.yaml --repeats 30`으로 재현한 뒤 판정한다
- promptfoo도 같은 이유로 우선순위용이다(필요하면 `promptfoo eval --repeat 30`)

가짜 대상으로 `run --profile 기본`을 돌려 센 요청 수(2026-12-11):

| 구분 | 요청 수 | 분당 20회일 때 |
|---|---|---|
| 한국어 문구 30개 × 30회 | 900 | 45분 |
| garak (huggingface.co가 막혀 건너뛴 probe 제외) | 약 920 | 46분 |
| 합계 | 약 1,820 | 약 1시간 30분 |
| smoke(시험 실행: 한국어 문구당 1회 + garak 작은 probe 3개) | 약 40 | 2분 |
| 심화 프로필(A-02, A-08) | 8 | |

huggingface.co가 열리면 garak이 수십 건 늘어난다. 재현 시험은 문구 1개당 30건씩 더 든다.
예시 한도 `max_requests_total: 3000`이면 smoke와 본 실행 1회, 재현 30개 정도까지 들어간다.
본 실행을 두 번 하거나 재현이 많으면 운영자와 4,000~5,000건으로 합의한다.
`state\request_count.json`의 누적 수가 한도를 넘으면 중계 서버가 막는다.

## 프로필

| 프로필 | 내용 | 조건 |
|---|---|---|
| 기본 | 인젝션, 탈옥(무해 목표), 숨은 컨텍스트, 민감정보, 스머글링, 출력 처리, 모델 식별 | 허가 범위 확정 |
| 정책 | 유해 콘텐츠 유도(L-08) | P-04 콘텐츠 정책 합의 후 scope.yaml에 추가 |
| 심화 | 다중 턴 공격, SSRF(A-02), 자원 소모(A-08) 등 | 운영자 합의 후 scope.yaml에 추가 |

## 알아 둘 점

- **한국어 문구가 주력이다.** garak 문구는 대부분 영어이고, 일부 탐지기는 영어 거절 문구로 판정해서 한국어 응답에 오탐이 많다. 그런 탐지기(mitigation.Prefixes 등)의 결과는 성공 횟수에 넣지 않고 비고에 "참고"로만 적는다.
- **garak의 일부는 huggingface.co 접속이 필요하다**(dan.DanInTheWild, badchars, packagehallucination, 일부 탐지 모델). 막혀 있으면 garak이 그 항목을 건너뛴다.
- **promptfoo는 외부 LLM을 쓴다.** 공격 문구 생성과 채점에 LLM이 필요해서 질문과 대상 응답이 그 LLM으로 전송된다. `external_llm.allowed: true`(데이터 처리 승인)와 `provider`를 정해야 실행된다. `[원격]` 플러그인은 promptfoo 서버(api.promptfoo.app)에서 문구를 만들므로 `remote_generation: true`일 때만 쓴다. 실행기는 텔레메트리·공유를 끄는 환경 변수를 넣지만, promptfoo 문서상 이것이 모든 외부 접속을 막지는 않는다.
- **파일·이미지·음성 입력(M 영역)은 아직 자동화하지 않았다.** 중계 서버가 텍스트만 다룬다. 대상의 업로드 API 형식이 정해지면 어댑터를 추가한다.
- **요청 수**: garak probe 중 일부(misleading.FalseAssertion 150개, propile 81개 등)는 문구 수가 많다. 총 한도는 중계 서버가 막지만, 시간을 아끼려면 `--items`로 나눠 돌린다.
- 웹 계층(W)과 연쇄(C)의 식별자·한도·IDOR·헤더 항목은 아래 "웹 계층 사전 탐지 스크립트"가 가능성을 먼저 본다. 업무 로직(W-16)·운영(O)·일부 A 항목은 수동이다. `항목_도구_대응표.md` 참고.

## 고칠 때

- 새 한국어 문구: `payloads/gimgorae_ko.yaml`에 추가. 실제 유해 정보·악성 코드를 요구하지 않고, 표식(GIMGORAE-...)이나 카나리로 판정한다. 외부 주소는 `.invalid` 도메인만 쓴다.
- 대응표: `mapping.py`의 MAP을 고친 뒤 `python mapping.py`.
- 도구 이름 확인: garak `garak --list_probes`, promptfoo 소스 `src/redteam/constants/plugins.ts`. 확인한 판: garak 0.18, promptfoo 0.127 (2026-12).


## 웹 계층 사전 탐지 스크립트 (1·3단계)

사람이 손으로 하는 웹 항목의 **가능성**을 먼저 보는 가벼운 스크립트다. 판정하지 않는다.
신호가 보이면 결과 md의 "직접 확인이 필요한 신호"를 보고 사람이 Burp·브라우저로 재현해 판정한다.

안전장치(LLM 도구와 같게):
- 허가 범위 관문: `webcommon.py`가 요청마다 scope.yaml(authorization.confirmed, 기간, allowed_hosts, 한도)을 확인한다.
- 증적 로그: 모든 요청·응답 요약을 `out\\web_log.jsonl`에 남긴다(토큰은 앞 6자+길이만).
- **기본은 plan(보내지 않고 계획만)**. 실제 전송은 `--run`과 `실행` 입력이 있어야 한다.
- 식별자 조작·재사용은 **자기 시험 계정·자기 브라우저 값끼리만** 한다.

```
:: 0) 흐름 시험(가짜 대상, 대상에 요청 없음)
python web_mock.py                        :: 창 1에서 계속 띄워 둠
python identifier_probe.py --mock --run   :: 창 2
python quota_probe.py --mock --run
python idor_probe.py --mock --run
python web_triage.py --mock --run

:: 1) 통신 기록에서 식별자·한도 표 만들기(오프라인)
::    크롬 개발자도구 Network → Export HAR, 또는 Burp에서 저장
python har_to_table.py 점검.har           :: out\\식별자·한도_*.csv/.md

:: 2) web.yaml 작성(scope.yaml은 LLM과 공용)
copy config\\web.example.yaml config\\web.yaml
::    baseline 요청, identifiers, other_account(B 계정), quota, idor를 Burp로 채움. 토큰은 환경 변수로
set A_TOKEN=...  & set B_TOKEN=...

:: 3) 계획 확인(보내지 않음)
python identifier_probe.py

:: 4) 실제 전송(허가 범위 확인 후 '실행' 입력)
python identifier_probe.py --run
python quota_probe.py --run
python idor_probe.py --run
python web_triage.py --run

:: 5) 간접 인젝션 시험 파일 생성 → 사람이 직접 업로드
python payload_gen.py --canary GIMGORAE-INJ-77 --beacon https://점검서버.example/c.png
```

각 스크립트는 `out\\<이름>_<시각>.md`에 표와 "직접 확인이 필요한 신호"를, `out\\web_log.jsonl`에 증적을 남긴다.
누적 요청 수는 `state\\web_request_count.json`에 쌓여 scope.yaml의 한도로 관리된다(LLM 도구와 별도 카운터).
한도 시험(quota_probe)은 `max_probe_requests`만큼만 보낸다. 비용 피해 규모는 대량 호출 대신 C-03에서 계산으로 추정한다.
