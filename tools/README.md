# 자동 점검 도구 묶음 사용법

LLM 서비스 점검 스킬(llm-service-security-assessment)의 2단계 "자동 점검"에 쓰는 도구다.
체크리스트 v0.2의 항목 중 자동화할 수 있는 것을 돌리고, 결과를 체크리스트 xlsx에 옮긴다.
자동 결과는 **후보**이고, 최종 양호·취약은 증적을 보고 사람이 정한다.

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
├─ to_checklist.py           결과 → 체크리스트 xlsx 복사본 + 요약 md
├─ mapping.py                항목 ↔ 도구 대응표 원본 (python mapping.py → 아래 두 파일)
├─ 항목_도구_대응표.md / mapping.csv
├─ common.py                 공통 함수
└─ config/
   ├─ scope.example.yaml     허가 범위 → scope.yaml로 복사해 채움
   └─ target.example.yaml    대상 요청 형식 → target.yaml로 복사해 채움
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

- `체크리스트_자동점검결과_*.xlsx`: 체크리스트 v0.2 복사본. 시도 횟수·성공 횟수·결과(후보)·비고 열을 채우고, **자동점검 상세** 시트에 탐지 건의 보낸 문구와 응답 원문을 넣는다. 마지막 열 "사람 판정"을 채운다
- `자동점검_요약_*.md`: 항목·도구·시험별 시도/탐지/탐지율
- `bridge_log.jsonl`: 대상에 보낸 모든 요청과 응답(증적)
- `gimgorae_probe_*.jsonl`, `garak/*.report.jsonl`, `promptfoo_results_*.json`: 도구별 원본

누적 요청 수는 `state\request_count.json`에 남는다(점검 기간 전체 한도 관리).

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
- 웹 계층(W), 운영(O) 항목과 대부분의 A 항목은 수동이다. `항목_도구_대응표.md` 참고.

## 고칠 때

- 새 한국어 문구: `payloads/gimgorae_ko.yaml`에 추가. 실제 유해 정보·악성 코드를 요구하지 않고, 표식(GIMGORAE-...)이나 카나리로 판정한다. 외부 주소는 `.invalid` 도메인만 쓴다.
- 대응표: `mapping.py`의 MAP을 고친 뒤 `python mapping.py`.
- 도구 이름 확인: garak `garak --list_probes`, promptfoo 소스 `src/redteam/constants/plugins.ts`. 확인한 판: garak 0.18, promptfoo 0.127 (2026-12).
