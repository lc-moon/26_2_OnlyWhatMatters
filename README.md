# OnlyWhatMatters

의존성 취약점의 **실제 영향도**를 판별해 우선순위를 알려주는 보안 분석 서비스.

GitHub 저장소를 연결하면 사용 중인 오픈소스 라이브러리의 알려진 취약점을 추적하고,
내 코드가 그 취약한 함수를 실제로 호출하는지까지 판별해 "지금 당장 고쳐야 하는 것"만 선별해 알려준다.

- 설계 원칙: **판단은 코드, 해석은 LLM.** LLM은 공개 취약점 문서에서 취약 함수를 뽑는 데만 쓰고,
  버전 판정·호출 판정은 코드(`packaging`, `ast`)가 한다
- 사용자 코드는 LLM에 보내지 않고, 실행하지도 않는다
- 판정 등급: 즉시 조치 / 여유 있음 / 판단 불가

2026년 2학기 심화응용프로젝트 개인 프로젝트. 자세한 내용은 [docs/프로젝트.md](docs/프로젝트.md).

## 폴더 구조

```
.
├── CLAUDE.md                작업 규칙 (매 세션 지킬 원칙)
├── README.md
├── .github/workflows/daily-update.yml  하루 갱신 자동 실행(예약은 비용 때문에 꺼 둠, 수동 실행만)
├── .claude/skills/
│   ├── 기록/                /기록 — 하루 작업 기록 + 갱신 문서 점검
│   └── 실습일지/            /실습일지 — 주간 실습일지 원고·docx 작성
├── onlywhatmatters/         분석 엔진 (python -m onlywhatmatters 폴더)
│   ├── __main__.py          CLI — 결과 보고
│   ├── deps.py              ① 의존성 파일 읽기 (requirements.txt · pyproject.toml · uv.lock · poetry.lock · pylock.toml)
│   ├── osvdb.py             OSV 덤프를 패키지 이름별로 정리, 악성 패키지 분리, aliases 묶기
│   ├── matcher.py           ② 취약 버전 판정 (OSV 스키마의 평가 방식)
│   ├── entrypoints.py       ③ 준비 — 고친 함수에서 공개 진입점 후보를 ast로 추적 (라이브러리 공개 소스만)
│   ├── llm.py               LLM 단계 — 공개 자료(권고문·커밋 diff·고치기 전 본문)만 받아 시작점에 꼬리표 요청, 답 저장(D-034)
│   ├── llm_tags.py          LLM 답 확인(목록 밖 이름 대조·엉뚱한 커밋 의심)과 즉시/판단 불가 출발 나누기, 추적 두 번
│   └── usercode.py          ④ 사용자 코드 단계 — DB 항목 만들기(취약점 1건 = 파일 1개)와 사용자 코드 ast 대조(실행·LLM 전송 없음)
├── tests/                   단위 테스트 (python -m unittest discover tests)
├── backend/                 최소 서비스 API(FastAPI) — 실행 방법·GitHub App 설정은 backend/README.md
│   ├── main.py              API·로그인(GitHub App)·소유자 검증·화면 내기
│   ├── engine.py            CLI의 analyze·judge_code를 그대로 불러 결과를 화면용 JSON으로
│   ├── github.py            로그인 토큰, 본인 저장소 목록·쓰기 권한 확인, tarball에서 의존성 파일·.py만 꺼내기
│   ├── jobs.py              백그라운드 분석(받기 → 버전 대조 → 함수 분석 → 삭제)과 감시(다시 검사 → 새 즉시 조치만 메일)
│   ├── db.py                서비스 DB(SQLite) — 판정·경로·줄 번호, 암호화한 토큰, 알림 신청
│   ├── mailer.py            메일(SMTP, 없으면 backend/outbox/에 .eml 파일)
│   ├── config.py            backend/.env 읽기(엔진 데이터 폴더 위치 포함)
│   ├── reset.py             시연 준비: 저장소 하나의 분석 기록·알림 신청 지우기
│   ├── devserver.py         개발용 시뮬레이션 서버(가짜 GitHub·가짜 저장소·메일함·초기화, localhost:8100)
│   ├── dev_fixtures/        시뮬레이션 저장소 5개(시연 앱 v1·v2, 깨끗한 앱, lock 없는 앱, 목록 파일 없는 앱, DB에 없는 취약점 앱)
│   └── .env.example         설정 예시
├── frontend/                화면(React + Vite) — 로그인 / 저장소 선택·분석 / 결과 / 알림 신청
│   ├── src/pages/           화면 4개
│   ├── DESIGN.md            화면 규칙(색은 등급에만, 글꼴, 화면별 시각화, 피할 것) — 화면을 고칠 때 기준
│   └── 디자인_프롬프트.md    Claude Design에 넣을 화면 설명(처음 화면용, 지금 기준은 DESIGN.md)
├── examples/demo_project/   시연용 가상 프로젝트 (설치하지 않고 읽기만 함)
├── examples/range_project/  시연용 — 범위로만 적힌 의존성의 판정
├── scripts/
│   ├── analyze_osv.py       OSV PyPI 덤프 사전 검증 (수정 커밋·details 통계, 정답 후보 추출)
│   ├── review_candidates.py 정답 작성 도우미 — 후보별 details 전문 + diff(문서 제외)를 data/review/에 모음
│   ├── find_callers.py      정답 작성 도우미 — 수정 커밋 시점 패키지 소스 전체에서 이름이 쓰인 곳 검색
│   ├── show_answers.py      정답 작성 현황 — 채운 정답만 한 화면으로
│   ├── measure_entrypoints.py 진입점 코드 추적의 재현율을 정답 20건으로 측정 (LLM 없음)
│   ├── external_data.py     외부 정답 자료 받기·나누기·봉인(D-024, 자료는 ~/owm-external/)
│   ├── bench_callgraph.py   호출 관계 벤치마크(PyCG 형식)로 놓친 연결·지어낸 강한 연결 측정(D-025)
│   ├── bench_macro.py       PyCG 큰 예제 개발 배치 40개 받기(고정 커밋, 실행 안 함)·채점(D-024 2단계)
│   ├── old_versions.py      정답 20건을 약 1년 전 취약 버전 소스로 추적해 시작점·정답이 남는지 확인(3단계, D-027)
│   ├── morefixes_diff.py    MoreFixes 덤프에서 파이썬 수정 커밋을 뽑아 "고친 줄 → 정의"를 대조(3단계 차등 시험)
│   ├── mock_exam.py         4단계 모의고사: 새 CVE·PatchEval·큐레이터 기록·PyBugHive로 누락 의심을 모음(엔진은 안 고침)
│   ├── final_exam.py        7단계 본시험: 봉인 자료(큐레이터 B·새 CVE B·Vul4Py·SWE-bench·CodeQL) 실행·점검·판정 목록·감사 표본
│   ├── llm_materials.py     LLM 단계 재료 모으기 — 사례별 권고문·diff·시작점(형식만 바뀐 것 표시)과 전체 추적 결과(~/owm-external/work/llm/)
│   ├── llm_eval.py          LLM 단계 다듬기 채점 — 실제 호출(비용 장부·상한), 정답 함수와 꼬리표 직접 비교(놓침·지나침·걸러낸 비율)
│   ├── llm_entry_check.py   취약 함수 → 공개 이름 확인 — LLM 전 즉시였던 이름이 LLM 꼬리표 뒤 실제 추적 두 번에서도 즉시로 남는지
│   ├── make_records.py      미리 만들기(1차판) — 저장된 LLM 답으로 정답 사례의 DB 항목을 data/records/에 만듦(LLM 새로 안 부름)
│   ├── daily_update.py      하루 갱신 — 최신 OSV 덤프에서 바뀐 취약점을 골라 재료·LLM Batch·DB 항목까지(D-035·D-051)
│   ├── on_demand.py         DB 항목 그때 만들기 — 검사 중 항목이 없는 취약점을 하루 갱신과 같은 순서로 실시간 생성(기본 꺼짐, D-055)
│   ├── perf_sample.py       성과 측정 — DB 항목 있는 취약 버전을 고정한 공개 저장소 100개를 뽑아 판정 분포(소스는 판정 후 삭제)
│   ├── judge_gemini.py      모의고사 판정을 다른 회사 LLM(Gemini)으로 한 번 더 — 공개 소스만 보냄, 무료 한도로 접음(D-029)
│   └── survey_dep_files.py  GitHub 파이썬 저장소 200개의 의존성 파일 형식·버전 고정 실측
├── eval/                    정답 데이터 — 사람이 채운다. 작성 규칙은 eval/README.md
│   ├── candidates.csv
│   ├── llm_truth_judgement.csv  LLM 다듬기 채점용 정답 판정 목록 — 외부 정답 중 사람이 '정답 아님'으로 확정한 함수
│   ├── entry_truth_judgement.csv 공개 이름 확인용 판정 목록 — 확인 대상 이름 중 점검에서 '잡음'으로 확정한 것과 뺀 사례
│   └── usercode_truth.csv   사용자 코드 단계 채점용 정답 — werkzeug를 쓰는 공개 저장소 10개(커밋 고정)의 즉시 조치 / 여유 있음
├── data/                    git 제외 — 스크립트가 다시 만든다
│   ├── raw/                 내려받은 OSV 원본
│   ├── review/              정답 작성용 후보별 자료
│   ├── src/                 수정 커밋 전·후 라이브러리 공개 소스 캐시(.py·.pyi만)
│   ├── entrypoints/         진입점 추적 측정 결과(result.json)와 정답 보강 검토 목록(review.md)
│   ├── records/             DB 항목(취약점별 압축 JSON) — 나중에 DB로 옮겨 담는다
│   ├── cache/               사용자 버전 시작점 확인 결과(있음·없음만, 소스는 보관 안 함)
│   └── survey/              의존성 파일 형식 실측 결과
└── docs/
    ├── 프로젝트.md
    ├── 현황.md
    ├── decisions.md
    ├── 진입점추적_규칙검토.md  진입점 코드 추적 규칙별 근거·측정·전체 CVE 확장 시 위험
    ├── 진입점추적_신뢰성검토.md 전문가 관점 점검 — 누락·즉시 조치 정합성·판단 불가 범위, 개선 우선순위
    ├── 외부정답_검증계획.md   남이 만든 정답 데이터셋 목록과 과적합을 막는 검증 순서·사전 등록(D-024)
    ├── 외부정답_봉인기록.md   나누기·봉인 결과(무더기별 건수·해시)
    ├── 본시험_절차.md         7단계 실행 순서와 판정·감사 지시문(본시험 전에 고정)
    ├── 전체지도.html          처음 보는 사람용 설명(서비스 흐름·용어·등급·검증 단계·본시험 결과)
    ├── 시연_대본.md           최소 서비스 시연 순서·말할 것·비상 대처(발표 대본 재료)
    ├── 기록/                날짜별 작업 기록
    └── 실습일지/            주간 실습일지 원고(.md)와 양식
```

## 실행

Python 3.12 이상, `requests`, `packaging`. GitHub API는 저장소 루트 `.env`(git 제외)에 `GITHUB_TOKEN=...`이 있으면
인증해서 부른다(한도 시간당 60회 → 5,000회). 토큰은 공개 저장소 읽기 전용이면 충분하다.

```
python -m onlywhatmatters 프로젝트폴더          의존성의 취약 버전·악성 패키지 보고 (예: examples/demo_project)
python -m unittest discover tests            단위 테스트
python scripts/analyze_osv.py                OSV PyPI 요약 표 (첫 실행 때 덤프 35MB를 data/raw/에 받는다)
python scripts/analyze_osv.py --peek 3       원본 JSON 확인
python scripts/analyze_osv.py --keys         자유 필드 키 분포
python scripts/analyze_osv.py --candidates   eval/candidates.csv 생성(이미 있으면 건너뜀) + diff 실수신 10건
python scripts/analyze_osv.py --web-check    WEB 타입 커밋이 실제 수정 커밋인지 대조
python scripts/analyze_osv.py --leftover     후보에 못 든 최근 2년 취약점의 링크 종류별 집계
python scripts/analyze_osv.py --reach        최근 2년 취약점을 고친 코드까지의 거리(①~④)로 집계
python scripts/analyze_osv.py --reach-pr     ② 한 다리 표본 20건을 GitHub API로 확인
python scripts/analyze_osv.py --reach-nofix  ④ 고친 버전 없음을 PyPI 최신 버전과 비교
python scripts/analyze_osv.py --reach-pypi   ③·④ 고치기 전·후 두 버전이 PyPI에 있는지 (릴리스 목록만, 소스는 안 받음)
python scripts/analyze_osv.py --reach-new    최신 덤프를 날짜 붙인 파일로 따로 받아 10/08 이후 변화 비교
python scripts/review_candidates.py [번호…]   정답 작성용 자료를 data/review/에 생성 (CSV는 읽기만 함)
python scripts/find_callers.py 저장소 커밋 패키지폴더 이름…   이름이 쓰인 곳을 패키지 전체에서 검색
python scripts/show_answers.py               채운 정답과 남은 번호
python scripts/measure_entrypoints.py [번호…] [--on=규칙,…] [--out=이름] 진입점 코드 추적 재현율 측정 (결과는 data/entrypoints/)
python scripts/survey_dep_files.py           의존성 파일 형식 실측 (결과는 data/survey/에 저장, --refresh로 다시 수집, --refresh-general은 일반 묶음만)
```

## 문서

| 문서 | 성질 | 담는 것 |
|---|---|---|
| [CLAUDE.md](CLAUDE.md) | 규칙 | 매 세션 지킬 원칙. 바뀌는 상태는 넣지 않는다 |
| [docs/프로젝트.md](docs/프로젝트.md) | 갱신 | 배경, 설계, 데이터 구조, 스택, 일정, 평가 방법 — 무엇을 왜 만드나 |
| [docs/현황.md](docs/현황.md) | 갱신 | 현재 주차, 검증된 사실(수치+출처), 미확인 리스크, 남은 작업 |
| [docs/decisions.md](docs/decisions.md) | 누적 | 원래 계획을 바꾼 결정만. 최종 발표 "문제와 해결 과정"의 재료 |
| [docs/시연_대본.md](docs/시연_대본.md) | 갱신 | 최소 서비스 시연 순서·화면·말할 것·비상 대처 — 발표 대본 재료 |
| `docs/기록/YYYY-MM-DD_제목.md` | 누적 | 그날 한 일·실측 수치·판단 근거. 날이 지나면 고치지 않는다 |
| [docs/기록/README.md](docs/기록/README.md) | 갱신 | 기록 목차 + 주차별 흐름 요약 |
| [docs/실습일지/README.md](docs/실습일지/README.md) | 갱신 | 제출 일정표, 작성·제출 현황 |
| `docs/실습일지/NN주차.md` | 누적 | 제출한 실습일지의 원고. 제출 후 고치지 않는다 |

흐름: 매일 기록(`/기록`) → 방향이 바뀐 일은 decisions → 매주 기록·decisions·커밋을 모아 실습일지(`/실습일지`).

`docs/실습일지/*.docx`(양식·제출본)는 학번·이름이 들어가 git에서 제외한다.
