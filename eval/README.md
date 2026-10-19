# eval — 정답 데이터

LLM 취약 함수 추출의 정확도를 재는 기준이다. **사람이 채운다.**
스크립트가 덮어쓰거나 추측으로 채우지 않는다. 손으로 채운 뒤에는 다시 만들 수 없으므로 커밋한다.

## candidates.csv

`python scripts/analyze_osv.py --candidates`가 만든 후보 20건이다.
- 대상: OSV PyPI 덤프 2026-10-08 스냅샷에서 최근 2년 분석 가능 후보(WEB 타입 커밋 포함, `docs/decisions.md` D-003)
- 패키지가 겹치지 않게 뽑았고 시드는 고정
- 파일이 이미 있으면 스크립트가 덮어쓰지 않는다
- 인코딩은 UTF-8(BOM). 엑셀에서 열어 한글을 채워도 깨지지 않는다
- 출처: OSV(PyPA Advisory Database, GitHub Advisory Database), CC-BY 4.0

| 컬럼 | 누가 | 내용 |
|---|---|---|
| `osv_id` ~ `details_summary` | 스크립트 | 공개 취약점 정보. `fix_commit_url`은 `출처 URL; 출처 URL` (출처 = FIX / GIT / WEB) |
| `my_answer_function` | **사람** | 취약 함수 |
| `my_answer_condition` | **사람** | 위험해지는 조건 |
| `note` | **사람** | 판단 근거와 특이사항 |

정답을 쓸 때는 `py scripts/review_candidates.py`가 만든 `data/review/NN_패키지.md`를 본다.
details 전문과 수정 커밋의 diff(문서 파일 제외)가 한 파일에 모여 있다. `.py`가 아닌 변경에는 `⚠ .py 아님`이 붙는다.

## 작성 절차

한 건마다 아래 순서로 본다. 이 절차는 9주차 추출 파이프라인의 설계도이기도 하다 —
각 단계를 "코드가 할 일 / LLM이 할 일"로 나누면 그대로 파이프라인이 된다.

| 단계 | 할 일 | 쓰는 정보 | 9주차 계획상 LLM 입력에 있나 | 코드로 가능한가 |
|---|---|---|---|---|
| 1 | details에서 무엇이 위험한지, 언급된 함수·조건 파악 | details | 있음 | 해석이라 LLM |
| 2 | diff의 `@@ ... def 함수명` 줄로 **고친 함수**를 찾고 파일 경로를 모듈 경로로 바꾼다 (`src/werkzeug/security.py` → `werkzeug.security`) | diff | 있음 | 일부 |
| 3 | diff 안의 테스트·커밋 메시지에서 **어떻게 호출되는지** 힌트를 얻는다 | diff | 있음 | 해석이라 LLM |
| 4 | 고친 함수가 **가져다 쓸 수 있는 이름인지** 확인 (밑줄 여부, `__init__.py`·`__all__`) | 라이브러리 소스 | **없음** | 가능 |
| 5 | **패키지 소스 전체에서** 고친 함수가 쓰인 곳(호출·등록·상속)을 검색하고, 공개 이름을 만날 때까지 거슬러 올라간다 | 라이브러리 소스 | **없음** | 가능 (글자·ast 검색) |
| 6 | 같은 커밋을 가리키는 **다른 취약점**이 있는지 확인 → 있으면 그 부분은 제외하고 note에 ID를 적는다 | OSV 덤프 | **없음** | 가능 |
| 7 | 라이브러리의 일반적인 사용법 판단 (CLI 도구인지, 다른 패키지가 감싸 쓰는지) | 사전 지식 | — | 확인된 정보가 아니므로 note에만 |

- **5단계는 힌트만 따라가지 말고 반드시 전체를 검색한다** (`py scripts/find_callers.py 저장소 커밋 패키지폴더 이름…`). 힌트만 따라가면 진입점을 놓친다
  (4번 werkzeug의 `SharedDataMiddleware`, 11번 gradio의 환경변수 경로를 처음엔 놓쳤다)
- 수정이 `.py` 밖에 있을 수 있다. 템플릿(14번 memray `base.html`), 다른 언어 확장(16번 nono-py Rust)
- **속이 다른 언어인 패키지**: 고친 함수가 Rust·C 함수면, 그 함수나 그것을 부르는 함수가 달고 있는
  **파이썬 공개 표시**를 찾을 때까지 거슬러 올라간다. 표시 모양은 연결 도구마다 다르다 —
  PyO3 `#[pyfunction]`·`#[pyclass]`·`#[pymethods]`, pybind11 `m.def("이름", ...)`, C API의 `{"이름", 함수, ...}` 표,
  Cython은 `def`·`cpdef`. `.pyi` 파일과 diff 안의 파이썬 테스트가 보조 단서다
  (16번에서 처음 시도한다. 통하는지는 아직 확인 전)
- 각 단계에서 확인한 근거는 `파일:줄`로 note에 남긴다

## 작성 규칙

**`my_answer_function`**
- 사용자가 **호출하는 공개 경로**로, 패키지명부터 쓴다. 예: `sqlparse.format`
- 메서드는 `패키지.클래스.메서드`. 예: `werkzeug.Request.get_data`
- 실제 정의 위치가 다르면 note에 적는다. 예: `정의는 sqlparse.formatter.build_filter_stack`
- **포함 범위** (D-004): 고친 함수가 가져다 쓸 수 있는 이름(밑줄로 시작하지 않음)이면 포함하고,
  사용자 코드에 나타나는 공개 진입점(그 함수를 안에서 부르는 공개 함수, 켜야 하는 플러그인, 상속하는 클래스)을 더한다.
  취약점이 걸린 패키지의 이름까지만 적고, 다른 패키지를 거치는 경로(예: flask → werkzeug)는 note에.
  단 같은 제품을 여러 배포 패키지로 나눠 함께 설치되는 경우(예: `apache-airflow` → core·task-sdk)는 같은 패키지로 본다(D-008)
- 진입점이 변수에 담긴 객체의 메서드면(예: `demo.launch()`, `cw.set_value()`) 그 **객체를 만드는 클래스·팩토리**도 넣는다.
  ast는 변수의 타입을 알기 어려워 메서드 이름만으로는 놓칠 수 있다. 예: `gradio.Blocks`, `git.Repo.config_writer`
- 같은 기능에 이르는 공개 경로가 여럿이면(구 방식·새 방식·데코레이터 등) 전부 적는다. 예: `airflow.DAG`·`airflow.sdk.dag`·`airflow.sdk.asset`
- note 앞에 유형을 붙이고 마침표로 끊는다: `직접 호출` / `플러그인` / `프레임워크 자동 실행` / `인자 조건` / `CLI 도구` (겹치면 `+`로)
- 여러 개면 `;`로 구분한다
- 특정할 수 없으면 `불가`라고 쓰고, 이유를 note에 적는다(diff가 설정·문서만 고침, 함수 단위가 아님 등)

**`my_answer_condition`**
- 위험해지는 인자나 조건을 한 줄로 쓴다. 예: `strip_comments=True일 때`
- 조건 없이 호출만으로 위험하면 `항상`

**`note`**
- 무엇을 보고 판단했나: `diff` / `details` / `둘 다`
- `fix_commit_url`이 WEB 출처인데 실제로는 수정 커밋이 아니면 반드시 적는다(D-003의 남은 한계를 재는 자료)

## 채점 방식 (9주차 안)

- 함수: 공백을 정규화한 뒤 집합으로 비교해 건별 정밀도·재현율을 내고 전체를 평균한다
  - 문자열 그대로 비교하면 안 된다. 같은 대상이 여러 경로로 노출된다(`airflow.DAG` = `airflow.sdk.DAG`,
    `praisonaiagents.tools.web_crawl` = `praisonaiagents.tools.web_crawl_tools.web_crawl`).
    코드가 재노출·별칭을 따라가 실제 정의로 맞춘 뒤 비교한다(방법은 9주차에 정함)
- 정답이 `불가`인데 LLM이 함수를 내면 오답으로 본다. 확신 없는 답보다 `불가`가 낫다는 원칙(위험 누락 방지)과 같다
- 조건: 자동 채점이 어려워 사람이 `맞음 / 부분 / 틀림`으로 매긴다
