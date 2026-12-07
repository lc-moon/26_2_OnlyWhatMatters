"""취약 함수 추출 준비 — 고친 함수에서 사용자가 부르는 공개 이름(진입점) 후보를 코드로 찾는다.

정답을 쓸 때 사람이 한 4·5단계(eval/README.md)를 옮긴 것이다. 라이브러리 **공개 소스만** 다루고,
사용자 코드는 여기 들어오지 않는다. 소스를 실행하지 않고 `ast`로 읽기만 한다.

흐름: 관련 배포 패키지만 고르기(select_files) → 소스 색인(Index) → 고친 줄을 품은 정의 찾기(defs_at)
      → 쓰는 곳을 거슬러 올라가기(trace) → 사용자가 쓸 수 있는 이름으로 나누기(entry_points)
추적은 **고치기 전 소스**(취약한 버전의 코드)에서 한다 — 사용자가 실제로 쓰는 것은 그 코드다.

연결의 근거 — 결과를 등급으로 나눌 때 쓴다(D-016)
- 강한 연결(확정 호출): import·모듈 이름·self/cls·super()·타입 표시로 어느 정의인지 정해지는 **호출**,
  함수를 값으로 넘기는 등록(`add_handler(f)`), 메서드 → 그 클래스, 클래스 → 하위 클래스·그 객체를 돌려주는 함수
  → 이 연결로만 닿은 이름을 쓰면 "즉시 조치"
- 약한 연결(추정): `x.foo()`처럼 x가 무엇인지 코드에 없는 호출(같은 이름 정의 전부와 잇는다), 이름이 문자열로
  나오는 곳, 속성을 통한 데이터 흐름, 동적 호출(getattr 등), 특수 메서드를 이름으로 추정, 클래스를 값으로 넘김
  → 이 연결이 하나라도 끼면 "판단 불가"
- 잇지 않음(실행될 수 없다는 근거가 있음): 타입 표시에만 나오는 이름(아래 예외), isinstance·except의 클래스 이름
  (단 isinstance가 실행하는 특수 메서드·Protocol 속성은 약한 연결, D-022), 다른 배포 패키지,
  설치 설정에 설치 대상으로 적히지 않은 배포 폴더 바로 아래의 시험·문서·예제 폴더(설정을 다 이해하지 못하면 읽는다, D-022)

규칙이 겹칠 때의 우선순위 — 즉시 조치 > 판단 불가 > 제외(D-020, 위험 누락이 오탐보다 치명적)
- 같은 언급을 한 규칙은 "잇지 않음", 다른 규칙은 "약한 연결"로 보면 약한 연결로 잇는다
  (타입 표시는 보통 실행되지 않지만 pydantic 필드·FastAPI 매개변수의 타입 표시는 실행된다 → 약한 연결)
- 같은 정의로 가는 연결이 강·약 둘이면 강한 쪽으로 본다(trace의 strong이 약한 연결 없이 따로 계산된다)
- 연결을 판단 불가로도 남기지 않고 끊는 규칙은 두지 않는다. 같은 이름 정의가 많거나 import 근거가 없는 추정도
  판단 불가로 남긴다(D-020). 남은 "잇지 않음"은 위 목록의 실행될 수 없다는 근거가 있는 것뿐이다
"""

import ast
import configparser
import fnmatch
import re
import string
import tomllib
from collections import defaultdict, deque
from dataclasses import dataclass, field

# 시험·문서·예제 폴더 이름. 고친 파일 중 이 폴더의 것은 취약점 본체가 아니므로 시작점에서 뺀다(is_skipped).
# 색인에서는 배포 폴더 바로 아래에 있고 설치 설정에 설치 대상으로 적히지 않았을 때만 뺀다(_not_installed, D-022)
SKIP_DIRS = {"tests", "docs", "doc", "examples", "example", "benchmarks", "benchmark", "samples", "sample"}
# 배포 폴더 바로 아래에 흔한 개발용 폴더·파일. 위와 같이 설치 대상이 아니라고 확인될 때만 뺀다
TOP_SKIP = {"scripts", "dev", "ci", "docker", "devel_common", "setup", "noxfile", "owlbot", "conftest",
            "test", "testing"}
# 이 빌드 도구들의 설정만 읽어 "무엇이 설치되는가"를 판단한다. 다른 도구면 모름 → 전부 읽는다
KNOWN_BACKENDS = ("setuptools", "hatchling", "poetry")
# 배포 단위 폴더를 알려주는 파일. 모노레포(langgraph·airflow)에서 모듈 경로의 시작점을 정할 때 쓴다
DIST_MARKERS = ("pyproject.toml", "setup.py", "setup.cfg")
# 생성자 — 이 메서드가 취약하면 클래스로 객체를 만드는 곳이 곧 호출하는 곳이다
CONSTRUCTORS = {"__init__", "__new__", "__post_init__", "__del__"}   # __del__: 만든 객체가 사라질 때 반드시 실행
# 특수 메서드 대응표 — 이름으로 불리지 않고 파이썬 문법이 대신 부르는 메서드
BUILTIN_DUNDER = {"float": "__float__", "int": "__int__", "str": "__str__", "repr": "__repr__", "bool": "__bool__",
                  "len": "__len__", "iter": "__iter__", "next": "__next__", "hash": "__hash__", "bytes": "__bytes__",
                  "abs": "__abs__", "format": "__format__", "round": "__round__", "complex": "__complex__",
                  "reversed": "__reversed__", "dir": "__dir__"}
COMPARE_DUNDER = {ast.Eq: "__eq__", ast.NotEq: "__ne__", ast.Lt: "__lt__", ast.LtE: "__le__", ast.Gt: "__gt__",
                  ast.GtE: "__ge__", ast.In: "__contains__", ast.NotIn: "__contains__"}
# 산술 연산 a + b → a.__add__ / b.__radd__, a += b → a.__iadd__(없으면 __add__)
BINOP_DUNDER = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.MatMult: "matmul", ast.Div: "truediv",
                ast.FloorDiv: "floordiv", ast.Mod: "mod", ast.Pow: "pow", ast.LShift: "lshift", ast.RShift: "rshift",
                ast.BitOr: "or", ast.BitXor: "xor", ast.BitAnd: "and"}
UNARY_DUNDER = {ast.USub: "__neg__", ast.UAdd: "__pos__", ast.Invert: "__invert__"}
# x[k] 읽기·쓰기·지우기
SUBSCRIPT_DUNDER = {ast.Load: "__getitem__", ast.Store: "__setitem__", ast.Del: "__delitem__"}
# 인자를 끝까지 꺼내 쓰는(반복하는) 내장 함수 → 인자의 __iter__·__next__
ITER_FUNCS = {"list", "tuple", "set", "frozenset", "dict", "sorted", "sum", "min", "max", "any", "all",
              "enumerate", "zip", "map", "filter"}
ITER_DOTTED = {"functools.reduce", "heapq.heapify", "heapq.nlargest", "heapq.nsmallest", "heapq.merge",
               "collections.Counter", "collections.deque", "collections.OrderedDict", "statistics.mean",
               "statistics.median", "math.prod", "math.fsum", "bytes", "bytearray"}
# 로그 함수는 나중에 "%s" 형식으로 인자의 __str__·__repr__을 부른다(logger.info("%s", obj))
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
# 경로를 받는 함수 → 인자의 __fspath__(os.PathLike)
FSPATH_FUNCS = {"open", "io.open", "os.fspath", "os.open", "os.stat", "os.listdir", "os.remove", "os.unlink",
                "os.makedirs", "os.mkdir", "Path", "pathlib.Path", "PurePath", "pathlib.PurePath", "shutil.copy",
                "shutil.copyfile", "shutil.rmtree", "shutil.move"}
# 11/26 추가 규칙의 스위치. 규칙을 하나 넣을 때마다 정답 재현율이 유지되는지 측정으로 확인하고,
# 떨어뜨리는 규칙은 끈다(D-016). 측정 스크립트의 --off로 하나씩 끄고 비교할 수 있다
FEATURES = {
    "registration": True,      # 데코레이터 등록(@router.get)·등록 호출(app.include_router(router))
    "class_arg": True,         # 클래스를 다른 호출에 인자로 넘김(Middleware(UserTokenMiddleware)) → 강한 연결
    "colon_string": True,      # "모듈:이름" 문자열(uvicorn 앱 경로·진입점 표) → 강한 연결
    "object_var": True,        # 객체 변수(app = FastAPI())는 인자로 넘길 때만 강한 연결, 꺼내 쓰기(app.mount)는 약한 연결
    # 근거 있는 추정만: 부르는 쪽 모듈이 대상 모듈을 import(함수 안 포함)하거나 같은 모듈일 때. 근거 없는 추정을
    # 판단 불가로도 남기지 않고 끊는 규칙이라 기본으로 끈다(D-020). 비교 측정용으로만 남김(--on=evidence_guess)
    "evidence_guess": False,
    "default_settings": True,  # 기본 설정 표에 문자열로 든 취약 경로 → 기본 활성 표시(scrapy SPIDER_MIDDLEWARES_BASE)
    "types": True,             # 타입 추론 강화(a or b, 타입 표시된 매개변수 → self 속성, 클래스 본문 기본값, 모듈 목록 반복)
    "class_alias": True,       # 클래스 별칭(MemorySaver = InMemorySaver)은 같은 클래스로 본다
    "local_returns": True,     # 지역 변수가 담은 객체를 돌려주는 함수도 객체반환함수(airflow @dag의 with DAG(...) as dag_obj)
    # 값으로 흘러간 함수를 어디의 동적 호출과 잇나(1·2단계 비교용): neighborhood = 값이 오간 모듈과 그 모듈을 import하는 모듈,
    # package = 같은 최상위 패키지 전체
    "class_attr": True,        # 고친 클래스 속성(필드) → 그 클래스(모의고사 1회차 진짜 누락)
    "dyn_stored_scope": "neighborhood",
    "dyn_near_all": False,     # True면 같은 모듈·클래스의 모든 동적 호출을 모든 정의에 잇는다(비교용)
    # 5단계(즉시 조치 다듬기) — 지우지 않고 약한 연결(판단 불가)로 내리기만 한다. 후보 전체는 그대로라 누락이 늘지 않는다
    "factory_needs_ctor": True,   # 보통 메서드로만 닿은 클래스의 객체반환함수는 약한 연결(객체를 받기만 해서는 그 메서드가 실행되지 않음)
    "override_weak": True,        # self.m()이 하위 클래스의 m으로 가는 연결은 약한 연결(어느 하위 클래스 객체인지는 실행 때 정해짐)
    "class_reg_needs_ctor": True,   # 보통 메서드로만 닿은 클래스를 인자로 넘기는 것(클래스 등록)은 약한 연결 — 받은 쪽이 객체를 만들어도
                                    # 그 메서드를 부를지는 모른다. 생성자로 닿은 클래스면 객체를 만드는 것만으로 실행되므로 그대로 강함
    "ref_weak": True,             # 함수를 값으로 참조만 함(인자로 넘기지 않음 — 표에 넣기·데코레이터 등록·감싸기)은 약한 연결.
                                  # property 읽기·변수 읽기·순수 별칭(x = f)은 실행·사용이라 제외
    "arg_weak": False,            # 함수를 다른 호출의 인자로 넘김(콜백 등록)은 약한 연결 — 받은 쪽이 언제 부를지 모른다
    "nested_weak": True,          # 안쪽 함수 몸통의 호출은 약한 연결 — 바깥 함수가 그 안쪽 함수를 직접 부르지 않으면(콜백·라우트로 넘김) 실행이 확실하지 않다
    "method_class_weak": True,    # 보통 메서드 → 그 클래스는 약한 연결 — 클래스를 쓰기만 해서는 그 메서드가 실행되지 않는다(사용자 단계에서 메서드 이름과 대조)
    "func_import_weak": True,     # 함수 안의 import → 그 모듈 최상위 코드는 약한 연결 — 보통 이미 import돼 다시 실행되지 않는다(모듈 자체는 "import만 해도" 후보로 남음)
    "type_checking_weak": True,   # `if TYPE_CHECKING:` 안의 import는 약한 연결 — 실행 중에는 돌지 않는다
    "route_strong": True,         # 웹 라우트 등록(@router.get·@app.route 등)은 강한 연결로 둔다 — 서버를 띄우면 외부 요청 하나로
                                  # 처리 함수가 실행된다. 끄면 다른 데코레이터 등록과 같이 "값으로 참조"(ref_weak 대상)
    "framework_entry": True,      # 객체를 넘겨받은 쪽이 부르는 __call__(미들웨어·처리기)은 생성자처럼 다룬다 —
                                  # 메서드→클래스·클래스 등록·객체반환함수를 강하게
    "returned_closure": False,    # 바깥 함수가 돌려주는 안쪽 함수(return loader·데코레이터의 wrapper)는 안쪽 함수 규칙에서 뺀다.
                                  # 꺼 둠: 바깥 함수는 안쪽 함수를 만들어 돌려줄 뿐 부르지 않는다 — 감사에서 늘어난 7개 모두 과대(D-030)
    "test_weak": False,           # 시험·예제 파일의 정의로 가는 연결은 약한 연결. 꺼 둠(D-033): 폴더·파일 이름은 사람마다 달라
                                  # 진짜 배포 코드를 덜 급하게 낼 수 있고, 시험 함수는 사용자가 부르지 않아 즉시로 남아도 판정 영향이 작다.
                                  # 시험 코드 같은 무관한 시작점을 거르는 것은 LLM 단계 몫(D-032)
    "skip_uninstalled": False,    # 배포 폴더 바로 아래 tests·docs 같은 폴더를 설치 설정을 읽어 "설치 안 됨"이면 색인에서 뺀다.
                                  # 꺼 둠(D-033): 설치 설정을 넣는 방법을 다 읽지 못해 잘못 빼면 누락이다 — 느려져도 전부 읽는다
    "const_branch": True,         # 부르는 곳이 글자 그대로 넘긴 값(False·None 등)으로는 불리는 함수의 분기(if rational is None:)에
                                  # 절대 못 들어가면 그 호출은 약한 연결 — 본시험 감사 과대 중 "앞에서 넘긴 값 때문에 못 들어가는 분기"
    # 공개 이름 확인(12/5, D-041) 뒤 엔진 빈틈 고치기
    "with_enter": True,           # `with C(...) as v:`의 v는 C.__enter__가 self를 돌려주면 C 객체 → v.m()을 확정 호출로 잇는다
                                  # (__enter__가 다른 클래스를 돌려주면 그 클래스, 색인에 없거나 모르면 지금처럼 추정)
    "override_self_ctx": True,    # self.m()이 하위 클래스 X의 m으로 가는 재정의 연결도, 그 위에서 X(또는 그 하위) 메서드가
                                  # self로 부르면 self가 X이므로 확정 → 그 길에 한해 강하게(부모 메서드끼리 self로 이어지는 동안은 조건부로 기다림)
    "depends_direct": True,       # FastAPI `Depends(f)`·`Security(f)` 기본값으로만 f에 닿은 함수를 다른 코드가 그 매개변수를 채워
                                  # 직접 부르면 f는 실행되지 않는다 → 그런 호출만 약한 연결(라우트로 불릴 때는 그대로)
    # 엔진 빈틈 2차(12/6, 공개 이름 확인에서 판단 불가로 내려간 18개와 과대·오탐)
    "attr_default": True,         # self.x.m()에서 x의 기본값이 패키지 안 클래스 C를 직접 만드는 식(매개변수 기본값 C()·`x or C()`·
                                  # 클래스 본문 x = C()·받은 값을 그대로 돌려줄 수 있는 포장 함수)이면 C.m을 확정 호출로 잇는다.
                                  # 기본값으로 평범하게 쓰면 실행된다. 타입 표시·Protocol로만 아는 객체는 지금처럼 재정의(약한 연결)
    "hook_slot": False,           # 부모가 비워 두고 하위 클래스에 맡긴 메서드(@abstractmethod·NotImplementedError·Protocol 멤버,
                                  # 또는 부모가 정의 없이 self.m()으로 부르는 자리)를 구현한 메서드 → 그 클래스는 강한 연결.
                                  # 꺼 둠(12/6 감사 20개: 실제 0·과대 10·잘못 10): 빈 자리는 부모가 부른다는 근거가 아니다 —
                                  # 바깥 코드가 특정 쓰임새에서만 부르는 자리(직렬화·실행기)였다. 메서드→클래스 규칙의 예외로 쓰지 않는다
    "factory_existing": True,     # self 속성(이미 만든 객체)을 돌려주기만 하는 함수·property는 "객체반환함수"를 약한 연결로 —
                                  # 그 객체의 생성자는 읽을 때가 아니라 만들 때 실행된다. 직접 만드는 곳은 호출 연결로 따로 잇는다
    "const_args": True,           # 고친 줄이 읽는 매개변수에 경로 위 호출이 모두 글자 상수만 넘기면 그 호출은 약한 연결 —
                                  # 상수만 들어오면 외부 입력이 닿지 않는다(옵션 이름이 글자로 고정된 오탐). 판단 불가까지만 내린다
    # 최종 채점 뒤 엔진 수정(12/7, 공개 이름 확인에서 C().m() 3개가 판단 불가로 내려감)
    "call_attr": True,            # C().m()·f().m() — 만든 객체의 클래스를 알면 x = C(); x.m()과 같이 C.m을 확정 호출로 잇는다
    "ctor_other": True,           # 단 C의 __new__ 또는 메타클래스 __call__이 C(와 하위 클래스)가 아닌 클래스 객체를 분명히 돌려주면
                                  # 만든 객체가 C가 아니다 → 두 규칙 모두 예전처럼 같은 이름 추정(약한 연결)으로 둔다
    "ctor_external": True,        # C(또는 조상)의 부모·메타클래스가 패키지 밖이면 C(...)가 무엇을 돌려줄지 코드로 다 볼 수 없다
                                  # (zope 인터페이스 IFoo(obj)는 다른 클래스의 어댑터를 돌려줌 — 12/7 DB 비교에서 실제 경로 4개 누락).
                                  # 그런 클래스는 C.m 확정 연결에 더해 예전의 같은 이름 추정도 남긴다 — 예전보다 빠지는 후보가 없다
}
# 5단계 규칙 스위치 전체(시험에서 한꺼번에 끄고 하나씩 켜 보는 데 쓴다)
STEP5_RULES = ("factory_needs_ctor", "override_weak", "class_reg_needs_ctor", "ref_weak", "arg_weak", "nested_weak",
               "method_class_weak", "func_import_weak", "type_checking_weak", "test_weak", "route_strong", "framework_entry", "returned_closure")
# 웹 라우트를 등록하는 데코레이터 메서드 이름(FastAPI·Starlette·Flask·Sanic·aiohttp 등에서 흔한 것)
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace", "route", "api_route",
                 "websocket", "websocket_route"}
# 모듈 수준 객체의 메서드에 변수(객체)를 넘길 때 "등록"으로 볼 메서드 이름의 앞부분(app.include_router(router) 등)
REGISTER_PREFIXES = ("add", "register", "include", "mount", "attach", "install", "use", "bind", "connect", "subscribe",
                     "on_", "route", "hook", "plug", "append", "extend", "insert", "set_handler")
# 속성 값을 바꾸는 메서드 — self.x.append(...)는 self.x에 "쓰기"로 본다(데이터 흐름 추정)
MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault", "__setitem__", "appendleft", "put"}


def is_skipped(path):
    """고친 파일이 시험·문서·예제인가 — **시작점(취약한 정의)을 고를 때만** 쓴다. 수정 커밋은 보통 시험 코드도
    함께 고치는데, 그 시험 함수는 취약점 본체가 아니다. 색인에서 읽을지는 _not_installed가 따로 정한다."""
    parts = path.split("/")
    name = parts[-1]
    if any(p in SKIP_DIRS or p.startswith("example") for p in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


# 확실히 실행되지 않는 파일 — 문서·그림·데이터·설정. 수정 커밋이 이것만 바꿔도 판단을 바꾸지 않고 기록만 한다
# (LLM 단계 입력·설명·평가용. 데이터 파일이 취약점 본체인지는 LLM이 수정 내용을 읽고 판단한다, D-033).
# 반대로 목록을 두지 않는다: 이 목록에 없는 .py 밖 파일은 모두 "파이썬 밖 소스"로 보고 정보 부족(여유 있음 금지)의 근거로 쓴다.
# 처음 보는 언어·확장자가 나와도 덜 급한 쪽(판단 불가)으로 틀리게 하려는 것이다
INERT_SUFFIXES = (".md", ".mdx", ".rst", ".txt", ".adoc",                         # 문서
                  ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",        # 그림
                  ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".csv", ".xml",   # 데이터·설정
                  ".pyi", ".typed")                                                # 타입 정보(실행되지 않음)
INERT_NAMES = {"changelog", "changes", "history", "news", "license", "licence", "copying", "authors", "contributors",
               "notice", "readme", "manifest.in", ".gitignore", ".gitattributes", ".editorconfig"}


def is_foreign_source(path):
    """파이썬 밖 소스로 볼 파일인가 — .py가 아니고, 확실히 실행되지 않는 파일(INERT_*)도 아니면 그렇다."""
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if low.endswith(".py") or low.endswith(INERT_SUFFIXES):
        return False
    return name not in INERT_NAMES and name.split(".")[0] not in INERT_NAMES


def diff_patch(old_src, new_src):
    """두 글자 → GitHub API patch와 같은 모양의 hunk 글자. GitHub가 큰 커밋에서 patch를 비워 줄 때
    고치기 전·후 소스로 직접 만든다(본시험: 비어 온 patch를 조용히 건너뛰어 시작점을 잃을 뻔함)."""
    import difflib
    lines = difflib.unified_diff((old_src or "").splitlines(keepends=True), (new_src or "").splitlines(keepends=True), n=3)
    return "".join(x if x.endswith("\n") else x + "\n" for x in lines if not x.startswith(("---", "+++")))


def _is_devname(top):
    return top in SKIP_DIRS or top in TOP_SKIP or top.startswith(("example", "test_"))


def _literal_strs(node):
    """ast 식이 글자 그대로의 문자열 목록이면 그 목록, 아니면 None."""
    if isinstance(node, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return [e.value for e in node.elts]
    return None


def _setup_py_installed(src):
    """setup.py의 setup(packages=..., py_modules=...)에서 설치 대상 최상위 이름 패턴을 읽는다(실행하지 않고 ast로).
    → (패턴 목록, 설치 대상을 적었는가) 또는 None(모름: 못 읽음, 글자 그대로가 아님, 빌드 명령을 바꿈 등)."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return None
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and (_dotted(n.func) or "").rsplit(".", 1)[-1] == "setup"]
    if len(calls) != 1:
        return None
    kw = {k.arg: k.value for k in calls[0].keywords}
    if None in kw or "cmdclass" in kw:          # **설정 펼치기·빌드 명령 교체 → 무엇이 설치될지 글자로 알 수 없다
        return None
    pd = kw.get("package_dir")
    if pd is not None and not (isinstance(pd, ast.Dict) and len(pd.keys) == 1 and isinstance(pd.keys[0], ast.Constant)
                               and pd.keys[0].value == "" and isinstance(pd.values[0], ast.Constant) and pd.values[0].value == "src"):
        return None
    pats, declared = [], False
    if "packages" in kw:
        v = kw["packages"]
        names = _literal_strs(v)
        if names is None and isinstance(v, ast.Call) and (_dotted(v.func) or "").rsplit(".", 1)[-1] in ("find_packages", "find_namespace_packages"):
            inc = {k.arg: k.value for k in v.keywords}.get("include")
            names = _literal_strs(inc) if inc is not None else None
        if names is None:
            return None
        pats += names
        declared = True
    if "py_modules" in kw:
        names = _literal_strs(kw["py_modules"])
        if names is None:
            return None
        pats += names
        declared = True
    return pats, declared


def _installed_names(files, r):
    """배포 폴더 r의 설치 설정에서 "설치되는 최상위 패키지·모듈 이름" 패턴(fnmatch)을 읽는다.
    설정이 설치 대상을 **글자 그대로** 적었고 그 뜻을 다 이해할 때만 목록을 돌려주고, 아니면 None(모름 → 전부 읽는다).
    자동 탐색(find_packages()), 빌드 훅(hatch_build.py 등), 경로 바꾸기(package-dir), 모르는 빌드 도구는 모두 None —
    설정 밖 파일이 설치될 수 있기 때문이다(D-022: 빼는 쪽은 확실할 때만)."""
    pre = f"{r}/" if r else ""
    if pre + "hatch_build.py" in files:
        return None
    pats, declared = [], False
    txt = files.get(pre + "pyproject.toml")
    if txt:
        try:
            data = tomllib.loads(txt)
        except tomllib.TOMLDecodeError:
            return None
        backend = data.get("build-system", {}).get("build-backend", "")
        if backend and not any(b in backend for b in KNOWN_BACKENDS):
            return None
        tool = data.get("tool", {})
        st = tool.get("setuptools", {})
        if "package-dir" in st and st["package-dir"] != {"": "src"}:
            return None
        pk = st.get("packages")
        if isinstance(pk, list):
            pats += pk
            declared = True
        elif isinstance(pk, dict):
            find = pk.get("find", {})
            if not find.get("include") or any(w not in (".", "src") for w in find.get("where", ["."])):
                return None
            pats += find["include"]
            declared = True
        if "py-modules" in st:
            pats += st["py-modules"]
            declared = True
        hatch = tool.get("hatch", {}).get("build", {})
        wheel = hatch.get("targets", {}).get("wheel", {})
        if "hooks" in hatch or "hooks" in wheel or any(k in d for d in (hatch, wheel)
                                                       for k in ("include", "only-include", "force-include", "sources")):
            return None
        if "packages" in wheel or "packages" in hatch:
            pats += [p.rstrip("/").rsplit("/", 1)[-1] for p in wheel.get("packages", hatch.get("packages", []))]
            declared = True
        poetry = tool.get("poetry", {})
        if "include" in poetry:
            return None
        if "packages" in poetry:
            for item in poetry["packages"]:
                if not isinstance(item, dict) or item.get("from", ".") not in ("src", "."):
                    return None
                pats.append(item["include"].split("/")[0])
            declared = True
    txt = files.get(pre + "setup.cfg")
    if txt:
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read_string(txt)
        except configparser.Error:
            return None
        if cp.has_option("options", "package_dir") and cp.get("options", "package_dir").strip() not in ("", "=src"):
            return None
        if cp.has_option("options", "packages"):
            v = cp.get("options", "packages").strip()
            if v.startswith("find"):
                inc = cp.get("options.packages.find", "include", fallback="").split()
                if not inc:
                    return None
                pats += inc
            else:
                pats += [x.strip() for x in re.split(r"[\n,]", v) if x.strip()]
            declared = True
        if cp.has_option("options", "py_modules"):
            pats += [x.strip() for x in re.split(r"[\n,]", cp.get("options", "py_modules")) if x.strip()]
            declared = True
    txt = files.get(pre + "setup.py")
    if txt:
        got = _setup_py_installed(txt)
        if got is None:
            return None
        pats += got[0]
        declared = declared or got[1]
    if not declared:
        return None                             # 설치 대상을 적지 않음 = 빌드 도구의 자동 탐색 → 모름
    return [p.split(".")[0] for p in pats]


def _not_installed(path, roots, installed):
    """설치되지 않아 사용자가 쓸 수 없다고 **확실한** 파일인가. 배포 폴더 바로 아래의 시험·문서·예제·개발용
    폴더(또는 파일)이고, 그 배포의 설치 설정이 그 이름을 설치 대상으로 적지 않았을 때만 그렇다.
    더 깊은 곳(패키지 안)의 tests·examples 등은 import될 수 있으므로 읽는다(D-022)."""
    r = root_of(path, roots)
    if r not in roots or installed.get(r) is None:
        return False
    rel = path[len(r) + 1:] if r else path
    if rel.startswith("src/"):
        rel = rel[4:]
    top = rel.split("/")[0]
    if "/" not in rel:
        top = top.rsplit(".", 1)[0]             # 배포 폴더 바로 아래 파일(conftest.py 등) → 모듈 이름
    if not _is_devname(top):
        return False
    return not any(fnmatch.fnmatchcase(top, p) for p in installed[r])


def changed_lines(patch):
    """diff 조각 → (고치기 전 줄 번호들, 고친 후 줄 번호들). 줄만 추가된 곳은 고치기 전 파일의 그 자리로 친다."""
    old, new, o, n = set(), set(), None, None
    for ln in patch.splitlines():
        m = re.match(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", ln)
        if m:
            o, n = int(m.group(1)), int(m.group(2))
        elif o is not None:
            if ln.startswith("-"):
                old.add(o)
                o += 1
            elif ln.startswith("+"):
                new.add(n)
                old.add(max(o - 1, 1))         # 추가된 줄은 고치기 전 파일의 바로 앞 줄 자리에 끼어든 것
                n += 1
            elif not ln.startswith("\\"):
                o += 1
                n += 1
    return old, new


def patch_seeds(old_idx, new_idx, old_path, new_path, patch, old_side=True, why=None, reasons=None):
    """수정 diff → 시작점(고치기 전 소스의 정의).
    - 지우거나 바꾼 줄: 그 줄을 품은 고치기 전 정의
    - 줄만 추가된 곳: 앞뒤 줄이 **같은 정의 안**일 때만 그 정의. 함수 사이에 새 함수를 넣은 수정에서 앞 함수를 시작점으로
      잡던 과잉을 막는다(MoreFixes 대조: 우리만 잡은 함수 64개 중 44개, 외부 정답 검증 3단계)
    - 고친 후 쪽: 추가·변경 줄을 품은 고친 후 정의 중 고치기 전에도 같은 이름이 있는 것. 함수 끝에 줄을 덧붙이거나
      데코레이터를 붙인 수정은 여기서 잡히므로 위 규칙으로 놓치지 않는다
    why: dict를 넘기면 시작점마다 잡힌 이유를 채운다(돌려주는 시작점은 그대로). LLM 단계가 쓴다(D-034) —
      "직접"(그 정의의 줄이 바뀜)이 아닌 시작점은 몸통이 안 바뀌어 LLM이 '무관'으로 보기 쉬우므로 답과 상관없이 즉시 조치에서 출발시킨다.
      이유: 직접 / 새 필드·새 메서드(기존 클래스에 필드·메서드가 더해짐 — 클래스 몸통은 바뀜) /
      덮어쓴 부모(새 메서드가 덮어쓴 부모 메서드 — 몸통 그대로) / 이름 다시 묶임(import·같은 이름 정의가 바뀌어 읽는 이름의 대상이 바뀜 — 몸통 그대로)
      한 시작점이 여러 이유로 잡히면 "직접"이 이긴다
    reasons: dict를 넘기면 시작점마다 잡힌 이유를 **모두** 모은다(set). why는 이긴 이유 하나뿐이라, "직접"이면서
      "이름 다시 묶임"인 시작점을 가려내려면 이것을 봐야 한다(형식만 판정, format_only)"""
    def tag(names, reason):
        for q in names:                          # (const_args) 직접 고친 정의만 고친 줄을 따진다
            (direct if reason == "직접" else indirect).add(q)
        if reasons is not None:
            for q in names:
                reasons.setdefault(q, set()).add(reason)
        if why is not None:
            for q in names:
                if why.get(q) != "직접":
                    why[q] = reason
    direct, indirect = set(), set()
    deleted, new_lines, pairs = set(), set(), []
    o = n = None
    for ln in patch.splitlines():
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", ln)
        if m:
            o, n = int(m.group(1)), int(m.group(3))
            # 줄 수가 0인 쪽의 시작 번호는 "그 줄 뒤에" 끼어든다는 뜻이다(@@ -2,0 +3,4 @@ = 2번 줄 뒤에 추가) → 다음 줄 번호로 맞춘다
            if m.group(2) == "0":
                o += 1
            if m.group(4) == "0":
                n += 1
        elif o is not None:
            if ln.startswith("-"):
                deleted.add(o)
                o += 1
            elif ln.startswith("+"):
                new_lines.add(n)
                if not pairs or pairs[-1] != (o - 1, o):
                    pairs.append((o - 1, o))        # 고치기 전 파일의 o-1번 줄과 o번 줄 사이에 끼어든다
                n += 1
            elif not ln.startswith("\\"):
                o += 1
                n += 1
    seeds = set()
    if old_side:                                 # 새로 추가된 파일은 고치기 전 쪽이 없다(고친 후 쪽 규칙만)
        got = old_idx.defs_at(old_path, deleted)
        seeds |= got
        tag(got, "직접")
        # 앞뒤 줄이 빈 줄·주석이면 가장 가까운 코드 줄을 본다 — defs_at은 빈 줄·주석을 거르므로, 주석 바로 아래에 끼운
        # 줄이 어느 정의에도 속하지 않게 되던 퇴보를 막는다(모의고사 3회차: ansible VaultEditor.create_file·edit_file 놓침)
        blank = old_idx.blank_lines.get(old_path, set())
        for a, b in pairs:
            while a > 1 and a in blank:
                a -= 1
            while b in blank:
                b += 1
            got = old_idx.defs_at(old_path, {max(a, 1)}) & old_idx.defs_at(old_path, {b})
            seeds |= got
            tag(got, "직접")
    if new_idx is not None:
        # 이름 순으로 돈다 — 한 클래스에 새 필드와 새 메서드가 함께 붙으면 이유(why)는 나중 것이 남는데, 집합 순서는 실행마다 달라
        # 같은 커밋의 LLM 재료가 달라졌다(12/6, django GHSA-r3xc FileInput: 새 필드 ↔ 새 메서드)
        for q in sorted(new_idx.defs_at(new_path, new_lines)):
            if q in old_idx.defs:
                seeds.add(q)
                tag({q}, "직접")
                continue
            d = new_idx.defs.get(q)
            if d and d.kind == "variable" and d.parent and d.parent in old_idx.defs and old_idx.defs[d.parent].kind == "class":
                # 기존 클래스에 새 필드를 더한 수정(pydantic·dataclass에 검증 필드 추가 등) — 필드는 고치기 전에 없지만
                # 클래스의 동작(객체 생성·검증)이 바뀐다 → 그 클래스를 시작점으로(모의고사 2회차 판정 중 발견: bigflow).
                # 새 함수·메서드는 넣지 않는다 — 고치기 전 코드가 부르지 않으므로 앞 정의를 잘못 잡던 과잉이 되살아난다
                seeds.add(d.parent)
                tag({d.parent}, "새 필드")
            elif d and d.kind == "method" and d.parent in old_idx.defs and old_idx.defs[d.parent].kind == "class":
                # 기존 클래스에 부모 메서드를 덮어쓰는 새 메서드를 더한 수정 — 부모 메서드를 부르는 곳이 이 클래스 객체에서는
                # 새 메서드를 실행한다(모의고사 2회차 판정 중 발견: pandas#51 CategoricalIndex._wrap_joined_index ← Index.join).
                # 덮어쓴 부모 메서드와 그 클래스를 시작점으로. 특수 메서드(__eq__ 등)는 문법이 부르므로 클래스를 시작점으로.
                # 덮어쓰지 않는 새 보조 메서드는 넣지 않는다 — 그것을 부르는 기존 메서드가 이미 고친 쪽으로 잡힌다
                # 덮어쓰지 않는 새 보조 메서드라도 고치기 전 코드가 그 이름을 이미 부르고 있으면(덕 타이핑: values._reverse_indexer())
                # 그 호출이 이제 이 클래스 객체에서 새 메서드로 간다 → 클래스를 시작점으로(모의고사 3회차: pandas#15155).
                # 아무도 부르지 않던 이름이면 넣지 않는다 — 그것을 부르는 기존 메서드가 이미 고친 쪽으로 잡힌다
                name = q.rsplit(".", 1)[-1]
                parents = [f"{c}.{name}" for c in _ancestors(old_idx, d.parent) if f"{c}.{name}" in old_idx.defs]
                if parents or (name.startswith("__") and name.endswith("__")) or name in old_idx.attr_names():
                    seeds |= set(parents) | {d.parent}
                    tag(set(parents), "덮어쓴 부모")
                    tag({d.parent}, "새 메서드")
    # 모듈 수준 이름이 다른 것을 가리키게 바뀐 수정 — import 줄을 지우거나 바꿈, 또는 고치기 전 import·내장 이름과 같은
    # 이름의 함수·클래스를 새로 정의(본시험 진짜 누락: 가져다 쓰던 escape import를 지우고 같은 이름 함수를 직접 만듦).
    # 그 이름을 쓰는 정의의 코드는 한 글자도 안 바뀌었는데 실행되는 것이 바뀐다 → 같은 파일에서 그 이름을 읽는 정의를 시작점으로
    # 가리키는 대상이 실제로 바뀐 이름만 본다 — import 줄에 이름을 덧붙이거나 줄을 옮기기만 한 것은 바뀐 게 아니다
    # (처음엔 바뀐 import 줄의 이름 전부를 봤다가 정답 20건에서 시작점이 14 → 25로 부풀어 좁힘)
    mo, mn = _mod_of(old_idx, old_path), (_mod_of(new_idx, new_path) if new_idx is not None else None)
    if old_side and mo and mn:
        ob = _module_bindings(old_idx.trees[mo][1], mo, old_idx.trees[mo][2])
        nb = _module_bindings(new_idx.trees[mn][1], mn, new_idx.trees[mn][2])
        rebound = {k for k in ob.keys() | nb.keys() if ob.get(k) != nb.get(k)}
        if rebound:
            got = _name_readers(old_idx, old_path, rebound)
            seeds |= got
            tag(got, "이름 다시 묶임")
    # (const_args) 시작점마다 고친 줄이 읽는 매개변수. 직접 고친 함수가 아니거나 따질 수 없으면 None(조건 없음)
    for q in seeds:
        w = None
        if q in direct and q not in indirect:
            a = _changed_param_reads(old_idx.defs.get(q), deleted if old_side else set())
            b = _changed_param_reads(new_idx.defs.get(q), new_lines) if new_idx is not None else set()
            if a is not None and b is not None and (a | b):
                w = frozenset(a | b)
        if q in old_idx.seed_watch:              # 같은 시작점을 다른 파일·커밋 조각이 또 잡으면 합친다(하나라도 None이면 None)
            prev = old_idx.seed_watch[q]
            w = None if prev is None or w is None else prev | w
        old_idx.seed_watch[q] = w
    return seeds


def _changed_param_reads(d, lines):
    """(const_args) 정의 d 안의 바뀐 줄이 읽는 매개변수 이름들. 바뀐 줄이 없으면 빈 집합.
    따질 수 없으면 None: 함수가 아님, 머리(def·데코레이터 줄)가 바뀜, self·cls(객체 상태)나 지역 변수(다른 데서 온 값)를 읽음."""
    if d is None:
        return set()
    if not isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    fn = d.node
    mine = {ln for ln in lines if fn.lineno <= ln <= (fn.end_lineno or fn.lineno)} | \
           {ln for ln in lines for x in fn.decorator_list if x.lineno <= ln <= (x.end_lineno or x.lineno)}
    if not mine:
        return set()
    head_end = fn.body[0].lineno - 1 if fn.body else fn.lineno
    if any(ln <= head_end for ln in mine):
        return None
    for inner in ast.walk(fn):                   # 안쪽 함수·클래스·람다 안의 줄은 그 안의 매개변수를 따로 따져야 한다 → 따지지 않음
        if inner is not fn and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            if any(inner.lineno <= ln <= (inner.end_lineno or inner.lineno) for ln in mine):
                return None
    a = fn.args
    params = [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)] + [x.arg for x in (a.vararg, a.kwarg) if x]
    first = params[0] if d.kind == "method" and params else None
    local = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)} - set(params)
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and getattr(n, "lineno", None) in mine:
            if n.id == first or n.id in local or n.id in (a.vararg.arg if a.vararg else None, a.kwarg.arg if a.kwarg else None):
                return None
            if n.id in params:
                out.add(n.id)
    return out


def format_only(old_idx, new_idx, q):
    """고치기 전과 고친 뒤 정의의 구문 트리가 같은가 → 같으면 이 정의는 형식만 바뀌었다(줄 바꿈·따옴표·공백·주석).
    구문 트리(ast)는 실행에 쓰이는 구조만 담으므로, 같으면 동작도 같다. 들여쓰기로 문장이 if 밖으로 나간 것처럼
    실행이 달라지는 변경은 트리가 달라져 여기서 걸리지 않는다. 데코레이터·기본값·타입 표시도 비교에 들어간다.
    확실할 때만 True — 어느 쪽에 정의가 없거나, 같은 이름 정의가 둘 이상(if/else·@overload·setter)이면 False.
    부르는 쪽 책임: 몸통이 직접 바뀐 시작점("직접"만)에만 쓴다. 간접 시작점은 원래 몸통이 같아서 잡힌 것이다."""
    od = old_idx.defs.get(q)
    nd = new_idx.defs.get(q) if new_idx is not None else None
    if od is None or nd is None or od.node is None or nd.node is None or od.kind != nd.kind:
        return False
    if (sum(r[2] == q for r in old_idx.ranges.get(od.path, [])) != 1
            or sum(r[2] == q for r in new_idx.ranges.get(nd.path, [])) != 1):
        return False                             # 모듈 자체(ranges에 없음)도 여기서 빠진다
    return ast.dump(od.node) == ast.dump(nd.node)


def _mod_of(idx, path):
    return next((m for m, (p, _, _) in idx.trees.items() if p == path), None)


def _toplevel_stmts(body):
    """모듈 최상위에서 import 때 실행되는 문장(if·try·with 안 포함, 함수·클래스 몸통 제외)."""
    for s in body:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield s
        for field in ("body", "orelse", "finalbody"):
            yield from _toplevel_stmts(getattr(s, field, None) or [])
        for h in getattr(s, "handlers", None) or []:
            yield from _toplevel_stmts(h.body)


def _module_bindings(tree, mod, is_pkg):
    """모듈 최상위(if·try 안 포함)에서 import·def·class가 묶는 이름 → 무엇을 가리키나(import면 경로, 정의면 "정의")."""
    out = {}

    def walk(body):
        for s in body:
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                out.update({k: v for k, v in _import_targets(s, mod, is_pkg).items() if k != "*"})
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out[s.name] = "정의"
            else:
                for field in ("body", "orelse", "finalbody"):
                    walk(getattr(s, field, None) or [])
                for h in getattr(s, "handlers", None) or []:
                    walk(h.body)
    walk(tree.body)
    return out


def _reads_name(node, names, own_scope=True):
    """노드 안에서 names 중 하나를 읽는가. 함수면 그 함수의 매개변수·지역 대입으로 가린 이름은 뺀다."""
    hidden = set()
    if own_scope and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = node.args
        hidden |= {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if x}
        hidden |= {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    return any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in names and n.id not in hidden
               for n in ast.walk(node))


def _param_conds(test, branch, params):
    """if 조건식 → 매개변수를 바로 검사하는 조건 목록(이 가지에 들어오려면 모두 참이어야 함). 모르는 모양은 빼고(조건 없음 = 들어올 수 있음).
    조건: ("none", p, 참이어야 하는가) — p is None / ("truthy", p, …) — if p / ("eq", p, …, 값) — p == 값"""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _param_conds(test.operand, not branch, params)
    if isinstance(test, ast.BoolOp):
        # and의 참 쪽, or의 거짓 쪽만 조건 여럿을 모두 만족해야 한다. 나머지 조합은 따지지 않는다
        if (isinstance(test.op, ast.And) and branch) or (isinstance(test.op, ast.Or) and not branch):
            return [c for v in test.values for c in _param_conds(v, branch, params)]
        return []
    if isinstance(test, ast.Name) and test.id in params:
        return [("truthy", test.id, branch)]
    if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name) and test.left.id in params
            and isinstance(test.comparators[0], ast.Constant)):
        op, c = test.ops[0], test.comparators[0].value
        if isinstance(op, (ast.Is, ast.IsNot)) and c is None:
            return [("none", test.left.id, branch if isinstance(op, ast.Is) else not branch)]
        if isinstance(op, (ast.Eq, ast.NotEq)):
            return [("eq", test.left.id, branch if isinstance(op, ast.Eq) else not branch, c)]
    return []


def _call_consts(fn, call, bound):
    """호출 → {불리는 함수의 매개변수: 글자 그대로 정해지는 값}(넘긴 상수, 안 넘겼으면 상수 기본값). 값을 모르는 매개변수는 넣지 않는다.
    *args·**kwargs로 넘기면 무엇이 어디로 가는지 모른다 → None(따지지 않음)."""
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return None
    a = fn.args
    pos = a.posonlyargs + a.args
    if bound and pos and not any((_dotted(d) or "").rsplit(".", 1)[-1] == "staticmethod" for d in fn.decorator_list):
        pos = pos[1:]                                    # obj.m(…)·cls.m(…) — 첫 매개변수(self·cls)는 넘긴 인자가 아니다
    out = {}
    for p, dv in zip(pos[len(pos) - len(a.defaults):] if a.defaults else [], a.defaults):
        if isinstance(dv, ast.Constant):
            out[p.arg] = dv.value
    for p, dv in zip(a.kwonlyargs, a.kw_defaults):
        if isinstance(dv, ast.Constant):
            out[p.arg] = dv.value
    given = list(zip(pos, call.args)) + [(next((p for p in pos + a.kwonlyargs if p.arg == k.arg), None), k.value)
                                         for k in call.keywords]
    for p, v in given:
        if p is None:
            continue
        if isinstance(v, ast.Constant):
            out[p.arg] = v.value
        else:
            out.pop(p.arg, None)
    return out


def _conds_possible(conds, consts):
    """조건 묶음이 그 값들로 참이 될 수 있는가. 값을 모르는 매개변수의 조건은 참일 수 있다고 본다."""
    for c in conds:
        kind, p, want = c[0], c[1], c[2]
        if consts is None or p not in consts:
            continue
        v = consts[p]
        got = v is None if kind == "none" else bool(v) if kind == "truthy" else v == c[3]
        if got != want:
            return False
    return True


def _name_readers(idx, path, names):
    """같은 파일에서 names를 읽는 정의(함수·메서드, 클래스 몸통, 모듈 최상위 코드면 모듈)."""
    out = set()
    mod = _mod_of(idx, path)
    for d in idx.defs.values():
        if d.path != path or d.node is None:
            continue
        if d.kind in ("function", "method") and _reads_name(d.node, names):
            out.add(d.qname)
        elif d.kind == "class" and any(_reads_name(s, names, own_scope=False) for s in d.node.body
                                       if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))):
            out.add(d.qname)
    compound = (ast.Import, ast.ImportFrom, ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)
    if mod and any(_reads_name(s, names, own_scope=False) for s in _toplevel_stmts(idx.trees[mod][1].body)
                   if not isinstance(s, compound)):    # 묶음 문장은 안쪽 문장이 따로 나온다(안의 함수 몸통까지 보지 않게)
        out.add(mod)
    return out & set(idx.defs)


def dist_roots(all_paths):
    """배포 폴더 집합. 패키지 안의 일반 모듈 setup.py(예: praisonai/setup.py)는 배포 표시가 아니다 —
    __init__.py가 있는 폴더의 setup.py는 뺀다. pyproject.toml·setup.cfg는 항상 배포 표시로 본다
    (배포 폴더에 __init__.py를 둔 저장소도 있다: praisonai-agents)."""
    inits = {p[:-len("/__init__.py")] for p in all_paths if p.endswith("/__init__.py")}
    roots = set()
    for p in all_paths:
        d, _, name = p.rpartition("/")
        if name in ("pyproject.toml", "setup.cfg") or (name == "setup.py" and d not in inits):
            roots.add(d)
    return roots


def root_of(path, roots):
    d = path.rsplit("/", 1)[0] if "/" in path else ""
    while True:
        if d in roots:
            return d
        if not d:
            return ""
        d = d.rsplit("/", 1)[0] if "/" in d else ""


def _source_dir(files, r):
    """배포 설정이 적은 소스 뿌리 폴더(package_dir={"": "lib"} 등). 없으면 None.
    ansible·markdown2처럼 lib/ 아래에 패키지를 두는 배포는 이것을 모르면 모듈 이름이 lib.ansible…이 되어
    사용자 코드의 ansible…과 이름이 맞지 않는다(모의고사 1회차, 큐레이터 기록 이름 못 찾음)."""
    pre = f"{r}/" if r else ""
    txt = files.get(pre + "pyproject.toml")
    if txt:
        try:
            pd = tomllib.loads(txt).get("tool", {}).get("setuptools", {}).get("package-dir", {})
            if isinstance(pd, dict) and isinstance(pd.get(""), str):
                return pd[""].strip("/") or None
        except tomllib.TOMLDecodeError:
            pass
    cfg = files.get(pre + "setup.cfg")
    if cfg:
        m = re.search(r"^package_dir\s*=\s*(?:\n\s+)?=\s*([\w./-]+)", cfg, re.M)
        if m:
            return m.group(1).strip("/")
    src = files.get(pre + "setup.py")
    if src:
        try:
            tree = ast.parse(src)
        except (SyntaxError, ValueError, RecursionError):
            tree = None
        for c in (ast.walk(tree) if tree else ()):
            if isinstance(c, ast.keyword) and c.arg == "package_dir" and isinstance(c.value, ast.Dict):
                for k, v in zip(c.value.keys, c.value.values):
                    if isinstance(k, ast.Constant) and k.value == "" and isinstance(v, ast.Constant) and isinstance(v.value, str):
                        return v.value.strip("/") or None
    return None


def module_names(py_paths, all_paths, src_dirs=None):
    """저장소 안 .py 경로 → 모듈 이름. 가장 가까운 배포 폴더(pyproject 등이 있는 곳)를 시작점으로,
    배포 설정이 적은 소스 뿌리(package_dir, src_dirs) 또는 src/가 있으면 그 다음부터 센다.
    예: airflow-core/src/airflow/models/dag.py → airflow.models.dag, lib/ansible/utils/vault.py → ansible.utils.vault"""
    roots = dist_roots(all_paths)
    out = {}
    for path in py_paths:
        base = root_of(path, roots)
        rel = path[len(base) + 1:] if base else path
        sd = (src_dirs or {}).get(base)
        if sd and rel.startswith(sd + "/"):
            rel = rel[len(sd) + 1:]
        elif rel.startswith("src/"):
            rel = rel[4:]
        parts = rel[:-3].split("/") if rel.endswith(".py") else rel[:-4].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if parts and all(p.isidentifier() for p in parts):
            out[path] = ".".join(parts)
    return out


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _req_name(spec):
    return _norm(re.split(r"[\s<>=!~;\[(@]", spec.strip(), maxsplit=1)[0])


def _setup_py_meta(src):
    """setup.py를 실행하지 않고 ast로 setup(name=..., install_requires=[...])의 글자 그대로인 값만 읽는다.
    → (이름 또는 None, 의존성 목록 또는 None). install_requires가 변수·함수 결과라 못 읽으면 의존성은 None(모름)."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return None, None
    consts = {}                                 # 모듈 최상위 REQUIRES = [...] 같은 목록 상수
    for s in tree.body:
        if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
            consts[s.targets[0].id] = s.value
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and (_dotted(n.func) or "").rsplit(".", 1)[-1] == "setup"):
            continue
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        name = kw.get("name")
        name = name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None
        req = kw.get("install_requires")
        if isinstance(req, ast.Name):
            req = consts.get(req.id)
        if req is None and "install_requires" not in kw:
            return name, []
        if isinstance(req, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in req.elts):
            return name, [_req_name(e.value) for e in req.elts]
        return name, None
    return None, None


def _dist_meta(files, r):
    """배포 폴더 r의 (이름, 의존성 목록). 의존성을 읽지 못하면 None(모름 — 호출한 쪽이 전부 남긴다).
    pyproject [project] → poetry → setup.cfg → setup.py 순으로 본다(setup.py는 실행하지 않고 ast로 읽는다)."""
    pre = f"{r}/" if r else ""
    name, deps = None, None
    txt = files.get(pre + "pyproject.toml")
    if txt:
        try:
            data = tomllib.loads(txt)
        except tomllib.TOMLDecodeError:
            data = {}
        proj = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {})
        if proj.get("name"):
            name = proj["name"]
            if "dependencies" not in proj.get("dynamic", []):
                deps = [_req_name(d) for d in proj.get("dependencies", [])]
        elif poetry.get("name"):
            name = poetry["name"]
            deps = [_norm(d) for d in poetry.get("dependencies", {}) if d.lower() != "python"]
        if name and deps is not None:
            return name, deps
    txt = files.get(pre + "setup.cfg")
    if txt:
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read_string(txt)
            name = name or cp.get("metadata", "name", fallback=None)
            if cp.has_option("options", "install_requires"):
                deps = [_req_name(x) for x in cp.get("options", "install_requires").splitlines() if x.strip()]
        except configparser.Error:
            pass
        if name and deps is not None:
            return name, deps
    txt = files.get(pre + "setup.py")
    if txt:
        n, d = _setup_py_meta(txt)
        name = name or n
        if d is not None:
            deps = d
    return name, deps


def select_files(files, package):
    """취약 패키지(OSV 이름)의 배포 폴더와, 그 배포가 의존하는 같은 저장소 안의 배포 폴더만 남긴다.
    같은 제품을 나눈 패키지(apache-airflow → core·task-sdk)는 함께 설치되므로 포함하고(D-008),
    별도로 설치하는 패키지(airflow provider, langgraph-checkpoint-sqlite)는 뺀다 — 다른 패키지를 거친
    경로는 정답 규칙(D-004)대로 범위 밖이며 §3 "다른 패키지를 거친 간접 호출" 리스크로 따로 다룬다.
    이름이 맞는 배포 폴더를 못 찾거나, 따라가는 배포의 의존성을 읽지 못하면(setup.py에서 변수로 계산 등) 전부 남긴다
    — 모르면 넓게 본다(과잉은 괜찮고 누락은 안 된다, D-020)."""
    roots = dist_roots(list(files))
    meta = {}
    for r in roots:
        name, deps = _dist_meta(files, r)
        if name:
            meta.setdefault(_norm(name), (r, deps))
    if _norm(package) not in meta:
        return files
    keep, q = set(), deque([_norm(package)])
    while q:
        name = q.popleft()
        if name in meta and meta[name][0] not in keep:
            if meta[name][1] is None:
                return files                    # 의존성을 모르는 배포 — 무엇이 함께 설치되는지 몰라 전부 남긴다
            keep.add(meta[name][0])
            q.extend(meta[name][1])
    return {p: s for p, s in files.items() if root_of(p, roots) in keep or p.rsplit("/", 1)[-1] in DIST_MARKERS}


@dataclass
class Def:
    qname: str
    kind: str          # module / function / class / method / variable
    module: str
    path: str
    lineno: int
    end: int
    parent: str = ""   # 메서드면 클래스 qname
    node: object = None


@dataclass
class Edge:
    user: str          # 쓰는 쪽 정의
    kind: str          # resolved / guess / string / string_name / annotation(실행될 수 있는 타입 표시) / dynamic
    how: str = "call"  # call(호출) / arg(다른 호출의 인자로 넘김) / ref(그 밖에 값으로 씀) / override(self.m()이 닿는 하위 클래스의 m) / override_ref(self.m을 값으로만 씀)
    fanout: int = 1    # 추정 연결이 같은 이름의 정의 몇 개와 이어졌나(클수록 잡음)
    nested: bool = False  # 바깥 함수가 직접 부르지 않는 안쪽 함수(콜백·라우트) 몸통에서 나온 연결

    def strong(self, target_kind):
        """강한 연결인가: 확정 호출, import(모듈 최상위 코드를 실행), 또는 함수·메서드를 값으로 넘기는 등록.
        클래스를 값으로 넘기는 것은 약하다."""
        if (self.how in ("override", "override_ref") and FEATURES["override_weak"]) or (self.nested and FEATURES["nested_weak"]):
            return False
        if self.how == "reg_data":               # 등록이 아닌 메서드에 데이터를 넘김 — 실행된다고 확신할 수 없다
            return False
        return self.kind == "resolved" and (self.how in ("call", "import") or target_kind in ("function", "method", "variable"))


def _is_overload(fn):
    """@overload(@typing.overload) 정의 — 타입 검사용 껍데기라 실행되지 않는다. 실제 정의는 뒤에 따로 있다(airflow dag)."""
    return any((_dotted(x) or "").rsplit(".", 1)[-1] == "overload" for x in fn.decorator_list)


def _namespace_call(node):
    """locals()·globals()·vars() — 이름 공간 전체를 딕셔너리로 넘긴다."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("locals", "globals", "vars")
            and not node.args)


def _is_main_guard(s):
    """if __name__ == "__main__": — 파일을 스크립트로 직접 실행할 때만 돌고 import할 때는 돌지 않는다."""
    t = getattr(s, "test", None)
    return (isinstance(s, ast.If) and isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
            and len(t.comparators) == 1 and isinstance(t.comparators[0], ast.Constant) and t.comparators[0].value == "__main__")


def _toplevel(stmts):
    """모듈 최상위 문장. if·try·with 안에 든 import·정의도 최상위로 본다(try: import X except: ...).
    if __name__ == "__main__": 블록은 import 때 실행되지 않으므로 뺀다(litellm proxy_cli의 run_server() — 신뢰성 검토 1·2단계)."""
    for s in stmts:
        if _is_main_guard(s):
            yield from _toplevel(s.orelse)
            continue
        if isinstance(s, (ast.If, ast.Try, ast.With)) or type(s).__name__ == "TryStar":
            yield from _toplevel(s.body)
            yield from _toplevel(getattr(s, "orelse", []))
            for h in getattr(s, "handlers", []):
                yield from _toplevel(h.body)
            yield from _toplevel(getattr(s, "finalbody", []))
        else:
            yield s


def _import_targets(stmt, module, is_pkg):
    """import 문 하나 → {이 모듈에서 쓰는 이름: 가리키는 전체 경로}. 별표 import는 '*' 키에 출처 목록으로."""
    out = {}
    if isinstance(stmt, ast.Import):
        for a in stmt.names:
            if a.asname:
                out[a.asname] = a.name
            else:
                top = a.name.split(".")[0]
                out[top] = top
    elif isinstance(stmt, ast.ImportFrom):
        src = _absolute(("." * stmt.level) + (stmt.module or ""), module, is_pkg) if stmt.level else (stmt.module or "")
        for a in stmt.names:
            if a.name == "*":
                out.setdefault("*", []).append(src)
            else:
                out[a.asname or a.name] = f"{src}.{a.name}" if src else a.name
    return out


def _absolute(src, mod, is_pkg):
    """'.sdk' 같은 상대 경로 → 절대 모듈 경로."""
    level = len(src) - len(src.lstrip("."))
    if not level:
        return src
    base = mod.split(".") if is_pkg else mod.split(".")[:-1]
    base = base[:len(base) - (level - 1)] if level > 1 else base
    rest = src[level:]
    return ".".join(base + ([rest] if rest else []))


def _dotted(node):
    """a.b.c 형태의 이름 경로를 문자열로. 중간에 호출 등이 끼면 None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id] + parts[::-1])
    return None


def _compared_names(test, param):
    """`name == "X"` / `name in ("X", "Y")` → ["X", ...]. 다른 모양이면 []."""
    if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == param and len(test.ops) == 1):
        return []
    right = test.comparators[0]
    if isinstance(test.ops[0], ast.Eq) and isinstance(right, ast.Constant) and isinstance(right.value, str):
        return [right.value]
    if isinstance(test.ops[0], ast.In) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
        return [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def _annotation_target(node):
    """타입 표시 → 가리키는 이름 경로. Optional[X]·X | None·"X"는 X로 본다. list[X] 같은 것은 None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        sides = [s for s in (node.left, node.right) if not (isinstance(s, ast.Constant) and s.value is None)]
        return _annotation_target(sides[0]) if len(sides) == 1 else None
    if isinstance(node, ast.Subscript) and (_dotted(node.value) or "").split(".")[-1] == "Optional":
        return _annotation_target(node.slice)
    return _dotted(node)


def _target_names(t):
    """대입 대상 → 새로 묶이는 이름. a·(a, b)·*a만 이름이고, obj.attr·obj[k]는 이름을 새로 만들지 않는다."""
    if isinstance(t, ast.Name):
        return [t.id]
    if isinstance(t, (ast.Tuple, ast.List)):
        return [n for e in t.elts for n in _target_names(e)]
    if isinstance(t, ast.Starred):
        return _target_names(t.value)
    return []


def _is_dynamic(fn):
    """함수 안에 코드가 따라갈 수 없는 동적 호출이 있나: getattr(x, 변수)·setattr·eval·exec·
    import_module(변수)·__import__(변수)."""
    for c in ast.walk(fn):
        if not isinstance(c, ast.Call):
            continue
        name = (_dotted(c.func) or "").split(".")[-1]
        const_first = c.args and isinstance(c.args[0], ast.Constant)
        if name in ("setattr", "eval", "exec"):
            return True
        if name == "getattr" and len(c.args) > 1 and not isinstance(c.args[1], ast.Constant):
            return True
        if name in ("import_module", "__import__") and c.args and not const_first:
            return True
    return False


def _name_lookup_call(fn):
    """이름 공간에서 이름으로 꺼내 부르는 호출: globals()[이름](), locals()[…](), vars(모듈)[…]().
    (getattr(x, 변수)·eval·exec는 _is_dynamic이 본다.) 같은 모듈의 어떤 정의든 부를 수 있다."""
    for c in ast.walk(fn):
        if not isinstance(c, ast.Call):
            continue
        if (isinstance(c.func, ast.Subscript) and isinstance(c.func.value, ast.Call)
                and isinstance(c.func.value.func, ast.Name) and c.func.value.func.id in ("globals", "locals", "vars")):
            return True
        name = (_dotted(c.func) or "").split(".")[-1]
        # getattr(self, 이름)·getattr(cls, 이름)은 같은 클래스의 메서드를 이름으로 찾는다. getattr(아무 객체, 이름)은 아니다
        if (name == "getattr" and len(c.args) > 1 and not isinstance(c.args[1], ast.Constant)
                and isinstance(c.args[0], ast.Name) and c.args[0].id in ("self", "cls")):
            return True
        if name in ("eval", "exec") and c.args and not isinstance(c.args[0], ast.Constant):
            return True
    return False


def _unnamed_call(fn, stored_attrs, defined):
    """함수 안에 이름 없는 호출이 있나 — 무엇을 부르는지 이름으로 정해지지 않아 막힌 곳과 이어질 수 있는 호출(D-020 절충안).
    - 표에서 꺼내 부름: handlers[k](), self._handlers[k]()
    - 변수·매개변수에 담긴 함수를 부름: fn = table.get(k); fn(), def run(callback): callback()
    - 속성에 담긴 함수를 부름: args.dispatch_function(args) — 그 이름의 정의가 패키지에 없고,
      어딘가에서 함수를 그 이름의 속성·키워드로 넣는다(set_defaults(dispatch_function=f), obj.cb = f)"""
    local = set()
    for f in ast.walk(fn):                       # 중첩 함수(데코레이터 안의 wrapper)의 매개변수도 지역 이름
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = f.args
            local |= {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs} | {x.arg for x in (a.vararg, a.kwarg) if x}
    local |= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    local -= {"self", "cls"}
    for c in ast.walk(fn):
        if not isinstance(c, ast.Call):
            continue
        f = c.func
        if isinstance(f, ast.Subscript):
            return True
        if isinstance(f, ast.Name) and f.id in local:
            return True
        if isinstance(f, ast.Attribute) and f.attr in stored_attrs and f.attr not in defined:
            return True
    return False


def _stored_attr_names(trees):
    """함수·메서드를 값으로 넣는 속성·키워드 이름: obj.cb = f, set_defaults(dispatch_function=Cls.cmd), cb=lambda: …"""
    out = set()
    is_ref = lambda v: isinstance(v, (ast.Name, ast.Attribute, ast.Lambda))
    for tree in trees:
        for n in ast.walk(tree):
            if isinstance(n, ast.keyword) and n.arg and is_ref(n.value):
                out.add(n.arg)
            elif isinstance(n, ast.Assign) and is_ref(n.value):
                out |= {x.attr for x in n.targets if isinstance(x, ast.Attribute)}
    return out


class Index:
    """패키지 소스 전체의 정의·import·참조 색인."""

    def __init__(self, files, all_paths=None):
        """files: {저장소 상대 경로: 소스 문자열}. all_paths: 배포 폴더 판별용 전체 경로(없으면 files 키)."""
        self.defs = {}
        self._nested = 0                        # 안쪽 함수 몸통을 읽는 중인가(0보다 크면 그 동안 생긴 연결에 nested 표시)
        self.by_short = defaultdict(list)       # 짧은 이름 → [qname]
        self.members = defaultdict(list)        # 모듈 → [최상위 정의 qname]
        self.imports = defaultdict(dict)        # 모듈 → {이름: 경로}
        self.stars = defaultdict(list)          # 모듈 → [별표 import 출처]
        self.bases = defaultdict(list)          # 클래스 → [부모 클래스 qname]
        self.subclasses = defaultdict(set)
        self.uses = defaultdict(list)           # 정의 → [Edge(쓰는 쪽)]
        self.returns = defaultdict(set)         # 함수·메서드 → {돌려주는 객체의 클래스}
        self.attr_types = defaultdict(dict)     # 클래스 → {self 속성 이름: 클래스}
        self.writes = defaultdict(lambda: defaultdict(set))  # 클래스 → {속성: 그 속성에 쓰는 메서드}
        self.reads = defaultdict(set)           # 메서드 → 읽는 self 속성
        self.dynamic = set()                    # 동적 호출이 있는 정의
        # 클래스를 모르는 객체의 특수 메서드 사용(x[k], a + b, float(x) …) → {특수 메서드 이름: 쓰는 정의}.
        # 같은 이름 메서드 전부와의 추정 연결과 같지만, x[k]처럼 어디에나 있는 문법이라 연결을 다 만들지 않고 추적 때 꺼내 쓴다
        self.dunder_users = defaultdict(set)
        # (불리는 함수, 부르는 정의) → [(부르는 곳이 놓인 분기 조건, 넘긴 글자 그대로의 값 {매개변수: 값} 또는 None)] — const_branch
        self.callsites = defaultdict(list)
        self.passed = defaultdict(list)         # (불리는 함수, 부르는 정의) → [넘긴 매개변수 이름 집합 | None(*args·**kwargs라 모름)]
        self.depends = defaultdict(dict)        # 함수 → {Depends(f)로 받은 f: {매개변수 이름}} (depends_direct)
        self.self_calls = set()                 # (불리는 정의, 부르는 정의) — self.f()·super().f()로 부름(override_self_ctx는 이것만 씀)
        self.attr_defaults = defaultdict(dict)  # (attr_default) 클래스 → {self 속성: 기본으로 담기는 객체의 클래스들}
        self.seed_watch = {}                    # (const_args) 시작점 → 고친 줄이 읽는 매개변수(frozenset). patch_seeds가 채운다
        self.trees = {}
        self.stub_returns = {}                  # .pyi에 적힌 반환 타입(정의 qname → 타입 경로)
        self.unparsed = []                      # 문법 오류로 읽지 못한(또는 분석이 멈춘) 모듈 파일 — 그 안의 경로를 놓쳤을 수 있다
        self.blank_lines = {}
        # 파일 → [(시작 줄, 끝 줄, 정의 qname)]. 같은 이름의 두 번째 정의(if/else·setter·singledispatch `_`)와 데코레이터 줄까지
        # 담는다 — 고친 줄이 어디에 있든 시작점을 잃지 않게(신뢰성 검토 §2-3 5번)
        self.ranges = defaultdict(list)
        self.toplevel = defaultdict(list)       # 파일 → [(시작 줄, 끝 줄)] 정의·import·대입이 아닌 최상위 실행문(import 때 실행)
        self.import_alts = defaultdict(lambda: defaultdict(list))   # try/except ImportError 대체 import의 다른 후보
        self.metaclass_of = {}                  # 클래스 → 메타클래스 qname(class T(metaclass=M), with_metaclass(M, …))
        self.stored = set()                     # 데코레이터에 넘겨진 함수(감싼 객체에 담겨 나중에 불린다)
        # 함수를 값으로 넘긴 곳 → 그 값을 받은 패키지 안 함수의 모듈(register("upload", f)이면 register가 있는 모듈).
        # 표에서 꺼내 부르는 동적 호출은 이 모듈들에서만 찾는다 — 패키지 전체로 넓히면 콜백마다 판단 불가가 연쇄로 퍼진다
        self.stored_into = defaultdict(set)
        self.dynamic_names = set()              # 이름으로 찾는 동적 호출(globals()[이름], getattr(self, 이름)) — 같은 모듈·클래스 전체
        roots = dist_roots(all_paths or list(files))
        installed = {r: _installed_names(files, r) for r in roots}
        paths = [p for p in files if p.endswith((".py", ".pyi"))
                 and not (FEATURES["skip_uninstalled"] and _not_installed(p, roots, installed))]
        names = module_names(paths, all_paths or list(files), {r: _source_dir(files, r) for r in roots})
        # 모듈 이름을 붙이지 못한 파일(경로에 my-tool·pkg.core처럼 이름이 될 수 없는 폴더가 낌). 색인에서 빠지므로
        # 수정 커밋이 이 파일을 고쳤다면 시작점을 잃는다 → 조용히 버리지 않고 기록한다(외부 정답 검증 3단계, D-027)
        self.unnamed = sorted(p for p in paths if p not in names)
        stubs = {}
        for path, mod in names.items():
            try:
                tree = ast.parse(files[path])
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                # 파이썬 2 문법·템플릿 등. 건너뛰되 기록한다 — 이 패키지는 "여유 있음"을 내지 않고 판단 불가로 올린다(D-020)
                self.unparsed.append(path)
                continue
            if path.endswith(".pyi"):
                stubs[mod] = tree
            else:
                self.trees[mod] = (path, tree, path.endswith("__init__.py"))
                # 빈 줄·주석만 있는 줄 번호(defs_at이 시작점으로 삼지 않게)
                self.blank_lines[path] = {i for i, t in enumerate(files[path].splitlines(), 1)
                                          if not t.strip() or t.lstrip().startswith("#")}
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._collect(mod, path, tree, is_pkg)
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._lazy_tables(mod, tree, is_pkg)
            self._lazy_attach(mod, tree, is_pkg)
        self._expand_stars()
        # 패키지 __init__이 하위 모듈과 같은 이름을 다른 것으로 묶음(from .ask import ask) → {하위 모듈: 그 이름이 가리키는 것}.
        # 파이썬에서 pkg.ask 속성은 마지막에 묶인 함수다 — 이 이름을 부르는 호출을 모듈 최상위 코드 실행으로 잇지 않는다
        # (본시험 잘못 연결). 모듈을 import하는 연결(_import_edges)은 resolve를 쓰지 않아 그대로다
        self._shadow = {f"{p}.{name}": t for p, (_, _, is_pkg) in self.trees.items() if is_pkg
                        for name, t in self.imports.get(p, {}).items()
                        if isinstance(t, str) and f"{p}.{name}" in self.trees and t != f"{p}.{name}"}
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._resolve_bases(mod, tree)
        self._class_aliases()
        for mod, tree in stubs.items():
            self._collect_stub(mod, tree)
        self._infer_types()
        self._module_refs()
        for mod in self.trees:
            self._scan_module(mod)
        self.unparsed = sorted(set(self.unparsed))
        self._alt_import_edges()
        for v, c in self.alias_of.items():
            # 별칭을 쓰는 곳은 곧 클래스를 쓰는 곳이다 — 클래스 쪽 규칙(객체 생성·등록 등)을 그대로 적용받게 옮겨 붙인다
            self.uses[c].extend(self.uses.get(v, []))

    # ── 1. 정의·import 모으기 ─────────────────────────────
    def _add(self, d):
        if d.qname not in self.defs:
            self.defs[d.qname] = d
            self.by_short[d.qname.rsplit(".", 1)[-1]].append(d.qname)
            if d.kind in ("function", "class", "variable") and not d.parent:
                self.members[d.module].append(d.qname)

    def _collect(self, mod, path, tree, is_pkg):
        self._add(Def(mod, "module", mod, path, 1, 10**9, node=tree))
        ranges = self.ranges[path]
        start = lambda n: min([x.lineno for x in getattr(n, "decorator_list", [])] + [n.lineno])
        for s in _toplevel(tree.body):
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                t = _import_targets(s, mod, is_pkg)
                self.stars[mod] += t.pop("*", [])
                for k, v in t.items():
                    if k in self.imports[mod] and self.imports[mod][k] != v:
                        self.import_alts[mod][k].append(v)   # try: from ._speedups import x / except: from ._native import x
                    self.imports[mod].setdefault(k, v)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ranges.append((start(s), s.end_lineno, f"{mod}.{s.name}"))
                if _is_overload(s):
                    continue                    # 같은 이름의 실제 정의를 써야 한다(먼저 나온 이름을 정의로 삼으므로)
                self._add(Def(f"{mod}.{s.name}", "function", mod, path, start(s), s.end_lineno, node=s))
            elif isinstance(s, ast.ClassDef):
                self._collect_class(mod, path, s, None, start)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                targets = s.targets if isinstance(s, ast.Assign) else [s.target]
                names = [n for t in targets for n in _target_names(t)]
                for n in names:
                    ranges.append((s.lineno, s.end_lineno, f"{mod}.{n}"))
                    self._add(Def(f"{mod}.{n}", "variable", mod, path, s.lineno, s.end_lineno, node=s))
                if not names:
                    self.toplevel[path].append((s.lineno, s.end_lineno))   # mailer.send = f, os.environ[k] = v — 실행문
            elif not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)):
                self.toplevel[path].append((s.lineno, s.end_lineno))   # app.add_url_rule(...)·_init() — import 때 실행

    def _collect_class(self, mod, path, s, owner, start):
        """클래스와 그 메서드·클래스 속성·중첩 클래스(Outer.Inner)를 정의로 둔다."""
        ranges = self.ranges[path]
        cq = f"{owner or mod}.{s.name}"
        ranges.append((start(s), s.end_lineno, cq))
        self._add(Def(cq, "class", mod, path, start(s), s.end_lineno, parent=owner or "", node=s))
        for b in s.body:
            if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ranges.append((start(b), b.end_lineno, f"{cq}.{b.name}"))
                if not _is_overload(b):
                    self._add(Def(f"{cq}.{b.name}", "method", mod, path, start(b), b.end_lineno, parent=cq, node=b))
            elif isinstance(b, ast.ClassDef):
                self._collect_class(mod, path, b, cq, start)
            elif isinstance(b, (ast.Assign, ast.AnnAssign)):
                # 클래스 속성도 정의로 둔다 — 고친 줄이 클래스 속성이면 클래스 전체가 아니라 그 속성이 시작점이 되고,
                # cls.schemes·self.schemes처럼 읽는 곳을 잇는다
                for t in (b.targets if isinstance(b, ast.Assign) else [b.target]):
                    for n in _target_names(t):
                        ranges.append((b.lineno, b.end_lineno, f"{cq}.{n}"))
                        self._add(Def(f"{cq}.{n}", "variable", mod, path, b.lineno, b.end_lineno, parent=cq, node=b))

    def _collect_stub(self, mod, tree):
        """.pyi 타입 스텁의 반환 타입을 모은다(소스에 타입 표시가 없을 때 보충)."""
        for s in tree.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.returns is not None:
                self.stub_returns[f"{mod}.{s.name}"] = (mod, s.returns)
            elif isinstance(s, ast.ClassDef):
                for b in s.body:
                    if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and b.returns is not None:
                        self.stub_returns[f"{mod}.{s.name}.{b.name}"] = (mod, b.returns)

    def _lazy_tables(self, mod, tree, is_pkg):
        """지연 import 표 → 재노출로 등록. 모듈에 __getattr__(def든 대입이든)가 있을 때만 본다.
        모양: {"DAG": (".sdk", "DAG", False)}(airflow) · {'web_crawl': ('.web_crawl_tools', None)}(praisonaiagents, None이면 키 이름)
              · {"x": "pkg.mod:attr"} · {"x": "pkg.mod"}(그 모듈의 같은 이름)
        10/19 재검토에서 사람이 놓친 원인 A(아는 이름으로만 검색)가 이 표였다(airflow)."""
        if f"{mod}.__getattr__" not in self.defs:
            return
        self._lazy_branches(mod, is_pkg)
        for s in _toplevel(tree.body):
            value = s.value if isinstance(s, (ast.Assign, ast.AnnAssign)) else None
            if not isinstance(value, ast.Dict):
                continue
            for k, v in zip(value.keys, value.values):
                if not (isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.isidentifier()):
                    continue
                if isinstance(v, (ast.Tuple, ast.List)) and v.elts and isinstance(v.elts[0], ast.Constant) and isinstance(v.elts[0].value, str):
                    src = v.elts[0].value
                    attr = v.elts[1].value if len(v.elts) > 1 and isinstance(v.elts[1], ast.Constant) and isinstance(v.elts[1].value, str) else k.value
                elif isinstance(v, ast.Constant) and isinstance(v.value, str):
                    src, _, attr = v.value.partition(":")
                    if not attr:
                        attr = k.value if src.lstrip(".") and _absolute(src, mod, is_pkg) in self.trees else None
                        if attr is None:
                            src, _, attr = src.rpartition(".")
                else:
                    continue
                full = _absolute(src, mod, is_pkg)
                if full and attr:
                    self.imports[mod].setdefault(k.value, f"{full}.{attr}")

    def _lazy_attach(self, mod, tree, is_pkg):
        """lazy_loader.attach(__name__, submodules=[...], submod_attrs={"mod": ["f", ...]}) → 재노출로 등록.
        __getattr__을 대입으로 만드는 지연 노출이라(scikit-image 등) 이것을 못 보면 공개 이름에서 정의로 가는 길이 끊긴다."""
        for s in _toplevel(tree.body):
            value = s.value if isinstance(s, (ast.Assign, ast.AnnAssign)) else None
            if not (isinstance(value, ast.Call) and (_dotted(value.func) or "").rsplit(".", 1)[-1] == "attach"):
                continue
            args = {k.arg: k.value for k in value.keywords if k.arg}
            pos = value.args[1:]
            subs = args.get("submodules", pos[0] if pos else None)
            attrs = args.get("submod_attrs", pos[1] if len(pos) > 1 else None)
            if isinstance(subs, (ast.List, ast.Tuple, ast.Set)):
                for e in subs.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        name = e.value.split(".")[0]
                        self.imports[mod].setdefault(name, _absolute("." + name, mod, is_pkg))
            if isinstance(attrs, ast.Dict):
                for k, v in zip(attrs.keys, attrs.values):
                    if not (isinstance(k, ast.Constant) and isinstance(k.value, str) and isinstance(v, (ast.List, ast.Tuple, ast.Set))):
                        continue
                    full = _absolute("." + k.value, mod, is_pkg)
                    for e in v.elts:
                        if full and isinstance(e, ast.Constant) and isinstance(e.value, str):
                            self.imports[mod].setdefault(e.value, f"{full}.{e.value}")

    def _alt_import_edges(self):
        """try: from ._speedups import f / except ImportError: from ._pure import f — 실행 환경에 따라 둘 중 하나가 쓰인다.
        이름은 앞쪽(_speedups.f)으로 풀리므로, 뒤쪽 정의(_pure.f)가 취약하면 앞쪽 정의를 거쳐 그 이름을 쓰는 곳까지 닿게
        약한 연결로 잇는다(앞쪽을 못 풀 때만 뒤쪽을 쓰던 것을 보완 — 2단계 남은 구멍)."""
        for mod, names in self.import_alts.items():
            for name, alts in names.items():
                primary = self.resolve(self.imports[mod].get(name, ""))
                for alt in alts:
                    q = self.resolve(alt)
                    if q and primary and q != primary:   # 앞쪽을 못 풀면 이름이 이미 뒤쪽으로 풀린다(_resolve_in_scope)
                        self.uses[q].append(Edge(primary, "alt_import", "call"))

    def _lazy_branches(self, mod, is_pkg):
        """__getattr__ 안의 분기형 지연 import → 재노출로 등록(vertexai).
        모양: if name == "Client": m = importlib.import_module("._genai.client", __name__); return getattr(m, name)
              getattr(m, name)이 있으면 그 모듈의 같은 이름, 없으면 모듈 자체(vertexai.types → vertexai._genai.types)"""
        fn = self.defs[f"{mod}.__getattr__"].node
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.args.args:
            return
        param = fn.args.args[0].arg
        # `return getattr(_impl, name)` — 비공개 모듈의 모든 이름을 이 모듈 이름으로 내보낸다(별표 import와 같음)
        for c in ast.walk(fn):
            if (isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "getattr" and len(c.args) > 1
                    and isinstance(c.args[1], ast.Name) and c.args[1].id == param):
                src = _dotted(c.args[0])
                full = self.imports[mod].get(src.split(".")[0]) if src else None
                full = f"{full}.{src.split('.', 1)[1]}" if full and "." in src else full
                if full in self.trees and full not in self.stars[mod]:
                    self.stars[mod].append(full)
        for node in ast.walk(fn):
            if not isinstance(node, ast.If):
                continue
            keys = _compared_names(node.test, param)
            if not keys:
                continue
            body = ast.Module(body=node.body, type_ignores=[])
            # `if name == "X": from ._impl import X` — 분기 안의 from import
            for imp in [n for n in ast.walk(body) if isinstance(n, ast.ImportFrom)]:
                for k, v in _import_targets(imp, mod, is_pkg).items():
                    if k in keys:
                        self.imports[mod].setdefault(k, v)
            src = next((c.args[0].value for c in ast.walk(body) if isinstance(c, ast.Call)
                        and (_dotted(c.func) or "").endswith("import_module") and c.args
                        and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str)), None)
            if not src:
                continue
            by_name = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "getattr"
                          and len(c.args) > 1 and isinstance(c.args[1], ast.Name) and c.args[1].id == param
                          for c in ast.walk(body))
            full = _absolute(src, mod, is_pkg)
            for k in keys:
                self.imports[mod].setdefault(k, f"{full}.{k}" if by_name else full)

    def _expand_stars(self):
        """from x import * → x의 밑줄 없는 이름(또는 __all__)을 이 모듈 이름으로 등록한다. 연쇄를 위해 몇 번 반복."""
        for _ in range(3):
            for mod, srcs in list(self.stars.items()):
                for src in srcs:
                    if src not in self.trees:
                        continue
                    for name in self._exported(src):
                        target = f"{src}.{name}"
                        cur = self.imports[mod].setdefault(name, target)
                        if cur != target and target not in self.import_alts[mod][name]:
                            # if cntk: from .cntk_backend import * / elif tensorflow: from .tensorflow_backend import *
                            # — 실행 환경에 따라 어느 쪽 이름이든 쓰인다. 먼저 나온 쪽만 남기면 다른 쪽을 쓰는 곳이 0개가 된다
                            # (모의고사 2회차 진짜 누락: keras backend). 대체 import로 적어 약한 연결로 잇는다(_alt_import_edges)
                            self.import_alts[mod][name].append(target)

    def _exported(self, mod):
        """별표 import로 내보내는 이름. `__all__ = [...]`에 `__all__ += [...]`·`.extend([...])`·`.append("x")`를 모두 더한다.
        __all__을 글자 그대로 읽지 못하면 밑줄 없는 이름 전부(모르면 넓게)."""
        tree = self.trees[mod][1]
        names, found, unreadable = [], False, False

        def lit(v):
            try:
                x = ast.literal_eval(v)
            except ValueError:
                return None
            return [x] if isinstance(x, str) else [y for y in x if isinstance(y, str)] if isinstance(x, (list, tuple)) else None

        for s in _toplevel(tree.body):
            is_all = lambda t: isinstance(t, ast.Name) and t.id == "__all__"
            got = None
            if isinstance(s, ast.Assign) and any(is_all(t) for t in s.targets):
                names, got = [], lit(s.value)
            elif isinstance(s, ast.AugAssign) and is_all(s.target):
                got = lit(s.value)
            elif (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute)
                  and is_all(s.value.func.value) and s.value.func.attr in ("extend", "append") and s.value.args):
                got = lit(s.value.args[0])
            else:
                continue
            found = True
            if got is None:
                unreadable = True
            else:
                names += got
        if found and not unreadable:
            return names
        own = [q.rsplit(".", 1)[-1] for q in self.members.get(mod, [])]
        return [n for n in own + list(self.imports.get(mod, {})) + names if not n.startswith("_")]

    def _resolve_bases(self, mod, tree):
        def as_class(node):
            dotted = _dotted(node)
            q = self._resolve_in_scope(mod, dotted) if dotted else None
            d = self.defs.get(q)
            alias = _dotted(d.node.value) if d and isinstance(getattr(d.node, "value", None), (ast.Name, ast.Attribute)) else None
            if d and d.kind == "variable" and not d.parent and alias:
                # Base = _RealBase 같은 별칭 변수. Base = get_dist().Distribution처럼 이름 경로가 아니면 풀지 않는다
                # (예전엔 여기서 None을 넘겨 색인 전체가 멈췄다 — MoreFixes 대조의 setup.py)
                q = self._resolve_in_scope(d.module, alias)
                d = self.defs.get(q)
            return q if d and d.kind == "class" else None

        for s in _toplevel(tree.body):
            if isinstance(s, ast.ClassDef):
                cq = f"{mod}.{s.name}"
                bases = []
                for b in s.bases:
                    if isinstance(b, ast.Subscript):
                        b = b.value                     # BaseCheckpointSaver[str] → BaseCheckpointSaver
                    if isinstance(b, ast.Call) and (_dotted(b.func) or "").rsplit(".", 1)[-1] == "with_metaclass" and b.args:
                        m = as_class(b.args[0])         # six.with_metaclass(Meta, Base) — 첫 인자가 메타클래스, 나머지가 부모
                        if m:
                            self.metaclass_of[cq] = m
                        bases += b.args[1:]
                    else:
                        bases.append(b)
                for b in bases:
                    q = as_class(b)
                    if q:
                        self.bases[cq].append(q)
                        self.subclasses[q].add(cq)
                for k in s.keywords:
                    if k.arg == "metaclass":
                        m = as_class(k.value)
                        if m:
                            self.metaclass_of[cq] = m
                for dec in s.decorator_list:            # @six.add_metaclass(Meta)
                    if isinstance(dec, ast.Call) and (_dotted(dec.func) or "").endswith("add_metaclass") and dec.args:
                        m = as_class(dec.args[0])
                        if m:
                            self.metaclass_of[cq] = m

    # ── 2. 타입 추론(가벼운) ──────────────────────────────
    def _class_of(self, mod, expr, local_imports=None):
        """타입 표시 식 → 클래스 qname. 클래스가 아니면 None."""
        dotted = _annotation_target(expr)
        q = self._resolve_in_scope(mod, dotted, local_imports) if dotted else None
        return q if q and self.defs[q].kind == "class" else None

    def _class_aliases(self):
        """모듈 수준 `별칭 = 클래스` 대입(langgraph MemorySaver = InMemorySaver, 옛 이름 호환). 별칭 → 클래스."""
        self.alias_of = {}
        self.alias_names = defaultdict(set)     # 클래스 → {별칭 변수}
        self._bind_cache = {}
        if not FEATURES["class_alias"]:
            return
        for d in list(self.defs.values()):
            if (d.kind == "variable" and not d.parent and isinstance(d.node, ast.Assign)
                    and isinstance(d.node.value, (ast.Name, ast.Attribute))):
                dotted = _dotted(d.node.value)
                q = self._resolve_in_scope(d.module, dotted) if dotted else None
                if q and q != d.qname and self.defs[q].kind == "class":
                    self.alias_of[d.qname] = q
                    self.alias_names[q].add(d.qname)

    def _bindings(self, d):
        """함수 안 지역 이름 → (클래스를 담은 이름 {이름: 클래스}, 값을 담은 이름 {이름: [식]}).
        - 클래스를 담은 이름: 기본값이 클래스인 매개변수(def dag(__DAG_class=DAG)), 그 이름이나 클래스를 다시 담은 변수(DAG = __DAG_class)
        - 값을 담은 이름: `x = 식`, `with 식 as x`(문맥 관리자는 보통 자기 자신을 돌려준다 — 추정)
        중첩 함수 안까지 한꺼번에 본다(데코레이터를 만드는 함수는 안쪽 함수가 객체를 만들어 돌려준다)."""
        cached = self._bind_cache.get(d.qname)
        if cached is not None:
            return cached
        classes, values = {}, defaultdict(list)

        def as_class(expr):
            dotted = _dotted(expr)
            if not dotted:
                return None
            if dotted in classes:
                return classes[dotted]
            q = self._resolve_in_scope(d.module, dotted)
            q = self.alias_of.get(q, q)
            return q if q and self.defs[q].kind == "class" else None

        for fn in [n for n in ast.walk(d.node) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            a = fn.args
            pos = a.posonlyargs + a.args
            pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
            for prm, dv in pairs:
                c = as_class(dv) if dv is not None else None
                if c:
                    classes[prm.arg] = c
        for _ in range(2):                       # DAG = __DAG_class 같은 이어 담기
            for n in ast.walk(d.node):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    c = as_class(n.value) if isinstance(n.value, (ast.Name, ast.Attribute)) else None
                    if c:
                        classes[n.targets[0].id] = c
        for n in ast.walk(d.node):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                if n.targets[0].id not in classes:
                    values[n.targets[0].id].append(n.value)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if isinstance(it.optional_vars, ast.Name):
                        values[it.optional_vars.id].append(it.context_expr)
        self._bind_cache[d.qname] = (classes, values)
        return classes, values

    def _infer_types(self):
        """함수가 돌려주는 객체의 클래스와 self 속성의 클래스를 모은다. 반환 타입 표시(.pyi 포함),
        `return C(...)`, `return 다른함수(...)`, `self.x = C(...)`를 쓴다. 연쇄를 위해 몇 번 반복."""
        funcs = [d for d in self.defs.values() if d.kind in ("function", "method")]
        stored = _stored_attr_names(tree for _, tree, _ in self.trees.values())
        defined = {s for s, qs in self.by_short.items() if any(self.defs[q].kind in ("function", "method", "class") for q in qs)}
        for q, (mod, ann) in self.stub_returns.items():
            if q in self.defs:
                c = self._class_of(mod, ann)
                if c:
                    self.returns[q].add(c)
        for d in funcs:
            if d.node.returns is not None:
                c = self._class_of(d.module, d.node.returns)
                if c:
                    self.returns[d.qname].add(c)
            if _is_dynamic(d.node) or _unnamed_call(d.node, stored, defined):
                self.dynamic.add(d.qname)
            if _name_lookup_call(d.node):
                self.dynamic_names.add(d.qname)
        # 모듈 최상위의 동적 호출(globals()[이름](), 표에서 꺼내 부름)도 같은 모듈의 정의를 부를 수 있다
        empty = ast.arguments(posonlyargs=[], args=[], vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
        for mod, (path, tree, is_pkg) in self.trees.items():
            body = [s for s in _toplevel(tree.body) if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                                                         ast.Import, ast.ImportFrom))]
            fake = ast.FunctionDef(name="<module>", args=empty, body=body or [ast.Pass()], decorator_list=[], returns=None)
            if body and (_is_dynamic(fake) or _unnamed_call(fake, stored, defined)):
                self.dynamic.add(mod)
            if body and _name_lookup_call(fake):
                self.dynamic_names.add(mod)
        if FEATURES["types"]:
            for d in [d for d in self.defs.values() if d.kind == "class"]:
                probe = Def(d.qname + ".__body__", "method", d.module, d.path, 0, 0, parent=d.qname, node=d.node)
                for b in d.node.body:
                    if isinstance(b, (ast.Assign, ast.AnnAssign)):
                        targets = b.targets if isinstance(b, ast.Assign) else [b.target]
                        cs = self._value_classes(probe, b.value) if b.value is not None else set()
                        if isinstance(b, ast.AnnAssign):
                            c = self._class_of(d.module, b.annotation)
                            cs = {c} if c else cs
                        for t in targets:
                            if isinstance(t, ast.Name) and len(cs) == 1:
                                self.attr_types[d.qname].setdefault(t.id, next(iter(cs)))
        for _ in range(3):
            for d in funcs:
                for n in ast.walk(d.node):
                    if isinstance(n, ast.Return) and n.value is not None:
                        self.returns[d.qname] |= self._value_classes(d, n.value)
                    elif d.kind == "method" and isinstance(n, (ast.Assign, ast.AnnAssign)):
                        targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                        for t in targets:
                            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                cs = self._value_classes(d, n.value) if n.value is not None else set()
                                if isinstance(n, ast.AnnAssign):
                                    c = self._class_of(d.module, n.annotation)
                                    cs |= {c} if c else set()
                                if len(cs) == 1:
                                    self.attr_types[d.parent].setdefault(t.attr, cs.pop())
        if FEATURES["attr_default"]:
            self._infer_attr_defaults(funcs)
        # 속성 데이터 흐름: 어느 메서드가 self.x에 쓰고(값 대입·append 등) 어느 메서드가 읽나
        for d in funcs:
            if d.kind != "method":
                continue
            for n in ast.walk(d.node):
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self":
                    if isinstance(n.ctx, ast.Store):
                        self.writes[d.parent][n.attr].add(d.qname)
                    else:
                        self.reads[d.qname].add(n.attr)
                elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in MUTATORS
                      and isinstance(n.func.value, ast.Attribute) and isinstance(n.func.value.value, ast.Name)
                      and n.func.value.value.id == "self"):
                    self.writes[d.parent][n.func.value.attr].add(d.qname)
                elif (isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Attribute)
                      and isinstance(n.value.value, ast.Name) and n.value.value.id == "self"):
                    self.writes[d.parent][n.value.attr].add(d.qname)

    def _infer_attr_defaults(self, funcs):
        """(attr_default) 클래스마다 self 속성에 기본으로 담기는 객체의 클래스 — 클래스 본문 `x = C()`, 메서드의 `self.x = 식`."""
        for d in [d for d in self.defs.values() if d.kind == "class"]:
            probe = Def(d.qname + ".__body__", "method", d.module, d.path, 0, 0, parent=d.qname, node=d.node)
            for b in d.node.body:
                if isinstance(b, (ast.Assign, ast.AnnAssign)) and b.value is not None:
                    for t in (b.targets if isinstance(b, ast.Assign) else [b.target]):
                        cs = self._default_classes(probe, b.value) if isinstance(t, ast.Name) else set()
                        if cs:
                            self.attr_defaults[d.qname].setdefault(t.id, set()).update(cs)
        for _ in range(2):                       # self.x = serde or self.serde(클래스 본문 기본값)처럼 이어 담기
            for d in funcs:
                if d.kind != "method":
                    continue
                for n in ast.walk(d.node):
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                        for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                cs = self._default_classes(d, n.value)
                                if cs:
                                    self.attr_defaults[d.parent].setdefault(t.attr, set()).update(cs)

    def attr_default_classes(self, cls, name):
        """(attr_default) 클래스(와 부모)의 self 속성 name에 기본으로 담기는 객체의 클래스들."""
        out, seen, q = set(), set(), deque([cls])
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            out |= self.attr_defaults.get(c, {}).get(name, set())
            q.extend(self.bases.get(c, []))
        return out

    def _default_classes(self, d, e, _depth=0):
        """식이 기본으로 만드는 패키지 안 객체의 클래스(attr_default). 클래스를 직접 만드는 식만 센다 —
        a or b·조건식은 양쪽, 매개변수는 기본값 식, 지역 변수는 담긴 식들, self.x는 이미 모은 기본값,
        받은 값을 그대로 돌려줄 수 있는 포장 함수 f(x)는 x를 따라간다. 타입 표시·Protocol·반환 타입 표시로만 아는 것은 넣지 않는다."""
        if e is None or _depth > 4:
            return set()
        rec = lambda x: self._default_classes(d, x, _depth + 1)   # noqa: E731
        if isinstance(e, ast.BoolOp):
            return set().union(*(rec(v) for v in e.values))
        if isinstance(e, ast.IfExp):
            return rec(e.body) | rec(e.orelse)
        is_fn = isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef))
        if isinstance(e, ast.Name) and is_fn:
            a = d.node.args
            pos = a.posonlyargs + a.args
            pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
            out = set()
            for p, dv in pairs:
                if p.arg == e.id and dv is not None:
                    out |= rec(dv)
            for v in self._bindings(d)[1].get(e.id, ()):
                out |= rec(v)
            return out
        if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Name) and e.value.id == "self" and d.parent:
            return set(self.attr_default_classes(d.parent, e.attr))
        if not isinstance(e, ast.Call):
            return set()
        dotted = _dotted(e.func)
        if not dotted or dotted.startswith(("self.", "cls.")):
            return set()
        q = self._resolve_in_scope(d.module, dotted)
        q = self.alias_of.get(q, q) if q else None
        if not q or q not in self.defs:
            return set()
        f = self.defs[q]
        if f.kind == "class":
            return {q}
        if f.kind not in ("function", "method") or not isinstance(f.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return set()
        # 받은 값을 (어느 가지에서든) 그대로 돌려주는 포장 함수 — 그 인자의 기본값을 따라간다
        a = f.node.args
        pos = a.posonlyargs + a.args
        if f.kind == "method" and isinstance(e.func, ast.Attribute) and pos:
            pos = pos[1:]
        params = {p.arg for p in pos + a.kwonlyargs}
        rets = {r.value.id for r in _walk_own_body(f.node) if isinstance(r, ast.Return)
                and isinstance(r.value, ast.Name) and r.value.id in params}
        out = set()
        for p, v in list(zip(pos, e.args)) + [(next((x for x in pos + a.kwonlyargs if x.arg == k.arg), None), k.value)
                                              for k in e.keywords]:
            if p is not None and p.arg in rets and not isinstance(v, ast.Starred):
                out |= rec(v)
        return out

    def _value_classes(self, d, value, _depth=0):
        """식이 만드는 객체의 클래스: C(...) → C, f(...) → f가 돌려주는 클래스.
        (types 규칙) a or b·조건식은 양쪽의 합, 타입 표시된 매개변수 이름은 그 타입.
        (local_returns 규칙) 지역 변수 이름은 그 변수에 담긴 식들의 합, 클래스를 담은 지역 이름으로 만든 객체는 그 클래스."""
        if _depth > 3:
            return set()
        if FEATURES["types"]:
            if isinstance(value, ast.BoolOp):
                return set().union(*(self._value_classes(d, v, _depth + 1) for v in value.values))
            if isinstance(value, ast.IfExp):
                return self._value_classes(d, value.body, _depth + 1) | self._value_classes(d, value.orelse, _depth + 1)
            if isinstance(value, ast.Name) and isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = d.node.args
                for prm in a.posonlyargs + a.args + a.kwonlyargs:
                    if prm.arg == value.id and prm.annotation is not None:
                        c = self._class_of(d.module, prm.annotation)
                        return {c} if c else set()
        is_fn = isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef))
        if FEATURES["local_returns"] and is_fn and isinstance(value, ast.Name):
            _, values = self._bindings(d)
            return set().union(*(self._value_classes(d, e, _depth + 1) for e in values.get(value.id, ())))
            if (isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name) and value.value.id == "self"
                    and d.parent and value.attr in self.attr_types.get(d.parent, {})):
                return {self.attr_types[d.parent][value.attr]}
        if not isinstance(value, ast.Call):
            return set()
        dotted = _dotted(value.func)
        if not dotted:
            return set()
        local_cls = self._bindings(d)[0] if FEATURES["local_returns"] and is_fn else {}
        if dotted in local_cls:
            return {local_cls[dotted]}              # DAG(...) — DAG는 매개변수 기본값으로 받은 클래스
        if dotted.startswith("self.") and d.parent:
            # self.a.b.f(...)는 속성을 하나씩 따라간다. 두 번째 이름만 보면 self.parent_group.child_id(...)(문자열)를
            # self.parent_group(TaskGroup 객체)로 잘못 읽는다(12/6 감사에서 찾은 잘못 연결)
            q = d.parent
            for part in dotted.split(".")[1:]:
                q = self.lookup_attr(q, part) if q and q in self.defs and self.defs[q].kind == "class" else None
                if not q:
                    break
        else:
            q = self._resolve_in_scope(d.module, dotted)
        if not q:
            return set()
        q = self.alias_of.get(q, q)
        if self.defs[q].kind == "class":
            return {q}
        return set(self.returns.get(q, ()))

    def made_class(self, d, value):
        """(call_attr·지역 변수 규칙) 식이 만드는 객체의 클래스가 하나로 정해지면 그 클래스, 아니면 None.
        ctor_other면 __new__·메타클래스 __call__이 다른 클래스 객체를 돌려주는 클래스는 None(만든 객체가 그 클래스가 아님)."""
        cs = self._value_classes(d, value)
        if len(cs) != 1:
            return None
        c = next(iter(cs))
        return None if FEATURES["ctor_other"] and self.ctor_returns_other(c) else c

    def external_class(self, cls):
        """(ctor_external) cls나 그 조상의 부모·메타클래스 중 패키지 안 클래스로 풀리지 않는 것이 있는가(object는 제외)."""
        cache = self.__dict__.setdefault("_external_cache", {})
        if cls in cache:
            return cache[cls]
        cache[cls] = False                       # 되부름 막기
        out = False
        for c in [cls, *_ancestors(self, cls)]:
            d = self.defs.get(c)
            node = getattr(d, "node", None) if d else None
            if not isinstance(node, ast.ClassDef):
                continue
            exprs = list(node.bases) + [k.value for k in node.keywords if k.arg == "metaclass"]
            for b in exprs:
                dotted = _dotted(b)
                if dotted == "object":
                    continue
                q = self._resolve_in_scope(d.module, dotted) if dotted else None
                if not q or q not in self.defs or self.defs[q].kind != "class":
                    out = True
        cache[cls] = out
        return out

    def ctor_returns_other(self, cls):
        """C(...)가 C가 아닌 객체를 돌려줄 수 있는가: C의 __new__, 또는 C(와 부모)의 메타클래스 __call__에
        `return 다른클래스(...)`·`return 다른클래스를_돌려주는_함수(...)`가 있다. C의 하위 클래스를 돌려주는 것은
        같은 메서드가 재정의로 이어지므로 다르다고 보지 않는다. 분명한 경우만 — super().__new__(cls) 등 모르는 식은 무시"""
        cache = self.__dict__.setdefault("_ctor_other_cache", {})
        if cls in cache:
            return cache[cls]
        cache[cls] = False                       # 되부름 막기
        mine = {cls} | _descendants(self, cls)
        makers = [self.lookup_attr(cls, "__new__")]
        for c in [cls, *_ancestors(self, cls)]:
            meta = self.metaclass_of.get(c)
            if meta:
                makers.append(self.lookup_attr(meta, "__call__"))
        out = False
        for m in makers:
            md = self.defs.get(m) if m else None
            if not md or md.kind not in ("function", "method"):
                continue
            for n in ast.walk(md.node):
                if isinstance(n, ast.Return) and n.value is not None and self._value_classes(md, n.value) - mine:
                    out = True
        cache[cls] = out
        return out

    # ── 3. 경로 풀기 ─────────────────────────────────────
    def resolve(self, dotted, _seen=None):
        """'gradio.Blocks' 같은 경로 → 실제 정의 qname(재노출·별칭·반환 타입·속성 타입을 따라감). 못 풀면 None."""
        _seen = _seen or set()
        if dotted in self.defs:
            alt = getattr(self, "_shadow", {}).get(dotted)
            if alt and alt not in _seen:          # 같은 이름으로 다시 묶인 하위 모듈 → 묶인 것(위 _shadow)
                _seen.add(dotted)
                return self.resolve(alt, _seen) or dotted
            return dotted
        if dotted in _seen or len(_seen) > 30:
            return None
        _seen.add(dotted)
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            head, rest = ".".join(parts[:i]), parts[i:]
            d = self.defs.get(head)
            if not d:
                continue
            if d.kind == "module":
                target = self.imports.get(head, {}).get(rest[0])
                return self.resolve(".".join([target] + rest[1:]), _seen) if target else None
            if d.kind == "variable" and head in getattr(self, "alias_of", {}):
                return self.resolve(".".join([self.alias_of[head]] + rest), _seen)
            if d.kind == "class":
                m = self.lookup_attr(head, rest[0])
                if m and len(rest) > 1:
                    return self.resolve(".".join([m] + rest[1:]), _seen)
                return m
            if d.kind in ("function", "method") and len(self.returns.get(head, ())) == 1:
                # vertexai.Client.evals.run_inference — evals 속성(property)이 돌려주는 객체의 메서드
                c = next(iter(self.returns[head]))
                return self.resolve(".".join([c] + rest), _seen)
            return None
        return None

    def _instance_method(self, mod, dotted):
        """모듈 변수에 담긴 객체의 메서드(converter = Conv() 뒤 converter.to_x) → Conv.to_x. 값으로 넘길 때만 쓴다
        (register(style, func=converter.to_x)처럼 등록되는 메서드를 놓치지 않게, pypinyin)."""
        head, _, name = dotted.partition(".")
        if not name or "." in name:
            return None
        var = self.defs.get(f"{mod}.{head}")
        if not var or var.kind != "variable":
            return None
        cache = getattr(self, "_var_class", None)
        if cache is None:
            cache = self._var_class = {}
        if var.qname not in cache:
            cs = set()
            tree = self.trees[mod][1] if mod in self.trees else None
            probe = Def(mod + ".__top__", "function", mod, var.path, 0, 0, node=tree)
            for s in (tree.body if tree is not None else []):
                if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == head for t in s.targets):
                    cs |= self._value_classes(probe, s.value)
            cache[var.qname] = next(iter(cs)) if len(cs) == 1 else None
        cls = cache[var.qname]
        return self.lookup_attr(cls, name) if cls else None

    def lookup_attr(self, cls, name):
        """클래스와 부모 클래스(MRO 순서 근사)에서 name 정의를 찾는다. 메서드가 아니라 self 속성이면 그 속성의 클래스."""
        seen, q = set(), deque([cls])
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            own = self.defs.get(f"{c}.{name}")
            if own and own.kind != "variable":
                return own.qname
            if name in self.attr_types.get(c, {}):
                return self.attr_types[c][name]       # 클래스 속성의 클래스를 알면 그 클래스로 이어 간다(속성 정의는 _chain이 따로 잇는다)
            if own:
                return own.qname
            q.extend(self.bases.get(c, []))
        return None

    def lookup_var(self, cls, name):
        """클래스(와 부모)의 클래스 속성 정의(cls.schemes)."""
        seen, q = set(), deque([cls])
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            own = self.defs.get(f"{c}.{name}")
            if own and own.kind == "variable":
                return own.qname
            q.extend(self.bases.get(c, []))
        return None

    def _resolve_in_scope(self, mod, dotted, local_imports=None, local_types=None):
        """모듈 안에서 쓰인 이름 경로 → 정의. 지역 타입 → 지역 import → 모듈 정의 → 모듈 import 순으로 찾는다."""
        head, _, rest = dotted.partition(".")
        if local_types and head in local_types:
            base = local_types[head]
        elif local_imports and head in local_imports:
            base = local_imports[head]
        elif f"{mod}.{head}" in self.defs:
            base = f"{mod}.{head}"
        elif head in self.imports.get(mod, {}):
            base = self.imports[mod][head]
        else:
            return None
        q = self.resolve(f"{base}.{rest}" if rest else base)
        if q is None and not (local_imports and head in local_imports):
            for alt in self.import_alts.get(mod, {}).get(head, ()):   # 앞쪽 import(C 확장 등)를 못 풀면 대체 import로
                q = self.resolve(f"{alt}.{rest}" if rest else alt)
                if q:
                    break
        return q

    # ── 4. 참조 모으기 ───────────────────────────────────
    def protocol_members(self, q):
        """클래스 q가 Protocol(조상 포함)이면 그 멤버 이름들(특수 메서드 제외), 아니면 빈 집합."""
        chain, todo = [], [q]
        while todo:
            c = todo.pop()
            if c in chain or c not in self.defs:
                continue
            chain.append(c)
            todo += self.bases.get(c, [])
        bases = [b.value if isinstance(b, ast.Subscript) else b for c in chain for b in self.defs[c].node.bases]
        if not any((_dotted(b) or "").rsplit(".", 1)[-1] == "Protocol" for b in bases):
            return set()
        names = set()
        for c in chain:
            for s in self.defs[c].node.body:
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names.add(s.name)
                elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                    names.add(s.target.id)
        return {n for n in names if not (n.startswith("__") and n.endswith("__"))}

    def dunder_fanout(self, name):
        """같은 이름의 특수 메서드 정의 수(추정 연결의 fanout)."""
        return sum(1 for q in self.by_short.get(name, []) if self.defs[q].kind == "method")

    def _link(self, target, user, kind, how="call", fanout=1):
        if target and target != user and target in self.defs:
            self.uses[target].append(Edge(user, kind, how, fanout, self._nested > 0))

    def _module_refs(self):
        """모듈 → 그 모듈이 import하는 패키지 안 모듈들(함수 안 import 포함). 근거 있는 추정 판별용."""
        self.refs = defaultdict(set)
        for mod, (path, tree, is_pkg) in self.trees.items():
            for n in ast.walk(tree):
                if not isinstance(n, (ast.Import, ast.ImportFrom)):
                    continue
                for target in _import_targets(n, mod, is_pkg).values():
                    for t in (target if isinstance(target, list) else [target]):
                        parts = t.split(".")
                        for i in range(len(parts), 0, -1):   # 가장 긴 모듈 경로(from m import f → m)
                            if ".".join(parts[:i]) in self.trees:
                                self.refs[mod].add(".".join(parts[:i]))
                                break

    def _evidence(self, user, target):
        """추정 연결의 근거: 같은 모듈이거나, 부르는 쪽 모듈이 대상 모듈(또는 그 상위 패키지)을 import한다."""
        if not FEATURES["evidence_guess"]:
            return True
        um = self.defs[user].module if user in self.defs else user
        tm = self.defs[target].module
        if um == tm:
            return True
        return any(r == tm or tm.startswith(r + ".") for r in self.refs.get(um, ()))

    def _guess(self, name, user, how="call"):
        """x가 무엇인지 모르는 x.name → 같은 이름의 정의 전부와 추정으로 잇는다.
        문법이 부르는 특수 메서드(x[k] 등)는 dunder_users로 따로 모은다(_RefVisitor._dunder)."""
        if name.startswith("__") and name.endswith("__"):
            return                              # x.__init__ 같은 직접 언급은 모든 클래스에 있어 잇지 않는다
        # 클래스 속성(obj.schemes)도 같은 이름이면 추정으로 잇는다 — 클래스 속성을 고친 수정에서 읽는 곳을 놓치지 않게
        cands = [q for q in self.by_short.get(name, []) if (self.defs[q].kind in ("function", "method", "class")
                 or self.defs[q].kind == "variable" and self.defs[q].parent) and self._evidence(user, q)]
        for q in cands:
            self._link(q, user, "guess", how, len(cands))

    def _import_edges(self, stmt, mod, user):
        """import 문 → 그 문장이 실행하는 모듈들(가져오는 모듈과 그 상위 패키지의 __init__)을 user가 쓰는 것으로 잇는다.
        import는 그 모듈의 최상위 코드를 실행한다 — 최상위 코드가 취약 함수를 부르면 import만 해도 실행된다(신뢰성 검토 §2-3 3번)."""
        # `import a.b`(별칭 없음)는 이름 a만 묶지만 a.b의 최상위 코드도 실행한다 — 묶는 이름이 아니라 전체 경로로 잇는다(5단계 중 발견한 누락)
        targets = ([a.name for a in stmt.names] if isinstance(stmt, ast.Import)
                   else _import_targets(stmt, mod, self.trees[mod][2]).values())
        how = "type_import" if FEATURES["type_checking_weak"] and id(stmt) in self._type_checking_imports(mod) else "import"
        for target in targets:
            for t in (target if isinstance(target, list) else [target]):
                parts = t.split(".")
                for i in range(1, len(parts) + 1):
                    m = ".".join(parts[:i])
                    if m in self.trees and m != user:
                        self._link(m, user, "resolved", how)

    def _type_checking_imports(self, mod):
        """`if TYPE_CHECKING:` 안의 import 문(node id) — 타입 검사기만 읽고 실행 중에는 돌지 않는다."""
        cache = self.__dict__.setdefault("_tc_cache", {})
        if mod not in cache:
            ids = set()
            for n in ast.walk(self.trees[mod][1]):
                if isinstance(n, ast.If) and (_dotted(n.test) or "").rsplit(".", 1)[-1] == "TYPE_CHECKING":
                    for b in n.body:
                        ids |= {id(x) for x in ast.walk(b) if isinstance(x, (ast.Import, ast.ImportFrom))}
            cache[mod] = ids
        return cache[mod]

    def _scan_module(self, mod):
        """모듈 최상위 문장을 읽는다. 문장 하나를 읽다 멈추면(깊이가 너무 깊은 식 등) 그 파일을 읽지 못한 파일로 남기고
        다음 문장으로 넘어간다 — 멈춘 것이 "후보 없음 = 안전"으로 읽히지 않게(신뢰성 검토 §2-4)."""
        path, tree, _ = self.trees[mod]
        for s in _toplevel(tree.body):
            try:
                self._scan_statement(mod, s)
            except RecursionError:
                self.unparsed.append(path)
        try:
            self._scan_headers(mod, tree.body)
        except RecursionError:
            self.unparsed.append(path)

    def _scan_headers(self, mod, stmts):
        """최상위 if·with·try 안의 문장은 _toplevel이 펼쳐 읽는다. 펼치며 빠지는 머리 부분(if의 조건, with의 문맥 관리자)도
        import 때 실행되므로 모듈이 쓰는 것으로 읽는다 — `with Session() as s:`의 Session()·__enter__."""
        for s in stmts:
            if _is_main_guard(s):
                self._scan_headers(mod, s.orelse)
            elif isinstance(s, ast.If):
                self._scan(mod, mod, ast.If(test=s.test, body=[], orelse=[]), cls=None)
                self._scan_headers(mod, s.body)
                self._scan_headers(mod, s.orelse)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                self._scan(mod, mod, type(s)(items=s.items, body=[]), cls=None)
                self._scan_headers(mod, s.body)
            elif isinstance(s, ast.Try) or type(s).__name__ == "TryStar":
                for part in (s.body, s.orelse, s.finalbody, *[h.body for h in s.handlers]):
                    self._scan_headers(mod, part)

    def _scan_function(self, mod, q, fn, cls):
        self._scan(mod, q, fn, cls=cls)
        self._decorator_registration(mod, q, fn)
        if fn.decorator_list:
            self.stored.add(q)                   # 데코레이터에 넘겨진 함수 — 감싼 객체가 나중에 부른다(동적 호출과 잇는 근거)
        for dec in fn.decorator_list:
            callee = _dotted(dec.func if isinstance(dec, ast.Call) else dec)
            target = self._resolve_in_scope(mod, callee) if callee else None
            if not target and callee and "." in callee:
                target = self._resolve_in_scope(mod, callee.rsplit(".", 1)[0])   # @registry.register → registry
            if target:
                self.stored_into[q].add(self.defs[target].module)
            self._scan(mod, mod, dec, cls=None, calls_only=True, as_call=True)   # 데코레이터는 import 때 불린다
        self._import_time(mod, fn.args.defaults + [k for k in fn.args.kw_defaults if k])

    def _scan_class(self, mod, s, owner=None):
        cq = f"{owner or mod}.{s.name}"
        for b in s.body:
            if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._scan_function(mod, f"{cq}.{b.name}", b, cq)
            elif isinstance(b, ast.ClassDef):
                self._scan_class(mod, b, cq)
            else:
                self._scan(mod, cq, b, cls=cq)
                self._import_time(mod, [b])     # 클래스 본문은 import 때 실행된다
                if isinstance(b, (ast.Assign, ast.AnnAssign)) and b.value is not None:
                    # 클래스 속성의 값은 그 속성 자체도 쓴다 — size = property(get_size, set_size)면 obj.size가 get_size를 부른다
                    for t in (b.targets if isinstance(b, ast.Assign) else [b.target]):
                        for n in _target_names(t):
                            self._scan(mod, f"{cq}.{n}", b.value, cls=cq)
                    if isinstance(b.value, ast.Call):
                        self.dunder_users["__set_name__"].add(cq)   # 클래스 속성 = D() → 클래스를 만들 때 D.__set_name__
        for dec in s.decorator_list:
            self._scan(mod, cq, dec, cls=None)
            self._scan(mod, mod, dec, cls=None, calls_only=True, as_call=True)
        self._import_time(mod, s.bases + [k.value for k in s.keywords])

    def _scan_statement(self, mod, s):
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            self._import_edges(s, mod, mod)
            return
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._scan_function(mod, f"{mod}.{s.name}", s, None)
        elif isinstance(s, ast.ClassDef):
            self._scan_class(mod, s)
        elif isinstance(s, (ast.Assign, ast.AnnAssign)):
            targets = s.targets if isinstance(s, ast.Assign) else [s.target]
            names = [n for t in targets for n in _target_names(t)]
            if names == ["__all__"]:
                return                          # 내보낼 이름 목록 — 재노출은 _exported·aliases에서 따로 다룬다
            value = s.value if s.value is not None else s
            for n in names:
                self._scan(mod, f"{mod}.{n}", value, cls=None)
                self._rebinding(mod, n, value)
            if any(not isinstance(t, ast.Name) for t in targets):
                self._scan(mod, mod, s, cls=None)   # mailer.send = fake_send(몽키패치), os.environ[k] = v — 모듈이 실행
            self._import_time(mod, [value])
        else:
            self._scan(mod, mod, s, cls=None)  # 최상위 실행문(app.add_route(...) 등)은 모듈이 쓰는 것으로 본다

    def _import_time(self, mod, nodes):
        """import 때 실행되는 식(기본값·클래스 본문·최상위 대입의 값)을 모듈이 쓰는 것으로도 잇는다.
        호출·문법 특수 메서드는 그대로, 이름을 값으로 담기만 한 것은 약한 연결(import 참조) — 담았다가 바로 부를 수 있다
        ({f(): … for f in (func1, func2)})."""
        for n in nodes:
            if n is not None:
                self._scan(mod, mod, n, cls=None, calls_only=True)

    def _rebinding(self, mod, name, value):
        """`parse = deprecated(parse)`처럼 import한 이름을 감싸 같은 이름에 다시 담으면, 값 안의 parse는 자기 자신이 아니라
        import한 원래 정의다 → 원래 정의를 이 변수가 쓰는 것으로 잇는다(신뢰성 검토 §2-3 9번)."""
        imp = self.imports.get(mod, {}).get(name)
        if not imp or not any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(value)):
            return
        q = self.resolve(imp)
        self._link(q, f"{mod}.{name}", "resolved", "arg")

    def _decorator_registration(self, mod, q, node):
        """`@router.get("/x")`·`@app.route(...)`·`@registry.register`처럼 **객체의 메서드로 등록하는** 데코레이터 →
        그 객체가 이 함수를 쓰는 것으로 잇는다(요청이 오면 프레임워크가 부른다 — litellm list_tool_rest_api).
        감싸기만 하는 일반 함수 데코레이터(`@deprecated`)는 함수를 실행하지 않으므로 잇지 않는다."""
        if not FEATURES["registration"]:
            return
        for dec in node.decorator_list:
            base = dec.func if isinstance(dec, ast.Call) else dec
            dotted = _dotted(base)
            if not dotted or "." not in dotted:
                continue
            recv = self._resolve_in_scope(mod, dotted.rsplit(".", 1)[0])
            # 함수에 등록(@process.register(int) — singledispatch): 그 함수를 부르면 인자 종류에 따라 등록된 함수가 실행된다
            if recv and self.defs[recv].kind in ("variable", "class", "function", "method"):
                self._link(q, recv, "resolved", "route" if _is_route_decorator(dec) else "ref")

    def _scan(self, mod, user, node, cls, calls_only=False, as_call=False):
        is_func = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        local_imports, local_names, local_types, self_names = {}, set(), {}, set()
        annotated, weak_typed = set(), set()
        if is_func:
            a = node.args
            params = a.posonlyargs + a.args + a.kwonlyargs
            local_names |= {x.arg for x in params}
            local_names |= {x.arg for x in (a.vararg, a.kwarg) if x}
            for n in ast.walk(node):
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    local_imports.update({k: v for k, v in _import_targets(n, mod, self.trees[mod][2]).items() if k != "*"})
                elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    local_names.add(n.id)
            # 타입 표시가 있는 매개변수와 `x = C(...)`·`x = f()` 대입으로 지역 변수의 클래스를 안다
            for p in params:
                if p.annotation is not None:
                    c = self._class_of(mod, p.annotation, local_imports)
                    if c:
                        local_types[p.arg] = c
                        annotated.add(p.arg)    # 타입 표시는 강제되지 않는다 — 다른 객체일 수도 있어 같은 이름 추정도 함께 둔다
            d = self.defs.get(user)
            for n in ast.walk(node):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and d:
                    c = self.made_class(d, n.value)
                    if c:
                        local_types.setdefault(n.targets[0].id, c)
                        if FEATURES["ctor_external"] and self.external_class(c):
                            weak_typed.add(n.targets[0].id)
            if FEATURES["with_enter"] and d:
                for n in ast.walk(node):
                    if isinstance(n, (ast.With, ast.AsyncWith)):
                        for it in n.items:
                            if isinstance(it.optional_vars, ast.Name):
                                cs = self._value_classes(d, it.context_expr)
                                c = self._enter_class(cs.pop(), isinstance(n, ast.AsyncWith)) if len(cs) == 1 else None
                                if c:
                                    local_types.setdefault(it.optional_vars.id, c)
            local_alts = {}
            if FEATURES["types"]:
                for n in ast.walk(node):
                    if isinstance(n, ast.For) and isinstance(n.target, ast.Name):
                        it = _dotted(n.iter)
                        q = self._resolve_in_scope(mod, it, local_imports) if it else None
                        if q and self.defs[q].kind == "variable" and isinstance(getattr(self.defs[q].node, "value", None), (ast.List, ast.Tuple)):
                            vd = self.defs[q]
                            alts = [self._resolve_in_scope(vd.module, _dotted(e)) for e in vd.node.value.elts if _dotted(e)]
                            if alts and all(alts):
                                local_alts[n.target.id] = alts
            first = params[0].arg if params else None
            if cls and first in ("self", "cls", "mcs", "klass"):
                self_names = {first}
                local_types.pop(first, None)
        else:
            local_alts = {}
        v = _RefVisitor(self, mod, user, cls, local_imports, local_names - set(local_imports) - set(local_types),
                        local_types, self_names)
        v.local_alts = local_alts
        v.root = node if is_func else None
        v.calls_only = calls_only
        # import 때 실행되는 식에서 이름을 값으로 담기만 한 것은, 그 식에 호출이 있을 때만(담았다가 부를 수 있을 때만) 약하게 잇는다
        v.import_refs = calls_only and not as_call and any(isinstance(c, ast.Call) for c in ast.walk(node))
        v.annotated = annotated - {first} if is_func and self_names else annotated
        v.weak_typed = weak_typed - {first} if is_func and self_names else weak_typed
        if as_call:
            v.calls.add(id(node))                # 데코레이터 이름(@register)은 함수를 넘겨 부르는 호출이다
        v.visit(node)

    def _enter_class(self, cls, is_async=False):
        """`with cls(...) as v`에서 v의 클래스: __enter__(__aenter__)가 모든 return에서 self를 돌려주면 cls,
        돌려주는 클래스를 하나로 알면 그 클래스. __enter__가 색인에 없거나(바깥 패키지의 부모) 모르면 None(추정으로 남김)."""
        enter = self.lookup_attr(cls, "__aenter__" if is_async else "__enter__")
        d = self.defs.get(enter) if enter else None
        if d is None or not isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        rets = [n.value for n in _walk_own_body(d.node) if isinstance(n, ast.Return)]
        a = d.node.args
        first = (a.posonlyargs + a.args)[0].arg if (a.posonlyargs + a.args) else None
        if rets and first and all(isinstance(v, ast.Name) and v.id == first for v in rets):
            return cls
        cs = self.returns.get(enter, set())
        return next(iter(cs)) if len(cs) == 1 else None

    # ── 5. 고친 줄 → 정의 ────────────────────────────────
    def attr_names(self):
        """코드 안에서 속성으로 부르거나 문자열로 찾는 이름(x.name, getattr(x, "name")) 집합. 처음 부를 때 한 번 모은다."""
        if getattr(self, "_attr_names", None) is None:
            self._attr_names = set()
            for _, tree, _ in self.trees.values():
                for n in ast.walk(tree):
                    if isinstance(n, ast.Attribute):
                        self._attr_names.add(n.attr)
                    elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.isidentifier():
                        self._attr_names.add(n.value)
        return self._attr_names

    def defs_at(self, path, lines):
        """파일의 줄 번호들 → 그 줄을 품은 가장 안쪽 정의(메서드 > 클래스 > 함수·변수).
        - 데코레이터 줄은 그 정의의 줄이다
        - 같은 이름의 두 번째 정의(if/else·setter)도 그 이름으로 친다
        - 가장 안쪽이 여럿이면(A = B = {…}) 모두
        - 정의 밖의 최상위 실행문(app.add_url_rule(...)·_init())이면 모듈 자체 — import 때 실행되기 때문
        import 줄·빈 줄·주석만 바뀐 곳은 시작점으로 삼지 않는다."""
        rs = self.ranges.get(path, [])
        mod = next((m for m, (p, _, _) in self.trees.items() if p == path), None)
        out = set()
        blank = self.blank_lines.get(path, set())
        for ln in lines:
            if ln in blank:
                continue                         # 빈 줄·주석만 바뀐 줄은 동작을 바꾸지 않는다(설명대로 — 전에는 실제로 걸러지지 않았다)
            hit = [(e - s, q) for s, e, q in rs if s <= ln <= e and q in self.defs]
            if hit:
                best = min(span for span, _ in hit)
                out |= {q for span, q in hit if span == best}
            elif mod and any(s <= ln <= e for s, e in self.toplevel.get(path, ())):
                out.add(mod)
        return out


class _RefVisitor(ast.NodeVisitor):
    """한 정의 안의 참조를 모은다. 타입 표시·isinstance·except의 클래스 이름은 실행될 수 없는 언급이라 잇지 않는다
    (isinstance가 실행하는 특수 메서드·Protocol 속성은 따로 추정 연결, except는 메타클래스를 거치지 않음 — CPython
    errors.c의 PyType_IsSubtype, 3.9·3.12·3.14 확인)."""

    def __init__(self, idx, mod, user, cls, local_imports, local_names, local_types, self_names):
        self.idx, self.mod, self.user, self.cls = idx, mod, user, cls
        self.local_imports, self.local_names = local_imports, local_names
        self.local_types, self.self_names = local_types, self_names
        self.calls = set()                       # 호출되는 식(node id) — 호출인지 값으로 넘김인지 가른다
        self.args = set()                        # 다른 호출의 인자로 넘겨지는 식(node id)
        self.root = None                         # 지금 읽는 함수(기본값·데코레이터는 그 바깥 범위에서 실행된다)
        self.calls_only = False                  # import 때 실행되는 식: 호출은 그대로, 이름을 담기만 한 것은 약하게(import_refs)
        self.import_refs = False
        self.annotated = set()                   # 타입 표시로 클래스를 정한 매개변수
        self.weak_typed = set()                  # (ctor_external) 패키지 밖 부모를 둔 클래스로 만든 지역 변수
        self.guards = []                         # 지금 읽는 문장을 감싼 if 조건 [(조건식, 참 쪽인가)] — const_branch

    def _how(self, node):
        if id(node) in self.calls:
            return "call"
        return "arg" if id(node) in self.args else "ref"

    # 타입 표시는 보통 실행되지 않지만(언급만), 매개변수 타입 표시는 FastAPI가 요청 본문을 그 클래스로 검증하며 실행하고
    # 클래스 필드의 타입 표시는 pydantic이 실행한다 → 이 둘만 약한 연결(타입표시)로 잇는다(D-020: 제외보다 판단 불가가 이긴다).
    # 지역 변수 타입 표시는 잇지 않는다. 반환 타입 표시는 "객체를 돌려주는 함수"(강한 연결)로 따로 쓴다
    def visit_FunctionDef(self, node):
        outer = node is self.root
        if outer:
            # 데코레이터와 기본값은 함수 바깥 범위에서 실행된다 — `def f(x, find_user=find_user)`의 오른쪽은 매개변수가 아니라
            # 바깥의 find_user다(신뢰성 검토 §2-3 4번)
            saved = (self.local_names, self.local_types)
            self.local_names, self.local_types = set(), {}
        for d in node.decorator_list:
            self.visit(d)
        for x in node.args.defaults + [k for k in node.args.kw_defaults if k is not None]:
            self.visit(x)
        if outer and FEATURES["depends_direct"]:
            self._depends_defaults(node)
        if outer:
            self.local_names, self.local_types = saved
            # 이 함수 안에서 이름으로 직접 부르는 것 — 안쪽 함수가 여기 있으면 그 몸통은 실제로 실행된다
            # 다른 안쪽 함수 몸통의 호출은 세지 않는다(gradio create_app: 라우트 함수 안의 `await file(...)`)
            self.direct_called = {n.func.id for n in _walk_own_body(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            if FEATURES["returned_closure"]:
                # 돌려주는 안쪽 함수는 받은 쪽이 부르려고 만든 것이다(werkzeug get_package_loader의 loader, 데코레이터의 wrapper)
                self.direct_called |= {n.value.id for n in _walk_own_body(node) if isinstance(n, ast.Return) and isinstance(n.value, ast.Name)}
        a = node.args
        for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
            if arg.annotation is not None:
                self._annotation(arg.annotation)
        # 라우트로 등록한 안쪽 함수는 바깥 함수가 앱을 만들면 요청으로 실행된다(gradio create_app의 /file= 처리 함수)
        inner = (not outer and node.name not in getattr(self, "direct_called", ())
                 and not any(_is_route_decorator(x) for x in node.decorator_list))
        self.idx._nested += inner               # 콜백·라우트로 넘겨지는 안쪽 함수 — 몸통의 연결에 표시(nested_weak)
        try:
            for s in node.body:
                self.visit(s)
        finally:
            self.idx._nested -= inner

    visit_AsyncFunctionDef = visit_FunctionDef

    def _depends_defaults(self, fn):
        """`def route(user=Depends(check))` — 프레임워크가 요청을 처리할 때만 check를 실행해 user를 채운다(depends_direct)."""
        a = fn.args
        pos = a.posonlyargs + a.args
        pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
        for prm, dv in pairs:
            if not (isinstance(dv, ast.Call) and dv.args and (_dotted(dv.func) or "").rsplit(".", 1)[-1] in ("Depends", "Security")):
                continue
            f = _dotted(dv.args[0])
            q = self.idx._resolve_in_scope(self.mod, f, self.local_imports) if f else None
            if q:
                self.idx.depends[self.user].setdefault(q, set()).add(prm.arg)

    def _record_passed(self, node):
        """부르는 곳이 채운 매개변수 이름(depends_direct). *args·**kwargs로 넘기면 무엇을 채웠는지 몰라 None."""
        d = _dotted(node.func)
        if not d or d.split(".")[0] in self.local_names | self.self_names:
            return
        q = self.idx._resolve_in_scope(self.mod, d, self.local_imports)
        fn = self.idx.defs.get(q)
        if fn is None or fn.kind not in ("function", "method") or not isinstance(fn.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if any(isinstance(x, ast.Starred) for x in node.args) or any(k.arg is None for k in node.keywords):
            self.idx.passed[(q, self.user)].append(None)
            return
        a = fn.node.args
        pos = a.posonlyargs + a.args
        if fn.kind == "method" and isinstance(node.func, ast.Attribute) and pos:
            pos = pos[1:]
        given = {p.arg for p, _ in zip(pos, node.args)} | {k.arg for k in node.keywords}
        self.idx.passed[(q, self.user)].append(given)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.visit(node.value)
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)
        elif self.cls and self.user == self.cls:
            self._annotation(node.annotation)    # 클래스 본문의 필드 선언(pydantic 모델 필드)

    def _annotation(self, node):
        """타입 표시 안의 이름(Optional[X]·list[X]·"X" 포함) → 약한 연결."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return
        dotted = _dotted(node)
        if dotted:
            if dotted.split(".")[0] not in self.local_names:
                q = self.idx._resolve_in_scope(self.mod, dotted, self.local_imports)
                self.idx._link(q, self.user, "annotation", "ref")
            return
        for child in ast.iter_child_nodes(node):
            self._annotation(child)

    def visit_arg(self, node):
        return

    def visit_ExceptHandler(self, node):
        for s in node.body:
            self.visit(s)

    def visit_Call(self, node):
        if FEATURES["const_branch"]:
            self._record_callsite(node)
        if FEATURES["depends_direct"]:
            self._record_passed(node)
        f = node.func
        if (isinstance(f, ast.Attribute) and f.attr in ("format", "format_map") and isinstance(f.value, ast.Constant)
                and isinstance(f.value.value, str)
                and (any(k.arg is None and _namespace_call(k.value) for k in node.keywords)
                     or (f.attr == "format_map" and node.args and _namespace_call(node.args[0])))):
            self._format_keys(re.findall(r"\{([A-Za-z_]\w*)", f.value.value))   # "{host}".format(**locals())
        fname = node.func.id if isinstance(node.func, ast.Name) else None
        if fname in ("isinstance", "issubclass") and fname not in self.local_names:
            if node.args:
                self.visit(node.args[0])
            # 종류 검사는 클래스 코드를 실행하지 않지만, 메타클래스의 __instancecheck__·__subclasscheck__와
            # ABC의 __subclasshook__는 검사할 때 실행된다 → 그 이름의 메서드 전부와 추정 연결(D-022)
            for name in ("__instancecheck__", "__subclasscheck__", "__subclasshook__"):
                self.idx.dunder_users[name].add(self.user)
            if len(node.args) > 1:
                self._type_check(node.args[1])
            return
        if fname in ("getattr", "hasattr") and fname not in self.local_names:
            self._attr_unknown()                # getattr(x, "foo")도 x.foo와 같다
        if (fname in ("setattr", "delattr") and fname not in self.local_names) or (_dotted(node.func) or "") in ("object.__setattr__", "object.__delattr__"):
            self._any(*(("__setattr__", "__set__") if "set" in (fname or _dotted(node.func)) else ("__delattr__", "__delete__")))
        if fname in ("eval", "exec", "compile") and fname not in self.local_names and node.args \
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            try:                                 # eval("func()") — 글자 그대로인 코드는 읽어서 같은 정의가 쓰는 것으로 본다
                self.visit(ast.parse(node.args[0].value, mode="exec"))
            except (SyntaxError, ValueError, RecursionError):
                pass
        if fname in BUILTIN_DUNDER and fname not in self.local_names and node.args:
            self._dunder(BUILTIN_DUNDER[fname], node.args[0])
            if fname == "str":
                self._dunder("__repr__", node.args[0])   # __str__이 없으면 __repr__
        self._construct_self(node)
        self._syntax_calls(node, fname)
        self._stored_into(node)
        self._registration_call(node)
        self.calls.add(id(node.func))
        self.args |= {id(a) for a in node.args} | {id(k.value) for k in node.keywords}
        self.generic_visit(node)

    def _construct_self(self, node):
        """클래스 안에서 자기 클래스로 객체를 만드는 호출: cls(...)·type(self)(...)·self.__class__(...).
        cls는 하위 클래스일 수도 있으므로(Sub.create()가 부모의 classmethod를 물려받음) 하위 클래스까지 잇는다.
        self(...)는 객체를 부르는 것이라 __call__(신뢰성 검토 §2-3 1번)."""
        f, idx = node.func, self.idx
        if not self.cls:
            return
        own = (isinstance(f, ast.Name) and f.id in self.self_names and f.id != "self"
               or isinstance(f, ast.Call) and isinstance(f.func, ast.Name) and f.func.id == "type" and len(f.args) == 1
               and isinstance(f.args[0], ast.Name) and f.args[0].id in self.self_names
               or isinstance(f, ast.Attribute) and f.attr == "__class__" and isinstance(f.value, ast.Name) and f.value.id in self.self_names)
        if own:
            # 메타클래스의 메서드 안 cls()는 그 메타클래스를 쓰는 클래스로 객체를 만든다(Meta.create → Model())
            family, todo = [], [self.cls] + list(_meta_classes(idx, self.cls))
            while todo:
                c = todo.pop()
                if c not in family:
                    family.append(c)
                    todo += idx.subclasses.get(c, [])
            for c in family:
                idx._link(c, self.user, "resolved", "call")
        elif isinstance(f, ast.Name) and f.id == "self" and "self" in self.self_names:
            self._dunder("__call__", f)

    def _stored_into(self, node):
        """함수를 다른 호출의 인자로 넘기면(register("upload", f), app.add_handler(f)) 받은 쪽 모듈을 적어 둔다."""
        idx = self.idx
        callee = _dotted(node.func)
        if not callee or callee.split(".")[0] in self.local_names:
            return
        target = idx._resolve_in_scope(self.mod, callee, self.local_imports)
        if not target and "." in callee:
            target = idx._resolve_in_scope(self.mod, callee.rsplit(".", 1)[0], self.local_imports)
        if not target:
            return                               # 패키지 밖(threading.Thread, sorted 등) — 거기서 부르는 연결은 이미 강하게 있다
        for a in list(node.args) + [k.value for k in node.keywords]:
            d = _dotted(a)
            if not d or d.split(".")[0] in self.local_names:
                continue
            q = idx._resolve_in_scope(self.mod, d, self.local_imports) or idx._instance_method(self.mod, d)
            if q and idx.defs[q].kind in ("function", "method"):
                idx.stored_into[q].add(idx.defs[target].module)

    def _iterate(self, operand, is_async=False):
        for name in (("__aiter__", "__anext__") if is_async else ("__iter__", "__next__")):
            self._dunder(name, operand)

    def _truth(self, test):
        """참·거짓 판정(if x, while x, not x, x and y) → x.__bool__, 없으면 __len__."""
        for t in (test.values if isinstance(test, ast.BoolOp) else [test]):
            if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
                t = t.operand
            if isinstance(t, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)):
                self._dunder("__bool__", t)
                self._dunder("__len__", t)

    def _any(self, *names):
        """대상을 알 수 없는 특수 메서드 사용(sorted가 원소의 __lt__를 부르는 것 등) — 그 이름의 메서드 전부와 추정 연결."""
        for n in names:
            self.idx.dunder_users[n].add(self.user)

    def _syntax_calls(self, node, fname):
        """이름으로 부르지 않아도 함수가 대신 부르는 특수 메서드(신뢰성 검토 §2-2):
        list(x)·sorted(x) 등은 __iter__·__next__, sorted·min·max는 비교, print·format·로그는 __str__·__format__,
        open(p)는 __fspath__, pickle·copy는 __reduce__·__deepcopy__ 등, range(i)는 __index__."""
        args = node.args
        dotted = _dotted(node.func) or ""
        if dotted.startswith("itertools.") or dotted in ITER_DOTTED:
            for a in args:
                self._iterate(a)
                if dotted in ("bytes", "bytearray"):
                    self._dunder("__len__", a)
                    self._dunder("__length_hint__", a)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "extend" and args:
            for n in ("__iter__", "__next__", "__len__", "__length_hint__"):   # list.extend(x)
                self._dunder(n, args[0])
        if fname == "reversed" and args:
            for n in ("__len__", "__getitem__"):  # __reversed__가 없으면 len과 []로 거꾸로 읽는다
                self._dunder(n, args[0])
        if (isinstance(node.func, ast.Call) and isinstance(node.func.func, ast.Name) and node.func.func.id == "type"
                and len(node.func.args) == 1 and not (isinstance(node.func.args[0], ast.Name) and node.func.args[0].id in self.self_names)):
            self._any("__init__", "__new__")     # type(x)(...) — x의 클래스로 객체를 만든다(클래스를 모름)
        if dotted.rsplit(".", 1)[-1] == "closing" and args:
            self.idx._guess("close", self.user)  # contextlib.closing(x) → with을 나갈 때 x.close()
        if fname and fname not in self.local_names:
            if fname in ITER_FUNCS:
                for a in (args[1:] if fname in ("map", "filter") else args):
                    self._iterate(a)
                    if fname in ("list", "tuple", "set", "frozenset", "dict"):
                        self._dunder("__len__", a)          # 미리 크기를 잡으려고 len·length_hint를 부른다
                        self._dunder("__length_hint__", a)
            if fname in ("sorted", "min", "max"):
                self._any("__lt__", "__gt__", "__le__", "__ge__")
            if fname == "print":
                for a in args:
                    self._dunder("__str__", a)
            if fname in ("range", "bin", "hex", "oct") and args:
                for a in args:
                    self._dunder("__index__", a)
        for a in args:
            if isinstance(a, ast.Starred):
                self._iterate(a.value)
        for k in node.keywords:
            if k.arg is None:                    # f(**x) → x.keys()·x[k]
                self._dunder("__getitem__", k.value)
                self.idx._guess("keys", self.user)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if attr == "join" and args:
            self._iterate(args[0])
        if attr == "sort":
            self._any("__lt__", "__gt__", "__le__", "__ge__")
        if attr == "format":
            for a in args + [k.value for k in node.keywords]:
                self._dunder("__format__", a)
                self._dunder("__str__", a)
                self._dunder("__repr__", a)
            fmt = node.func.value
            if isinstance(fmt, ast.Constant) and isinstance(fmt.value, str):   # "{0.name}".format(user) → user.name
                try:
                    fields = [f for _, f, _, _ in string.Formatter().parse(fmt.value) if f]
                except ValueError:
                    fields = []
                for f in fields:
                    for a in re.findall(r"\.(\w+)", f):
                        self.idx._guess(a, self.user)
                    if "." in f:
                        self._attr_unknown()
        if attr in LOG_METHODS and len(args) > 1:
            for a in args[1:]:
                self._dunder("__str__", a)
                self._dunder("__repr__", a)
        if args and (dotted in FSPATH_FUNCS or dotted.startswith("os.path.")):
            self._dunder("__fspath__", args[0])
        if args and dotted.rsplit(".", 1)[-1] in ("dumps", "dump") and dotted.split(".")[0] in ("pickle", "cPickle", "cloudpickle", "dill"):
            for n in ("__reduce_ex__", "__reduce__", "__getstate__"):
                self._dunder(n, args[0])
        if args and dotted in ("copy.copy", "copy.deepcopy"):
            for n in (("__deepcopy__",) if dotted.endswith("deepcopy") else ("__copy__",)) + ("__reduce_ex__", "__reduce__"):
                self._dunder(n, args[0])

    def _type_check(self, node):
        """isinstance의 두 번째 인자. 클래스 이름(과 그 튜플)은 검사용 언급이라 잇지 않는다. 그 밖의 식은 실행된다
        (get_types() 호출, self.allowed 속성 읽기 → property일 수 있음) → 보통 식처럼 읽는다.
        Protocol 클래스면 파이썬 3.11 이하는 검사하며 객체의 같은 이름 속성을 hasattr로 실제로 읽는다(property·
        __getattr__ 실행, CPython typing.py 3.9·3.11 확인. 3.12부터는 getattr_static이라 실행 안 함) → 사용자가 어느
        버전을 쓸지 모르므로 멤버 이름마다 추정 연결(D-022)."""
        idx = self.idx
        for e in (node.elts if isinstance(node, ast.Tuple) else [node]):
            dotted = _dotted(e)
            if not dotted:
                self.visit(e)
                continue
            if dotted.split(".")[0] in self.local_names | self.self_names:
                if isinstance(e, ast.Attribute):
                    self.visit(e)               # 지역 변수·self의 속성 읽기 — property면 실행된다
                continue
            q = idx._resolve_in_scope(self.mod, dotted, self.local_imports)
            if q and idx.defs[q].kind == "class":
                members = idx.protocol_members(q)
                for m in members:
                    idx._guess(m, self.user)
                if members:
                    idx.dunder_users["__getattr__"].add(self.user)
            elif isinstance(e, ast.Attribute):
                self.visit(e)

    def _registration_call(self, node):
        """`app.include_router(router)`·`app.add_exception_handler(E, handler)`처럼 모듈 수준 객체(app)의 메서드에
        정의를 넘기면, 그 객체가 넘겨받은 정의를 쓰는 것으로 잇는다(등록 — 프레임워크가 나중에 부른다)."""
        if not FEATURES["registration"] or not isinstance(node.func, ast.Attribute):
            return
        recv_dotted = _dotted(node.func.value)
        if not recv_dotted or recv_dotted.split(".")[0] in self.local_names | self.self_names:
            return
        idx = self.idx
        recv = idx._resolve_in_scope(self.mod, recv_dotted, self.local_imports)
        if not recv or idx.defs[recv].kind != "variable":
            return
        for arg in list(node.args) + [k.value for k in node.keywords]:
            dotted = _dotted(arg)
            if not dotted or dotted.split(".")[0] in self.local_names:
                continue
            q = idx._resolve_in_scope(self.mod, dotted, self.local_imports)
            if q and idx.defs[q].kind in ("function", "method", "class"):
                idx._link(q, recv, "resolved", "arg")
            elif q and idx.defs[q].kind == "variable":
                # 변수(객체·데이터)를 넘긴 경우: 등록처럼 보이는 메서드(include_router·add_middleware·mount 등)일 때만 강하게 잇는다.
                # 그 밖의 메서드(S.convert(x)·ZZ.from_sympy(x))에 데이터를 넘긴 것까지 "S가 x를 실행에 쓴다"로 이으면
                # 없는 실행 경로가 생긴다(본시험 잘못 연결 3개) → 지우지 않고 약한 연결로 남긴다
                verb = node.func.attr.lower()
                idx._link(q, recv, "resolved", "arg" if verb.startswith(REGISTER_PREFIXES) else "reg_data")

    def visit_Compare(self, node):
        for op, right in zip(node.ops, node.comparators):
            name = COMPARE_DUNDER.get(type(op))
            if name:
                self._dunder(name, right if name == "__contains__" else node.left)
            if isinstance(op, (ast.In, ast.NotIn)):
                self._iterate(right)             # __contains__가 없으면 __iter__로 찾는다
                self._dunder("__hash__", node.left)   # 집합·딕셔너리에서 찾으면 __hash__
        self.generic_visit(node)

    def visit_FormattedValue(self, node):
        self._dunder("__format__", node.value)
        self._dunder("__str__", node.value)
        if node.conversion in (ord("r"), ord("a")):   # f"{x!r}"·f"{x=}"는 __repr__
            self._dunder("__repr__", node.value)
        self.generic_visit(node)

    def visit_Delete(self, node):
        for t in node.targets:
            if isinstance(t, ast.Name):
                self._dunder("__del__", t)       # 마지막 참조가 사라지면 __del__
        self.generic_visit(node)

    def visit_For(self, node):
        self._iterate(node.iter)
        self.generic_visit(node)

    def visit_AsyncFor(self, node):
        self._iterate(node.iter, is_async=True)
        self.generic_visit(node)

    def visit_comprehension(self, node):
        self._iterate(node.iter, is_async=bool(node.is_async))
        for cond in node.ifs:
            self._truth(cond)
        self.generic_visit(node)

    def _visit_comp(self, node):
        """[f(i) for i in …]의 i는 대괄호 안에서만 산다(파이썬 3) — 바깥의 같은 이름 변수로 잇지 않는다.
        함수 안에서는 원래 지역 이름으로 모였고, 모듈 최상위 변수의 값에서 바깥 변수로 잘못 잇던 것을 막는다(본시험 잘못 연결).
        평범한 for 문 변수는 반복 뒤에도 남으므로 그대로 둔다."""
        names = {n.id for g in node.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)}
        saved = self.local_names
        self.local_names = saved | names
        try:
            self.generic_visit(node)
        finally:
            self.local_names = saved

    visit_ListComp = visit_SetComp = visit_GeneratorExp = visit_DictComp = _visit_comp

    def visit_If(self, node):
        self._truth(node.test)
        if not FEATURES["const_branch"] or not isinstance(node, ast.If):
            self.generic_visit(node)
            return
        self.visit(node.test)
        for branch, body in ((True, node.body), (False, node.orelse)):
            self.guards.append((node.test, branch))
            try:
                for s in body:
                    self.visit(s)
            finally:
                self.guards.pop()

    def _site_guard(self):
        """지금 위치를 감싼 if 조건 중 이 함수의 매개변수를 바로 검사하는 것만 — (종류, 매개변수, 참이어야 하는가[, 값]) 묶음."""
        root = self.root
        if not isinstance(root, (ast.FunctionDef, ast.AsyncFunctionDef)) or not self.guards:
            return ()
        a = root.args
        params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
        out = []
        for test, branch in self.guards:
            out += _param_conds(test, branch, params)
        return tuple(out)

    def _record_callsite(self, node):
        """부르는 곳 기록(const_branch): 불리는 함수를 이름으로 풀 수 있을 때만. 못 풀면 기록하지 않는다(따지지 않음)."""
        d = _dotted(node.func)
        if not d or d.split(".")[0] in self.local_names | self.self_names:
            return
        q = self.idx._resolve_in_scope(self.mod, d, self.local_imports)
        fn = self.idx.defs.get(q)
        if fn is None or fn.kind not in ("function", "method"):
            return
        bound = fn.kind == "method" and isinstance(node.func, ast.Attribute)
        self.idx.callsites[(q, self.user)].append((self._site_guard(), _call_consts(fn.node, node, bound)))

    visit_While = visit_If
    visit_IfExp = visit_If
    visit_Assert = visit_If

    def visit_BoolOp(self, node):
        self._truth(node)
        self.generic_visit(node)

    def visit_Await(self, node):
        self._dunder("__await__", node.value)
        self.generic_visit(node)

    def visit_YieldFrom(self, node):
        self._iterate(node.value)
        self.generic_visit(node)

    def visit_Starred(self, node):
        if isinstance(node.ctx, ast.Load):
            self._iterate(node.value)            # [*x], f(*x)
            self._dunder("__len__", node.value)
            self._dunder("__length_hint__", node.value)
        self.generic_visit(node)

    def visit_Assign(self, node):
        if any(isinstance(t, (ast.Tuple, ast.List)) for t in node.targets):
            self._iterate(node.value)            # a, b = x
        self._patch(node)
        self.generic_visit(node)

    def _patch(self, node):
        """몽키패치: Greeter.greet = loud_greet, mailer.send = fake_send → 원래 이름을 부르면 새 함수가 실행될 수 있다(약한 연결)."""
        val = _dotted(node.value)
        new = self.idx._resolve_in_scope(self.mod, val, self.local_imports) if val and val.split(".")[0] not in self.local_names else None
        if not new or self.idx.defs[new].kind not in ("function", "method"):
            return
        for t in node.targets:
            if isinstance(t, ast.Attribute):
                old_path = _dotted(t)
                old = self.idx._resolve_in_scope(self.mod, old_path, self.local_imports) if old_path and old_path.split(".")[0] not in self.local_names else None
                if old and old != new:
                    self.idx._link(new, old, "patch", "call")

    def visit_Dict(self, node):
        for k in node.keys:
            if k is not None:                    # {**x}의 x는 아래 generic_visit에서 읽는다
                self._dunder("__hash__", k)
        self.generic_visit(node)

    def visit_Set(self, node):
        for e in node.elts:
            self._dunder("__hash__", e)
        self.generic_visit(node)

    def visit_Match(self, node):
        """match 문: 클래스 패턴은 isinstance처럼 검사하고 키워드 속성을 읽는다, 매핑·시퀀스 패턴은 [], len을 쓴다."""
        for case in node.cases:
            for p in ast.walk(case.pattern):
                if isinstance(p, ast.MatchClass):
                    self._any("__instancecheck__", "__subclasscheck__", "__subclasshook__")
                    for a in p.kwd_attrs:
                        self.idx._guess(a, self.user)
                    if p.kwd_attrs or p.patterns:
                        self._attr_unknown()
                elif isinstance(p, ast.MatchMapping):
                    self._dunder("__getitem__", node.subject)
                    self.idx._guess("get", self.user)
                    self.idx._guess("keys", self.user)
                elif isinstance(p, ast.MatchSequence):
                    for n in ("__len__", "__getitem__"):
                        self._dunder(n, node.subject)
                    self._iterate(node.subject)
                elif isinstance(p, ast.MatchValue):
                    self._dunder("__eq__", node.subject)
        self.generic_visit(node)

    def visit_Import(self, node):
        self.idx._import_edges(node, self.mod, self.user)   # 함수 안 import — 그 함수가 불릴 때 모듈 최상위 코드가 실행된다

    visit_ImportFrom = visit_Import

    def visit_With(self, node):
        for item in node.items:
            self._dunder("__enter__", item.context_expr)
            self._dunder("__exit__", item.context_expr)
        self.generic_visit(node)

    def visit_AsyncWith(self, node):
        for item in node.items:
            self._dunder("__aenter__", item.context_expr)
            self._dunder("__aexit__", item.context_expr)
        self.generic_visit(node)

    def _dunder(self, name, operand):
        """특수 메서드 대응표: float(x) → x.__float__. x의 클래스를 알면 확정, 모르면 그 이름의 메서드 전부로 추정."""
        idx = self.idx
        if isinstance(operand, (ast.Constant, ast.JoinedStr, ast.List, ast.Tuple, ast.Dict, ast.Set,
                                ast.ListComp, ast.DictComp, ast.SetComp)):
            return                              # 문자열·숫자·목록 같은 내장 타입 — 패키지의 특수 메서드가 아니다
        cls = None
        if isinstance(operand, ast.Name) and operand.id in self.self_names:
            cls = self.cls
        elif isinstance(operand, ast.Name) and operand.id in self.local_types:
            cls = self.local_types[operand.id]
        elif isinstance(operand, ast.Call) and _dotted(operand.func) and _dotted(operand.func).split(".")[0] not in self.local_names:
            q = idx._resolve_in_scope(self.mod, _dotted(operand.func), self.local_imports)   # with Session() — 바로 만든 객체
            if q and idx.defs[q].kind == "class":
                cls = q
            elif q and len(idx.returns.get(q, ())) == 1:
                cls = next(iter(idx.returns[q]))
        if cls:
            idx._link(idx.lookup_attr(cls, name), self.user, "resolved")
            self._overrides(cls, name)
        if not cls or (isinstance(operand, ast.Name) and operand.id in self.annotated):
            idx.dunder_users[name].add(self.user)   # 그 이름의 메서드 전부와 추정 연결(_steps에서 꺼내 씀)

    def visit_Subscript(self, node):
        self._dunder(SUBSCRIPT_DUNDER.get(type(node.ctx), "__getitem__"), node.value)
        if isinstance(node.ctx, ast.Load):
            self._dunder("__missing__", node.value)          # dict 하위 클래스의 없는 키
            self._dunder("__class_getitem__", node.value)    # C[int]
        if not isinstance(node.slice, (ast.Slice, ast.Tuple, ast.Constant)):
            self._dunder("__index__", node.slice)            # xs[i]
            self._dunder("__hash__", node.slice)             # d[key]
        self.generic_visit(node)

    def visit_BinOp(self, node):
        n = BINOP_DUNDER.get(type(node.op))
        str_fmt = isinstance(node.op, ast.Mod) and isinstance(node.left, (ast.JoinedStr, ast.Constant)) \
            and isinstance(getattr(node.left, "value", ""), str)
        if n and not str_fmt:
            # "형식 %s" % x는 str이 처리한다 — x의 __rmod__는 불리지 않는다(본시험 잘못 연결). 아래 __str__·__repr__만 잇는다
            self._dunder(f"__{n}__", node.left)
            self._dunder(f"__r{n}__", node.right)
        if isinstance(node.op, ast.Mod) and not (isinstance(node.left, ast.Constant) and isinstance(node.left.value, (int, float))):
            for v in (node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]):   # fmt % x(형식이 변수여도)
                self._dunder("__str__", v)       # "%s" % x
                self._dunder("__repr__", v)
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and _namespace_call(node.right):
                self._format_keys(re.findall(r"%\(([A-Za-z_]\w*)\)", node.left.value))
        self.generic_visit(node)

    def _format_keys(self, keys):
        """"%(IPv6address)s" % locals()·"{host}".format(**globals()) — 문자열 안의 이름으로 변수를 읽는다.
        소스에 이름이 그대로 적혀 있으므로 그 이름을 쓰는 곳으로 잇는다(모의고사 1회차 진짜 누락: oauthlib uri_validate)."""
        for k in dict.fromkeys(keys):
            if k in self.local_names:
                continue                         # 함수 지역 변수 — 패키지 정의가 아니다
            q = None
            if self.cls and self.root is None and f"{self.cls}.{k}" in self.idx.defs:
                q = f"{self.cls}.{k}"
            self.idx._link(q or self.idx._resolve_in_scope(self.mod, k, self.local_imports), self.user, "resolved", "ref")

    def visit_AugAssign(self, node):
        n = BINOP_DUNDER.get(type(node.op))
        if n:
            self._dunder(f"__i{n}__", node.target)
            self._dunder(f"__{n}__", node.target)
            self._dunder(f"__r{n}__", node.value)
        self.generic_visit(node)

    def visit_UnaryOp(self, node):
        if type(node.op) in UNARY_DUNDER:
            self._dunder(UNARY_DUNDER[type(node.op)], node.operand)
        if isinstance(node.op, ast.Not):
            self._truth(node.operand)
        self.generic_visit(node)

    def visit_Name(self, node):
        if self.calls_only and id(node) not in self.calls:
            if self.import_refs and isinstance(node.ctx, ast.Load):
                self.idx._link(self.idx._resolve_in_scope(self.mod, node.id, self.local_imports), self.user, "import_ref", "ref")
            return
        if isinstance(node.ctx, ast.Load) and node.id not in self.local_names and node.id not in self.local_types:
            q = None
            if self.cls and self.root is None and f"{self.cls}.{node.id}" in self.idx.defs:
                q = f"{self.cls}.{node.id}"      # 클래스 본문에서는 그 클래스에 정의된 이름이 먼저다(size = property(get_size))
            q = q or self.idx._resolve_in_scope(self.mod, node.id, self.local_imports)
            self.idx._link(q, self.user, "resolved", self._how(node))
            if q is None:
                self._module_getattr(self.idx.imports.get(self.mod, {}).get(node.id))

    def _module_getattr(self, path):
        """from api import thing에서 thing이 없으면 그 모듈의 __getattr__(name)이 불린다(모듈 수준 지연 노출)."""
        if not path:
            return
        parts = path.split(".")
        for i in range(len(parts) - 1, 0, -1):
            m = ".".join(parts[:i])
            if m in self.idx.trees:
                self.idx._link(f"{m}.__getattr__" if f"{m}.__getattr__" in self.idx.defs else None, self.user, "resolved")
                return

    def _attr_write(self, node):
        """x.a = v → __setattr__(그리고 a가 서술자면 __set__), del x.a → __delattr__·__delete__."""
        names = ("__setattr__", "__set__") if isinstance(node.ctx, ast.Store) else ("__delattr__", "__delete__")
        base, cls = node.value, None
        if isinstance(base, ast.Name) and base.id in self.self_names:
            cls = self.cls
        elif isinstance(base, ast.Name) and base.id in self.local_types:
            cls = self.local_types[base.id]
        if cls:
            self.idx._link(self.idx.lookup_attr(cls, names[0]), self.user, "resolved")
            self._overrides(cls, names[0])
            self._any(names[1])
        else:
            self._any(*names)

    def visit_Attribute(self, node):
        if self.calls_only and id(node) not in self.calls:
            d = _dotted(node)
            if self.import_refs and d and d.split(".")[0] not in self.local_names | self.self_names:
                self.idx._link(self.idx._resolve_in_scope(self.mod, d, self.local_imports), self.user, "import_ref", "ref")
            if not d:
                self.generic_visit(node)         # f().x처럼 안에 호출이 있으면 그 호출은 읽는다
            return
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._attr_write(node)
        attrs, base = [], node
        while isinstance(base, ast.Attribute):
            attrs.append(base.attr)
            base = base.value
        attrs.reverse()
        idx, how = self.idx, self._how(node)
        if isinstance(base, ast.Name) and base.id in self.self_names and self.cls:
            self._chain(self.cls, attrs, how, overrides=True, via_self=True)
            return
        if isinstance(base, ast.Name) and base.id in self.local_types:
            self._chain(self.local_types[base.id], attrs, how, overrides=True)
            if base.id in self.annotated or base.id in self.weak_typed:   # 타입 표시는 강제되지 않는다 — 다른 클래스의 같은 이름도 약하게
                for a in attrs:
                    idx._guess(a, self.user, how)
            if base.id in self.weak_typed:       # 예전(클래스를 모를 때)과 같게 __getattr__ 등 추정도
                self._attr_unknown()
            return
        if isinstance(base, ast.Name) and base.id in getattr(self, "local_alts", {}):
            # 반복문 변수가 모듈 목록의 원소 — 목록에 든 모듈 각각의 같은 이름을 확정으로 잇는다(vllm CMD_MODULES)
            for alt in self.local_alts[base.id]:
                idx._link(idx.resolve(".".join([alt] + attrs)), self.user, "resolved", how)
            return
        if isinstance(base, ast.Call) and isinstance(base.func, ast.Name) and base.func.id == "super" and self.cls:
            for b in idx.bases.get(self.cls, []):
                idx._link(idx.lookup_attr(b, attrs[0]), self.user, "resolved", how)
                if len(attrs) == 1 and how == "call" and idx.lookup_attr(b, attrs[0]):
                    idx.self_calls.add((idx.lookup_attr(b, attrs[0]), self.user))   # super().f() — 받는 객체가 self
            # 다중 상속에서 super()는 객체의 실제 클래스 MRO에서 다음 클래스로 간다 — 하위 클래스가 함께 상속한 형제 클래스(약하게)
            for sib in _mro_siblings(idx, self.cls):
                idx._link(idx.lookup_attr(sib, attrs[0]), self.user, "guess", how)
            for a in attrs[1:]:
                idx._guess(a, self.user, how)
            if attrs[1:]:
                self._attr_unknown()
            self.generic_visit(base)
            return
        if isinstance(base, ast.Call) and FEATURES["call_attr"] and self.user in idx.defs:
            # C().m() — 만든 객체의 클래스를 알면 x = C(); x.m()과 같게 확정으로 잇는다(만드는 호출 자체는 아래에서 읽는다)
            c = idx.made_class(idx.defs[self.user], base)
            if c:
                self._chain(c, attrs, how, overrides=True)
                if FEATURES["ctor_external"] and idx.external_class(c):
                    # 패키지 밖 부모·메타클래스 — 다른 객체가 나올 수 있어 예전의 같은 이름 추정도 남긴다
                    for a in attrs:
                        idx._guess(a, self.user, how)
                    self._attr_unknown()
                self.visit(base)
                return
        if isinstance(base, ast.Name) and base.id not in self.local_names:
            # 가장 긴 풀리는 경로까지 확정으로 잇고, 그 뒤(인스턴스의 속성 등)는 추정
            resolved_upto = 0
            for i in range(len(attrs), -1, -1):
                q = idx._resolve_in_scope(self.mod, ".".join([base.id] + attrs[:i]), self.local_imports)
                if q:
                    idx._link(q, self.user, "resolved", how if i == len(attrs) else "ref")
                    resolved_upto = i
                    break
            for a in attrs[resolved_upto:]:
                idx._guess(a, self.user, how)
            if resolved_upto < len(attrs):
                self._attr_unknown()
                head = idx._resolve_in_scope(self.mod, ".".join([base.id] + attrs[:resolved_upto]), self.local_imports) if resolved_upto else \
                    idx._resolve_in_scope(self.mod, base.id, self.local_imports)
                if head and idx.defs[head].kind == "module" and f"{head}.__getattr__" in idx.defs:
                    idx._link(f"{head}.__getattr__", self.user, "resolved")   # api.missing → api.__getattr__("missing")
            return
        for a in attrs:
            idx._guess(a, self.user, how)
        self._attr_unknown()
        self.visit(base)

    def _attr_unknown(self):
        """종류를 모르는 객체의 속성 읽기(x.foo). 그 객체에 foo가 없으면 클래스의 __getattr__가, 언제나
        __getattribute__가 대신 실행된다 → 그 이름의 메서드 전부와 추정 연결(추적이 닿을 때 꺼내 씀, D-023)."""
        for name in ("__getattr__", "__getattribute__", "__get__"):   # 속성이 서술자면 그 클래스의 __get__
            self.idx.dunder_users[name].add(self.user)

    def _chain(self, cls, attrs, how, overrides, via_self=False):
        """클래스를 아는 객체의 속성 경로(self.a.b(), p.parse()): 속성 타입을 따라 확정으로 잇고, 끊기면 추정.
        클래스에 __getattribute__가 있으면 속성을 읽을 때마다, 없는 속성이면 __getattr__가 실행된다 → 확정으로 잇는다(D-023)."""
        idx, cur = self.idx, cls
        if via_self and FEATURES["attr_default"] and len(attrs) == 2 and how == "call" and cls:
            # self.serde.loads(...) — serde의 기본값이 패키지 안 클래스를 만드는 식이면 그 클래스의 메서드로 확정 호출
            for dc in sorted(idx.attr_default_classes(cls, attrs[0])):
                m = idx.lookup_attr(dc, attrs[1])
                if m and m in idx.defs and idx.defs[m].kind in ("function", "method"):
                    idx._link(m, self.user, "resolved", "attr_call")
        for i, a in enumerate(attrs):
            last = i == len(attrs) - 1
            if cur and idx.defs.get(cur) and idx.defs[cur].kind == "class":
                idx._link(idx.lookup_attr(cur, "__getattribute__"), self.user, "resolved")
                v = idx.lookup_var(cur, a)      # 클래스 속성(cls.schemes) — 그 속성을 고친 수정의 시작점과 잇는다
                if v:
                    idx._link(v, self.user, "resolved", "ref")
                    val = getattr(idx.defs[v].node, "value", None)
                    dc = idx._class_of(idx.defs[v].module, val.func) if isinstance(val, ast.Call) else None
                    if dc:                      # 속성 = D() 서술자 → 읽기는 D.__get__, 쓰기는 D.__set__
                        idx._link(idx.lookup_attr(dc, "__get__"), self.user, "resolved")
                        idx._link(idx.lookup_attr(dc, "__set__"), self.user, "resolved")
            m = idx.lookup_attr(cur, a) if cur else None
            if (overrides and (i == 0 or FEATURES["types"]) and cur and idx.defs.get(cur) and idx.defs[cur].kind == "class"
                    and (not m or (m in idx.defs and idx.defs[m].kind == "class"))):
                # 부모는 self.spec = ...(인스턴스 속성, 타입 표시면 그 클래스로 풀림)인데
                # 하위 클래스가 같은 이름 property·메서드로 덮어쓴 경우(pluggy _SubsetHookCaller.spec)
                self._overrides(cur, a, last and how == "call", via_self and i == 0)
            if not m:
                if cur and idx.defs.get(cur) and idx.defs[cur].kind == "class":
                    # 색인에 없는 속성은 __init__에서 만든 인스턴스 속성일 수도 있어(그러면 __getattr__는 안 돈다) 약한 연결.
                    # 하위 클래스 객체일 수도 있으므로 하위 클래스의 __getattr__도 잇는다
                    subs, todo = [cur], list(idx.subclasses.get(cur, []))
                    while todo:
                        c = todo.pop()
                        if c not in subs:
                            subs.append(c)
                            todo += idx.subclasses.get(c, [])
                    for c in subs:
                        idx._link(idx.lookup_attr(c, "__getattr__"), self.user, "guess", how)
                for rest in attrs[i:]:
                    idx._guess(rest, self.user, how if rest == attrs[-1] else "ref")
                self._attr_unknown()
                return
            if m in idx.defs and idx.defs[m].kind != "class":
                idx._link(m, self.user, "resolved", how if last else "ref")
                if via_self and i == 0 and last and how == "call":
                    idx.self_calls.add((m, self.user))   # self.f() — 받는 객체가 self
                if overrides and (i == 0 or FEATURES["types"]):
                    self._overrides(cur, a, last and how == "call", via_self and i == 0)
                nxt = idx.returns.get(m, set()) if idx.defs[m].kind in ("function", "method") else set()
                cur = next(iter(nxt)) if len(nxt) == 1 else None
            else:
                cur = m                         # self 속성의 클래스(attr_types)로 이어 간다

    def _overrides(self, cls, name, called=True, via_self=False):
        """self.m()은 하위 클래스가 덮어쓴 m일 수도 있다 → 하위 클래스의 m도 확정으로 잇는다.
        하위 클래스가 직접 정의하지 않아도, 함께 상속한 다른 부모(믹스인)의 m이 먼저 올 수 있다
        (class Identifier(NameAliasMixin, TokenList)에서 TokenList 메서드의 self.get_alias() → NameAliasMixin.get_alias, sqlparse).
        called=False: self.m을 부르지 않고 값으로만 씀(d['k'] = self.m) → override_ref. 부른 쪽 문맥으로 확정으로 올리지 않는다
        (override_self_ctx는 "self.m()을 실제로 부를 때"만 맞는 규칙, 12/6 감사 표본에서 django formfield가 이 경우)."""
        seen, q = set(), deque(self.idx.subclasses.get(cls, []))
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            m = f"{c}.{name}" if f"{c}.{name}" in self.idx.defs else self.idx.lookup_attr(c, name)
            if m and m in self.idx.defs and self.idx.defs[m].kind in ("function", "method"):
                self.idx._link(m, self.user, "resolved", "override" if called else "override_ref")   # 강도는 Edge.strong — 연결 종류만 구분
                if called and via_self:
                    self.idx.self_calls.add((m, self.user))
            q.extend(self.idx.subclasses.get(c, []))

    def visit_Constant(self, node):
        v = node.value
        if not isinstance(v, str) or len(v) < 4 or len(v) > 200:
            return
        idx = self.idx
        if "." in v or ":" in v:                 # "pkg.mod:func", "pkg.mod.Class" — 지연 import·진입점 표·설정 문자열
            q = idx.resolve(v.replace(":", "."))
            if q:
                # 콜론 형식은 "이 객체를 불러와 실행하라"는 명시적 형식(uvicorn.run("pkg.server:app"), 진입점 표) → 강한 연결
                entry = FEATURES["colon_string"] and v.count(":") == 1 and " " not in v
                # 콜론 형식으로 넘기는 것은 객체를 인자로 넘기는 것과 같다(객체 변수 규칙에서도 강한 연결)
                idx._link(q, self.user, "resolved" if entry else "string", "arg" if entry else "ref")
        elif v.isidentifier() and not (v.startswith("__") and v.endswith("__")):
            cands = [q for q in idx.by_short.get(v, []) if idx.defs[q].kind in ("function", "method", "class")
                     and idx._evidence(self.user, q)]
            for q in cands:
                idx._link(q, self.user, "string_name", "ref", len(cands))


# ── 6. 거슬러 올라가기 ───────────────────────────────────

@dataclass
class Trace:
    strong: dict = field(default_factory=dict)     # 강한 연결로만 닿은 정의 → (깊이, 어디서 왔나, 연결 종류)
    clean: dict = field(default_factory=dict)      # 우연일 수 있는 연결(같은 이름 둘 이상의 추정·문자열 이름)을 빼고 닿은 정의
    reached: dict = field(default_factory=dict)    # 약한 연결까지 포함해 닿은 정의 → (깊이, 어디서 왔나, 연결 종류)
    dead_ends: list = field(default_factory=list)  # 쓰는 곳이 없는 비공개 정의 — "막힌 곳"
    cond: dict = field(default_factory=dict)       # (override_self_ctx) 강한 추적 중 "self가 하위 클래스 X여야 함" 조건을 달고 지나간
                                                   # 정의 — 그 자체는 즉시가 아니다(strong에 없음). 경로 설명용으로만 남긴다
    const_weak: set = field(default_factory=set)   # (const_args) 글자 상수만 넘겨 약한 연결로 내린 호출 (불리는 정의, 부르는 정의)


def _edge_label(e):
    if e.kind == "resolved":
        return {"call": "호출", "import": "import 실행", "override": "재정의", "override_ref": "재정의(값 참조)", "arg": "인자로 넘김",
                "type_import": "TYPE_CHECKING import", "route": "라우트 등록", "attr_call": "속성 기본값 호출",
                "reg_data": "메서드에 값 넘김"}.get(e.how, "값으로 참조")
    return ({"guess": "추정", "string": "문자열경로", "string_name": "문자열이름", "annotation": "타입표시",
             "import_ref": "import 참조", "patch": "덮어쓰기",
             "alt_import": "대체import"}.get(e.kind, e.kind) + f"({e.fanout})")


# 이름이 같다는 것만으로 이은 연결의 표시 — 같은 이름 정의가 둘 이상이면 우연일 수 있다(우연 의심 판별)
GUESS_LABELS = ("추정(", "특수메서드추정(", "문자열이름(")


def _steps(idx, cur, seeds, max_fanout):
    """한 정의에서 다음으로 갈 곳 → [(정의, 강한 연결인가, 연결 종류)]."""
    d = idx.defs[cur]
    out = []
    if cur in idx.alias_of and cur not in seeds:
        return out                               # 별칭을 쓰는 곳은 클래스 쪽에서 이미 따라간다(별칭 자체를 고쳤으면 직접 따라감)
    for e in idx.uses.get(cur, []):
        if e.kind != "resolved" and max_fanout is not None and e.fanout > max_fanout:
            continue
        if e.how not in ("call", "import") and idx.defs.get(e.user) and idx.defs[e.user].kind == "module":
            # 모듈(import 때 실행되는 코드)이 언급만 함 — @app.post의 app, 등록 함수에 넘긴 클래스. import는 등록만 하고
            # 취약 코드는 나중(요청이 올 때 등)에 실행되므로 "import만 해도 실행"은 확정이 아니다 → 약한 연결
            out.append((e.user, False, _edge_label(e) if e.kind != "resolved" else "import 때 언급"))
            continue
        if d.kind == "class" and e.user in idx.alias_names.get(cur, ()):
            out.append((e.user, True, "클래스 별칭"))   # MemorySaver = InMemorySaver — 같은 클래스의 다른 이름
            continue
        if d.kind == "class":
            # 클래스를 쓰는 곳은 그 객체가 사용자에게 흘러갈 수 있어 따라가되, 흘러가는지는 코드로 확신할 수 없어 약한 연결.
            # - 객체를 만드는 곳(C() 호출): pyasn1 decode가 내부에서 Real()을 만들어 돌려주고, 사용자의 float()이 취약 코드를 실행
            # - 클래스를 값으로 보관(SINGLE_ITEM_DECODER = SingleItemDecoder → 나중에 self.SINGLE_ITEM_DECODER()): 나중에 객체를 만든다
            # 타입 표시·isinstance·except의 언급은 애초에 잇지 않았다(_RefVisitor). 생성자가 취약하면 객체를 만드는 곳이
            # 곧 호출이므로 강한 연결(아래 메서드 처리)
            if FEATURES["class_arg"] and e.kind == "resolved" and e.how == "arg":
                # 클래스를 다른 호출에 넘기는 것은 등록이다 — 프레임워크가 객체를 만들어 부른다(mcp-atlassian Middleware)
                out.append((e.user, not _nested_weak(e), "클래스 등록"))
            else:
                out.append((e.user, False, "객체흐름" if e.kind == "resolved" else _edge_label(e)))
            continue
        if (FEATURES["object_var"] and d.kind == "variable" and e.kind == "resolved" and e.how == "ref"
                and isinstance(getattr(d.node, "value", None), ast.Call)):
            # app = FastAPI() 같은 객체를 꺼내 쓰기만(app.mount) 하면 등록된 처리 함수가 실행되지 않는다 → 약한 연결.
            # 다른 호출에 넘기면(uvicorn.run(app)) 객체가 일을 하므로 강한 연결(how == "arg"). 데이터 변수(BLOCKLIST)는 그대로 강함
            out.append((e.user, False, "객체흐름"))
            continue
        strong = e.strong(d.kind)
        if strong and e.kind == "resolved":
            u = idx.defs.get(e.user)
            if FEATURES["func_import_weak"] and e.how == "import" and u and u.kind != "module":
                strong = False
            elif (FEATURES["ref_weak"] and e.how == "ref" and d.kind in ("function", "method") and not _is_property(d)
                  and not (u and u.kind == "variable" and isinstance(getattr(u.node, "value", None), (ast.Name, ast.Attribute)))):
                # 함수를 표·목록에 담거나 데코레이터로 등록만 함 → 약한 연결. 변수 읽기(고친 것이 데이터)와
                # 순수 별칭(crawl_web = web_crawl — 별칭을 부르면 그 함수가 실행됨)은 그대로 강함
                strong = False
            elif FEATURES["arg_weak"] and e.how == "arg" and d.kind in ("function", "method"):
                strong = False
        out.append((e.user, strong, _edge_label(e)))
    if d.kind == "method" and d.qname.rsplit(".", 1)[-1] in idx.dunder_users:
        name = d.qname.rsplit(".", 1)[-1]
        fan = idx.dunder_fanout(name)
        if max_fanout is None or fan <= max_fanout:
            out += [(u, False, f"특수메서드추정({fan})") for u in idx.dunder_users[name] if u != cur and idx._evidence(u, cur)]
    if d.kind == "method":
        name = cur.rsplit(".", 1)[-1]
        for t in _meta_classes(idx, d.parent):
            # 메타클래스의 __call__은 그 메타클래스를 쓰는 클래스로 객체를 만들 때, __new__·__init__은 클래스를 정의할 때 실행된다
            if name == "__call__":
                out += [(e.user, not _nested_weak(e), "메타클래스 호출") for e in idx.uses.get(t, []) if e.kind == "resolved" and e.how == "call"]
            elif name in ("__new__", "__init__", "__prepare__"):
                out += [(t, True, "메타클래스 생성"), (idx.defs[t].module, True, "메타클래스 생성")]
        if name in CONSTRUCTORS:
            meta = idx.metaclass_of.get(d.parent)   # 메타클래스의 __call__이 super().__call__()로 이 생성자를 부른다
            if meta and idx.lookup_attr(meta, "__call__"):
                out.append((idx.lookup_attr(meta, "__call__"), True, "메타클래스 호출"))
        if name == "__init_subclass__":         # 하위 클래스를 정의할 때(import 때) 실행된다
            for s in _descendants(idx, d.parent):
                out += [(s, True, "하위클래스 정의"), (idx.defs[s].module, True, "하위클래스 정의")]
        # 사용자는 클래스로 객체를 만들어 메서드를 부른다. 클래스를 쓰기만 해서는 보통 메서드가 실행되지 않으므로 method_class_weak면
        # 약한 연결(생성자는 객체를 만들 때 실행되므로 그대로 강함). 메서드를 부르는 곳은 메서드로 직접 이어져 있어 잃지 않는다
        if FEATURES["hook_slot"] and not _ctor_like(idx, cur) and _hook_slot(idx, cur):
            out.append((d.parent, True, "훅 메서드→클래스"))   # 부모가 부르도록 비워 둔 자리를 구현 — 클래스를 쓰면 실행
        else:
            out.append((d.parent, not (FEATURES["method_class_weak"] and not _ctor_like(idx, cur)), "메서드→클래스"))
        if cur.rsplit(".", 1)[-1] in CONSTRUCTORS:
            out += [(e.user, not _nested_weak(e), "생성자→객체생성") for e in idx.uses.get(d.parent, []) if e.kind == "resolved" and e.how == "call"]
            out += [(e.user, False, "객체흐름") for e in idx.uses.get(d.parent, []) if not (e.kind == "resolved" and e.how == "call")]
        # 속성 데이터 흐름: 이 메서드가 읽는 self 속성에 쓰는 메서드(처리기 등록 등) — 추정
        for attr in idx.reads.get(cur, ()):
            for c in _class_family(idx, d.parent):
                out += [(w, False, "데이터흐름") for w in idx.writes.get(c, {}).get(attr, ()) if w != cur]
    if FEATURES["class_attr"] and d.kind == "variable" and d.parent and idx.defs.get(d.parent, Def("", "", "", "", 0, 0)).kind == "class":
        # 클래스 속성(필드·클래스 변수)을 고쳤다 — 클래스를 정의할 때 실행되고, pydantic·dataclass 필드는 객체를 만들 때
        # 검증·초기화에 쓰인다 → 메서드처럼 그 클래스로 잇는다(모의고사 1회차 진짜 누락: fides ExperienceConfigSchema 필드)
        out.append((d.parent, True, "클래스속성→클래스"))
    if d.kind == "class":
        out += [(s, True, "하위클래스") for s in idx.subclasses.get(cur, ())]
        # 받은 인자를 그대로 돌려주기만 하는 함수(instrument_agent(agent) → agent)는 객체를 만들지 않는다 → 약한 연결
        # self 속성(이미 만든 객체)을 돌려주기만 하는 함수(cursor.connection)도 객체를 만들지 않는다 → 약한 연결(factory_existing)
        out += [(f, not ((FEATURES["factory_needs_ctor"] and _returns_param_only(idx.defs[f]))
                         or (FEATURES["factory_existing"] and _returns_existing_only(idx.defs[f]))), "객체반환함수")
                for f in _factories(idx, cur)]
    if FEATURES["test_weak"]:
        out = [(n, s and not (n in idx.defs and _is_example(idx.defs[n].path)), lab) for n, s, lab in out]
    return out


def _ctor_like(idx, q):
    """객체를 쓰는 것만으로 실행된다고 보는 메서드인가 — 생성자, 그리고 framework_entry면 `__call__`
    (미들웨어·처리기처럼 객체를 넘겨받은 쪽이 부른다 — mcp-atlassian UserTokenMiddleware).
    "다른 클래스가 부르는 비공개 메서드"도 넣어 봤으나 대부분 내부 도우미라 감사에서 과대·잘못이 38개 중 35개였다(D-030)."""
    name = q.rsplit(".", 1)[-1]
    return name in CONSTRUCTORS or (FEATURES["framework_entry"] and name == "__call__")


def _is_route_decorator(dec):
    """`@router.get("/x")`·`@app.route(...)`처럼 웹 라우트를 등록하는 데코레이터인가(route_strong이 꺼져 있으면 항상 아님)."""
    base = dec.func if isinstance(dec, ast.Call) else dec
    return FEATURES["route_strong"] and isinstance(base, ast.Attribute) and base.attr in ROUTE_METHODS


def _walk_own_body(fn):
    """함수 몸통의 노드를 돌되 안쪽 함수·클래스·람다의 몸통으로는 들어가지 않는다(데코레이터·기본값은 본다)."""
    todo = list(fn.body)
    while todo:
        n = todo.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            todo.extend(n.decorator_list)
            if not isinstance(n, ast.ClassDef):
                todo.extend(n.args.defaults + [x for x in n.args.kw_defaults if x])
        elif not isinstance(n, ast.Lambda):
            todo.extend(ast.iter_child_nodes(n))


def _returns_param_only(d):
    """모든 return이 매개변수 이름 그대로인가(중첩 함수의 return은 보지 않는다)."""
    if not isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    a = d.node.args
    params = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    rets, todo = [], list(d.node.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(n, ast.Return):
            rets.append(n.value)
        todo.extend(ast.iter_child_nodes(n))
    return bool(rets) and all(isinstance(v, ast.Name) and v.id in params for v in rets)


def _returns_existing_only(d):
    """(factory_existing) 모든 return이 매개변수 또는 그 속성(self._conn, self.a.b)인가 — 이미 있는 객체를 돌려주기만 함."""
    if not isinstance(d.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    a = d.node.args
    params = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    rets = [r.value for r in _walk_own_body(d.node) if isinstance(r, ast.Return)]

    def existing(v):
        while isinstance(v, ast.Attribute):
            v = v.value
        return isinstance(v, ast.Name) and v.id in params

    return bool(rets) and all(v is not None and existing(v) for v in rets)


def _empty_slot(fn):
    """하위 클래스에 맡긴 빈 자리인가 — @abstractmethod, 또는 몸통이 (문서 문자열 뒤) raise NotImplementedError뿐."""
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    if any((_dotted(x.func if isinstance(x, ast.Call) else x) or "").rsplit(".", 1)[-1] in ("abstractmethod", "abstractproperty")
           for x in fn.decorator_list):
        return True
    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    if len(body) != 1 or not isinstance(body[0], ast.Raise) or body[0].exc is None:
        return False
    exc = body[0].exc.func if isinstance(body[0].exc, ast.Call) else body[0].exc
    return (_dotted(exc) or "").rsplit(".", 1)[-1] == "NotImplementedError"


def _self_called(idx, cls):
    """클래스 몸통의 메서드들이 self.m(...)으로 부르는 이름들(캐시)."""
    cache = idx.__dict__.setdefault("_self_called_cache", {})
    if cls not in cache:
        names = set()
        node = idx.defs[cls].node if cls in idx.defs else None
        for fn in getattr(node, "body", []):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for n in ast.walk(fn):
                    if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                            and n.func.value.id == "self"):
                        names.add(n.func.attr)
        cache[cls] = names
    return cache[cls]


def _hook_slot(idx, q):
    """(hook_slot) 메서드 q가 부모가 비워 두고 하위 클래스에 맡긴 자리를 구현하는가.
    부모(패키지 안 조상)에 같은 이름의 빈 자리(@abstractmethod·NotImplementedError·Protocol 멤버)가 있거나,
    부모가 그 이름을 정의하지 않은 채 self.m()으로 부른다(있으면 부르는 훅). 패키지 밖 부모는 모른다(지금처럼 약한 연결)."""
    cache = idx.__dict__.setdefault("_hook_cache", {})
    if q in cache:
        return cache[q]
    d, name, res = idx.defs[q], q.rsplit(".", 1)[-1], False
    if d.kind == "method" and d.parent and not (name.startswith("__") and name.endswith("__")):
        for a in _ancestors(idx, d.parent):
            if a not in idx.defs or idx.defs[a].kind != "class":
                continue
            am = idx.defs.get(f"{a}.{name}")
            if am is not None and am.kind == "method":
                if _empty_slot(am.node) or name in idx.protocol_members(a):
                    res = True
                    break
            elif am is None and idx.lookup_attr(a, name) is None and name in _self_called(idx, a):
                res = True
                break
    cache[q] = res
    return res


def _call_binds(fn, call, bound):
    """(const_args) 호출 → {불리는 함수의 매개변수: 넘긴 식(안 넘겼으면 기본값 식)}. *args·**kwargs로 넘기면 None(모름)."""
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return None
    a = fn.args
    pos = a.posonlyargs + a.args
    if bound and pos and not any((_dotted(x) or "").rsplit(".", 1)[-1] == "staticmethod" for x in fn.decorator_list):
        pos = pos[1:]
    out = {}
    for p, dv in zip(pos[len(pos) - len(a.defaults):] if a.defaults else [], a.defaults):
        out[p.arg] = dv
    for p, dv in zip(a.kwonlyargs, a.kw_defaults):
        if dv is not None:
            out[p.arg] = dv
    for p, v in list(zip(pos, call.args)):
        out[p.arg] = v
    for k in call.keywords:
        out[k.arg] = k.value
    return out


def _watch_sites(idx, cur, n, watch):
    """(const_args) n이 cur를 부르는 곳들에서, cur의 지켜볼 매개변수(고친 줄이 읽음)에 무엇이 들어가나.
    → "safe"(모두 글자 상수) / set(그 값이 오는 n의 매개변수들 — 위로 이어 따짐) / None(모르거나 상수가 아닌 식)."""
    cd, nd = idx.defs.get(cur), idx.defs.get(n)
    if (cd is None or nd is None or not isinstance(cd.node, (ast.FunctionDef, ast.AsyncFunctionDef))
            or not isinstance(nd.node, (ast.FunctionDef, ast.AsyncFunctionDef))):
        return None
    short = cur.rsplit(".", 1)[-1]
    calls = [c for c in _walk_own_body(nd.node) if isinstance(c, ast.Call)
             and ((isinstance(c.func, ast.Attribute) and c.func.attr == short) or (isinstance(c.func, ast.Name) and c.func.id == short))]
    if not calls:
        return None                              # 이름으로 부르는 곳을 못 찾음(별칭·값으로 넘김) — 따지지 않음
    na = nd.node.args
    nparams = [x.arg for x in (*na.posonlyargs, *na.args, *na.kwonlyargs)]
    first = nparams[0] if nd.kind == "method" and nparams else None   # self·cls — 객체 상태라 상수로 볼 수 없음
    out = set()
    for c in calls:
        binds = _call_binds(cd.node, c, cd.kind == "method" and isinstance(c.func, ast.Attribute))
        if binds is None:
            return None
        for p in watch:
            e = binds.get(p)
            if isinstance(e, ast.Constant):
                continue
            if isinstance(e, ast.Name) and e.id in nparams and e.id != first:
                out.add(e.id)
                continue
            return None
    return out or "safe"


def _is_example(path):
    """시험·예제 파일인가(test_weak용). is_skipped에 데모 폴더를 더한다 — gradio `demo/`처럼 배포되지 않는 예제 스크립트"""
    return is_skipped(path) or any(p in ("demo", "demos") for p in path.split("/")[:-1])


def _nested_weak(e):
    return e.nested and FEATURES["nested_weak"]


def _is_property(d):
    """property·cached_property·setter로 꾸민 메서드 — 속성을 읽거나 쓰기만 해도 실행된다."""
    node = d.node
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for dec in node.decorator_list:
        name = _dotted(dec.func if isinstance(dec, ast.Call) else dec) or ""
        if name.rsplit(".", 1)[-1] in ("property", "cached_property", "setter", "getter", "deleter"):
            return True
    return False


def _descendants(idx, cls):
    out, todo = set(), list(idx.subclasses.get(cls, []))
    while todo:
        c = todo.pop()
        if c not in out:
            out.add(c)
            todo += idx.subclasses.get(c, [])
    return out


def _ancestors(idx, cls):
    out, todo = set(), list(idx.bases.get(cls, []))
    while todo:
        c = todo.pop()
        if c not in out:
            out.add(c)
            todo += idx.bases.get(c, [])
    return out


def _mro_siblings(idx, cls):
    """cls의 하위 클래스가 함께 상속한, cls의 조상이 아닌 클래스(다이아몬드 상속에서 super()가 갈 수 있는 곳)."""
    mine = _ancestors(idx, cls) | {cls}
    out = set()
    for s in _descendants(idx, cls) | {cls}:
        out |= _ancestors(idx, s)
    return out - mine - _descendants(idx, cls)


def _meta_classes(idx, meta):
    """메타클래스 meta(또는 그 하위 메타클래스)를 쓰는 클래스와 그 하위 클래스."""
    metas, todo = set(), [meta]
    while todo:
        m = todo.pop()
        if m not in metas:
            metas.add(m)
            todo += idx.subclasses.get(m, [])
    out, todo = set(), [c for c, m in idx.metaclass_of.items() if m in metas]
    while todo:
        c = todo.pop()
        if c not in out:
            out.add(c)
            todo += idx.subclasses.get(c, [])
    return out


def _class_family(idx, cls):
    seen, q = set(), deque([cls])
    while q:
        c = q.popleft()
        if c in seen:
            continue
        seen.add(c)
        q.extend(idx.bases.get(c, []))
        q.extend(idx.subclasses.get(c, []))
    return seen


def _factories(idx, cls):
    """이 클래스의 객체를 돌려주는 함수·메서드(gitpython Repo.config_writer → GitConfigParser)."""
    cache = getattr(idx, "_factory_cache", None)
    if cache is None:
        cache = defaultdict(set)
        for f, cs in idx.returns.items():
            for c in cs:
                cache[c].add(f)
        idx._factory_cache = cache
    return cache.get(cls, ())


def trace(idx, seeds, max_fanout=None):
    """고친 정의에서 시작해 쓰는 곳을 끝까지 거슬러 올라간다. 공개 이름을 만나도 멈추지 않는다
    (정답이 여러 단계의 공개 이름을 모두 담기 때문 — tornado: parse_multipart_form_data → parse_body_arguments → HTTPServer).
    강한 연결로만 닿은 곳(strong)과 약한 연결까지 닿은 곳(reached)을 따로 낸다.
    막힌 곳(쓰는 곳이 없는 비공개 정의)이 동적 호출이 있는 클래스·모듈 안이면, 그 동적 호출을 추정 연결로 잇는다.
    max_fanout: 추정·문자열 연결이 이 수보다 많은 정의와 이어졌으면 따라가지 않는다. 기본 None = 끊지 않음(D-020 —
    끊으면 판단 불가로도 남지 않아 누락이 된다). 비교 측정용으로만 남긴 값이다."""
    seeds = {s for s in seeds if s in idx.defs}
    al = aliases(idx)
    t = Trace()
    for only_strong, out in ((True, t.strong), (False, t.reached), (None, t.clean)):
        q = deque()
        # 보통 메서드(생성자가 아닌 것)를 고쳐서 닿은 클래스와 그 하위 클래스·별칭 — 객체를 쓰는 사용자가 그 메서드를
        # 불러야 실행된다. 이 클래스의 객체반환함수는 약한 연결로 둔다(factory_needs_ctor). 다른 강한 길로도 닿으면 해제
        obj_only = set()
        cond_of = {}                             # 강한 길로 닿은 정의 → 시작점에 닿으려면 참이어야 하는 자기 매개변수 조건들(None = 조건 없음)
        self_of = {}                             # (override_self_ctx) 재정의 연결로 조건부로 닿은 정의 → self가 이 클래스(또는 하위)여야 함
        dep_of = {}                              # (depends_direct) Depends(f) 기본값으로만 닿은 함수 → 그 매개변수 이름들
        # (const_args) 강한 길로 닿은 정의 → 외부 값이 들어와야 고친 줄에 닿는 자기 매개변수들(없으면 조건 없음)
        watch_of = {s: set(idx.seed_watch[s]) for s in seeds
                    if only_strong is True and FEATURES["const_args"] and idx.seed_watch.get(s)}
        for s in seeds:
            if only_strong is True and FEATURES["test_weak"] and _is_example(idx.defs[s].path):
                # 시험·예제 폴더 이름인데 설치 여부를 몰라 색인에 남은 파일의 시작점 — 지우지 않고 판단 불가에서만 출발
                # (본시험 뒤 폴더 규칙을 이름 대신 설치 여부로 바꾸자 옛 저장소의 tests/ 시험 함수가 즉시 조치로 나옴)
                continue
            out[s] = (0, None, "시작")
            q.append(s)
        while q:
            cur = q.popleft()
            depth = out[cur][0]
            d = idx.defs[cur]
            raw = _steps(idx, cur, seeds, max_fanout)
            if cur in seeds and d.kind == "module":
                # 고친 줄이 모듈 최상위 실행문이면 모듈 자체가 시작점이 된다. 수정 커밋에는 이 취약점과 무관한 최상위 변경(import 정리·등록 추가)도
                # 섞이므로, 거기서 import로 퍼지는 연결은 지우지 않되 약한 연결(판단 불가)로 둔다
                raw = [(n, False, lab) for n, _, lab in raw]
            if only_strong is True and (FEATURES["factory_needs_ctor"] or FEATURES["class_reg_needs_ctor"]):
                if cur in obj_only:
                    demote = ({"객체반환함수"} if FEATURES["factory_needs_ctor"] else set()) | \
                             ({"클래스 등록"} if FEATURES["class_reg_needs_ctor"] else set())
                    raw = [(n, s and lab not in demote, lab) for n, s, lab in raw]
                for n, s, lab in raw:
                    if not s or n not in idx.defs:
                        continue
                    if lab == "메서드→클래스" and not _ctor_like(idx, cur):
                        new_obj = True
                    elif lab in ("하위클래스", "클래스 별칭"):
                        new_obj = cur in obj_only
                    else:
                        new_obj = False
                    if n not in out:
                        if new_obj:
                            obj_only.add(n)
                    elif n in obj_only and not new_obj:
                        obj_only.discard(n)      # 다른 강한 길(생성자·호출 등)로도 닿음 → 객체반환함수를 다시 강하게 따라가도록 한 번 더 펼친다
                        q.append(n)
            alt_of = {}
            if only_strong is True and FEATURES["const_branch"]:
                # cur가 시작점에 닿는 게 cur 매개변수 조건(if rational is None:) 아래에서뿐이면, cur를 부르는 곳이 넘긴 상수로
                # 그 조건이 모두 거짓일 때 그 호출은 약한 연결로 내린다(지우지 않음 — 판단 불가에는 남는다).
                # 부르는 쪽 n도 자기 매개변수 조건 아래에서만 cur를 부르면 그 조건을 n의 조건으로 넘겨 한 단계씩 따진다
                fixed = []
                for n, s, lab in raw:
                    alt = None
                    sites = idx.callsites.get((cur, n)) if s and lab == "호출" else None
                    if sites:
                        mine = cond_of.get(cur)
                        ok = [g for g, consts in sites if mine is None or any(_conds_possible(c, consts) for c in mine)]
                        if not ok:
                            s = False
                        elif all(ok):                    # 모든 부르는 곳이 n의 매개변수 조건 아래 → 그 조건들 중 하나가 참이어야 닿음
                            alt = list(dict.fromkeys(ok))
                    fixed.append((n, s, lab))
                    if s:
                        if alt is None or alt_of.get(n, ()) is None:
                            alt_of[n] = None             # 조건 없이 닿는 길이 하나라도 있음
                        else:
                            alt_of[n] = alt_of.get(n, []) + alt
                raw = fixed
                for n, alt in alt_of.items():
                    if n not in out:
                        cond_of[n] = alt
                    elif cond_of.get(n) is not None and n not in seeds:
                        merged = None if alt is None else list(dict.fromkeys(cond_of[n] + alt))
                        if merged != cond_of[n]:
                            cond_of[n] = merged          # 다른 길(조건 없음·다른 조건)로도 닿음 → 부르는 곳을 다시 따진다
                            q.append(n)
            wnext = {}
            if only_strong is True and FEATURES["const_args"]:
                # cur의 지켜볼 매개변수에 부르는 쪽이 글자 상수만 넘기면 그 호출은 약한 연결(지우지 않음 — 판단 불가에는 남는다).
                # 부르는 쪽 매개변수를 그대로 넘기면 그 매개변수를 지켜보며 한 단계 위로 따진다
                fixed = []
                for n, s, lab in raw:
                    w = None
                    if s and lab == "호출" and watch_of.get(cur):
                        r = _watch_sites(idx, cur, n, watch_of[cur])
                        if r == "safe":
                            s = False
                            t.const_weak.add((cur, n))
                        elif r:
                            w = r
                    if s:                        # 같은 곳으로 가는 강한 연결이 여럿이면 하나라도 조건 없음이면 조건 없음
                        if n in wnext:
                            wnext[n] = None if wnext[n] is None or w is None else wnext[n] | w
                        else:
                            wnext[n] = w
                    fixed.append((n, s, lab))
                raw = fixed
            mark = {}
            if only_strong is True and (FEATURES["override_self_ctx"] or FEATURES["depends_direct"]):
                conds = self_of.get(cur)
                if not conds:
                    raw, mark = _context_steps(idx, cur, raw, None, dep_of.get(cur))
                else:
                    # "self가 X여야 함" 조건이 여러 길에서 따로 올 수 있다 — 조건마다 따져 하나라도 강하면 강하다.
                    # 처음 닿은 길의 조건 하나만 보면 처리 순서(실행마다 바뀌는 집합 순서)에 따라 결과가 달라진다(12/6 재현)
                    per = [_context_steps(idx, cur, raw, c, dep_of.get(cur)) for c in sorted(conds)]
                    raw = [(n, any(r[i][1] for r, _ in per), lab) for i, (n, _, lab) in enumerate(raw)]
                    for _, mk in per:
                        for n, m in mk.items():
                            _merge_mark(mark, n, m)
            steps = [(n, strong, lab) for n, strong, lab in raw if (strong or not only_strong) and n in idx.defs]
            if only_strong is None:              # clean: 우연일 수 있는 연결 빼기
                steps = [x for x in steps if not (x[2].startswith(GUESS_LABELS) and not x[2].endswith("(1)"))]
            # 같은 곳으로 가는 연결이 여럿이면 더 확실한 것을 먼저 기록(경로 설명·우연 의심 판별이 정확해지게)
            steps = [(n, lab) for n, strong, lab in sorted(steps, key=lambda x: (not x[1], x[2].startswith(GUESS_LABELS)))]
            nexts = [n for n, _ in steps]
            # 막힌 곳: 비공개 정의인데 부르는 곳이 없다(메서드 → 자기 클래스 연결은 부르는 곳이 아니다 —
            # 클래스가 공개여도 사용자는 비공개 메서드를 직접 부르지 않는다)
            # 클래스 속성 → 자기 클래스 연결(class_attr)도 같다 — 이것 때문에 막힌 곳 판정이 꺼지면 같은 클래스의 동적 호출
            # (self.sim_func(...))로 잇던 길을 잃는다(모의고사 2회차 준비 중 textdistance 보류 예제에서 확인)
            callers = [n for n in nexts if not (d.kind in ("method", "variable") and d.parent and n == d.parent)]
            if only_strong is not True and d.kind != "module":
                # 동적 호출 — 신뢰성 검토 §2-3 2번
                # - 이름으로 찾는 호출(globals()[이름], getattr(self, 이름))은 같은 모듈·클래스의 어떤 정의든 부를 수 있다 → 모든 정의에 잇는다
                # - 값으로 넘겨진(등록·보관된) 함수는, 그 값을 받은 함수가 있는 모듈의 동적 호출과 잇는다(register → dispatch)
                # - 비공개인데 부르는 곳이 없는 막힌 곳은 같은 모듈·클래스의 동적 호출 전부와 잇는다(D-020)
                dyn = _dynamic_near(idx, cur, names_only=not FEATURES["dyn_near_all"]) + _dynamic_stored(idx, cur)
                private_dead = not callers and not (_public_path(cur) or cur in al)
                if private_dead:
                    dyn += _dynamic_near(idx, cur)
                if only_strong is False and private_dead and not dyn:
                    t.dead_ends.append(cur)
                steps += [(n, "동적호출") for n in dict.fromkeys(dyn)]
            for n, lab in steps:
                mk = mark.get(n)
                if only_strong is True and FEATURES["const_args"] and n not in seeds:
                    wn = wnext.get(n)
                    if n not in out:
                        if wn:
                            watch_of[n] = set(wn)
                    elif n in watch_of:          # 다른 길로도 닿음 — 조건이 풀리거나 넓어지면 한 번 더 펼친다
                        merged = None if wn is None else watch_of[n] | wn
                        if merged != watch_of[n]:
                            if merged is None:
                                watch_of.pop(n)
                            else:
                                watch_of[n] = merged
                            q.append(n)
                if n not in out:
                    out[n] = (depth + 1, cur, lab)
                    if mk:
                        if mk[0] == "self":
                            self_of[n] = set(mk[1])
                        else:
                            dep_of[n] = mk[1]
                    q.append(n)
                elif only_strong is True and mk is None and (n in self_of or n in dep_of):
                    self_of.pop(n, None)         # 조건 없는 강한 길로도 닿음 → 조건을 풀고 한 번 더 펼친다
                    dep_of.pop(n, None)
                    out[n] = (depth + 1, cur, lab)
                    q.append(n)
                elif only_strong is True and mk and mk[0] == "self" and n in self_of and not set(mk[1]) <= self_of[n]:
                    self_of[n] |= set(mk[1])     # 다른 조건의 길로도 닿음 → 그 조건으로도 따지게 한 번 더 펼친다
                    q.append(n)
        if only_strong is True:
            for n in self_of:                    # 조건이 끝내 풀리지 않은 정의는 즉시가 아니다
                if n not in seeds and n in out:
                    t.cond[n] = out.pop(n)
    return t


def _merge_mark(mark, n, mk):
    """다음 정의 n으로 가는 강한 연결의 조건을 합친다. 조건 없음(None)이 하나라도 있으면 조건 없음,
    self 조건끼리는 클래스 집합을 합친다(어느 쪽으로든 풀리면 즉시) — 처음 온 조건 하나만 남기면 순서에 따라 결과가 달라진다."""
    if n in mark and mark[n] is None:
        return
    if mk is None or n not in mark:
        mark[n] = mk
    elif mark[n][0] == "self" and mk[0] == "self":
        mark[n] = ("self", frozenset(mark[n][1]) | frozenset(mk[1]))


def _context_steps(idx, cur, raw, self_cls, dep_params):
    """강한 추적에서 부른 쪽 문맥으로 연결 강도를 고친다 → (고친 raw, {다음 정의: ("self", 클래스) | ("dep", 매개변수) | None}).
    - override_self_ctx: 부모 A의 메서드 f가 self.m()을 부르는데 m이 하위 클래스 X에서 덮어써졌다(cur = X.m, 재정의 연결 → A.f).
      self가 X일지는 모르므로 그 자체로는 약하지만, A.f를 X(또는 그 하위) 메서드가 호출하면 self는 X다 → 그 호출부터 강하게.
      그 사이에 A의 조상 메서드끼리 self로 이어지는 동안은 "self가 X여야 함" 조건을 달고 기다린다(조건부 정의의 다른 연결은 약하게)
    - depends_direct: Depends(f) 기본값으로만 닿은 함수(cur)를, 매개변수를 직접 채워 부르는 호출에서는 f가 실행되지 않는다 → 약하게"""
    d = idx.defs[cur]
    out, mark = [], {}
    note = lambda n, mk: _merge_mark(mark, n, mk)   # noqa: E731

    for n, s, lab in raw:
        nd = idx.defs.get(n)
        cls = nd.parent if nd is not None and nd.kind == "method" else None
        mk = None
        if self_cls is not None:
            # 조건부 정의: self가 self_cls인 길만 확정
            via_self = (cur, n) in idx.self_calls   # 받는 객체가 self — b = Base(); b.f()는 self가 Base라 조건을 못 푼다
            if lab == "호출" and s and via_self and cls and (cls == self_cls or cls in _descendants(idx, self_cls)):
                pass                             # self_cls(또는 하위) 메서드가 부름 → self 확정, 조건 풀림
            elif lab in ("호출", "재정의") and via_self and cls and cls in _ancestors(idx, self_cls) and (s or lab == "재정의"):
                s, mk = True, ("self", frozenset({self_cls}))  # 아직 조상 메서드 — 조건을 이어 단다
            else:
                s = False
        else:
            if (FEATURES["override_self_ctx"] and not s and lab == "재정의" and d.kind == "method" and cls
                    and d.parent and d.parent in _descendants(idx, cls) and (cur, n) in idx.self_calls):
                s, mk = True, ("self", frozenset({d.parent}))
            if dep_params is not None and s and lab == "호출":
                sites = idx.passed.get((cur, n))
                if sites and all(x is not None and dep_params <= x for x in sites):
                    s = False                    # 모든 직접 호출이 Depends 매개변수를 채움 → f는 실행되지 않음
            if FEATURES["depends_direct"] and s and lab == "인자로 넘김" and cur in idx.depends.get(n, {}):
                mk = ("dep", idx.depends[n][cur])
        out.append((n, s, lab))
        if s:
            note(n, mk)
    return out, mark


def path_of(t, q, strong=False):
    """닿은 정의까지의 경로 → [(정의, 그 정의로 들어온 연결 종류)]."""
    table = t.strong if strong else t.reached
    out = []
    while q is not None:
        depth, prev, lab = table[q] if q in table or not strong else t.cond[q]
        out.append((q, lab))
        q = prev
    return out[::-1]


def is_coincidental(t, q):
    """약한 연결로만 닿은 정의가 '우연 의심'인가: 같은 이름 정의가 둘 이상인 추정 연결·문자열 이름 연결을 빼면 닿지 않는다.
    이름이 우연히 같은 다른 메서드를 타고만 닿았을 수 있다(scrapy: MutableAsyncChain.extend → Headers.update → Spider).
    기록된 경로 하나가 아니라 "그 연결 없이도 닿는가"로 본다 — 실제 경로가 따로 있으면 우연이 아니다."""
    return q in t.reached and q not in t.clean


def _dynamic_near(idx, q, names_only=False):
    """막힌 정의와 같은 클래스·모듈에 있는 동적 호출·이름 없는 호출 정의 — getattr(self, 변수)나 표·속성에서 꺼내
    불릴 수 있다. 이것조차 보이지 않는 막힌 곳은 정적 분석의 한계로 남긴다(D-020)."""
    d = idx.defs[q]
    scope = d.parent or d.module
    key = "_dyn_scope_names" if names_only else "_dyn_scope_all"
    cache = getattr(idx, key, None)
    if cache is None:
        cache = defaultdict(list)
        for x in (idx.dynamic_names if names_only else idx.dynamic):
            xd = idx.defs[x]
            cache[xd.parent or xd.module].append(x)        # 클래스 안 메서드는 그 클래스로
            if xd.parent:
                continue
            if xd.kind == "module":
                cache[("module", xd.qname)].append(x)
            else:
                cache[("module", xd.module)].append(x)     # 모듈 수준 함수는 그 모듈 전체로
        setattr(idx, key, cache)
    out = list(cache.get(scope, ())) if d.parent else []
    if d.parent:
        # 부모 클래스 메서드의 getattr(self, 'visit_%s' % 종류)는 자식 클래스가 정의한 메서드를 부른다(jmespath Visitor.visit)
        for anc in _ancestors(idx, d.parent):
            out += cache.get(anc, ())
    out += cache.get(("module", d.module), ())
    return [x for x in dict.fromkeys(out) if x != q]


def _dynamic_stored(idx, q):
    """값으로 넘겨지거나 담긴(등록·보관된) 함수·메서드 → 그 값을 받은 패키지 안 함수의 모듈(과 자기 모듈)에 있는 동적 호출.
    어디에 담겼다가 어디서 꺼내 불리는지 코드로 따라갈 수 없어서, 받은 쪽 모듈의 동적 호출과 잇는다(추정, 판단 불가)."""
    d = idx.defs[q]
    value_users = [e.user for e in idx.uses.get(q, ()) if e.kind in ("resolved", "import_ref") and e.how in ("arg", "ref")]
    if d.kind not in ("function", "method") or not (q in idx.stored or idx.stored_into.get(q) or value_users):
        return []
    cache = getattr(idx, "_dyn_by_module", None)
    if cache is None:
        cache = defaultdict(list)
        for x in idx.dynamic:
            cache[idx.defs[x].module].append(x)
        idx._dyn_by_module = cache
        idx._dyn_pkg = defaultdict(list)
        for x in idx.dynamic:
            m = idx.defs[x].module
            idx._dyn_pkg[m.split(".")[0] if "." in m else ""].append(x)
        imported_by = defaultdict(set)
        for m, targets in idx.refs.items():
            for t in targets:
                imported_by[t].add(m)
        idx._imported_by = imported_by
    if FEATURES["dyn_stored_scope"] == "package":
        return [x for x in idx._dyn_pkg.get(d.module.split(".")[0] if "." in d.module else "", ()) if x != q]
    # 값이 흘러갈 수 있는 이웃: 이 함수의 모듈, 값을 받은 함수의 모듈, 값을 담은(변수·딕셔너리·인자) 정의의 모듈,
    # 그리고 그 모듈들을 import하는 모듈(담긴 값을 가져다 부를 수 있다)
    mods = {d.module} | set(idx.stored_into.get(q, ())) | {idx.defs[u].module for u in value_users if u in idx.defs}
    for u in value_users:
        mods |= idx.stored_into.get(u, set())    # 값을 담은 변수를 다시 다른 함수에 넘김(func1(d))
    mods |= {m for x in list(mods) for m in idx._imported_by.get(x, ())}
    return [x for m in mods for x in cache.get(m, ()) if x != q]


# ── 7. 공개 이름 ─────────────────────────────────────────

def _public_path(q):
    return all(not p.startswith("_") for p in q.split("."))


ALIAS_PATHS_PER_MODULE = 50


def aliases(idx):
    """정의 qname → 공개 재노출 경로 집합. 예: gradio.blocks.Blocks → {gradio.Blocks}.
    __init__ 등에서 `from .blocks import Blocks`로 다시 내보낸 이름을 모은다. 비공개 모듈이 공개 경로로
    다시 노출되면(vertexai.types → vertexai._genai.types) 그 안의 이름도 공개 경로로 이어서 따라간다."""
    cached = getattr(idx, "_alias_cache", None)
    if cached is not None:
        return cached
    out = defaultdict(set)
    seen = set()
    per_mod = defaultdict(int)
    # (공개 경로, 실제 모듈, 거쳐 온 모듈들). 비공개 모듈끼리 서로 다시 내보내면(jax: A가 B를, B가 A를) 경로가
    # jax.numpy.lax.numpy.lax…처럼 끝없이 길어지고, 경로마다 모듈의 모든 이름을 복사해 메모리가 수십 GB로 터졌다
    # (모의고사 1회차 jax#8634 MemoryError). 거쳐 온 모듈은 다시 들어가지 않고, 모듈 하나당 공개 경로는 짧은 것부터
    # ALIAS_PATHS_PER_MODULE개까지만 둔다 — 사용자가 실제로 적는 경로는 짧은 쪽이다
    q = deque((m, m, (m,)) for m in list(idx.trees) if _public_path(m))
    while q:
        ppath, mod, chain = q.popleft()
        if (ppath, mod) in seen or len(seen) > 200000 or per_mod[mod] >= ALIAS_PATHS_PER_MODULE:
            continue
        seen.add((ppath, mod))
        per_mod[mod] += 1
        if ppath != mod:                       # 공개 경로로 다시 노출된 비공개 모듈 — 그 모듈의 자기 정의도 공개
            for m in idx.members.get(mod, []):
                short = m.rsplit(".", 1)[-1]
                if not short.startswith("_"):
                    out[m].add(f"{ppath}.{short}")
        for name, target in list(idx.imports.get(mod, {}).items()):
            if name.startswith("_"):
                continue
            t = idx.resolve(target)
            if not t:
                continue
            alias = f"{ppath}.{name}"
            if idx.defs[t].kind == "module":
                if not _public_path(t) and t not in chain:
                    q.append((alias, t, chain + (t,)))
            elif t != alias:
                out[t].add(alias)
    idx._alias_cache = out
    return out


def is_public(idx, q, _aliases=None):
    if _public_path(q):
        return True
    al = _aliases if _aliases is not None else aliases(idx)
    d = idx.defs.get(q)
    if q in al:
        return True
    if d and d.kind == "method" and not d.qname.rsplit(".", 1)[-1].startswith("_"):
        return d.parent in al or _public_path(d.parent)
    return False


def public_names(idx, qnames):
    """닿은 정의 중 사용자가 가져다 쓸 수 있는 것(밑줄 없는 경로 또는 공개 재노출이 있는 것)."""
    al = aliases(idx)
    return {q for q in qnames if idx.defs.get(q) and idx.defs[q].kind != "module" and is_public(idx, q, al)}


def default_enabled(idx, t, seeds=None):
    """기본 활성 근거: 확정 연결로 닿은 정의를 "모듈.이름" 문자열로 담은, 기본 설정 모듈의 대문자 상수.
    있으면 이 취약점은 사용자가 패키지를 쓰기만 해도 해당된다(사용자 설정에서 껐다면 예외 — 안내문에 적는다).
    설정 모듈은 이름으로 판별하는 휴리스틱이다(마지막 이름에 settings·default). 잘못 걸리면 과잉 경고 쪽이다."""
    if not FEATURES["default_settings"]:
        return []
    out = []
    # 고친 정의 자체와 그 클래스만 본다 — 멀리 닿은 클래스까지 보면 airflow 로깅 설정(FileTaskHandler)처럼 무관한 것이 걸린다
    seeds = set(seeds) if seeds is not None else {q for q, v in t.strong.items() if v[0] == 0}
    near = seeds | {idx.defs[q].parent for q in seeds if q in idx.defs and idx.defs[q].parent}
    for q in near:
        for e in idx.uses.get(q, []):
            u = idx.defs.get(e.user)
            if (e.kind == "string" and u and u.kind == "variable" and u.qname.rsplit(".", 1)[-1].isupper()
                    and any(k in u.module.rsplit(".", 1)[-1] for k in ("settings", "default"))):
                out.append((u.qname, q))
    return sorted(set(out))


def entry_points(idx, t):
    """추적 결과 → 사용자 코드 검사에 쓸 목록. 등급별(즉시 조치 / 판단 불가)로
    클래스 / 객체를 돌려주는 함수 / 함수·메서드 / 취약 메서드 이름(타입 모르는 객체의 같은 이름 메서드 호출 대조용)으로 나눈다."""
    out = {"unparsed": sorted(idx.unparsed)}   # 비어 있지 않으면 사용자 코드 검사에서 여유 있음 → 판단 불가(사유: 읽지 못한 파일)
    strong_pub = public_names(idx, t.strong)
    weak_pub = public_names(idx, t.reached) - strong_pub
    al = aliases(idx)
    mods = lambda qs: {q for q in qs if idx.defs.get(q) and idx.defs[q].kind == "module" and (_public_path(q) or q in al)}
    strong_mods = mods(t.strong)
    for grade, names, ms in (("즉시 조치", strong_pub, strong_mods), ("판단 불가", weak_pub, mods(t.reached) - strong_mods)):
        classes = sorted(q for q in names if idx.defs[q].kind == "class")
        factories = sorted(q for q in names if idx.returns.get(q, set()) & set(classes))
        funcs = sorted(q for q in names if idx.defs[q].kind in ("function", "method", "variable") and q not in factories)
        method_names = sorted({q.rsplit(".", 1)[-1] for q in names if idx.defs[q].kind == "method"})
        # modules: import만 해도 최상위 코드가 취약 코드를 실행하는 모듈(그 모듈이나 하위 모듈을 import하면 해당)
        out[grade] = {"classes": classes, "factories": factories, "functions": funcs, "method_names": method_names,
                      "modules": sorted(ms)}
    return out
