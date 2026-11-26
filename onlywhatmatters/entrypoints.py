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
- 잇지 않음(실행될 수 없다는 근거가 있음): 타입 표시에만 나오는 이름, isinstance·except의 클래스 이름,
  다른 배포 패키지, 예제·테스트 폴더
"""

import ast
import re
import tomllib
from collections import defaultdict, deque
from dataclasses import dataclass, field

# 진입점 후보에서 뺄 폴더 — 테스트·문서·예제는 사용자가 가져다 쓰는 코드가 아니다
SKIP_DIRS = {"tests", "test", "testing", "docs", "doc", "examples", "example", "benchmarks", "benchmark",
             "samples", "sample"}
# 배포 폴더 바로 아래에 있으면 패키지가 아닌 개발용 폴더·파일
TOP_SKIP = {"scripts", "dev", "ci", "docker", "devel_common", "setup", "noxfile", "owlbot", "conftest"}
# 배포 단위 폴더를 알려주는 파일. 모노레포(langgraph·airflow)에서 모듈 경로의 시작점을 정할 때 쓴다
DIST_MARKERS = ("pyproject.toml", "setup.py", "setup.cfg")
# 생성자 — 이 메서드가 취약하면 클래스로 객체를 만드는 곳이 곧 호출하는 곳이다
CONSTRUCTORS = {"__init__", "__new__", "__post_init__", "__init_subclass__"}
# 특수 메서드 대응표 — 이름으로 불리지 않고 파이썬 문법이 대신 부르는 메서드
BUILTIN_DUNDER = {"float": "__float__", "int": "__int__", "str": "__str__", "repr": "__repr__", "bool": "__bool__",
                  "len": "__len__", "iter": "__iter__", "next": "__next__", "hash": "__hash__", "bytes": "__bytes__",
                  "abs": "__abs__", "format": "__format__", "round": "__round__", "complex": "__complex__",
                  "reversed": "__reversed__", "dir": "__dir__"}
COMPARE_DUNDER = {ast.Eq: "__eq__", ast.NotEq: "__ne__", ast.Lt: "__lt__", ast.LtE: "__le__", ast.Gt: "__gt__",
                  ast.GtE: "__ge__", ast.In: "__contains__", ast.NotIn: "__contains__"}
# 11/26 추가 규칙의 스위치. 규칙을 하나 넣을 때마다 정답 재현율이 유지되는지 측정으로 확인하고,
# 떨어뜨리는 규칙은 끈다(D-016). 측정 스크립트의 --off로 하나씩 끄고 비교할 수 있다
FEATURES = {
    "registration": True,      # 데코레이터 등록(@router.get)·등록 호출(app.include_router(router))
    "class_arg": True,         # 클래스를 다른 호출에 인자로 넘김(Middleware(UserTokenMiddleware)) → 강한 연결
    "colon_string": True,      # "모듈:이름" 문자열(uvicorn 앱 경로·진입점 표) → 강한 연결
    "object_var": True,        # 객체 변수(app = FastAPI())는 인자로 넘길 때만 강한 연결, 꺼내 쓰기(app.mount)는 약한 연결
    "evidence_guess": True,    # 근거 있는 추정만: 부르는 쪽 모듈이 대상 모듈을 import(함수 안 포함)하거나 같은 모듈일 때
    "default_settings": True,  # 기본 설정 표에 문자열로 든 취약 경로 → 기본 활성 표시(scrapy SPIDER_MIDDLEWARES_BASE)
    "types": True,             # 타입 추론 강화(a or b, 타입 표시된 매개변수 → self 속성, 클래스 본문 기본값, 모듈 목록 반복)
    "class_alias": True,       # 클래스 별칭(MemorySaver = InMemorySaver)은 같은 클래스로 본다
    "local_returns": True,     # 지역 변수가 담은 객체를 돌려주는 함수도 객체반환함수(airflow @dag의 with DAG(...) as dag_obj)
}
# 속성 값을 바꾸는 메서드 — self.x.append(...)는 self.x에 "쓰기"로 본다(데이터 흐름 추정)
MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault", "__setitem__", "appendleft", "put"}


def is_skipped(path):
    parts = path.split("/")
    name = parts[-1]
    return (any(p in SKIP_DIRS or p.startswith("example") for p in parts[:-1]) or name.startswith("test_")
            or name.endswith("_test.py") or name == "conftest.py")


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


def module_names(py_paths, all_paths):
    """저장소 안 .py 경로 → 모듈 이름. 가장 가까운 배포 폴더(pyproject 등이 있는 곳)를 시작점으로,
    그 아래 src/가 있으면 src/ 다음부터 센다. 예: airflow-core/src/airflow/models/dag.py → airflow.models.dag"""
    roots = dist_roots(all_paths)
    out = {}
    for path in py_paths:
        base = root_of(path, roots)
        rel = path[len(base) + 1:] if base else path
        if rel.startswith("src/"):
            rel = rel[4:]
        parts = rel[:-3].split("/") if rel.endswith(".py") else rel[:-4].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if parts and parts[0] not in TOP_SKIP and all(p.isidentifier() for p in parts):
            out[path] = ".".join(parts)
    return out


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def select_files(files, package):
    """취약 패키지(OSV 이름)의 배포 폴더와, 그 배포가 의존하는 같은 저장소 안의 배포 폴더만 남긴다.
    같은 제품을 나눈 패키지(apache-airflow → core·task-sdk)는 함께 설치되므로 포함하고(D-008),
    별도로 설치하는 패키지(airflow provider, langgraph-checkpoint-sqlite)는 뺀다 — 다른 패키지를 거친
    경로는 정답 규칙(D-004)대로 범위 밖이며 §3 "다른 패키지를 거친 간접 호출" 리스크로 따로 다룬다.
    이름이 맞는 배포 폴더를 못 찾으면(setup.py만 있는 저장소 등) 전부 남긴다."""
    roots = dist_roots(list(files))
    meta = {}
    for r in roots:
        txt = files.get(f"{r}/pyproject.toml" if r else "pyproject.toml")
        if not txt:
            continue
        try:
            proj = tomllib.loads(txt).get("project", {})
        except tomllib.TOMLDecodeError:
            continue
        if proj.get("name"):
            deps = [_norm(re.split(r"[\s<>=!~;\[(@]", d, maxsplit=1)[0]) for d in proj.get("dependencies", [])]
            meta[_norm(proj["name"])] = (r, deps)
    if _norm(package) not in meta:
        return files
    keep, q = set(), deque([_norm(package)])
    while q:
        name = q.popleft()
        if name in meta and meta[name][0] not in keep:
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
    kind: str          # resolved / guess / string / dataflow / dynamic
    how: str = "call"  # call(호출) / arg(다른 호출의 인자로 넘김) / ref(그 밖에 값으로 씀)
    fanout: int = 1    # 추정 연결이 같은 이름의 정의 몇 개와 이어졌나(클수록 잡음)

    def strong(self, target_kind):
        """강한 연결인가: 확정 호출, 또는 함수·메서드를 값으로 넘기는 등록. 클래스를 값으로 넘기는 것은 약하다."""
        return self.kind == "resolved" and (self.how == "call" or target_kind in ("function", "method", "variable"))


def _is_overload(fn):
    """@overload(@typing.overload) 정의 — 타입 검사용 껍데기라 실행되지 않는다. 실제 정의는 뒤에 따로 있다(airflow dag)."""
    return any((_dotted(x) or "").rsplit(".", 1)[-1] == "overload" for x in fn.decorator_list)


def _toplevel(stmts):
    """모듈 최상위 문장. if·try·with 안에 든 import·정의도 최상위로 본다(try: import X except: ...)."""
    for s in stmts:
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


class Index:
    """패키지 소스 전체의 정의·import·참조 색인."""

    def __init__(self, files, all_paths=None):
        """files: {저장소 상대 경로: 소스 문자열}. all_paths: 배포 폴더 판별용 전체 경로(없으면 files 키)."""
        self.defs = {}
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
        self.trees = {}
        self.stub_returns = {}                  # .pyi에 적힌 반환 타입(정의 qname → 타입 경로)
        paths = [p for p in files if p.endswith((".py", ".pyi")) and not is_skipped(p)]
        names = module_names(paths, all_paths or list(files))
        stubs = {}
        for path, mod in names.items():
            try:
                tree = ast.parse(files[path])
            except (SyntaxError, ValueError):
                continue                        # 파이썬 2 문법·템플릿 등은 건너뛴다
            if path.endswith(".pyi"):
                stubs[mod] = tree
            else:
                self.trees[mod] = (path, tree, path.endswith("__init__.py"))
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._collect(mod, path, tree, is_pkg)
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._lazy_tables(mod, tree, is_pkg)
        self._expand_stars()
        for mod, (path, tree, is_pkg) in self.trees.items():
            self._resolve_bases(mod, tree)
        self._class_aliases()
        for mod, tree in stubs.items():
            self._collect_stub(mod, tree)
        self._infer_types()
        self._module_refs()
        for mod in self.trees:
            self._scan_module(mod)
        for v, c in self.alias_of.items():
            # 별칭을 쓰는 곳은 곧 클래스를 쓰는 곳이다 — 클래스 쪽 규칙(객체 생성·등록 등)을 그대로 적용받게 옮겨 붙인다
            self.uses[c].extend(self.uses.get(v, []))

    # ── 1. 정의·import 모으기 ─────────────────────────────
    def _add(self, d):
        if d.qname not in self.defs:
            self.defs[d.qname] = d
            self.by_short[d.qname.rsplit(".", 1)[-1]].append(d.qname)
            if d.kind in ("function", "class", "variable"):
                self.members[d.module].append(d.qname)

    def _collect(self, mod, path, tree, is_pkg):
        self._add(Def(mod, "module", mod, path, 1, 10**9, node=tree))
        for s in _toplevel(tree.body):
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                t = _import_targets(s, mod, is_pkg)
                self.stars[mod] += t.pop("*", [])
                for k, v in t.items():
                    self.imports[mod].setdefault(k, v)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if _is_overload(s):
                    continue                    # 같은 이름의 실제 정의를 써야 한다(먼저 나온 이름을 정의로 삼으므로)
                self._add(Def(f"{mod}.{s.name}", "function", mod, path, s.lineno, s.end_lineno, node=s))
            elif isinstance(s, ast.ClassDef):
                cq = f"{mod}.{s.name}"
                self._add(Def(cq, "class", mod, path, s.lineno, s.end_lineno, node=s))
                for b in s.body:
                    if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_overload(b):
                        self._add(Def(f"{cq}.{b.name}", "method", mod, path, b.lineno, b.end_lineno, parent=cq, node=b))
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                targets = s.targets if isinstance(s, ast.Assign) else [s.target]
                for t in targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            self._add(Def(f"{mod}.{n.id}", "variable", mod, path, s.lineno, s.end_lineno, node=s))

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

    def _lazy_branches(self, mod, is_pkg):
        """__getattr__ 안의 분기형 지연 import → 재노출로 등록(vertexai).
        모양: if name == "Client": m = importlib.import_module("._genai.client", __name__); return getattr(m, name)
              getattr(m, name)이 있으면 그 모듈의 같은 이름, 없으면 모듈 자체(vertexai.types → vertexai._genai.types)"""
        fn = self.defs[f"{mod}.__getattr__"].node
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.args.args:
            return
        param = fn.args.args[0].arg
        for node in ast.walk(fn):
            if not isinstance(node, ast.If):
                continue
            keys = _compared_names(node.test, param)
            if not keys:
                continue
            body = ast.Module(body=node.body, type_ignores=[])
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
                        self.imports[mod].setdefault(name, f"{src}.{name}")

    def _exported(self, mod):
        tree = self.trees[mod][1]
        for s in tree.body:
            if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in s.targets):
                try:
                    return [x for x in ast.literal_eval(s.value) if isinstance(x, str)]
                except ValueError:
                    break
        own = [q.rsplit(".", 1)[-1] for q in self.members.get(mod, [])]
        return [n for n in own + list(self.imports.get(mod, {})) if not n.startswith("_")]

    def _resolve_bases(self, mod, tree):
        for s in _toplevel(tree.body):
            if isinstance(s, ast.ClassDef):
                cq = f"{mod}.{s.name}"
                for b in s.bases:
                    if isinstance(b, ast.Subscript):
                        b = b.value                     # BaseCheckpointSaver[str] → BaseCheckpointSaver
                    dotted = _dotted(b)
                    q = self._resolve_in_scope(mod, dotted) if dotted else None
                    if q and self.defs[q].kind == "class":
                        self.bases[cq].append(q)
                        self.subclasses[q].add(cq)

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
            if d.kind == "variable" and isinstance(d.node, ast.Assign) and isinstance(d.node.value, (ast.Name, ast.Attribute)):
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
            if _is_dynamic(d.node):
                self.dynamic.add(d.qname)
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
            q = self.lookup_attr(d.parent, dotted.split(".")[1])
        else:
            q = self._resolve_in_scope(d.module, dotted)
        if not q:
            return set()
        q = self.alias_of.get(q, q)
        if self.defs[q].kind == "class":
            return {q}
        return set(self.returns.get(q, ()))

    # ── 3. 경로 풀기 ─────────────────────────────────────
    def resolve(self, dotted, _seen=None):
        """'gradio.Blocks' 같은 경로 → 실제 정의 qname(재노출·별칭·반환 타입·속성 타입을 따라감). 못 풀면 None."""
        if dotted in self.defs:
            return dotted
        _seen = _seen or set()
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

    def lookup_attr(self, cls, name):
        """클래스와 부모 클래스(MRO 순서 근사)에서 name 정의를 찾는다. 메서드가 아니라 self 속성이면 그 속성의 클래스."""
        seen, q = set(), deque([cls])
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            if f"{c}.{name}" in self.defs:
                return f"{c}.{name}"
            if name in self.attr_types.get(c, {}):
                return self.attr_types[c][name]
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
        return self.resolve(f"{base}.{rest}" if rest else base)

    # ── 4. 참조 모으기 ───────────────────────────────────
    def _link(self, target, user, kind, how="call", fanout=1):
        if target and target != user and target in self.defs:
            self.uses[target].append(Edge(user, kind, how, fanout))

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

    def _guess(self, name, user, how="call", dunder_ok=False):
        """x가 무엇인지 모르는 x.name → 같은 이름의 정의 전부와 추정으로 잇는다."""
        if name.startswith("__") and name.endswith("__") and not dunder_ok:
            return                              # __init__ 같은 특수 메서드는 모든 클래스에 있어 잇지 않는다
        kinds = ("method",) if dunder_ok else ("function", "method", "class")
        cands = [q for q in self.by_short.get(name, []) if self.defs[q].kind in kinds and self._evidence(user, q)]
        for q in cands:
            self._link(q, user, "guess", how, len(cands))

    def _scan_module(self, mod):
        tree = self.trees[mod][1]
        for s in _toplevel(tree.body):
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                continue
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._scan(mod, f"{mod}.{s.name}", s, cls=None)
                self._decorator_registration(mod, f"{mod}.{s.name}", s)
            elif isinstance(s, ast.ClassDef):
                cq = f"{mod}.{s.name}"
                for b in s.body:
                    if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._scan(mod, f"{cq}.{b.name}", b, cls=cq)
                        self._decorator_registration(mod, f"{cq}.{b.name}", b)
                    else:
                        self._scan(mod, cq, b, cls=cq)
                for dec in s.decorator_list:
                    self._scan(mod, cq, dec, cls=None)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                targets = s.targets if isinstance(s, ast.Assign) else [s.target]
                names = [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]
                if names == ["__all__"]:
                    continue                    # 내보낼 이름 목록 — 재노출은 _exported·aliases에서 따로 다룬다
                for n in names:
                    self._scan(mod, f"{mod}.{n}", s.value if s.value is not None else s, cls=None)
            else:
                self._scan(mod, mod, s, cls=None)  # 최상위 실행문(app.add_route(...) 등)은 모듈이 쓰는 것으로 본다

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
            if recv and self.defs[recv].kind in ("variable", "class"):
                self._link(q, recv, "resolved", "ref")

    def _scan(self, mod, user, node, cls):
        is_func = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        local_imports, local_names, local_types, self_names = {}, set(), {}, set()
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
            d = self.defs.get(user)
            for n in ast.walk(node):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and d:
                    cs = self._value_classes(d, n.value)
                    if len(cs) == 1:
                        local_types.setdefault(n.targets[0].id, cs.pop())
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
        v.visit(node)

    # ── 5. 고친 줄 → 정의 ────────────────────────────────
    def defs_at(self, path, lines):
        """파일의 줄 번호들 → 그 줄을 품은 가장 안쪽 정의(메서드 > 클래스 > 함수·변수). 모듈 최상위 줄은 뺀다."""
        in_file = [d for d in self.defs.values() if d.path == path and d.kind != "module"]
        out = set()
        for ln in lines:
            hit = [d for d in in_file if d.lineno <= ln <= d.end]
            if hit:
                out.add(min(hit, key=lambda d: d.end - d.lineno).qname)
        return out


class _RefVisitor(ast.NodeVisitor):
    """한 정의 안의 참조를 모은다. 타입 표시·isinstance·except의 클래스 이름은 실행될 수 없는 언급이라 잇지 않는다."""

    def __init__(self, idx, mod, user, cls, local_imports, local_names, local_types, self_names):
        self.idx, self.mod, self.user, self.cls = idx, mod, user, cls
        self.local_imports, self.local_names = local_imports, local_names
        self.local_types, self.self_names = local_types, self_names
        self.calls = set()                       # 호출되는 식(node id) — 호출인지 값으로 넘김인지 가른다
        self.args = set()                        # 다른 호출의 인자로 넘겨지는 식(node id)

    def _how(self, node):
        if id(node) in self.calls:
            return "call"
        return "arg" if id(node) in self.args else "ref"

    # 타입 표시는 실행되지 않는다(언급만) — 기본값·본문·데코레이터만 본다
    def visit_FunctionDef(self, node):
        for d in node.decorator_list:
            self.visit(d)
        for x in node.args.defaults + [k for k in node.args.kw_defaults if k is not None]:
            self.visit(x)
        for s in node.body:
            self.visit(s)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.visit(node.value)
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)

    def visit_arg(self, node):
        return

    def visit_ExceptHandler(self, node):
        for s in node.body:
            self.visit(s)

    def visit_Call(self, node):
        fname = node.func.id if isinstance(node.func, ast.Name) else None
        if fname in ("isinstance", "issubclass") and fname not in self.local_names:
            if node.args:
                self.visit(node.args[0])        # 두 번째 인자(클래스)는 검사용 언급
            return
        if fname in BUILTIN_DUNDER and fname not in self.local_names and node.args:
            self._dunder(BUILTIN_DUNDER[fname], node.args[0])
        self._registration_call(node)
        self.calls.add(id(node.func))
        self.args |= {id(a) for a in node.args} | {id(k.value) for k in node.keywords}
        self.generic_visit(node)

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
            if q and idx.defs[q].kind in ("function", "method", "variable", "class"):
                idx._link(q, recv, "resolved", "arg")

    def visit_Compare(self, node):
        for op, right in zip(node.ops, node.comparators):
            name = COMPARE_DUNDER.get(type(op))
            if name:
                self._dunder(name, right if name == "__contains__" else node.left)
        self.generic_visit(node)

    def visit_FormattedValue(self, node):
        self._dunder("__format__", node.value)
        self._dunder("__str__", node.value)
        self.generic_visit(node)

    def visit_For(self, node):
        self._dunder("__iter__", node.iter)
        self.generic_visit(node)

    def visit_With(self, node):
        for item in node.items:
            self._dunder("__enter__", item.context_expr)
            self._dunder("__exit__", item.context_expr)
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def _dunder(self, name, operand):
        """특수 메서드 대응표: float(x) → x.__float__. x의 클래스를 알면 확정, 모르면 그 이름의 메서드 전부로 추정."""
        idx = self.idx
        cls = None
        if isinstance(operand, ast.Name) and operand.id in self.self_names:
            cls = self.cls
        elif isinstance(operand, ast.Name) and operand.id in self.local_types:
            cls = self.local_types[operand.id]
        if cls:
            idx._link(idx.lookup_attr(cls, name), self.user, "resolved")
            self._overrides(cls, name)
        else:
            idx._guess(name, self.user, dunder_ok=True)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id not in self.local_names and node.id not in self.local_types:
            q = self.idx._resolve_in_scope(self.mod, node.id, self.local_imports)
            self.idx._link(q, self.user, "resolved", self._how(node))

    def visit_Attribute(self, node):
        attrs, base = [], node
        while isinstance(base, ast.Attribute):
            attrs.append(base.attr)
            base = base.value
        attrs.reverse()
        idx, how = self.idx, self._how(node)
        if isinstance(base, ast.Name) and base.id in self.self_names and self.cls:
            self._chain(self.cls, attrs, how, overrides=True)
            return
        if isinstance(base, ast.Name) and base.id in self.local_types:
            self._chain(self.local_types[base.id], attrs, how, overrides=True)
            return
        if isinstance(base, ast.Name) and base.id in getattr(self, "local_alts", {}):
            # 반복문 변수가 모듈 목록의 원소 — 목록에 든 모듈 각각의 같은 이름을 확정으로 잇는다(vllm CMD_MODULES)
            for alt in self.local_alts[base.id]:
                idx._link(idx.resolve(".".join([alt] + attrs)), self.user, "resolved", how)
            return
        if isinstance(base, ast.Call) and isinstance(base.func, ast.Name) and base.func.id == "super" and self.cls:
            for b in idx.bases.get(self.cls, []):
                idx._link(idx.lookup_attr(b, attrs[0]), self.user, "resolved", how)
            for a in attrs[1:]:
                idx._guess(a, self.user, how)
            self.generic_visit(base)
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
            return
        for a in attrs:
            idx._guess(a, self.user, how)
        self.visit(base)

    def _chain(self, cls, attrs, how, overrides):
        """클래스를 아는 객체의 속성 경로(self.a.b(), p.parse()): 속성 타입을 따라 확정으로 잇고, 끊기면 추정."""
        idx, cur = self.idx, cls
        for i, a in enumerate(attrs):
            last = i == len(attrs) - 1
            m = idx.lookup_attr(cur, a) if cur else None
            if not m:
                for rest in attrs[i:]:
                    idx._guess(rest, self.user, how if rest == attrs[-1] else "ref")
                return
            if m in idx.defs and idx.defs[m].kind != "class":
                idx._link(m, self.user, "resolved", how if last else "ref")
                if overrides and (i == 0 or FEATURES["types"]):
                    self._overrides(cur, a)
                nxt = idx.returns.get(m, set()) if idx.defs[m].kind in ("function", "method") else set()
                cur = next(iter(nxt)) if len(nxt) == 1 else None
            else:
                cur = m                         # self 속성의 클래스(attr_types)로 이어 간다

    def _overrides(self, cls, name):
        """self.m()은 하위 클래스가 덮어쓴 m일 수도 있다 → 하위 클래스의 m도 확정으로 잇는다."""
        seen, q = set(), deque(self.idx.subclasses.get(cls, []))
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            if f"{c}.{name}" in self.idx.defs:
                self.idx._link(f"{c}.{name}", self.user, "resolved")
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


def _edge_label(e):
    if e.kind == "resolved":
        return "호출" if e.how == "call" else "등록·참조"
    return {"guess": "추정", "string": "문자열경로", "string_name": "문자열이름"}.get(e.kind, e.kind) + f"({e.fanout})"


def _steps(idx, cur, seeds, max_fanout):
    """한 정의에서 다음으로 갈 곳 → [(정의, 강한 연결인가, 연결 종류)]."""
    d = idx.defs[cur]
    out = []
    if cur in idx.alias_of:
        return out                               # 별칭을 쓰는 곳은 클래스 쪽에서 이미 따라간다
    for e in idx.uses.get(cur, []):
        if e.kind != "resolved" and max_fanout is not None and e.fanout > max_fanout:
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
                out.append((e.user, True, "클래스 등록"))
            else:
                out.append((e.user, False, "객체흐름" if e.kind == "resolved" else _edge_label(e)))
            continue
        if (FEATURES["object_var"] and d.kind == "variable" and e.kind == "resolved" and e.how == "ref"
                and isinstance(getattr(d.node, "value", None), ast.Call)):
            # app = FastAPI() 같은 객체를 꺼내 쓰기만(app.mount) 하면 등록된 처리 함수가 실행되지 않는다 → 약한 연결.
            # 다른 호출에 넘기면(uvicorn.run(app)) 객체가 일을 하므로 강한 연결(how == "arg"). 데이터 변수(BLOCKLIST)는 그대로 강함
            out.append((e.user, False, "객체흐름"))
            continue
        out.append((e.user, e.strong(d.kind), _edge_label(e)))
    if d.kind == "method":
        out.append((d.parent, True, "메서드→클래스"))   # 사용자는 클래스로 객체를 만들어 메서드를 부른다
        if cur.rsplit(".", 1)[-1] in CONSTRUCTORS:
            out += [(e.user, True, "생성자→객체생성") for e in idx.uses.get(d.parent, []) if e.kind == "resolved" and e.how == "call"]
            out += [(e.user, False, "객체흐름") for e in idx.uses.get(d.parent, []) if not (e.kind == "resolved" and e.how == "call")]
        # 속성 데이터 흐름: 이 메서드가 읽는 self 속성에 쓰는 메서드(처리기 등록 등) — 추정
        for attr in idx.reads.get(cur, ()):
            for c in _class_family(idx, d.parent):
                out += [(w, False, "데이터흐름") for w in idx.writes.get(c, {}).get(attr, ()) if w != cur]
    if d.kind == "class":
        out += [(s, True, "하위클래스") for s in idx.subclasses.get(cur, ())]
        out += [(f, True, "객체반환함수") for f in _factories(idx, cur)]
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


def trace(idx, seeds, max_fanout=5):
    """고친 정의에서 시작해 쓰는 곳을 끝까지 거슬러 올라간다. 공개 이름을 만나도 멈추지 않는다
    (정답이 여러 단계의 공개 이름을 모두 담기 때문 — tornado: parse_multipart_form_data → parse_body_arguments → HTTPServer).
    강한 연결로만 닿은 곳(strong)과 약한 연결까지 닿은 곳(reached)을 따로 낸다.
    막힌 곳(쓰는 곳이 없는 비공개 정의)이 동적 호출이 있는 클래스·모듈 안이면, 그 동적 호출을 추정 연결로 잇는다.
    max_fanout: 추정·문자열 연결이 이 수보다 많은 정의와 이어졌으면 따라가지 않는다(흔한 이름 잡음 제한)."""
    seeds = {s for s in seeds if s in idx.defs}
    al = aliases(idx)
    t = Trace()
    for only_strong, out in ((True, t.strong), (False, t.reached), (None, t.clean)):
        q = deque()
        for s in seeds:
            out[s] = (0, None, "시작")
            q.append(s)
        while q:
            cur = q.popleft()
            depth = out[cur][0]
            d = idx.defs[cur]
            steps = [(n, strong, lab) for n, strong, lab in _steps(idx, cur, seeds, max_fanout) if (strong or not only_strong) and n in idx.defs]
            if only_strong is None:              # clean: 우연일 수 있는 연결 빼기
                steps = [x for x in steps if not (x[2].startswith(("추정(", "문자열이름(")) and not x[2].endswith("(1)"))]
            # 같은 곳으로 가는 연결이 여럿이면 더 확실한 것을 먼저 기록(경로 설명·우연 의심 판별이 정확해지게)
            steps = [(n, lab) for n, strong, lab in sorted(steps, key=lambda x: (not x[1], x[2].startswith(("추정(", "문자열이름("))))]
            nexts = [n for n, _ in steps]
            # 막힌 곳: 비공개 정의인데 부르는 곳이 없다(메서드 → 자기 클래스 연결은 부르는 곳이 아니다 —
            # 클래스가 공개여도 사용자는 비공개 메서드를 직접 부르지 않는다)
            callers = [n for n in nexts if not (d.kind == "method" and n == d.parent)]
            if only_strong is False and not callers and d.kind != "module" and not (_public_path(cur) or cur in al):
                dyn = _dynamic_near(idx, cur)
                if dyn:
                    steps += [(n, "동적호출") for n in dyn]
                else:
                    t.dead_ends.append(cur)
            elif only_strong is None and not callers and d.kind != "module" and not (_public_path(cur) or cur in al):
                steps += [(n, "동적호출") for n in _dynamic_near(idx, cur)]
            for n, lab in steps:
                if n not in out:
                    out[n] = (depth + 1, cur, lab)
                    q.append(n)
    return t


def path_of(t, q, strong=False):
    """닿은 정의까지의 경로 → [(정의, 그 정의로 들어온 연결 종류)]."""
    table = t.strong if strong else t.reached
    out = []
    while q is not None:
        depth, prev, lab = table[q]
        out.append((q, lab))
        q = prev
    return out[::-1]


def is_coincidental(t, q):
    """약한 연결로만 닿은 정의가 '우연 의심'인가: 같은 이름 정의가 둘 이상인 추정 연결·문자열 이름 연결을 빼면 닿지 않는다.
    이름이 우연히 같은 다른 메서드를 타고만 닿았을 수 있다(scrapy: MutableAsyncChain.extend → Headers.update → Spider).
    기록된 경로 하나가 아니라 "그 연결 없이도 닿는가"로 본다 — 실제 경로가 따로 있으면 우연이 아니다."""
    return q in t.reached and q not in t.clean


def _dynamic_near(idx, q):
    """막힌 정의와 같은 클래스·모듈에 있는 동적 호출 정의 — getattr(self, 변수)로 불릴 수 있다."""
    d = idx.defs[q]
    scope = d.parent or d.module
    return [x for x in idx.dynamic if x != q and (idx.defs[x].parent == scope or (not idx.defs[x].parent and idx.defs[x].module == d.module))]


# ── 7. 공개 이름 ─────────────────────────────────────────

def _public_path(q):
    return all(not p.startswith("_") for p in q.split("."))


def aliases(idx):
    """정의 qname → 공개 재노출 경로 집합. 예: gradio.blocks.Blocks → {gradio.Blocks}.
    __init__ 등에서 `from .blocks import Blocks`로 다시 내보낸 이름을 모은다. 비공개 모듈이 공개 경로로
    다시 노출되면(vertexai.types → vertexai._genai.types) 그 안의 이름도 공개 경로로 이어서 따라간다."""
    cached = getattr(idx, "_alias_cache", None)
    if cached is not None:
        return cached
    out = defaultdict(set)
    seen = set()
    q = deque((m, m) for m in list(idx.trees) if _public_path(m))   # (공개 경로, 실제 모듈)
    while q:
        ppath, mod = q.popleft()
        if (ppath, mod) in seen or len(seen) > 200000:
            continue
        seen.add((ppath, mod))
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
                if not _public_path(t):
                    q.append((alias, t))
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
    out = {}
    strong_pub = public_names(idx, t.strong)
    weak_pub = public_names(idx, t.reached) - strong_pub
    for grade, names in (("즉시 조치", strong_pub), ("판단 불가", weak_pub)):
        classes = sorted(q for q in names if idx.defs[q].kind == "class")
        factories = sorted(q for q in names if idx.returns.get(q, set()) & set(classes))
        funcs = sorted(q for q in names if idx.defs[q].kind in ("function", "method", "variable") and q not in factories)
        method_names = sorted({q.rsplit(".", 1)[-1] for q in names if idx.defs[q].kind == "method"})
        out[grade] = {"classes": classes, "factories": factories, "functions": funcs, "method_names": method_names}
    return out
