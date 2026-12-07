"""사용자 코드 단계 — 취약한 정의를 사용자 코드가 실제로 쓰는지 ast로만 본다.

흐름
  1) DB 항목 만들기(build_entry): 엔진 추적 결과(즉시 조치 / 판단 불가로 닿은 정의 전체, 밑줄 이름 포함)와
     사용자 코드에 적힌 경로를 풀 재료(import 표 등)를 취약점 1건 = 파일 1개로 담는다. 미리 만들기 단계가 부른다
  2) 대조(analyze): 사용자 저장소의 .py를 ast로 읽어 그 패키지를 어디서 어떻게 쓰는지 찾고 DB 항목과 맞춘다

지키는 것
  - 사용자 코드는 실행하지 않는다(ast.parse만). LLM에 보내지 않는다(이 모듈은 llm을 import하지 않는다)
  - 결과에는 파일 경로·줄 번호·라이브러리 이름만 남긴다. 사용자 소스 줄과 오류 메시지(소스 줄이 들어 있다)는 남기지 않는다
  - 확신할 수 없으면 여유 있음을 내지 않는다. 막는 규칙(바닥)은 여유 있음만 막고 즉시 조치는 그대로 둔다

정한 규칙(사용자 결정, 12/6~12/7)
  - 객체 따라가기: 함수 안 변수, 같은 클래스의 self 속성, 모듈 변수, 사용자 함수가 돌려주는 값, 라이브러리 반환 표
  - 정체 모를 객체: "확실히 무관하다고 증명된 값"(글자·숫자·목록·딕셔너리 등)만 빼고, 나머지에서 부르는
    같은 이름의 취약 메서드는 판단 불가(깨끗함 증명). 규칙이 빠지면 판단 불가가 늘 뿐 누락은 생기지 않는다
  - 넘긴 참조·글자 경로("pkg.mod.func")도 사용으로 센다. 등급은 그 정의의 등급
  - 이름을 실행 중에 정함: getattr 이름이 글자(또는 한 번만 대입된 글자)면 풀어 보고, 아니면 판단 불가.
    eval·exec·import_module(글자가 아닌 이름)은 판단 불가
  - 경로 맞추기: 사용자가 적은 경로를 DB 항목의 import 표로 한 칸씩 푼다(엔진 resolve와 같은 규칙). 막히면 판단 불가
  - 여유 있음을 막는 것: 정보 부족, 라이브러리에 읽지 못한 파일, 사용자 파일을 읽지 못함, 코드에 패키지가 안 보임,
    사용자 버전에 시작점이 없음, 다른 설치 패키지가 취약 패키지에 기댐
"""

import ast
import builtins
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import warnings
import zipfile
from collections import defaultdict, deque
from dataclasses import dataclass, field
from email.parser import HeaderParser
from pathlib import Path

from .deps import normalize
from .entrypoints import (BINOP_DUNDER, BUILTIN_DUNDER, COMPARE_DUNDER, CONSTRUCTORS, ITER_FUNCS, SKIP_DIRS,
                          SUBSCRIPT_DUNDER, UNARY_DUNDER, default_enabled, trace)

FORMAT = 1                       # DB 항목 형식 버전 — 바꾸면 옛 항목은 읽지 않는다(없으면 정보 부족 → 판단 불가)
NOW, UNSURE, SAFE = "즉시 조치", "판단 불가", "여유 있음"
RANK = {NOW: 2, UNSURE: 1}
# 이 연결로만 닿은 클래스는 "취약 메서드를 가진 클래스"일 뿐이다 — 클래스를 쓰기만 해서는 그 메서드가 실행되지 않으므로
# 사용자 단계에서는 클래스 사용이 아니라 메서드 호출을 맞춘다(엔진 FEATURES method_class_weak)
METHOD_CARRIER = {"메서드→클래스", "하위클래스", "클래스 별칭"}
CTOR_NAMES = set(CONSTRUCTORS)
ROOT = Path(__file__).resolve().parents[1]
RECORDS_DIR = ROOT / "data" / "records"
CACHE_DIR = ROOT / "data" / "cache"
PYPI = "https://pypi.org/pypi"
UNLISTED_HINT = "(lock·freeze 파일이면 확인 가능)"


# ── 1. DB 항목 만들기 ─────────────────────────────────

def build_entry(idx, package, vuln_ids, source, plan, all_seeds, lost_files=()):
    """엔진 색인(idx)과 LLM 단계의 출발점 나누기(plan) → DB 항목(dict).
    즉시 조치 / 판단 불가 계산은 llm_tags.two_traces와 같다. 연결 종류(via)를 남기려고 trace를 직접 부른다.
    lost_files: 수정 커밋이 고쳤는데 색인에 들어가지 못한 파일(모듈 이름을 못 붙임 등) — 시작점을 잃었을 수 있다(D-027)"""
    start1 = set(plan.immediate) | set(plan.extra)
    start2 = set(all_seeds) | set(plan.extra)
    t1 = trace(idx, start1)
    t2 = t1 if start2 == start1 else trace(idx, start2)
    now = set(t1.strong)
    unsure = (set(t2.reached) | set(t2.strong)) - now
    de1 = set(default_enabled(idx, t1, start1))
    de2 = set(default_enabled(idx, t2, start2)) - de1
    defs = {}
    for grade, qs, t in ((NOW, now, t1), (UNSURE, unsure, t2)):
        for q in sorted(qs):
            d = idx.defs.get(q)
            if d is None:
                continue
            strong = q in t.strong
            defs[q] = {"kind": d.kind, "grade": grade, "via": (t.strong[q] if strong else t.reached[q])[2],
                       "strong": strong}
    # carrier: 취약 메서드를 가진 클래스와 그 객체를 돌려주는 함수 — 쓰기만 해서는 취약 코드가 실행되지 않으므로
    # 사용자 단계에서는 이 이름 자체가 아니라 그 객체의 메서드 호출을 맞춘다(엔진 method_class_weak·factory_needs_ctor).
    # 생성자가 닿았거나, carrier가 아닌 닿은 정의를 직접 쓰는(부르는·담는) 정의는 carrier가 아니다
    carriers = {q for q, e in defs.items() if not e["strong"] and (
        (e["kind"] == "class" and e["via"] in METHOD_CARRIER
         and not any(idx.lookup_attr(q, n) in defs for n in CTOR_NAMES))
        or (e["kind"] != "class" and e["via"] == "객체반환함수"))}
    while True:
        users = {u.user for r in set(defs) - carriers for u in idx.uses.get(r, [])}
        keep = carriers - users
        if keep == carriers:
            break
        carriers = keep
    for q, e in defs.items():
        e["carrier"] = q in carriers
        del e["strong"]
    flags = list(plan.flags)
    if not all_seeds:
        flags.append("정보 부족: 시작점 없음")
    if lost_files:
        flags.append(f"정보 부족: 수정 커밋이 고친 파일 {len(lost_files)}개를 색인하지 못함")
    modules = {q for q, d in idx.defs.items() if d.kind == "module"}
    return {
        "format": FORMAT, "package": package, "vuln_ids": sorted(vuln_ids), "source": source,
        # 패키지 경로의 뿌리: 부모가 패키지 모듈이 아닌 모듈(google.cloud.aiplatform처럼 이름 공간을 나눠 쓰는 경우 포함)
        "roots": sorted(m for m in modules if m.rpartition(".")[0] not in modules),
        "flags": flags,
        "unparsed": sorted(idx.unparsed),       # 문법 오류로 못 읽은 라이브러리 파일 — 그 안의 경로를 놓쳤을 수 있다
        "seeds": sorted(all_seeds),
        "defs": defs,
        "default_enabled": {NOW: sorted(list(x) for x in de1), UNSURE: sorted(list(x) for x in de2)},
        "resolve": _materials(idx),
    }


def _materials(idx):
    """경로 풀기 재료 — Resolver가 엔진 Index.resolve·lookup_attr과 같은 답을 내는 데 필요한 표만."""
    return {
        "kinds": {q: d.kind for q, d in idx.defs.items()},
        "imports": {m: {k: v for k, v in t.items() if isinstance(v, str)} for m, t in idx.imports.items() if t},
        "import_alts": {m: {k: list(v) for k, v in t.items() if v} for m, t in idx.import_alts.items() if t},
        "shadow": dict(getattr(idx, "_shadow", {})),
        "alias_of": dict(getattr(idx, "alias_of", {})),
        "bases": {c: list(b) for c, b in idx.bases.items() if b},
        "attr_types": {c: dict(a) for c, a in idx.attr_types.items() if a},
        "returns": {f: sorted(r) for f, r in idx.returns.items() if r},
    }


def save_entry(entry, folder=RECORDS_DIR):
    """압축 JSON 파일 하나로 저장한다(취약점 1건 = 파일 1개). 나중에 DB로 그대로 옮겨 담는다."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    first = entry["vuln_ids"][0] if entry["vuln_ids"] else "none"
    # 같은 취약점을 고친 커밋이 여럿이면 항목도 여럿이다 — 출처(커밋)로 이름을 가른다
    path = folder / (re.sub(r"[^\w.-]", "_", f"{entry['package']}__{first}__{entry['source']}")[:150] + ".json.gz")
    path.write_bytes(gzip.compress(json.dumps(entry, ensure_ascii=False).encode("utf-8")))
    return path


def load_entries(folder=RECORDS_DIR, package=None):
    """저장된 DB 항목. 형식 버전이 다른 항목은 건너뛴다(그 취약점은 항목 없음 → 판단 불가)."""
    out = []
    for p in sorted(Path(folder).glob("*.json.gz")):
        # 파일 이름이 '패키지__ID__출처'라 이름만 보고 다른 패키지 파일은 풀지 않는다(풀기가 대부분의 시간).
        # 이름 거르기는 넓게만 거른다 — 최종 판단은 아래 항목 안의 package로 한다
        if package is not None and not normalize(p.name).startswith(normalize(package) + "-"):
            continue
        e = json.loads(gzip.decompress(p.read_bytes()).decode("utf-8"))
        if e.get("format") == FORMAT and (package is None or normalize(e["package"]) == normalize(package)):
            out.append(e)
    return out


# ── 2. 경로 풀기(엔진 resolve의 복사본) ───────────────────

class Resolver:
    """DB 항목의 재료만으로 경로를 푼다. resolve·lookup_attr은 엔진 Index의 같은 이름 함수를 그대로 옮긴 것이다 —
    엔진 쪽을 고치면 여기도 고쳐야 한다(tests/test_usercode.py의 비교 시험이 어긋남을 잡는다)."""

    def __init__(self, m):
        self.kinds = m["kinds"]
        self.imports = m["imports"]
        self.alts = m["import_alts"]
        self.shadow = m["shadow"]
        self.alias_of = m["alias_of"]
        self.bases = m["bases"]
        self.attr_types = m["attr_types"]
        self.returns = {f: set(r) for f, r in m["returns"].items()}
        self._all_cache = {}
        self._anc_cache = {}

    def resolve(self, dotted, _seen=None):
        """엔진 Index.resolve와 같다. 'pkg.Client' 같은 경로 → 실제 정의 qname. 못 풀면 None."""
        _seen = _seen or set()
        if dotted in self.kinds:
            alt = self.shadow.get(dotted)
            if alt and alt not in _seen:
                _seen.add(dotted)
                return self.resolve(alt, _seen) or dotted
            return dotted
        if dotted in _seen or len(_seen) > 30:
            return None
        _seen.add(dotted)
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            head, rest = ".".join(parts[:i]), parts[i:]
            kind = self.kinds.get(head)
            if not kind:
                continue
            if kind == "module":
                target = self.imports.get(head, {}).get(rest[0])
                return self.resolve(".".join([target] + rest[1:]), _seen) if target else None
            if kind == "variable" and head in self.alias_of:
                return self.resolve(".".join([self.alias_of[head]] + rest), _seen)
            if kind == "class":
                m = self.lookup_attr(head, rest[0])
                if m and len(rest) > 1:
                    return self.resolve(".".join([m] + rest[1:]), _seen)
                return m
            if kind in ("function", "method") and len(self.returns.get(head, ())) == 1:
                c = next(iter(self.returns[head]))
                return self.resolve(".".join([c] + rest), _seen)
            return None
        return None

    def resolve_all(self, dotted):
        """resolve와 같되 try/except ImportError로 갈린 대체 import도 따라가 후보를 모두 낸다(실행 환경마다 다른 쪽이 쓰인다)."""
        if dotted not in self._all_cache:
            self._all_cache[dotted] = frozenset(self._all(dotted, 0))
        return self._all_cache[dotted]

    def _all(self, dotted, depth):
        if depth > 30:
            return set()
        if dotted in self.kinds:
            alt = self.shadow.get(dotted)
            return (self._all(alt, depth + 1) or {dotted}) if alt else {dotted}
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):
            head, rest = ".".join(parts[:i]), parts[i:]
            kind = self.kinds.get(head)
            if not kind:
                continue
            if kind == "module":
                targets = [self.imports.get(head, {}).get(rest[0])] + self.alts.get(head, {}).get(rest[0], [])
                out = set()
                for t in targets:
                    if t:
                        out |= self._all(".".join([t] + rest[1:]), depth + 1)
                return out
            if kind == "variable" and head in self.alias_of:
                return self._all(".".join([self.alias_of[head]] + rest), depth + 1)
            if kind == "class":
                m = self.lookup_attr(head, rest[0])
                if m and len(rest) > 1:
                    return self._all(".".join([m] + rest[1:]), depth + 1)
                return {m} if m else set()
            if kind in ("function", "method") and len(self.returns.get(head, ())) == 1:
                return self._all(".".join([next(iter(self.returns[head]))] + rest), depth + 1)
            return set()
        return set()

    def lookup_attr(self, cls, name):
        """엔진 Index.lookup_attr과 같다. 클래스와 부모에서 name 정의(또는 self 속성의 클래스)."""
        q, _ = self.member(cls, name)
        return q

    def member(self, cls, name):
        """lookup_attr과 같은 순서로 찾고, 찾은 것이 정의("def")인지 self 속성의 클래스("type")인지도 알려 준다."""
        seen, q = set(), deque([cls])
        while q:
            c = q.popleft()
            if c in seen:
                continue
            seen.add(c)
            kind = self.kinds.get(f"{c}.{name}")
            if kind and kind != "variable":
                return f"{c}.{name}", "def"
            t = self.attr_types.get(c, {}).get(name)
            if t:
                return t, "type"
            if kind:
                return f"{c}.{name}", "def"
            q.extend(self.bases.get(c, []))
        return None, None

    def ancestors(self, cls):
        """부모 클래스 전체(자기 자신 제외)."""
        if cls not in self._anc_cache:
            out, q = set(), deque(self.bases.get(cls, []))
            while q:
                c = q.popleft()
                if c not in out:
                    out.add(c)
                    q.extend(self.bases.get(c, []))
            self._anc_cache[cls] = out
        return self._anc_cache[cls]


# ── 3. 사용자 코드 읽기 ───────────────────────────────

SKIP_NAMES = {"site-packages", "node_modules", "__pycache__", "venv", ".venv"}


class Project:
    """사용자 저장소의 .py를 ast로만 읽는다(실행하지 않음). 읽지 못한 파일은 경로만 남긴다."""

    def __init__(self, root):
        self.root = Path(root)
        self.trees, self.failed = {}, []
        self.modname, self.names_of = {}, {}
        for p in sorted(self._files()):
            rel = p.relative_to(self.root).as_posix()
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")   # 경고 문구에 소스 조각이 찍힌다(SyntaxWarning: "\d" …) — 남기지 않는다
                    self.trees[rel] = ast.parse(p.read_bytes())
            except (SyntaxError, ValueError, RecursionError, MemoryError, OSError):
                # 오류 메시지에는 그 줄의 소스가 들어 있으므로 남기지 않는다. 이 파일 때문에 여유 있음을 내지 않는다
                self.failed.append(rel)
        for rel in self.trees:
            names = _module_names(rel)
            self.names_of[rel] = names
            self.modname[rel] = names[0] if names else None

    def _files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            here = Path(dirpath)
            # 가상환경(pyvenv.cfg)·설치된 패키지·숨김 폴더는 사용자 코드가 아니다
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in SKIP_NAMES
                           and not (here / d / "pyvenv.cfg").exists()]
            for f in filenames:
                if f.endswith(".py"):
                    yield here / f


def _module_names(rel):
    """파일 경로 → import할 때 쓸 수 있는 모듈 이름들. 저장소 루트·src/·실행 스크립트 폴더 기준을 모두 넣는다."""
    parts = rel[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not all(p.isidentifier() for p in parts):
        return []
    return [".".join(parts[k:]) for k in range(len(parts))]


# 값 표시(원자). 식 하나의 값은 이것들의 집합이다
UNK = ("unk",)                    # 무엇인지 모름 — 같은 이름 메서드를 맞춰 본다
CS, CC, CO = ("clean", "s"), ("clean", "c"), ("clean", "o")   # 확실히 무관: 글자·숫자 / 목록·딕셔너리 / 표준 라이브러리 객체
# ("lib", 경로) 취약 패키지 안의 경로, ("inst", 클래스) 그 클래스의 객체, ("libm", 정의) 함수·메서드 값,
# ("ufunc"|"umeth", FunctionInfo), ("uclass"|"uinst"|"super", ClassInfo), ("umod", 모듈 이름),
# ("other", 경로) 다른 패키지(표준 라이브러리 포함) 경로, ("builtin", 이름), ("unkattr", 이름) 모르는 객체의 속성,
# ("cleanm", 종류) 무관한 값의 메서드
BUSY = object()
STDLIB = set(sys.stdlib_module_names)
BUILTIN_NAMES = set(dir(builtins))
CONTAINER_BUILTINS = {"dict", "list", "set", "tuple", "frozenset", "sorted", "enumerate", "zip", "map", "filter",
                      "range", "globals", "locals", "vars", "dir", "bytearray", "memoryview"}
SCALAR_BUILTINS = {"str", "repr", "ascii", "int", "float", "bool", "bytes", "complex", "len", "hash", "id", "ord", "chr",
                   "hex", "oct", "bin", "isinstance", "issubclass", "callable", "hasattr", "print", "input", "any",
                   "all", "format", "setattr", "delattr"}
LIB_META = {"__name__", "__version__", "__doc__", "__file__", "__qualname__", "__module__", "__path__", "__all__",
            "__spec__", "__package__", "__annotations__"}
PATH_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?::[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)?$")
# 풀리지 않는 글자가 이 확장자로 끝나면 경로가 아니라 파일 이름으로 본다("setup.cfg"). 풀리면 그대로 경로로 쓴다
FILE_EXT = {"py", "pyi", "cfg", "toml", "txt", "json", "yaml", "yml", "md", "rst", "ini", "html", "htm", "js", "css",
            "csv", "xml", "lock", "log", "sh", "bat", "exe", "zip", "gz", "tar", "png", "jpg", "jpeg", "gif", "svg"}


class Scope:
    """이름이 묶이는 범위(모듈·함수·클래스 몸통·컴프리헨션). 이름 → 값의 출처 목록(흐름은 보지 않고 모두 합친다)."""

    def __init__(self, kind, parent, path, module):
        self.kind, self.parent, self.path, self.module = kind, parent, path, module
        self.modscope = parent.modscope if parent else self
        self.assigns = defaultdict(list)
        self.params = {}
        self.globals, self.nonlocals = set(), set()
        self.stars = []
        self.fi = None                # 함수 몸통이면 그 함수
        self.cls = None               # 메서드 몸통·클래스 몸통이면 그 클래스
        self.imports_pkg = False      # (모듈) 취약 패키지를 import하는가


class FunctionInfo:
    def __init__(self, node, scope, cls):
        self.node, self.scope, self.cls = node, scope, cls
        decos = {(_dotted(d) or "").rsplit(".", 1)[-1] for d in getattr(node, "decorator_list", [])}
        self.is_static = "staticmethod" in decos
        self.is_classmethod = "classmethod" in decos
        self.is_property = bool(decos & {"property", "cached_property"})
        # 다른 데코레이터는 함수를 감싼 다른 것으로 바꿀 수 있다 → 부른 결과를 모른다
        self.wrapped = bool(decos - {"", "staticmethod", "classmethod", "property", "cached_property", "abstractmethod",
                                     "override", "wraps"})
        self.self_name = None
        self.ret = None
        self.busy = False


class ClassInfo:
    def __init__(self, node, scope, enclosing):
        self.node, self.scope, self.enclosing = node, scope, enclosing
        self.methods = {}
        self.self_attrs = defaultdict(list)
        self.mro = None


def _dotted(node):
    if isinstance(node, ast.Call):
        node = node.func
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id] + parts[::-1])
    return None


def _own_walk(nodes):
    """정의 안의 노드를 돌되, 안쪽 함수·클래스·람다 몸통으로는 들어가지 않는다."""
    stack = list(nodes)
    while stack:
        n = stack.pop()
        yield n
        for c in ast.iter_child_nodes(n):
            if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.append(c)


def _all_clean(atoms):
    return bool(atoms) and all(a[0] == "clean" for a in atoms)


def _clean_result(atoms):
    """연산 결과: 양쪽이 모두 무관한 값이면 무관, 아니면 모름."""
    if not _all_clean(atoms):
        return {UNK}
    return {CC} if CC in atoms else ({CO} if CO in atoms else {CS})


@dataclass
class Hit:
    path: str          # 사용자 저장소 상대 경로("" = 파일과 무관, 예: 기본 설정)
    line: int
    grade: str
    reason: str        # 라이브러리 이름만 담는다(사용자 소스 줄은 담지 않는다)


@dataclass
class Result:
    package: str
    vuln_ids: list
    grade: str
    hits: list = field(default_factory=list)
    floors: list = field(default_factory=list)   # 여유 있음을 막은 사유
    condition: str = ""                          # 취약 조건 한 문장(LLM이 공개 권고문·커밋으로 쓴 것, 설명문용)


class Analyzer:
    """사용자 저장소 하나 × DB 항목 하나. 1단계로 이름이 묶이는 곳을 모두 모으고, 2단계로 모든 식을 평가하며 사용처를 찾는다."""

    def __init__(self, project, entry):
        self.p, self.e = project, entry
        self.res = Resolver(entry["resolve"])
        self.roots = set(entry["roots"])
        self.defs = entry["defs"]
        # 사용자 저장소의 최상위 모듈 — 같은 이름이면 파이썬처럼 사용자 쪽을 먼저 본다(사용자의 tests 폴더 등)
        self.user_tops = {n.split(".")[0] for ns in project.names_of.values() for n in ns[:1]}
        self.user_tops |= {ns[1].split(".")[0] for ns in project.names_of.values() if ns and ns[0].startswith("src.")
                           and len(ns) > 1}
        self.used_paths = set()
        self.method_grade = {}
        self.methods_by_name = defaultdict(list)
        mods = [q for q, k in self.res.kinds.items() if k == "module"]
        # 이름 공간 패키지(google·google.cloud처럼 __init__ 없이 나눠 쓰는 경로) — import해도 이 패키지 코드가 아니다
        self.namespaces = {".".join(m.split(".")[:i]) for m in mods for i in range(1, m.count(".") + 1)} - set(mods)
        self.hits = {}
        self.visible = False
        self.memo = {}
        self.scopes, self.modscopes = {}, {}
        self.finfo, self.cinfo = {}, {}
        self.docstrings = set()
        self._typing = False

    # ── 1단계: 이름 모으기 ──

    def run(self):
        for rel, tree in self.p.trees.items():
            sc = Scope("module", None, rel, self.p.modname.get(rel))
            self.scopes[rel] = sc
            for n in self.p.names_of.get(rel, []):
                self.modscopes.setdefault(n, sc)
        for rel, tree in self.p.trees.items():
            self._collect_body(tree.body, self.scopes[rel])
            for n in ast.walk(tree):             # 글자로 적은 경로·import_module("...")도 쓰는 곳이다
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and PATH_RE.match(n.value):
                    p = n.value.replace(":", ".")
                    if self._is_pkg_path(p) and (self.res.resolve_all(p) or p.rsplit(".", 1)[-1].lower() not in FILE_EXT):
                        self.used_paths.add(p)
        self._compare_targets()
        for rel, tree in self.p.trees.items():
            self._walk_body(tree.body, self.scopes[rel])
        for grade in (NOW, UNSURE):
            for var, q in self.e.get("default_enabled", {}).get(grade, []):
                # 기본 설정이 이 기능을 켠다 — 패키지가 설치돼 있기만 해도 해당(설정에서 껐다면 예외)
                self.hits[("", 0, var)] = Hit("", 0, grade, f"기본 설정으로 켜짐: {var} → {q}")
        return self

    def _is_pkg_path(self, p):
        return p.split(".")[0] not in self.user_tops and any(p == r or p.startswith(r + ".") for r in self.roots)

    def _compare_targets(self):
        """같은 이름으로 맞춰 볼 메서드: 사용자 코드가 쓰는 뿌리 모듈과, 그 모듈들이 다시 import하는 뿌리 안의 메서드.
        아무도 import하지 않는 곳(저장소의 예제·시험 폴더 등)의 클래스는 객체가 생길 수 없다 — 이름이 아니라 import로 가른다(D-033)."""
        root_of = lambda p: next((r for r in self.roots if p == r or p.startswith(r + ".")), None)   # noqa: E731
        used = {r for p in self.used_paths for r in self.roots if p == r or p.startswith(r + ".") or r.startswith(p + ".")}
        while True:
            more = {root_of(t) for m, table in self.res.imports.items() if root_of(m) in used
                    for t in table.values()} - {None} - used
            if not more:
                break
            used |= more
        for q, d in self.defs.items():
            if d["kind"] == "method" and root_of(q) in used:
                n = q.rsplit(".", 1)[-1]
                self.methods_by_name[n].append(q)
                if RANK[d["grade"]] > RANK.get(self.method_grade.get(n), 0):
                    self.method_grade[n] = d["grade"]

    def _collect_body(self, body, sc):
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                and isinstance(body[0].value.value, str):
            self.docstrings.add(id(body[0].value))
        for s in body:
            self._collect(s, sc)

    def _collect(self, s, sc):
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._named_exprs(s.decorator_list + s.args.defaults + [d for d in s.args.kw_defaults if d], sc)
            fi = self._new_function(s, sc)
            if sc.kind == "class":
                sc.cls.methods[s.name] = fi
            self._bind(sc, s.name, ("val", ("ufunc", fi)))
        elif isinstance(s, ast.ClassDef):
            self._named_exprs(s.decorator_list + s.bases + [k.value for k in s.keywords], sc)
            cs = Scope("class", sc, sc.path, sc.module)
            ci = ClassInfo(s, cs, sc)
            cs.cls = ci
            self.cinfo[id(s)] = ci
            self._bind(sc, s.name, ("val", ("uclass", ci)))
            self._collect_body(s.body, cs)
        elif isinstance(s, ast.Assign):
            self._named_exprs([s.value], sc)
            for t in s.targets:
                self._bind_target(sc, t, ("expr", s.value, sc))
        elif isinstance(s, (ast.AnnAssign, ast.AugAssign)):
            if s.value is not None:
                self._named_exprs([s.value], sc)
                self._bind_target(sc, s.target, ("expr", s.value, sc))
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self._named_exprs([s.iter], sc)
            self._bind_target(sc, s.target, ("iter", s.iter, sc))
            self._collect_list(s.body + s.orelse, sc)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for it in s.items:
                self._named_exprs([it.context_expr], sc)
                if it.optional_vars is not None:
                    self._bind_target(sc, it.optional_vars, ("with", it.context_expr, sc))
            self._collect_list(s.body, sc)
        elif isinstance(s, (ast.If, ast.While)):
            self._named_exprs([s.test], sc)
            self._collect_list(s.body + s.orelse, sc)
        elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self._collect_list(s.body, sc)
            for h in s.handlers:
                if h.name:
                    self._bind(sc, h.name, ("except", h.type, sc))
                self._collect_list(h.body, sc)
            self._collect_list(s.orelse + s.finalbody, sc)
        elif isinstance(s, ast.Match):
            self._named_exprs([s.subject], sc)
            for c in s.cases:
                for n in ast.walk(c.pattern):
                    name = getattr(n, "name", None) or getattr(n, "rest", None)
                    if isinstance(name, str):
                        self._bind(sc, name, ("unk",))
                self._collect_list(c.body, sc)
        elif isinstance(s, ast.Import):
            for a in s.names:
                if a.asname:
                    self._bind(sc, a.asname, ("import", a.name, sc))
                else:
                    top = a.name.split(".")[0]
                    self._bind(sc, top, ("import", top, sc))
                if self._is_pkg_path(a.name):
                    sc.modscope.imports_pkg = True
                    self.used_paths.add(a.name)
        elif isinstance(s, ast.ImportFrom):
            base = self._from_base(s, sc)
            for a in s.names:
                full = f"{base}.{a.name}" if base else a.name
                if a.name == "*":
                    sc.stars.append(base)
                else:
                    self._bind(sc, a.asname or a.name, ("import", full, sc))
                for p in (base, full):
                    if not s.level and self._is_pkg_path(p):
                        sc.modscope.imports_pkg = True
                        self.used_paths.add(p)
        elif not isinstance(s, (ast.Global, ast.Nonlocal)):
            self._named_exprs([c for c in ast.iter_child_nodes(s) if isinstance(c, ast.expr)], sc)

    def _collect_list(self, body, sc):
        for s in body:
            self._collect(s, sc)

    def _new_function(self, node, sc):
        cls = sc.cls if sc.kind == "class" else None
        # 메서드 몸통에서 이름을 찾을 때 클래스 몸통은 건너뛴다(파이썬 규칙)
        fs = Scope("function", sc.parent if sc.kind == "class" else sc, sc.path, sc.module)
        fi = FunctionInfo(node, fs, cls)
        fs.fi, fs.cls = fi, cls
        a = node.args
        for x in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
            fs.params[x.arg] = UNK
        first = (a.posonlyargs + a.args)[:1]
        if cls and first and not fi.is_static:
            if fi.is_classmethod:
                fs.params[first[0].arg] = ("uclass", cls)
            else:
                fs.params[first[0].arg] = ("uinst", cls)
                fi.self_name = first[0].arg
        for n in _own_walk(node.body):
            if isinstance(n, ast.Global):
                fs.globals |= set(n.names)
            elif isinstance(n, ast.Nonlocal):
                fs.nonlocals |= set(n.names)
        self.finfo[id(node)] = fi
        self._collect_body(node.body, fs)
        return fi

    def _from_base(self, s, sc):
        if not s.level:
            return s.module or ""
        mod = sc.module or ""
        base = mod.split(".") if sc.path.endswith("__init__.py") else mod.split(".")[:-1]
        base = base[:len(base) - (s.level - 1)] if s.level > 1 else base
        return ".".join([x for x in base if x] + ([s.module] if s.module else []))

    def _named_exprs(self, nodes, sc):
        for node in nodes:
            for n in ast.walk(node):
                if isinstance(n, ast.NamedExpr):
                    self._bind_target(sc, n.target, ("expr", n.value, sc))

    def _bind(self, sc, name, src):
        if name in sc.globals:
            sc.modscope.assigns[name].append(src)
            return
        if name in sc.nonlocals:
            s = sc.parent
            while s is not None and s.kind == "class":
                s = s.parent
            (s or sc.modscope).assigns[name].append(src)
            return
        sc.assigns[name].append(src)
        if src[0] == "import" and self._is_pkg_path(src[1]):
            sc.modscope.imports_pkg = True
            self.used_paths.add(src[1])

    def _bind_target(self, sc, t, src):
        if isinstance(t, ast.Name):
            self._bind(sc, t.id, src)
        elif isinstance(t, (ast.Tuple, ast.List)):
            val = src[1] if src[0] == "expr" else None
            if isinstance(val, (ast.Tuple, ast.List)) and len(val.elts) == len(t.elts) \
                    and not any(isinstance(x, ast.Starred) for x in t.elts + val.elts):
                for a, b in zip(t.elts, val.elts):
                    self._bind_target(sc, a, ("expr", b, src[2]))
            else:
                for a in t.elts:
                    self._bind_target(sc, a.value if isinstance(a, ast.Starred) else a, ("unk",))
        elif isinstance(t, ast.Starred):
            self._bind_target(sc, t.value, ("unk",))
        elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name):
            ci = self._self_class(sc, t.value.id)
            if ci is not None:
                ci.self_attrs[t.attr].append(src)

    def _self_class(self, sc, name):
        """name이 메서드의 self(안쪽 함수에서 닫힌 것 포함)면 그 클래스."""
        s = sc
        while s is not None and s.kind in ("function", "comp"):
            if name in s.params:
                return s.fi.cls if s.fi is not None and s.fi.self_name == name else None
            if name in s.assigns:
                return None
            s = s.parent
        return None

    # ── 2단계: 식 평가와 사용처 찾기 ──

    def _walk_body(self, body, sc):
        for s in body:
            self._walk(s, sc)

    def _walk(self, s, sc):
        ev = lambda n: self.ev(n, sc)   # noqa: E731
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in s.decorator_list + s.args.defaults + [x for x in s.args.kw_defaults if x]:
                ev(d)
            self._walk_body(s.body, self.finfo[id(s)].scope)
        elif isinstance(s, ast.ClassDef):
            for d in s.decorator_list + [k.value for k in s.keywords]:
                ev(d)
            for b in s.bases:
                self._inherit(ev(b), b, sc)
            self._walk_body(s.body, self.cinfo[id(s)].scope)
        elif isinstance(s, ast.Expr):
            if id(s.value) not in self.docstrings:
                ev(s.value)
        elif isinstance(s, ast.Assign):
            ev(s.value)
            for t in s.targets:
                self._store(t, sc)
        elif isinstance(s, ast.AnnAssign):
            ev(s.value)
            self._store(s.target, sc)
        elif isinstance(s, ast.AugAssign):
            ev(s.value)
            op = BINOP_DUNDER.get(type(s.op))
            if op:
                self._dunder(self._load_target(s.target, sc), (f"__i{op}__", f"__{op}__"), s, sc)
            self._store(s.target, sc)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            names = ("__aiter__", "__anext__") if isinstance(s, ast.AsyncFor) else ("__iter__", "__next__")
            self._dunder(ev(s.iter), names, s.iter, sc)
            self._store(s.target, sc)
            self._walk_body(s.body + s.orelse, sc)
        elif isinstance(s, ast.If):
            self._truth(ev(s.test), s.test, sc)
            typing_only = (_dotted(s.test) or "").rsplit(".", 1)[-1] == "TYPE_CHECKING"
            old, self._typing = self._typing, self._typing or typing_only
            self._walk_body(s.body, sc)
            self._typing = old
            self._walk_body(s.orelse, sc)
        elif isinstance(s, ast.While):
            self._truth(ev(s.test), s.test, sc)
            self._walk_body(s.body + s.orelse, sc)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            names = ("__aenter__", "__aexit__") if isinstance(s, ast.AsyncWith) else ("__enter__", "__exit__")
            for it in s.items:
                self._dunder(ev(it.context_expr), names, it.context_expr, sc)
                if it.optional_vars is not None:
                    self._store(it.optional_vars, sc)
            self._walk_body(s.body, sc)
        elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            self._walk_body(s.body, sc)
            for h in s.handlers:
                if h.type is not None:
                    ev(h.type)
                self._walk_body(h.body, sc)
            self._walk_body(s.orelse + s.finalbody, sc)
        elif isinstance(s, ast.Match):
            ev(s.subject)
            for c in s.cases:
                if c.guard is not None:
                    ev(c.guard)
                self._walk_body(c.body, sc)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            self._import(s, sc)
        elif isinstance(s, ast.Assert):
            self._truth(ev(s.test), s.test, sc)
            if s.msg is not None:
                ev(s.msg)
        elif not isinstance(s, (ast.Global, ast.Nonlocal, ast.Pass, ast.Break, ast.Continue)):
            for c in ast.iter_child_nodes(s):      # Return·Raise·Delete 등
                if isinstance(c, ast.expr):
                    ev(c)

    def _store(self, t, sc):
        """대입 대상 안의 식(x.attr의 x, d[k]의 d·k)을 평가한다."""
        if isinstance(t, ast.Attribute):
            self.ev(t.value, sc)
        elif isinstance(t, ast.Subscript):
            v = self.ev(t.value, sc)
            self.ev(t.slice, sc)
            self._dunder(v, ("__setitem__",), t, sc)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                self._store(e, sc)
        elif isinstance(t, ast.Starred):
            self._store(t.value, sc)

    def _load_target(self, t, sc):
        if isinstance(t, ast.Name):
            return self._lookup(t.id, sc, t)
        if isinstance(t, ast.Attribute):
            return self._attr_checked(self.ev(t.value, sc), t.attr, t, sc)
        return {UNK}

    def ev(self, node, sc):
        """식 하나의 값(원자 집합). 식마다 한 번만 평가하고(사용처도 한 번만 기록) 결과를 기억한다."""
        if node is None:
            return frozenset()
        k = id(node)
        v = self.memo.get(k)
        if v is not None:
            return frozenset([UNK]) if v is BUSY else v
        self.memo[k] = BUSY
        try:
            v = frozenset(self._ev(node, sc))
        except RecursionError:
            v = frozenset([UNK])
            self._hit(sc, node, UNSURE, "분석 한도 초과(식이 너무 깊음)")
        self.memo[k] = v
        return v

    def _ev(self, n, sc):
        if isinstance(n, ast.Name):
            if not isinstance(n.ctx, ast.Load):
                return ()
            out = self._lookup(n.id, sc, n)
            self._lib_refs(out, n, sc)
            return out
        if isinstance(n, ast.Constant):
            if isinstance(n.value, str) and id(n) not in self.docstrings:
                self._string_path(n.value, n, sc)
            return (CS,)
        if isinstance(n, ast.Attribute):
            base = self.ev(n.value, sc)
            if not isinstance(n.ctx, ast.Load):
                return ()
            return self._attr_checked(base, n.attr, n, sc)
        if isinstance(n, ast.Call):
            return self._call(n, sc)
        if isinstance(n, ast.Subscript):
            dyn = self._namespace_subscript(n, sc)
            if dyn is not None:
                return dyn
            v = self.ev(n.value, sc)
            self.ev(n.slice, sc)
            self._dunder(v, (SUBSCRIPT_DUNDER[type(n.ctx)],), n, sc)
            if not isinstance(n.ctx, ast.Load):
                return ()
            return (CS,) if v and all(a == CS for a in v) else (UNK,)
        if isinstance(n, ast.BinOp):
            left, right = self.ev(n.left, sc), self.ev(n.right, sc)
            op = BINOP_DUNDER.get(type(n.op))
            if op:
                self._dunder(left, (f"__{op}__",), n, sc)
                self._dunder(right, (f"__r{op}__",), n, sc)
            return _clean_result(left | right)
        if isinstance(n, ast.BoolOp):
            out = set()
            for x in n.values:
                a = self.ev(x, sc)
                self._truth(a, x, sc)
                out |= a
            return out
        if isinstance(n, ast.UnaryOp):
            a = self.ev(n.operand, sc)
            if isinstance(n.op, ast.Not):
                self._truth(a, n, sc)
                return (CS,)
            self._dunder(a, (UNARY_DUNDER[type(n.op)],), n, sc)
            return _clean_result(a)
        if isinstance(n, ast.Compare):
            left = self.ev(n.left, sc)
            for op, c in zip(n.ops, n.comparators):
                right = self.ev(c, sc)
                d = COMPARE_DUNDER.get(type(op))
                if d == "__contains__":
                    self._dunder(right, (d,), n, sc)
                elif d:
                    self._dunder(left, (d,), n, sc)
                    self._dunder(right, (d,), n, sc)
                left = right
            return (CS,)
        if isinstance(n, ast.IfExp):
            self._truth(self.ev(n.test, sc), n.test, sc)
            return self.ev(n.body, sc) | self.ev(n.orelse, sc)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            for e in n.elts:
                self.ev(e, sc)
            return (CC,)
        if isinstance(n, ast.Dict):
            for x in n.keys + n.values:
                self.ev(x, sc)
            return (CC,)
        if isinstance(n, ast.JoinedStr):
            for x in n.values:
                if isinstance(x, ast.FormattedValue):
                    self.ev(x, sc)
            return (CS,)
        if isinstance(n, ast.FormattedValue):
            self._dunder(self.ev(n.value, sc), ("__format__", "__str__"), n, sc)
            if n.format_spec is not None:
                self.ev(n.format_spec, sc)
            return (CS,)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            self._comprehension(n, sc)
            return (CC,)
        if isinstance(n, ast.Lambda):
            return (("ufunc", self._lambda(n, sc)),)
        if isinstance(n, (ast.Await, ast.NamedExpr, ast.Starred)):
            return self.ev(n.value, sc)
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            a = self.ev(n.value, sc)
            if isinstance(n, ast.YieldFrom):
                self._dunder(a, ("__iter__", "__next__"), n, sc)
            return (UNK,)
        for c in ast.iter_child_nodes(n):          # Slice 등: 안의 식만 평가
            if isinstance(c, ast.expr):
                self.ev(c, sc)
        return (CS,) if isinstance(n, ast.Slice) else (UNK,)

    def _comprehension(self, n, sc):
        cs = Scope("comp", sc, sc.path, sc.module)
        cs.fi, cs.cls = sc.fi, sc.cls
        for g in n.generators:
            self._dunder(self.ev(g.iter, cs), ("__iter__", "__next__"), g.iter, cs)
            self._bind_target(cs, g.target, ("iter", g.iter, cs))
            for c in g.ifs:
                self._truth(self.ev(c, cs), c, cs)
        if isinstance(n, ast.DictComp):
            self.ev(n.key, cs)
            self.ev(n.value, cs)
        else:
            self.ev(n.elt, cs)

    def _lambda(self, n, sc):
        fi = self.finfo.get(id(n))
        if fi is None:
            ls = Scope("function", sc, sc.path, sc.module)
            fi = FunctionInfo(n, ls, None)
            ls.fi = fi
            a = n.args
            for x in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                ls.params[x.arg] = UNK
            self.finfo[id(n)] = fi
            for d in a.defaults + [x for x in a.kw_defaults if x]:
                self.ev(d, sc)
            self.ev(n.body, ls)
        return fi

    # ── 이름·속성 ──

    def _lookup(self, name, sc, node):
        s = sc
        while s is not None:
            if name in s.globals and s is not s.modscope:
                s = s.modscope
                continue
            if name in s.nonlocals:
                s = s.parent
                continue
            if name in s.params or name in s.assigns:
                out = set()
                if name in s.params:
                    out.add(s.params[name])
                for src in s.assigns.get(name, ()):
                    out |= self._source(src)
                return out
            if s.kind == "module":
                for base in s.stars:
                    v = self._star_name(base, name, node)
                    if v:
                        return v
            s = s.parent
        if name in BUILTIN_NAMES:
            return {("builtin", name)}
        return {UNK}

    def _source(self, src):
        k = src[0]
        if k == "val":
            return {src[1]}
        if k == "expr":
            return set(self.ev(src[1], src[2]))
        if k == "iter":
            it = src[1]
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "range":
                return {CS}
            return {UNK}
        if k == "with":
            return self._enter_value(self.ev(src[1], src[2]))
        if k == "except":
            return self._except_value(src[1], src[2])
        if k == "import":
            return self._import_value(src[1], src[2])
        return {UNK}

    def _import_value(self, path, sc):
        if self._is_pkg_path(path):
            return {("lib", path)}
        if path in self.modscopes:
            return {("umod", path)}
        parent, _, name = path.rpartition(".")
        if parent in self.modscopes:
            return self._umod_attr(parent, name, None, sc)
        return {("other", path)}

    def _star_name(self, base, name, node):
        if self._is_pkg_path(base):
            p = f"{base}.{name}"
            return {("lib", p)} if self.res.resolve_all(p) else None
        ms = self.modscopes.get(base)
        if ms is not None and name in ms.assigns:
            return self._lookup(name, ms, node)
        return None

    def _enter_value(self, ctx):
        """with X as v의 v: X.__enter__가 돌려주는 값."""
        out = set()
        for a in ctx:
            if a[0] == "clean":
                out.add(a)
            elif a[0] == "inst":
                q, how = self.res.member(a[1], "__enter__")
                rets = {("inst", c) for c in self.res.returns.get(q, ())} if q and how == "def" else set()
                out |= rets or {UNK}
            elif a[0] == "uinst":
                fi = next((c.methods["__enter__"] for c in self._user_mro(a[1])
                           if isinstance(c, ClassInfo) and "__enter__" in c.methods), None)
                out |= set(self._returns(fi)) if fi else {UNK}
            else:
                out.add(UNK)
        return out or {UNK}

    def _except_value(self, typ, sc):
        """except X as e의 e: X의 객체."""
        if typ is None:
            return {UNK}
        out = set()
        for x in (typ.elts if isinstance(typ, ast.Tuple) else [typ]):
            for a in self.ev(x, sc):
                if a[0] == "lib":
                    cls = [q for q in self.res.resolve_all(a[1]) if self.res.kinds.get(q) == "class"]
                    out |= {("inst", q) for q in cls} or {UNK}
                elif a[0] == "uclass":
                    out.add(("uinst", a[1]))
                elif a[0] == "builtin":
                    out.add(CO)
                else:
                    out.add(UNK)
        return out or {UNK}

    def _attr_checked(self, base, attr, node, sc):
        out = self._attr(base, attr, node, sc)
        self._lib_refs(out, node, sc)
        return out

    def _attr(self, base, attr, node, sc):
        out = set()
        for a in base:
            k = a[0]
            if k in ("lib", "other"):
                p = f"{a[1]}.{attr}"
                if attr in LIB_META:
                    out.add(CS)
                elif k == "lib" or self._is_pkg_path(p):
                    out.add(("lib", p))
                else:
                    out.add(("other", p))
            elif k == "inst":
                out |= self._inst_attr(a[1], attr, node, sc)
            elif k in ("uinst", "uclass", "super"):
                out |= self._user_attr(a, attr, node, sc)
            elif k == "umod":
                out |= self._umod_attr(a[1], attr, node, sc)
            elif k == "clean":
                out.add(("cleanm", a[1]))
            elif k in ("unk", "unkattr"):
                self._compare(attr, node, sc)
                out.add(("unkattr", attr))
            else:
                out.add(UNK)
        return out

    def _inst_attr(self, cls, attr, node, sc):
        q, how = self.res.member(cls, attr)
        if q is None:
            if attr in LIB_META:
                return {CS}
            self._compare(attr, node, sc)            # 클래스에서 못 찾음(동적 속성 등) — 같은 이름으로 맞춰 본다
            return {("unkattr", attr)}
        return self._lib_member(cls, attr, q, how, node, sc)

    def _lib_member(self, cls, attr, q, how, node, sc):
        if how == "type":
            return {("inst", q)}
        kind = self.res.kinds.get(q)
        if kind in ("method", "function"):
            self._method_hit(cls, attr, q, node, sc)
            return {("libm", q)} | {("inst", c) for c in self.res.returns.get(q, ())}
        self._hit_def(q, node, sc, "사용")
        return {("lib", q)} if kind == "class" else {UNK}

    def _user_mro(self, ci):
        """사용자 클래스의 부모 순서(근사): ClassInfo, ("libcls", 라이브러리 클래스), ("builtin", 이름), 모르는 부모는 UNK."""
        if ci.mro is not None:
            return ci.mro
        ci.mro = [ci]                            # 순환 막기
        out, seen = [ci], {id(ci)}
        for b in ci.node.bases:
            for a in self.ev(b, ci.enclosing):
                if a[0] == "uclass":
                    for c in self._user_mro(a[1]):
                        if (id(c) if isinstance(c, ClassInfo) else c) not in seen:
                            seen.add(id(c) if isinstance(c, ClassInfo) else c)
                            out.append(c)
                elif a[0] == "lib":
                    for q in self.res.resolve_all(a[1]):
                        if self.res.kinds.get(q) == "class" and ("libcls", q) not in seen:
                            seen.add(("libcls", q))
                            out.append(("libcls", q))
                elif a[0] == "builtin":
                    out.append(a)
                elif a[0] == "other":
                    # 다른 패키지의 클래스(threading.Thread 등) — 정체를 모르는 부모가 아니다. 그 패키지가 취약 패키지에
                    # 기대는 경우는 "다른 패키지가 기댐" 확인이 따로 막는다
                    out.append(("otherbase", a[1]))
                else:
                    out.append(UNK)
        ci.mro = out
        return out

    def _user_attr(self, atom, attr, node, sc):
        kind, ci = atom
        chain = self._user_mro(ci)
        if kind == "super":
            chain = chain[1:]
        for c in chain:
            if isinstance(c, ClassInfo):
                if attr in c.methods:
                    fi = c.methods[attr]
                    return set(self._returns(fi)) if fi.is_property and kind != "uclass" else {("umeth", fi)}
                found = set()
                if kind != "uclass":
                    for src in c.self_attrs.get(attr, ()):
                        found |= self._source(src)
                if attr in c.scope.assigns:
                    found |= self._lookup(attr, c.scope, node)
                if found:
                    return found
            elif c[0] == "libcls":
                q, how = self.res.member(c[1], attr)
                if q is not None:
                    return self._lib_member(c[1], attr, q, how, node, sc)
            elif c[0] == "builtin":
                if hasattr(getattr(builtins, c[1], None), attr):
                    return {UNK}                 # 내장 부모(dict 등)의 메서드 — 이 패키지 것이 아니다
            elif c[0] == "otherbase":
                return {UNK}                     # 다른 패키지 부모의 속성 — 값은 모르지만 이 패키지의 메서드는 아니다
            else:
                break                            # 모르는 부모
        if attr in LIB_META:
            return {CS}
        # 못 찾음: 바깥에서 붙인 속성(obj.client = ...)일 수 있다 — 무엇인지 모르므로 같은 이름으로 맞춰 본다
        self._compare(attr, node, sc)
        return {("unkattr", attr)}

    def _umod_attr(self, mod, attr, node, sc):
        full = f"{mod}.{attr}"
        if full in self.modscopes:
            return {("umod", full)}
        ms = self.modscopes.get(mod)
        if ms is not None:
            if attr in ms.assigns:
                return self._lookup(attr, ms, node)
            for base in ms.stars:
                v = self._star_name(base, attr, node)
                if v:
                    return v
        return {UNK}

    # ── 호출 ──

    def _call(self, n, sc):
        f = self.ev(n.func, sc)
        args = [self.ev(a, sc) for a in n.args]
        allargs = args + [self.ev(k.value, sc) for k in n.keywords]
        out = set()
        for a in f:
            k = a[0]
            if k == "builtin":
                out |= self._builtin_call(a[1], n, args, allargs, sc)
            elif k == "lib":
                out |= self._lib_call(a[1], n, sc)
            elif k == "libm":
                out |= {("inst", c) for c in self.res.returns.get(a[1], ())} or {UNK}
            elif k == "inst":
                q, how = self.res.member(a[1], "__call__")
                if q and how == "def":
                    self._method_hit(a[1], "__call__", q, n, sc)
                    out |= {("inst", c) for c in self.res.returns.get(q, ())} or {UNK}
                else:
                    out.add(UNK)
            elif k in ("ufunc", "umeth"):
                out |= self._returns(a[1])
            elif k == "uclass":
                out |= self._construct(a[1], n, sc)
            elif k == "other":
                out |= self._other_call(a[1], n, allargs, sc)
            elif k == "cleanm":
                ok = a[1] in ("s", "o") and all(_all_clean(x) for x in allargs)
                out.add(({"s": CS, "o": CO}[a[1]]) if ok else UNK)
            elif k == "unk":
                self._compare("__call__", n, sc)
                out.add(UNK)
            else:
                out.add(UNK)                     # unkattr(속성에서 이미 이름을 맞춰 봄)·super 등
        return out or {UNK}

    def _lib_call(self, p, n, sc):
        out = set()
        for q in self.res.resolve_all(p):
            kind = self.res.kinds.get(q)
            if kind == "class":
                out.add(("inst", q))
                for name in CTOR_NAMES:
                    m, how = self.res.member(q, name)
                    if m and how == "def":
                        self._hit_def(m, n, sc, "생성")
            elif kind in ("function", "method"):
                out |= {("inst", c) for c in self.res.returns.get(q, ())}
        return out or {UNK}

    def _construct(self, ci, n, sc):
        """사용자 클래스 객체 만들기 — 생성자가 사용자 클래스에 없으면 라이브러리 부모의 생성자가 실행된다."""
        for name in CTOR_NAMES:
            for c in self._user_mro(ci):
                if isinstance(c, ClassInfo):
                    if name in c.methods:
                        break                    # 사용자 생성자(그 몸통은 따로 본다. super().__init__()도 거기서 잡힌다)
                elif c[0] == "libcls":
                    m, how = self.res.member(c[1], name)
                    if m and how == "def":
                        self._hit_def(m, n, sc, "생성")
                        break
                else:
                    break
        return {("uinst", ci)}

    def _returns(self, fi):
        """사용자 함수가 돌려주는 값(모든 return을 합침). 재귀면 모름."""
        if fi.ret is not None:
            return fi.ret
        if fi.busy:
            return {UNK}
        fi.busy = True
        node = fi.node
        if isinstance(node, ast.Lambda):
            out = set(self.ev(node.body, fi.scope))
        elif any(isinstance(x, (ast.Yield, ast.YieldFrom)) for x in _own_walk(node.body)):
            out = {UNK}                          # 생성기 — 꺼내는 값은 따로 본다
        else:
            rets = [x for x in _own_walk(node.body) if isinstance(x, ast.Return)]
            out = set()
            for r in rets:
                out |= self.ev(r.value, fi.scope) if r.value is not None else {CS}
            out = out or {CS}                    # return 없음 = None
        if fi.wrapped:
            out.add(UNK)
        fi.busy = False
        fi.ret = frozenset(out)
        return fi.ret

    def _builtin_call(self, name, n, args, allargs, sc):
        if name == "getattr" and len(n.args) >= 2:
            const = self._const_str(n.args[1], sc)
            if const is not None:
                return self._attr_checked(args[0], const, n, sc)
            if self._touches(args[0]):
                self._hit(sc, n, UNSURE, "이름을 실행 중에 정함(getattr)")
            return {UNK}
        if name in ("eval", "exec", "compile"):
            self._hit(sc, n, UNSURE, f"실행 중에 코드를 만듦({name})")
            return {UNK}
        if name == "__import__":
            return self._dyn_import(n, sc)
        if name == "super":
            s = sc
            while s is not None and s.fi is None:
                s = s.parent
            return {("super", s.fi.cls)} if s is not None and s.fi.cls is not None else {UNK}
        if name in BUILTIN_DUNDER and args:
            self._dunder(args[0], (BUILTIN_DUNDER[name],), n, sc)
        if name in ITER_FUNCS:
            for a in args:
                self._dunder(a, ("__iter__", "__next__"), n, sc)
        if name == "open":
            return {CO}
        if name in CONTAINER_BUILTINS:
            return {CC}
        if name in SCALAR_BUILTINS or all(_all_clean(x) for x in allargs):
            return {CS}
        return {UNK}

    def _other_call(self, p, n, allargs, sc):
        if p == "importlib.import_module":
            return self._dyn_import(n, sc)
        if p in ("operator.methodcaller", "operator.attrgetter"):
            name = self._const_str(n.args[0], sc) if n.args else None
            if name is None:
                self._hit(sc, n, UNSURE, f"이름을 실행 중에 정함({p.rsplit('.', 1)[-1]})")
            else:
                for part in name.split("."):
                    self._compare(part, n, sc)
            return {UNK}
        std = p.split(".")[0] in STDLIB
        for a in allargs:
            for x in a:
                if x[0] not in ("lib", "inst", "libm"):
                    continue
                if not std:
                    # 다른 패키지가 받은 객체로 무엇을 부를지 모른다(그 패키지 안은 추적하지 않는다)
                    self._hit(sc, n, UNSURE, f"다른 패키지 함수에 넘김: {p}")
                elif x[0] == "inst" and self._has_record_dunder(x[1]):
                    self._hit(sc, n, UNSURE, f"표준 라이브러리 함수에 넘김(특수 메서드가 닿음): {p}")
        if std and all(_all_clean(x) for x in allargs):
            return {CO}
        return {UNK}

    def _dyn_import(self, n, sc):
        name = self._const_str(n.args[0], sc) if n.args else None
        if name is None:
            self._hit(sc, n, UNSURE, "모듈 이름을 실행 중에 정함(import_module)")
            return {UNK}
        if name.startswith("."):
            return {UNK}
        self._exec_modules(name, n, sc)
        return self._import_value(name, sc)

    def _const_str(self, node, sc):
        """글자 그대로, 또는 한 번만 대입된 글자 변수."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            s = sc
            while s is not None:
                if node.id in s.params:
                    return None
                if node.id in s.assigns:
                    srcs = s.assigns[node.id]
                    if len(srcs) == 1 and srcs[0][0] == "expr" and isinstance(srcs[0][1], ast.Constant) \
                            and isinstance(srcs[0][1].value, str):
                        return srcs[0][1].value
                    return None
                s = s.parent
        return None

    def _touches(self, atoms):
        """이 값이 취약 패키지 것이거나 무엇인지 모르는가(이름을 실행 중에 정할 때 판단 불가로 볼 대상)."""
        for a in atoms:
            if a[0] in ("lib", "inst", "libm", "unk", "unkattr"):
                return True
            if a[0] in ("uinst", "uclass", "super") and any(not isinstance(c, ClassInfo) and c[0] not in ("builtin", "otherbase")
                                                             for c in self._user_mro(a[1])):
                return True
            if a[0] == "umod" and (ms := self.modscopes.get(a[1])) is not None and ms.imports_pkg:
                return True
        return False

    def _namespace_subscript(self, n, sc):
        """globals()[이름]·locals()[이름]·vars(obj)[이름]."""
        f = n.value
        if not (isinstance(f, ast.Call) and isinstance(f.func, ast.Name) and f.func.id in ("globals", "locals", "vars")
                and ("builtin", f.func.id) in self._lookup(f.func.id, sc, f)):
            return None
        target = self.ev(f.args[0], sc) if f.args else None
        key = self._const_str(n.slice, sc)
        if key is not None:
            return self._attr_checked(target, key, n, sc) if target is not None else self._name_checked(key, sc, n)
        if not isinstance(n.ctx, ast.Load):
            return ()
        if (target is not None and self._touches(target)) or (target is None and sc.modscope.imports_pkg):
            self._hit(sc, n, UNSURE, f"이름을 실행 중에 정함({f.func.id})")
        return {UNK}

    def _name_checked(self, name, sc, node):
        out = self._lookup(name, sc, node)
        self._lib_refs(out, node, sc)
        return out

    # ── 특수 메서드·상속·import·글자 경로 ──

    def _dunder(self, atoms, names, node, sc):
        """파이썬 문법이 대신 부르는 메서드(x + y → __add__ 등). names는 먼저 찾는 순서."""
        for a in atoms:
            k = a[0]
            if k == "inst":
                for nm in names:
                    q, how = self.res.member(a[1], nm)
                    if q and how == "def":
                        self._method_hit(a[1], nm, q, node, sc)
                        break
                    self._subclass_override(a[1], nm, None, node, sc)
            elif k in ("unk", "unkattr"):
                for nm in names:
                    self._compare(nm, node, sc)
            elif k == "uinst":
                for nm in names:
                    for c in self._user_mro(a[1]):
                        if isinstance(c, ClassInfo):
                            if nm in c.methods:
                                break
                        elif c[0] == "libcls":
                            q, how = self.res.member(c[1], nm)
                            if q and how == "def":
                                self._method_hit(c[1], nm, q, node, sc)
                                break
                        elif c[0] in ("builtin", "otherbase"):
                            break
                        else:
                            self._compare(nm, node, sc)
                            break

    def _truth(self, atoms, node, sc):
        self._dunder(atoms, ("__bool__", "__len__"), node, sc)

    def _inherit(self, atoms, node, sc):
        """라이브러리 클래스를 상속 — 그 클래스에 닿은 취약 정의는 프레임워크가 대신 부를 수 있다."""
        for a in atoms:
            if a[0] != "lib":
                continue
            for q in self.res.resolve_all(a[1]):
                d = self.defs.get(q)
                if d and d["kind"] == "class":
                    g = UNSURE if d["carrier"] else d["grade"]
                    self._hit(sc, node, g, f"취약 정의가 닿는 클래스를 상속: {q}")

    def _import(self, s, sc):
        if isinstance(s, ast.Import):
            for a in s.names:
                self._exec_modules(a.name, s, sc)
        elif not s.level:
            base = s.module or ""
            self._exec_modules(base, s, sc)
            for a in s.names:
                full = f"{base}.{a.name}"
                if a.name != "*" and self._is_pkg_path(full) and self.res.kinds.get(full) == "module":
                    self._exec_modules(full, s, sc)

    def _exec_modules(self, path, node, sc):
        """import는 경로의 모듈들(pkg, pkg.a, pkg.a.b)의 최상위 코드를 실행한다."""
        parts = path.split(".")
        for i in range(1, len(parts) + 1):
            m = ".".join(parts[:i])
            if not self._is_pkg_path(m):
                continue
            self.visible = True
            if self._typing:
                continue                         # if TYPE_CHECKING: 안의 import는 실행되지 않는다
            kind = self.res.kinds.get(m)
            if kind is None:
                if m not in self.namespaces:
                    # DB 항목을 만든 버전에 없는 모듈(사용자 버전에만 있거나 이름이 다름)
                    self._hit(sc, node, UNSURE, f"DB 항목에 없는 모듈을 import: {m}")
                return
            if kind == "module":
                self._hit_def(m, node, sc, "import만 해도 실행되는 모듈")

    def _string_path(self, text, node, sc):
        """글자로 적은 경로("pkg.mod.func", "pkg.mod:func") — 설정·등록에서 이 글자로 불러 쓴다."""
        if len(text) > 300 or not PATH_RE.match(text):
            return
        p = text.replace(":", ".")
        if not self._is_pkg_path(p):
            return
        qs = self.res.resolve_all(p)
        if not qs and p.rsplit(".", 1)[-1].lower() in FILE_EXT:
            return                               # "setup.cfg" 같은 파일 이름
        self.visible = True
        if not qs:
            self._hit(sc, node, UNSURE, f"글자 경로를 풀 수 없음: {p}")
        for q in qs:
            self._hit_def(q, node, sc, "글자 경로")

    def _lib_refs(self, atoms, node, sc):
        """취약 패키지 경로를 값으로 쓴 곳(부르기·넘기기·담기 모두) — 그 정의가 DB 항목에 있으면 사용."""
        for a in atoms:
            if a[0] != "lib":
                continue
            p = a[1]
            self.visible = True
            qs = self.res.resolve_all(p)
            if not qs:
                parent = p.rpartition(".")[0]
                if parent and (self.res.resolve_all(parent) or parent in self.namespaces):
                    self._hit(sc, node, UNSURE, f"경로를 풀 수 없음: {p}")
                continue
            for q in qs:
                if self.res.kinds.get(q) != "module":
                    self._hit_def(q, node, sc, "사용")

    # ── 기록 ──

    def _hit_def(self, q, node, sc, how):
        d = self.defs.get(q)
        if d is None or d["carrier"]:
            return
        self._hit(sc, node, d["grade"], f"{how}: {q}")

    def _method_hit(self, cls, attr, q, node, sc):
        self._hit_def(q, node, sc, "사용")
        self._subclass_override(cls, attr, q, node, sc)

    def _subclass_override(self, cls, attr, q, node, sc):
        """선언된 클래스는 cls지만 실제 객체는 하위 클래스일 수 있다 — 하위 클래스가 바꾼 같은 이름 메서드가 닿았으면 판단 불가."""
        for rq in self.methods_by_name.get(attr, ()):
            owner = rq.rsplit(".", 1)[0]
            if rq != q and cls in self.res.ancestors(owner):
                self._hit(sc, node, UNSURE, f"하위 클래스가 바꾼 메서드일 수 있음: {rq}")

    def _has_record_dunder(self, cls):
        family = self.res.ancestors(cls) | {cls}
        return any(rq.rsplit(".", 1)[0] in family for n, rqs in self.methods_by_name.items()
                   if n.startswith("__") for rq in rqs)

    def _compare(self, attr, node, sc):
        """정체 모를 객체에서 같은 이름의 취약 메서드를 씀 — 그 객체가 이 패키지 것인지 모르므로 판단 불가."""
        if attr in self.method_grade:
            self._hit(sc, node, UNSURE, f"정체 모를 객체의 같은 이름 메서드: {attr}")

    def _hit(self, sc, node, grade, reason):
        line = getattr(node, "lineno", 0) if node is not None else 0
        key = (sc.path, line, reason)
        h = self.hits.get(key)
        if h is None or RANK[grade] > RANK[h.grade]:
            self.hits[key] = Hit(sc.path, line, grade, reason)


# ── 4. 판정 ──────────────────────────────────────────

def analyze(project, entry, version=None, dependencies=None, check_seeds=None, check_dependents=None):
    """사용자 저장소(Project) × DB 항목 → Result.
    check_seeds(패키지, 버전, 시작점들) → 없는 시작점 목록(None = 확인 못 함)
    check_dependents(패키지, 의존성 목록) → 판단 불가 사유 목록
    둘은 여유 있음이 나올 때만 부른다(내려받기·조회를 아낌). 주지 않으면 확인하지 않은 것이므로 여유 있음을 내지 않는다."""
    a = Analyzer(project, entry).run()
    hits = sorted(a.hits.values(), key=lambda h: (-RANK[h.grade], h.path, h.line, h.reason))
    floors = [f for f in entry.get("flags", []) if f.startswith("정보 부족")]
    if entry.get("unparsed"):
        floors.append(f"라이브러리에 읽지 못한 파일 {len(entry['unparsed'])}개")
    if project.failed:
        floors.append(f"읽지 못한 사용자 파일 {len(project.failed)}개: {', '.join(project.failed[:5])}")
    if not a.visible:
        floors.append("코드에서 패키지를 찾지 못함 — 코드 밖(명령줄·설정·다른 패키지)에서 쓸 수 있음")
    if any(h.grade == NOW for h in hits):
        grade = NOW
    elif hits or floors:
        grade = UNSURE
    else:
        if version is None:
            floors.append("사용자 버전을 몰라 시작점을 확인하지 않음")
        elif check_seeds is None:
            floors.append("사용자 버전의 시작점을 확인하지 않음")
        else:
            miss = check_seeds(entry["package"], version, entry["seeds"])
            if miss is None:
                floors.append(f"사용자 버전({version}) 소스를 받지 못해 시작점을 확인하지 못함")
            elif miss:
                floors.append(f"사용자 버전({version})에 시작점이 없음(이름이 바뀌었을 수 있음): {', '.join(miss[:5])}")
        if check_dependents is None or dependencies is None:
            floors.append("다른 패키지가 기대는지 확인하지 않음")
        else:
            floors += check_dependents(entry["package"], dependencies)
        grade = UNSURE if floors else SAFE
    return Result(entry["package"], entry["vuln_ids"], grade, hits, floors)


# ── 5. 밖에서 확인하는 것(PyPI) ─────────────────────────

def fetch_sdist(package, version):
    """PyPI sdist 내용(bytes). 해시를 확인하고, 디스크에 풀지 않는다. 없으면 None."""
    import requests
    r = requests.get(f"{PYPI}/{package}/{version}/json", timeout=60)
    if r.status_code != 200:
        return None
    sd = next((f for f in r.json().get("urls", []) if f.get("packagetype") == "sdist"), None)
    if sd is None:
        return None
    body = requests.get(sd["url"], timeout=600).content
    return body if hashlib.sha256(body).hexdigest() == sd["digests"]["sha256"] else None


def _archive_py(data):
    """압축 파일(tar.gz·zip) → {배포 폴더를 뗀 경로: 소스 bytes}. .py만, 메모리에서만."""
    out = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf:
                if m.isfile() and m.name.endswith(".py"):
                    out[m.name.split("/", 1)[-1]] = tf.extractfile(m).read()
    except tarfile.ReadError:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if name.endswith(".py"):
                    out[name.split("/", 1)[-1]] = zf.read(name)
    return out


def _find_def(body, names):
    """문장들 안에서 names[0] 정의를 찾고(조건 분기 안 포함), 나머지 이름은 그 안에서 이어 찾는다."""
    for s in body:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and s.name == names[0]:
            if len(names) == 1 or _find_def(s.body, names[1:]):
                return True
        elif isinstance(s, (ast.Assign, ast.AnnAssign)) and len(names) == 1:
            ts = s.targets if isinstance(s, ast.Assign) else [s.target]
            if any(isinstance(t, ast.Name) and t.id == names[0] for t in ts):
                return True
        else:
            for sub in ("body", "orelse", "finalbody"):
                if _find_def(getattr(s, sub, []) or [], names):
                    return True
            for h in getattr(s, "handlers", []) or []:
                if _find_def(h.body, names):
                    return True
    return False


def missing_seeds(package, version, seeds, fetch=fetch_sdist):
    """사용자 버전 소스에 시작점 정의가 그대로 있는가 → 없는 시작점 목록. 소스를 못 받으면 None."""
    data = fetch(package, version)
    if data is None:
        return None
    files = {p: s for p, s in _archive_py(data).items() if not set(p.split("/")[:-1]) & SKIP_DIRS}
    missing = []
    for seed in seeds:
        parts = seed.split(".")
        found = False
        for i in range(len(parts), 0, -1):
            mod, rest = "/".join(parts[:i]), parts[i:]
            for p, src in files.items():
                if not any(p == f or p.endswith("/" + f) for f in (mod + ".py", mod + "/__init__.py")):
                    continue
                if not rest:
                    found = True
                    break
                try:
                    tree = ast.parse(src)
                except (SyntaxError, ValueError, RecursionError):
                    continue
                if _find_def(tree.body, rest):
                    found = True
                    break
            if found:
                break
        if not found:
            missing.append(seed)
    return missing


def seed_checker(cache_path=CACHE_DIR / "seed_check.json", fetch=fetch_sdist):
    """missing_seeds에 패키지·버전별 결과 보관을 붙인다(소스는 보관하지 않고 있음·없음만)."""
    cache_path = Path(cache_path) if cache_path else None
    cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path and cache_path.exists() else {}

    def check(package, version, seeds):
        known = cache.setdefault(f"{normalize(package)}=={version}", {})
        todo = [s for s in seeds if s not in known]
        if todo:
            miss = missing_seeds(package, version, todo, fetch)
            if miss is None:
                return None
            for s in todo:
                known[s] = s not in miss
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")
        return [s for s in seeds if not known[s]]
    return check


def pypi_requires(name, version):
    """PyPI wheel의 메타데이터 파일(파일 주소 + .metadata)에 적힌 Requires-Dist. 못 받으면 None.
    JSON의 requires_dist는 비어 있어도 실제 의존이 있는 경우가 있어(methodtools, 12/6 확인) 쓰지 않는다."""
    import requests
    r = requests.get(f"{PYPI}/{name}/{version}/json", timeout=60)
    if r.status_code != 200:
        return None
    whl = next((f for f in r.json().get("urls", []) if f.get("packagetype") == "bdist_wheel"), None)
    if whl is None:
        return None
    m = requests.get(whl["url"] + ".metadata", timeout=60)
    if m.status_code != 200:
        return None
    return HeaderParser().parsestr(m.text).get_all("Requires-Dist") or []


def check_dependents(package, dependencies, requires=pypi_requires):
    """설치된 다른 패키지가 취약 패키지에 기대는가 → 판단 불가 사유 목록(비면 없음).
    그 패키지가 취약 패키지의 무엇을 부르는지는 추적하지 않으므로, 기대기만 해도 여유 있음을 내지 않는다(11/30 결정).
    버전을 모르는 패키지, 목록에 없는 하위 의존(lock·freeze가 아님)은 확신할 수 없어 사유로 남긴다.
    조건(extra·플랫폼)이 붙은 의존은 목록에 없으면 설치되지 않은 것으로 본다."""
    from packaging.requirements import InvalidRequirement, Requirement
    target = normalize(package)
    listed = {normalize(d.name): d.version for d in dependencies}
    out = []
    for name, ver in sorted(listed.items()):
        if name == target:
            continue
        if ver is None:
            out.append(f"{name}: 버전을 몰라 {package}에 기대는지 확인할 수 없음")
            continue
        reqs = requires(name, ver)
        if reqs is None:
            out.append(f"{name} {ver}: 의존 정보를 받지 못함")
            continue
        for r in reqs:
            try:
                req = Requirement(r)
            except InvalidRequirement:
                out.append(f"{name} {ver}: 읽지 못한 의존 표기")
                continue
            dep = normalize(req.name)
            if dep == target:
                out.append(f"{name} {ver}이(가) {package}에 기댐")
            elif dep not in listed and req.marker is None:
                out.append(f"{name} {ver}의 하위 의존 {dep}이(가) 의존성 목록에 없음{UNLISTED_HINT}")
    return out
