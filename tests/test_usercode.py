"""사용자 코드 단계 시험 — 가짜 패키지 fastdb와 가짜 사용자 저장소로 정한 규칙을 하나씩 확인한다.

fastdb 구조(시험 예시와 같다):
  _core/parse.py   _parse(취약 함수, 밑줄=내부용) ← _prepare ← Client.run_query·Client.get (공개)
  Client.close는 _parse와 무관
  compat.LegacyClient = Client(이름 바꿔 다시 내보냄), tools.helpers = _core.client(모듈째 다른 이름)
"""

import ast
import gzip
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from onlywhatmatters.deps import Dependency
from onlywhatmatters.entrypoints import Index, aliases, select_files
from onlywhatmatters.llm_tags import Plan, two_traces
from onlywhatmatters.usercode import (NOW, SAFE, UNSURE, Project, Resolver, analyze, build_entry, check_dependents,
                                      load_entries, missing_seeds, save_entry, seed_checker)

ROOT = Path(__file__).resolve().parents[1]
SEED = "fastdb._core.parse._parse"
LIB = {
    "pyproject.toml": "",
    "fastdb/__init__.py": "from ._core.client import Client, connect\nfrom . import compat\n",
    "fastdb/_core/__init__.py": "",
    "fastdb/_core/parse.py": "def _parse(text):\n    return text.split()\n\n\ndef _prepare(sql):\n    return _parse(sql)\n",
    "fastdb/_core/client.py": ("from .parse import _prepare\n\n\nclass Client:\n    def run_query(self, sql):\n"
                               "        return _prepare(sql)\n\n    def get(self, key):\n        return _prepare(key)\n\n"
                               "    def close(self):\n        return None\n\n\ndef connect():\n    return Client()\n"),
    "fastdb/compat.py": "from ._core.client import Client as LegacyClient\n",
    "fastdb/tools/__init__.py": "from .._core import client as helpers\n",
    "fastdb/errors.py": ("from ._core.client import Client\n\n\nclass QueryError(Exception):\n    def __init__(self):\n"
                         "        self.client = Client()\n"),
    "fastdb/boot.py": "from ._core.parse import _parse\n\n_parse('x')\n",
    "fastdb/num.py": ("class Real:\n    def __init__(self, v):\n        self.v = v\n\n    def __float__(self):\n"
                      "        return float(self.v)\n"),
}
NO_CHECK = {"check_seeds": lambda *a: [], "check_dependents": lambda *a: []}


def make_entry(seeds=(SEED,), files=None, flags=()):
    idx = Index(dict(files or LIB))
    plan = Plan(immediate=set(seeds), other=set(), flags=list(flags))
    # 저장했다 읽은 것과 같은 모양(집합 → 목록)으로 시험한다
    return json.loads(json.dumps(build_entry(idx, "fastdb", ["GHSA-test"], "test", plan, set(seeds))))


ENTRY = make_entry()


def judge(files, entry=None, **kw):
    """가짜 사용자 저장소를 만들어 판정한다. 밖에서 확인하는 것(시작점·의존)은 기본으로 '문제없음'."""
    opts = {"version": "1.0", "dependencies": [], **NO_CHECK, **kw}
    with tempfile.TemporaryDirectory() as d:
        for rel, src in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(src, encoding="utf-8")
        return analyze(Project(d), entry or ENTRY, **opts)


def code(src):
    return judge({"app.py": src})


class Record(unittest.TestCase):
    def test_underscore_names_and_grades(self):
        d = ENTRY["defs"]
        self.assertEqual(d[SEED]["grade"], NOW)
        self.assertEqual(d["fastdb._core.parse._prepare"]["grade"], NOW)
        self.assertEqual(d["fastdb._core.client.Client.run_query"]["grade"], NOW)
        self.assertNotIn("fastdb._core.client.Client.close", d)
        # 클래스를 쓰거나 객체를 받기만 해서는 실행 안 됨 — 메서드 호출을 맞춘다
        self.assertTrue(d["fastdb._core.client.Client"]["carrier"])
        self.assertTrue(d["fastdb._core.client.connect"]["carrier"])
        self.assertFalse(d["fastdb.errors.QueryError"]["carrier"])     # 생성자가 Client()를 만듦 → 만들기만 해도 닿음

    def test_same_as_two_traces(self):
        idx = Index(dict(LIB))
        plan = Plan(immediate={SEED}, other=set())
        now, unsure, _, _ = two_traces(idx, plan, {SEED, "fastdb.num.Real.__float__"})
        e = json.loads(json.dumps(build_entry(idx, "fastdb", [], "", plan, {SEED, "fastdb.num.Real.__float__"})))
        self.assertEqual({q for q, v in e["defs"].items() if v["grade"] == NOW}, now & set(idx.defs))
        self.assertEqual({q for q, v in e["defs"].items() if v["grade"] == UNSURE}, unsure & set(idx.defs))

    def test_save_load(self):
        with tempfile.TemporaryDirectory() as d:
            save_entry(ENTRY, d)
            self.assertEqual(load_entries(d, "fastdb"), [ENTRY])
            self.assertEqual(load_entries(d, "other"), [])


class Matching(unittest.TestCase):
    def test_direct_call(self):
        r = code("import fastdb\nc = fastdb.connect()\nc.run_query('x')\n")
        self.assertEqual(r.grade, NOW)
        self.assertTrue(any(h.line == 3 and h.grade == NOW for h in r.hits))

    def test_unrelated_method_is_safe(self):
        self.assertEqual(code("import fastdb\nc = fastdb.connect()\nc.close()\n").grade, SAFE)

    def test_private_function(self):
        self.assertEqual(code("from fastdb._core.parse import _parse\n_parse('x')\n").grade, NOW)

    def test_renamed_reexport(self):
        self.assertEqual(code("from fastdb.compat import LegacyClient\nLegacyClient().run_query('q')\n").grade, NOW)

    def test_module_reexport_path(self):
        self.assertEqual(code("from fastdb.tools.helpers import Client\nClient().run_query('q')\n").grade, NOW)

    def test_star_import(self):
        self.assertEqual(code("from fastdb import *\nconnect().run_query('q')\n").grade, NOW)

    def test_reassigned_variable(self):
        r = code("import fastdb\ncache = {}\nif input():\n    cache = fastdb.connect()\ncache.run_query('q')\n")
        self.assertEqual(r.grade, NOW)

    def test_self_attribute(self):
        src = ("import fastdb\n\n\nclass Svc:\n    def __init__(self):\n        self.db = fastdb.connect()\n\n"
               "    def go(self):\n        return self.db.run_query('q')\n")
        self.assertEqual(code(src).grade, NOW)

    def test_user_function_return(self):
        src = "import fastdb\n\n\ndef make():\n    return fastdb.connect()\n\n\nmake().run_query('q')\n"
        self.assertEqual(code(src).grade, NOW)

    def test_other_file_module_variable(self):
        r = judge({"a.py": "import fastdb\nclient = fastdb.connect()\n",
                   "b.py": "from a import client\nclient.run_query('q')\n"})
        self.assertEqual(r.grade, NOW)
        self.assertTrue(any(h.path == "b.py" for h in r.hits))

    def test_subclass_call(self):
        src = "import fastdb\n\n\nclass My(fastdb.Client):\n    pass\n\n\nMy().run_query('q')\n"
        self.assertEqual(code(src).grade, NOW)

    def test_subclass_alone_is_unsure(self):
        # 프레임워크가 상속한 클래스의 메서드를 대신 부를 수 있다
        self.assertEqual(code("import fastdb\n\n\nclass My(fastdb.Client):\n    pass\n").grade, UNSURE)

    def test_import_executes_module(self):
        self.assertEqual(code("import fastdb.boot\n").grade, NOW)

    def test_type_checking_import_not_executed(self):
        src = ("from typing import TYPE_CHECKING\nimport fastdb\nif TYPE_CHECKING:\n    import fastdb.boot\n"
               "fastdb.connect().close()\n")
        self.assertEqual(code(src).grade, SAFE)

    def test_dunder_through_builtin(self):
        e = make_entry(seeds=("fastdb.num.Real.__float__",))
        self.assertEqual(judge({"app.py": "import fastdb.num\nfloat(fastdb.num.Real(1))\n"}, e).grade, NOW)
        # 만들기만 함: 엔진이 __init__에서 넣은 값을 __float__가 읽는 것(데이터흐름)을 약하게 이어 판단 불가
        self.assertEqual(judge({"app.py": "import fastdb.num\nfastdb.num.Real(1)\n"}, e).grade, UNSURE)

    def test_unresolvable_path(self):
        r = code("import fastdb\nfastdb.not_here()\n")
        self.assertEqual(r.grade, UNSURE)
        self.assertTrue(any("경로를 풀 수 없음" in h.reason for h in r.hits))


class UnknownObjects(unittest.TestCase):
    """정체 모를 객체(깨끗함 증명) — 확실히 무관한 값만 빼고 같은 이름 메서드를 맞춘다."""

    def test_param_same_name(self):
        r = code("import fastdb\n\n\ndef handle(x):\n    return x.run_query('q')\n")
        self.assertEqual(r.grade, UNSURE)
        self.assertTrue(any("정체 모를 객체" in h.reason for h in r.hits))

    def test_clean_values_ignored(self):
        src = ("import fastdb\nfastdb.connect().close()\ncache = {}\ncache.get('k')\nname = 'abc'\nname.split()\n"
               "rows = []\nrows.append(1)\n")
        self.assertEqual(code(src).grade, SAFE)

    def test_param_common_name(self):
        self.assertEqual(code("import fastdb\n\n\ndef handle(x):\n    return x.get('k')\n").grade, UNSURE)

    def test_dict_element_is_not_clean(self):
        # 딕셔너리 자체는 무관하지만 안에서 꺼낸 값은 모른다
        src = "import fastdb\nd = {}\nd['c'] = fastdb.connect()\nd['c'].run_query('q')\n"
        self.assertNotEqual(code(src).grade, SAFE)

    def test_except_object(self):
        src = ("import fastdb\nfrom fastdb.errors import QueryError\ntry:\n    pass\nexcept QueryError as e:\n"
               "    e.client.run_query('again')\n")
        self.assertNotEqual(code(src).grade, SAFE)

    def test_only_methods_reachable_by_import(self):
        # 저장소의 예제 폴더 클래스(아무도 import 안 함)의 __call__은 맞춰 보지 않는다 — 이름이 아니라 import로 가른다
        e = make_entry(files={**LIB, "examples/demo.py": ("from fastdb._core.parse import _parse\n\n\nclass Demo:\n"
                                                         "    def __call__(self, x):\n        return _parse(x)\n")})
        self.assertIn("examples.demo.Demo.__call__", e["defs"])
        src = "import fastdb\nfastdb.connect().close()\n\n\ndef run(f):\n    return f()\n"
        self.assertEqual(judge({"app.py": src}, e).grade, SAFE)
        self.assertEqual(judge({"app.py": src + "import examples.demo\n"}, e).grade, UNSURE)

    def test_user_folder_with_same_name_as_library_folder(self):
        # 라이브러리 저장소의 tests 폴더와 사용자 저장소의 tests 폴더가 겹쳐도 사용자 쪽으로 본다
        e = make_entry(files={**LIB, "tests/helpers.py": "def make():\n    return 1\n"})
        r = judge({"app.py": "import fastdb\nfrom tests.helpers import make\nfastdb.connect().close()\nmake()\n",
                   "tests/__init__.py": "", "tests/helpers.py": "def make():\n    return 2\n"}, e)
        self.assertEqual(r.grade, SAFE)

    def test_other_package_parent_is_not_unknown(self):
        # threading.Thread를 상속하고 super().__init__() — 부모가 다른 패키지임을 import로 안다(fastdb의 __init__과 무관)
        self.assertIn("fastdb.errors.QueryError.__init__", ENTRY["defs"])
        src = ("import threading\nimport fastdb\nfastdb.connect().close()\n\n\nclass T(threading.Thread):\n"
               "    def __init__(self):\n        super().__init__(daemon=True)\n")
        self.assertEqual(code(src).grade, SAFE)

    def test_parse_warning_hidden(self):
        import warnings
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            code("import fastdb\nfastdb.connect().close()\nX = '\\d+'\n")
        self.assertEqual([str(x.message) for x in w if "\\d" in str(x.message)], [])

    def test_passed_to_other_package(self):
        r = code("import fastdb\nimport otherlib\nc = fastdb.connect()\notherlib.process(c)\n")
        self.assertEqual(r.grade, UNSURE)
        self.assertTrue(any("다른 패키지" in h.reason for h in r.hits))


class References(unittest.TestCase):
    def test_reference_without_call(self):
        self.assertEqual(code("import fastdb\nc = fastdb.connect()\ncallbacks = [c.run_query]\n").grade, NOW)

    def test_string_path(self):
        self.assertEqual(code("import fastdb\nHANDLER = 'fastdb._core.parse:_parse'\n").grade, NOW)

    def test_string_path_unrelated(self):
        self.assertEqual(code("import fastdb\nfastdb.connect().close()\nX = 'fastdb.compat'\n").grade, SAFE)

    def test_file_name_is_not_path(self):
        self.assertEqual(code("import fastdb\nfastdb.connect().close()\nX = 'fastdb.cfg'\n").grade, SAFE)
        self.assertEqual(code("import fastdb\nfastdb.connect().close()\nX = 'fastdb.nothing'\n").grade, UNSURE)


class Dynamic(unittest.TestCase):
    def test_getattr_constant_name(self):
        src = "import fastdb\nc = fastdb.connect()\nname = 'run_query'\ngetattr(c, name)('q')\n"
        self.assertEqual(code(src).grade, NOW)

    def test_getattr_runtime_name(self):
        r = code("import fastdb\nimport sys\nc = fastdb.connect()\ngetattr(c, sys.argv[1])()\n")
        self.assertEqual(r.grade, UNSURE)
        self.assertTrue(any("getattr" in h.reason for h in r.hits))

    def test_getattr_on_clean_value(self):
        src = "import fastdb\nimport sys\nfastdb.connect().close()\ngetattr('abc', sys.argv[1])\n"
        self.assertEqual(code(src).grade, SAFE)

    def test_eval(self):
        self.assertEqual(code("import fastdb\nfastdb.connect().close()\neval('1')\n").grade, UNSURE)

    def test_import_module(self):
        self.assertEqual(code("import importlib\nimportlib.import_module('fastdb.boot')\n").grade, NOW)
        r = code("import importlib\nimport sys\nimport fastdb\nfastdb.connect().close()\n"
                 "importlib.import_module(sys.argv[1])\n")
        self.assertEqual(r.grade, UNSURE)


class Floors(unittest.TestCase):
    """여유 있음을 막는 규칙 — 여유 있음만 막고 즉시 조치는 그대로 둔다."""
    SAFE_CODE = {"app.py": "import fastdb\nfastdb.connect().close()\n"}

    def test_baseline_safe(self):
        self.assertEqual(judge(self.SAFE_CODE).grade, SAFE)

    def test_not_visible(self):
        r = code("print(1)\n")
        self.assertEqual(r.grade, UNSURE)
        self.assertTrue(any("찾지 못함" in f for f in r.floors))

    def test_user_file_unreadable(self):
        r = judge({**self.SAFE_CODE, "bad.py": "def (:\n    SECRET_MARKER\n"})
        self.assertEqual(r.grade, UNSURE)
        self.assertNotIn("SECRET_MARKER", repr(r))

    def test_info_missing_flag(self):
        e = make_entry(flags=["정보 부족: 권고문의 취약 지점을 커밋에서 못 찾음"])
        self.assertEqual(judge(self.SAFE_CODE, e).grade, UNSURE)

    def test_library_unparsed(self):
        e = make_entry(files={**LIB, "fastdb/broken.py": "def (:\n"})
        self.assertEqual(judge(self.SAFE_CODE, e).grade, UNSURE)

    def test_fixed_file_not_indexed(self):
        idx = Index(dict(LIB))
        e = build_entry(idx, "fastdb", [], "", Plan(immediate={SEED}, other=set()), {SEED}, lost_files=["x-y/a.py"])
        self.assertEqual(judge(self.SAFE_CODE, json.loads(json.dumps(e))).grade, UNSURE)

    def test_seed_missing_in_user_version(self):
        r = judge(self.SAFE_CODE, check_seeds=lambda *a: [SEED])
        self.assertEqual(r.grade, UNSURE)
        self.assertEqual(judge(self.SAFE_CODE, check_seeds=lambda *a: None).grade, UNSURE)

    def test_dependent_package(self):
        r = judge(self.SAFE_CODE, check_dependents=lambda *a: ["wrapper 2.0이(가) fastdb에 기댐"])
        self.assertEqual(r.grade, UNSURE)

    def test_checks_not_given(self):
        self.assertEqual(judge(self.SAFE_CODE, check_seeds=None).grade, UNSURE)
        self.assertEqual(judge(self.SAFE_CODE, check_dependents=None).grade, UNSURE)
        self.assertEqual(judge(self.SAFE_CODE, version=None).grade, UNSURE)

    def test_floor_keeps_now(self):
        r = judge({"app.py": "import fastdb\nfastdb.connect().run_query('q')\n", "bad.py": "def (:\n"})
        self.assertEqual(r.grade, NOW)


def _sdist(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, src in files.items():
            data = src.encode()
            info = tarfile.TarInfo(f"fastdb-1.0/{name}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class OutsideChecks(unittest.TestCase):
    """PyPI에서 받는 부분은 가짜 응답으로 시험한다(네트워크 안 씀)."""

    def test_missing_seeds(self):
        data = _sdist({"src/fastdb/_core/parse.py": "if True:\n    def _parse(x):\n        return x\n",
                       "src/fastdb/_core/client.py": "class Client:\n    def run_query(self):\n        pass\n",
                       "tests/fastdb/_core/old.py": "def gone():\n    pass\n"})
        miss = missing_seeds("fastdb", "1.0", [SEED, "fastdb._core.client.Client.run_query", "fastdb._core.old.gone",
                                               "fastdb._core.parse._renamed"], fetch=lambda *a: data)
        self.assertEqual(miss, ["fastdb._core.old.gone", "fastdb._core.parse._renamed"])
        self.assertIsNone(missing_seeds("fastdb", "1.0", [SEED], fetch=lambda *a: None))

    def test_seed_checker_cache(self):
        calls = []
        data = _sdist({"fastdb/_core/parse.py": "def _parse(x):\n    return x\n"})
        with tempfile.TemporaryDirectory() as d:
            check = seed_checker(Path(d) / "c.json", fetch=lambda *a: calls.append(a) or data)
            self.assertEqual(check("fastdb", "1.0", [SEED]), [])
            self.assertEqual(check("fastdb", "1.0", [SEED]), [])
            self.assertEqual(len(calls), 1)
            self.assertNotIn("_parse(x)", (Path(d) / "c.json").read_text(encoding="utf-8"))   # 소스는 보관하지 않음

    def test_dependents(self):
        deps = [Dependency("fastdb", "1.0", "uv.lock", 0), Dependency("wrapper", "2.0", "uv.lock", 0),
                Dependency("plain", "1.0", "uv.lock", 0), Dependency("loose", None, "requirements.txt", 0),
                Dependency("leaf", "3.0", "uv.lock", 0)]
        reqs = {"wrapper": ["fastdb>=1"], "plain": ["missingdep", "winonly; sys_platform == 'win32'", "leaf"],
                "leaf": []}
        out = check_dependents("fastdb", deps, requires=lambda n, v: reqs[n])
        self.assertEqual(len(out), 3)
        self.assertTrue(any("wrapper" in x and "기댐" in x for x in out))
        self.assertTrue(any("missingdep" in x for x in out))
        self.assertTrue(any("loose" in x for x in out))


class ResolverSameAsEngine(unittest.TestCase):
    """경로 풀기 복사본이 엔진 resolve와 같은 답을 내는가 — 엔진만 고치면 여기서 어긋남이 드러난다."""

    def check(self, idx, entry):
        r = Resolver(json.loads(json.dumps(entry["resolve"])))
        paths = set(idx.defs) | {p for v in aliases(idx).values() for p in v}
        paths |= {f"{m}.{n}" for m, t in idx.imports.items() for n in t}
        paths |= {f"{p}.{x}" for p in list(paths)[:2000] for x in ("run_query", "close", "missing")}
        for p in sorted(paths):
            self.assertEqual(r.resolve(p), idx.resolve(p), p)
            if idx.resolve(p):
                self.assertIn(idx.resolve(p), r.resolve_all(p), p)
        for c in [q for q, d in idx.defs.items() if d.kind == "class"]:
            for n in ("run_query", "close", "__init__", "client"):
                self.assertEqual(r.lookup_attr(c, n), idx.lookup_attr(c, n), (c, n))

    def test_fake_package(self):
        self.check(Index(dict(LIB)), ENTRY)

    def test_cached_real_packages(self):
        done = 0
        for folder, pkg in (("lepture__mistune__v3.1.4", "mistune"), ("mmaitre314__picklescan__v0.0.19", "picklescan"),
                            ("pallets__werkzeug__3.1.3", "werkzeug")):
            base = ROOT / "data" / "src" / folder
            if not base.exists():
                continue
            files = {p.relative_to(base).as_posix(): p.read_text(encoding="utf-8", errors="replace")
                     for p in base.rglob("*") if p.is_file() and p.name != ".complete"}
            idx = Index(select_files(files, pkg))
            entry = build_entry(idx, pkg, [], "", Plan(immediate=set(), other=set()), set())
            self.check(idx, entry)
            done += 1
        if not done:
            self.skipTest("data/src에 보관된 소스가 없음")


class Cli(unittest.TestCase):
    """CLI 연결 — 취약 버전마다 DB 항목을 찾아 판정하고, 없으면 판단 불가로 알린다(네트워크를 쓰지 않는 경우만)."""

    def test_judge_code(self):
        from onlywhatmatters.__main__ import code_lines, judge_code
        dep = Dependency("fastdb", "1.0", "requirements.txt", 0)
        vulnerable = [(dep, {"id": "GHSA-test"}, ["GHSA-test"], None), (dep, {"id": "GHSA-none"}, ["GHSA-none"], None)]
        with tempfile.TemporaryDirectory() as rec, tempfile.TemporaryDirectory() as proj:
            save_entry(ENTRY, rec)
            Path(proj, "app.py").write_text("import fastdb\nfastdb.connect().run_query('SECRET_ARG')\n", encoding="utf-8")
            out = judge_code(proj, vulnerable, [dep], records_dir=rec)
        self.assertEqual(out[("fastdb", "GHSA-test")].grade, NOW)
        self.assertEqual(out[("fastdb", "GHSA-none")].grade, UNSURE)
        text = "\n".join(code_lines(out[("fastdb", "GHSA-test")]) + code_lines(out[("fastdb", "GHSA-none")]))
        self.assertIn("app.py:2", text)
        self.assertIn("DB 항목 없음", text)
        self.assertNotIn("SECRET_ARG", text)

    def test_lock_hint(self):
        from onlywhatmatters.__main__ import needs_lock
        deps = [Dependency("fastdb", "1.0", "requirements.txt", 0), Dependency("webkit", "3.0", "requirements.txt", 0)]
        floors = check_dependents("fastdb", deps, requires=lambda n, v: ["helperlib"])
        r = analyze(Project(ROOT / "examples" / "range_project"), ENTRY)   # 아무 저장소 — 판정 내용은 안 봄
        r.floors = floors
        self.assertTrue(needs_lock({("fastdb", "X"): r}))
        r.floors = ["wrapper 2.0이(가) fastdb에 기댐"]
        self.assertFalse(needs_lock({("fastdb", "X"): r}))


class Security(unittest.TestCase):
    def test_user_code_not_executed(self):
        with tempfile.TemporaryDirectory() as out:
            marker = Path(out) / "ran.txt"
            src = f"import fastdb\nopen({str(marker)!r}, 'w').write('x')\nfastdb.connect().close()\n"
            judge({"app.py": src})
            self.assertFalse(marker.exists())

    def test_no_source_text_in_result(self):
        src = ("import fastdb\n# SECRET_COMMENT\nc = fastdb.connect()\nc.run_query('SECRET_ARG')\n"
               "def h(SECRET_PARAM):\n    return SECRET_PARAM.run_query('x')\n")
        r = code(src)
        text = repr(r)
        for m in ("SECRET_COMMENT", "SECRET_ARG", "SECRET_PARAM"):
            self.assertNotIn(m, text)

    def test_module_does_not_use_llm(self):
        tree = ast.parse((ROOT / "onlywhatmatters" / "usercode.py").read_text(encoding="utf-8"))
        mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        mods |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse({m for m in mods if "llm" in m or "anthropic" in m})
        self.assertNotIn("subprocess", mods)


if __name__ == "__main__":
    unittest.main()
