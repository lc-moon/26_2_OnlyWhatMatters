"""진입점 추적 테스트 — 작은 가짜 패키지로 연결 종류별 동작을 확인한다. 실행: python -m unittest discover tests"""

import unittest

from onlywhatmatters import entrypoints
from onlywhatmatters.entrypoints import (Index, _installed_names, aliases, changed_lines, entry_points, is_skipped,
                                         module_names, public_names, select_files, trace)

_saved = {}


def setUpModule():
    # 이 파일은 연결을 찾는 방식 자체를 본다 — 등급을 낮추는 5단계 규칙은 끄고 돈다(규칙별 시험은 test_entrypoints_grades.py)
    _saved.update({k: entrypoints.FEATURES[k] for k in entrypoints.STEP5_RULES})
    entrypoints.FEATURES.update({k: False for k in entrypoints.STEP5_RULES})


def tearDownModule():
    entrypoints.FEATURES.update(_saved)

CORE = '''\
from . import util

BLOCKLIST = {"os.system"}


def _fix(x):
    return x


def public_api(x):
    return _fix(x)


def _orphan():
    return 1


class Base:
    def run(self, x):
        return self.step(x)

    def step(self, x):
        return x


class Wrapper(Base):
    def step(self, x):
        return util.helper(x)


def uses_blocklist(name):
    return name in BLOCKLIST


def unknown_type(obj):
    return obj.parse_thing()
'''

UTIL = '''\
def helper(x):
    from .core import _fix
    return _fix(x)


class Parser:
    def parse_thing(self):
        return 1
'''

PLUGINS = '''\
REGISTRY = {"thing": "pkg.util.helper"}
__all__ = ["Plugin"]


class Plugin:
    pass
'''

LAZY = '''\
_TABLE = {"helper2": (".impl", "helper"), "Parser": ("pkg.util", None), "api": "pkg.core:public_api"}


def __getattr__(name):
    return _TABLE[name]
'''

BRANCH = '''\
import importlib


def __getattr__(name):
    if name == "things":
        return importlib.import_module("._hidden", __name__)
    if name in ("Thing",):
        mod = importlib.import_module("._hidden.things", __name__)
        return getattr(mod, name)
    raise AttributeError(name)
'''

EXTRA = """\
from .util import Parser


def takes(p: Parser) -> None:
    return None


def typed(p: Parser):
    return p.parse_thing()


def check(x):
    return isinstance(x, Parser)


class Model:
    inner: "Parser | None" = None


def keeps_class():
    return [Parser]


def make_parser() -> Parser:
    return Parser()


class Conn:
    def __init__(self, url):
        self.url = url


def open_conn(url):
    return Conn(url)


class Real:
    def __float__(self):
        return 1.0

    def pretty(self):
        return str(float(self))


class Table:
    def __getitem__(self, key):
        return key

    def __add__(self, other):
        return self


def lookup(t, k):
    return t[k]


def combine(a, b):
    return a + b


def literal_only(k):
    return "%s" % k


class Dispatch:
    def _handle_x(self):
        return 1

    def dispatch(self, name):
        return getattr(self, "_handle_" + name)()


class Table2:
    def _on_a(self):
        return 1

    def run(self, k):
        return self._table[k]()


class Cli:
    def _serve(self):
        return 1

    def main(self, args):
        return args.dispatch_function(args)


def set_up(parser):
    parser.set_defaults(dispatch_function=print)


class Hooks:
    def __init__(self):
        self._handlers = []

    def register(self, f):
        self._handlers.append(f)

    def run(self):
        for h in self._handlers:
            h()


class Evals:
    def run_eval(self):
        return 1



class Client:
    @property
    def evals(self):
        return Evals()
"""

WEB = """\
from .util import helper


class Router:
    def get(self, path):
        def deco(f):
            return f
        return deco


def deprecated(f):
    return f


router = Router()


@router.get("/items")
def list_items():
    return helper(1)


@deprecated
def old_api():
    return helper(2)


class Middleware:
    def __init__(self, cls):
        self.cls = cls


class TokenMiddleware:
    def __call__(self, scope):
        return helper(3)


def build_stack():
    return [Middleware(TokenMiddleware)]
"""

APP = """\
from .web import router as web_router


class App:
    def include_router(self, r):
        return r


app = App()
app.include_router(web_router)


def mount_metrics():
    return app.include_router


def serve(server):
    return server.run(app)


def serve_by_path(server):
    return server.run("pkg.app:app")
"""

TYPES = """\
from typing import TYPE_CHECKING, overload

from .util import Parser
from . import plug_a, plug_b


class Base:
    parser = Parser()

    def __init__(self, parser: Parser | None = None):
        self.parser = parser or self.parser

    def go(self):
        return self.parser.parse_thing()


class Saver(Base["x"]):
    def put(self):
        return self.parser.parse_thing()


class Handler:
    def __init__(self, request: Parser):
        self.request = request

    def run(self):
        return self.request.parse_thing()


PLUGINS = [plug_a, plug_b]
OldParser = Parser


def use_old():
    p = OldParser()
    return p.parse_thing()


def build():
    p = Parser()
    return p


if TYPE_CHECKING:
    @overload
    def make_decorator(maker: type = ...) -> object: ...


def make_decorator(maker=Parser):
    Made = maker

    def wrapper(f):
        with Made() as obj:
            obj.callback = f
        return obj
    return wrapper


def main():
    for m in PLUGINS:
        m.init()
"""

FILES = {
    "pyproject.toml": '[tool.setuptools.packages.find]\nwhere = ["src"]\ninclude = ["pkg*"]\n',
    "src/pkg/__init__.py": "from .core import Wrapper, public_api\nfrom .plugins import *\n",
    "src/pkg/core.py": CORE,
    "src/pkg/util.py": UTIL,
    "src/pkg/plugins.py": PLUGINS,
    "src/pkg/extra.py": EXTRA,
    "src/pkg/web.py": WEB,
    "src/pkg/default_settings.py": 'MIDDLEWARES_BASE = {"pkg.extra.Hooks": 100}\n',
    "src/pkg/types_demo.py": TYPES,
    "src/pkg/plug_a.py": "def init():\n    return 1\n",
    "src/pkg/plug_b.py": "from .util import helper\n\n\ndef init():\n    return helper(1)\n",
    "src/pkg/app.py": APP,
    "src/pkg/lazy/__init__.py": LAZY,
    "src/pkg/lazy/impl.py": "def helper(x):\n    return x\n",
    "src/pkg/branch/__init__.py": BRANCH,
    "src/pkg/branch/_hidden/__init__.py": "from .things import Thing\n",
    "src/pkg/branch/_hidden/things.py": "class Thing:\n    pass\n",
    "tests/test_core.py": "from pkg.core import _fix\n\n\ndef test_it():\n    _fix(1)\n",
}


class Layout(unittest.TestCase):
    def test_src_layout_and_skip_tests(self):
        py = [p for p in FILES if p.endswith(".py")]
        names = module_names(py, list(FILES))
        self.assertEqual(names["src/pkg/core.py"], "pkg.core")
        self.assertEqual(names["src/pkg/__init__.py"], "pkg")

    def test_monorepo_dist_root(self):
        # langgraph처럼 배포 폴더(libs/checkpoint) 아래에 이름공간 패키지가 있는 경우
        files = ["libs/checkpoint/pyproject.toml", "libs/checkpoint/langgraph/checkpoint/serde/jsonplus.py"]
        self.assertEqual(module_names(files[1:], files)[files[1]], "langgraph.checkpoint.serde.jsonplus")

    def test_setup_module_inside_package_is_not_dist_root(self):
        files = ["src/app/pyproject.toml", "src/app/app/__init__.py", "src/app/app/setup.py", "src/app/app/web/server.py"]
        self.assertEqual(module_names(files[1:], files)["src/app/app/web/server.py"], "app.web.server")


class Resolve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idx = Index(FILES)

    def test_reexport(self):
        self.assertEqual(self.idx.resolve("pkg.Wrapper"), "pkg.core.Wrapper")

    def test_inherited_method(self):
        self.assertEqual(self.idx.resolve("pkg.Wrapper.run"), "pkg.core.Base.run")

    def test_star_import_respects_all(self):
        self.assertEqual(self.idx.resolve("pkg.Plugin"), "pkg.plugins.Plugin")

    def test_lazy_import_table(self):
        self.assertEqual(self.idx.resolve("pkg.lazy.helper2"), "pkg.lazy.impl.helper")   # 상대 경로 + 다른 속성 이름
        self.assertEqual(self.idx.resolve("pkg.lazy.Parser"), "pkg.util.Parser")          # None → 키 이름
        self.assertEqual(self.idx.resolve("pkg.lazy.api"), "pkg.core.public_api")        # "모듈:속성" 문자열

    def test_lazy_getattr_branches(self):
        self.assertEqual(self.idx.resolve("pkg.branch.Thing"), "pkg.branch._hidden.things.Thing")         # getattr(mod, name)
        self.assertEqual(self.idx.resolve("pkg.branch.things.Thing"), "pkg.branch._hidden.things.Thing")  # 모듈 자체

    def test_alias_through_private_module(self):
        self.assertIn("pkg.branch.things.Thing", aliases(self.idx)["pkg.branch._hidden.things.Thing"])

    def test_aliases(self):
        self.assertIn("pkg.Wrapper", aliases(self.idx)["pkg.core.Wrapper"])

    def test_tests_folder_indexed_by_default(self):
        # 설치 설정으로 빼는 규칙을 꺼 둬(D-033) 시험 폴더도 읽는다 — 시험 함수도 쓰는 곳으로 잡힌다
        users = {e.user for e in self.idx.uses["pkg.core._fix"]}
        self.assertTrue(any("test" in u for u in users))

    def test_defs_at(self):
        # 6번째 줄 = _fix 본문, 27번째 줄 = Wrapper.step 본문
        self.assertEqual(self.idx.defs_at("src/pkg/core.py", [6]), {"pkg.core._fix"})
        self.assertEqual(self.idx.defs_at("src/pkg/core.py", [27]), {"pkg.core.Wrapper.step"})


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idx = Index(FILES)

    def test_call_chain_local_import_and_override(self):
        r = trace(self.idx, ["pkg.core._fix"]).strong
        self.assertIn("pkg.core.public_api", r)          # 같은 모듈 호출
        self.assertIn("pkg.util.helper", r)              # 함수 안 지역 import
        self.assertIn("pkg.core.Wrapper.step", r)        # util.helper 모듈 속성 호출
        self.assertIn("pkg.core.Wrapper", r)             # 메서드 → 클래스
        self.assertIn("pkg.core.Base.run", r)            # self.step()이 하위 클래스의 step일 수 있음

    def test_string_link_is_weak(self):
        t = trace(self.idx, ["pkg.util.helper"])
        self.assertNotIn("pkg.plugins.REGISTRY", t.strong)
        self.assertIn("pkg.plugins.REGISTRY", t.reached)

    def test_guess_is_weak(self):
        t = trace(self.idx, ["pkg.util.Parser.parse_thing"])
        self.assertNotIn("pkg.core.unknown_type", t.strong)
        self.assertIn("pkg.core.unknown_type", t.reached)

    def test_module_variable_seed(self):
        self.assertIn("pkg.core.uses_blocklist", trace(self.idx, ["pkg.core.BLOCKLIST"]).strong)

    def test_dead_end(self):
        self.assertEqual(trace(self.idx, ["pkg.core._orphan"]).dead_ends, ["pkg.core._orphan"])

    def test_public_names(self):
        names = public_names(self.idx, trace(self.idx, ["pkg.core._fix"]).reached)
        self.assertIn("pkg.core.public_api", names)
        self.assertIn("pkg.core.Wrapper", names)
        self.assertNotIn("pkg.core._fix", names)


class EvidenceRules(unittest.TestCase):
    """연결 근거 규칙 — 실행될 수 없는 언급은 잇지 않고, 확실한 호출은 강하게, 추정은 약하게."""

    @classmethod
    def setUpClass(cls):
        cls.idx = Index(FILES)
        cls.parse = trace(cls.idx, ["pkg.util.Parser.parse_thing"])

    def test_isinstance_is_not_a_link(self):
        self.assertNotIn("pkg.extra.check", self.parse.reached)   # isinstance의 클래스

    def test_parameter_and_field_annotations_are_weak(self):
        # FastAPI는 매개변수 타입 표시로, pydantic은 클래스 필드 타입 표시로 그 클래스의 검증 코드를 실행한다 → 판단 불가(D-020)
        for q in ("pkg.extra.takes", "pkg.extra.Model"):
            self.assertIn(q, self.parse.reached)
            self.assertNotIn(q, self.parse.strong)

    def test_typed_parameter_is_strong(self):
        self.assertIn("pkg.extra.typed", self.parse.strong)       # p: Parser → p.parse_thing() 확정

    def test_class_value_is_weak(self):
        # 클래스를 값으로 보관하면 나중에 객체를 만들 수 있다(pyasn1 SINGLE_ITEM_DECODER) → 끊지 않고 약한 연결
        self.assertIn("pkg.extra.keeps_class", self.parse.reached)
        self.assertNotIn("pkg.extra.keeps_class", self.parse.strong)

    def test_factory_is_strong(self):
        self.assertIn("pkg.extra.make_parser", self.parse.strong)  # Parser 객체를 돌려줌

    def test_constructor_seed_reaches_instantiation(self):
        self.assertIn("pkg.extra.open_conn", trace(self.idx, ["pkg.extra.Conn.__init__"]).strong)

    def test_special_method(self):
        self.assertIn("pkg.extra.Real.pretty", trace(self.idx, ["pkg.extra.Real.__float__"]).strong)  # float(self)

    def test_subscript_and_arithmetic(self):
        # 타입 모르는 x[k]·a + b → 같은 이름의 특수 메서드 전부와 추정(약한 연결). 문자열 상수의 %는 잇지 않는다
        t = trace(self.idx, ["pkg.extra.Table.__getitem__"])
        self.assertIn("pkg.extra.lookup", t.reached)
        self.assertNotIn("pkg.extra.lookup", t.strong)
        t = trace(self.idx, ["pkg.extra.Table.__add__"])
        self.assertIn("pkg.extra.combine", t.reached)
        self.assertNotIn("pkg.extra.literal_only", t.reached)

    def test_unnamed_call_near_dead_end_is_weak(self):
        # 막힌 곳 근처의 이름 없는 호출(표에서 꺼내 부름, 속성에 담긴 함수 호출)은 판단 불가로 잇는다(D-020 절충안)
        for seed, caller in (("pkg.extra.Table2._on_a", "pkg.extra.Table2.run"), ("pkg.extra.Cli._serve", "pkg.extra.Cli.main")):
            t = trace(self.idx, [seed])
            self.assertIn(caller, t.reached)
            self.assertNotIn(caller, t.strong)
            self.assertEqual(t.dead_ends, [])

    def test_dynamic_call_is_weak(self):
        t = trace(self.idx, ["pkg.extra.Dispatch._handle_x"])
        self.assertIn("pkg.extra.Dispatch.dispatch", t.reached)
        self.assertNotIn("pkg.extra.Dispatch.dispatch", t.strong)
        self.assertEqual(t.dead_ends, [])                          # 막힌 곳이 아니라 동적 호출로 이어짐

    def test_attribute_data_flow_is_weak(self):
        t = trace(self.idx, ["pkg.extra.Hooks.run"])
        self.assertIn("pkg.extra.Hooks.register", t.reached)      # self._handlers에 넣는 쪽
        self.assertNotIn("pkg.extra.Hooks.register", t.strong)

    def test_property_return_type_resolves(self):
        self.assertEqual(self.idx.resolve("pkg.extra.Client.evals.run_eval"), "pkg.extra.Evals.run_eval")

    def test_entry_points_split(self):
        ep = entry_points(self.idx, self.parse)
        self.assertIn("pkg.extra.make_parser", ep["즉시 조치"]["factories"])
        self.assertIn("pkg.util.Parser", ep["즉시 조치"]["classes"])
        self.assertIn("parse_thing", ep["즉시 조치"]["method_names"])
        self.assertIn("pkg.core.unknown_type", ep["판단 불가"]["functions"])


class TypeInference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idx = Index(FILES)

    def test_or_default_and_class_attribute(self):
        self.assertIn("pkg.types_demo.Base.go", trace(self.idx, ["pkg.util.Parser.parse_thing"]).strong)

    def test_generic_base_class(self):
        self.assertIn("pkg.types_demo.Saver.put", trace(self.idx, ["pkg.util.Parser.parse_thing"]).strong)

    def test_typed_param_stored_on_self(self):
        self.assertIn("pkg.types_demo.Handler.run", trace(self.idx, ["pkg.util.Parser.parse_thing"]).strong)

    def test_class_alias_is_same_class(self):
        t = trace(self.idx, ["pkg.util.Parser.parse_thing"])
        self.assertIn("pkg.types_demo.OldParser", t.strong)          # OldParser = Parser
        self.assertIn("pkg.types_demo.use_old", t.strong)            # 별칭으로 만든 객체의 메서드 호출
        self.assertEqual(self.idx.resolve("pkg.types_demo.OldParser.parse_thing"), "pkg.util.Parser.parse_thing")

    def test_local_variable_return_is_factory(self):
        t = trace(self.idx, ["pkg.util.Parser.parse_thing"])
        self.assertIn("pkg.types_demo.build", t.strong)              # p = Parser(); return p
        self.assertIn("pkg.types_demo.make_decorator", t.strong)     # 기본값 클래스 → with Made() as obj → return obj

    def test_loop_over_module_list(self):
        self.assertIn("pkg.types_demo.main", trace(self.idx, ["pkg.plug_b.init"]).strong)


class Registration(unittest.TestCase):
    """등록으로만 이어지는 경로 — 데코레이터로 등록한 웹 처리 함수, 앱에 라우터 붙이기."""

    @classmethod
    def setUpClass(cls):
        cls.idx = Index(FILES)
        cls.t = trace(cls.idx, ["pkg.util.helper"])

    def test_route_decorator_and_include_router(self):
        self.assertIn("pkg.web.list_items", self.t.strong)
        self.assertIn("pkg.web.router", self.t.strong)   # @router.get → router가 list_items를 쓴다
        self.assertIn("pkg.app.app", self.t.strong)      # app.include_router(web_router) → app이 router를 쓴다

    def test_class_passed_as_argument_is_registration(self):
        t = trace(self.idx, ["pkg.web.TokenMiddleware.__call__"])
        self.assertIn("pkg.web.build_stack", t.strong)   # Middleware(TokenMiddleware) → 프레임워크가 객체를 만들어 부른다

    def test_object_variable_read_is_weak_but_passing_is_strong(self):
        self.assertNotIn("pkg.app.mount_metrics", self.t.strong)   # app을 꺼내 쓰기만 함
        self.assertIn("pkg.app.mount_metrics", self.t.reached)
        self.assertIn("pkg.app.serve", self.t.strong)              # app을 다른 호출에 넘김
        self.assertIn("pkg.app.serve_by_path", self.t.strong)      # "모듈:이름" 문자열로 넘김

    def test_plain_decorator_is_not_a_caller(self):
        users = {e.user for e in self.idx.uses["pkg.web.old_api"]}
        self.assertNotIn("pkg.web.deprecated", users)


class DefaultSettings(unittest.TestCase):
    def test_default_settings_table_marks_default_enabled(self):
        from onlywhatmatters.entrypoints import default_enabled
        idx = Index(FILES)
        t = trace(idx, ["pkg.extra.Hooks.run"])
        self.assertIn(("pkg.default_settings.MIDDLEWARES_BASE", "pkg.extra.Hooks"), default_enabled(idx, t))
        far = trace(idx, ["pkg.util.helper"])                       # Hooks와 무관한 곳에서 시작하면 걸리지 않는다
        self.assertEqual(default_enabled(idx, far), [])


class Coincidence(unittest.TestCase):
    def test_unique_guess_is_not_coincidental(self):
        from onlywhatmatters.entrypoints import is_coincidental
        idx = Index(FILES)
        t = trace(idx, ["pkg.util.Parser.parse_thing"])
        self.assertFalse(is_coincidental(t, "pkg.core.unknown_type"))   # parse_thing은 패키지에 하나뿐 → 우연 아님


class Inputs(unittest.TestCase):
    def test_changed_lines_old_and_new(self):
        patch = "@@ -10,3 +10,3 @@ def f():\n     a = 1\n-    b = 2\n+    b = 3\n     c = 4\n@@ -20,1 +20,2 @@\n x\n+y\n"
        old, new = changed_lines(patch)
        self.assertEqual(new, {11, 21})
        self.assertIn(11, old)          # 바뀐 줄의 고치기 전 번호
        self.assertIn(20, old)          # 추가만 된 줄은 고치기 전 파일의 바로 앞 줄

    def test_select_files_follows_package_and_deps(self):
        files = {
            "pyproject.toml": '[project]\nname = "apache-airflow"\ndependencies = ["apache-airflow-core>=3"]\n',
            "core/pyproject.toml": '[project]\nname = "apache-airflow-core"\ndependencies = ["apache-airflow-task-sdk"]\n',
            "core/src/airflow/a.py": "",
            "sdk/pyproject.toml": '[project]\nname = "apache-airflow-task-sdk"\n',
            "sdk/src/airflow/sdk/b.py": "",
            "providers/amazon/pyproject.toml": '[project]\nname = "apache-airflow-providers-amazon"\ndependencies = ["apache-airflow-core"]\n',
            "providers/amazon/src/airflow/providers/amazon/c.py": "",
        }
        kept = select_files(files, "apache-airflow")
        self.assertIn("core/src/airflow/a.py", kept)
        self.assertIn("sdk/src/airflow/sdk/b.py", kept)
        self.assertNotIn("providers/amazon/src/airflow/providers/amazon/c.py", kept)  # 따로 설치하는 패키지

    def test_select_files_reads_setup_py_and_cfg(self):
        # pyproject에 의존성이 없어도 setup.py(실행하지 않고 ast로)·setup.cfg에서 읽어 같은 저장소 배포를 따라간다
        files = {
            "pyproject.toml": '[project]\nname = "main"\ndependencies = ["helper-lib"]\n',
            "main/m.py": "",
            "helper/setup.py": 'REQ = ["base-lib>=1"]\nsetup(name="helper-lib", install_requires=REQ)\n',
            "helper/helper/h.py": "",
            "base/setup.cfg": "[metadata]\nname = base-lib\n[options]\ninstall_requires =\n",
            "base/base/b.py": "",
            "other/setup.py": 'setup(name="other-lib")\n',
            "other/other/o.py": "",
        }
        kept = select_files(files, "main")
        self.assertIn("helper/helper/h.py", kept)
        self.assertIn("base/base/b.py", kept)
        self.assertNotIn("other/other/o.py", kept)

    def test_unknown_dependencies_keep_everything(self):
        files = {
            "pyproject.toml": '[project]\nname = "main"\ndependencies = ["helper-lib"]\n',
            "main/m.py": "",
            "helper/setup.py": 'setup(name="helper-lib", install_requires=read_reqs())\n',
            "other/setup.py": 'setup(name="other-lib")\n',
            "other/other/o.py": "",
        }
        self.assertIn("other/other/o.py", select_files(files, "main"))   # 의존성을 모르면 넓게 본다

    DEV_FILES = {
        "pkg/__init__.py": "",
        "pkg/tests/__init__.py": "",
        "pkg/tests/helpers.py": "def h():\n    return 1\n",
        "pkg/tests/test_x.py": "def test_x():\n    return 1\n",
        "pkg/examples/demo.py": "def demo():\n    return 1\n",
        "tests/test_a.py": "def test_a():\n    return 1\n",
        "docs/conf.py": "def setup(app):\n    return 1\n",
        "scripts/run.py": "def run():\n    return 1\n",
        "conftest.py": "def fixture():\n    return 1\n",
        "test_issue.py": "def check():\n    return 1\n",
    }

    def _indexed(self, config, skip=True):
        # 설치 설정으로 빼는 규칙(skip_uninstalled)은 기본으로 꺼 뒀다(D-033). 아래 시험들은 그 스위치를 켰을 때의 동작을 본다
        saved = entrypoints.FEATURES["skip_uninstalled"]
        entrypoints.FEATURES["skip_uninstalled"] = skip
        try:
            idx = Index({**config, **self.DEV_FILES})
        finally:
            entrypoints.FEATURES["skip_uninstalled"] = saved
        return {q.split(".")[0] + "." + q.split(".")[1] if q.startswith("pkg.") else q.split(".")[0] for q in idx.defs}

    def test_default_reads_everything(self):
        # 기본(스위치 꺼짐): 설치 설정이 빼라고 해도 전부 읽는다 — 설정을 다 읽지 못해 잘못 빼면 누락이라서(D-033)
        got = self._indexed({"pyproject.toml": '[tool.setuptools]\npackages = ["pkg"]\n'}, skip=False)
        self.assertTrue({"tests", "docs", "scripts", "conftest", "test_issue"} <= got)

    def test_dev_dirs_inside_package_are_read(self):
        # 패키지 안의 tests·examples는 import될 수 있다 → 시험 함수 파일까지 전부 읽는다(D-022)
        got = self._indexed({"pyproject.toml": '[tool.setuptools]\npackages = ["pkg"]\n'})
        self.assertTrue({"pkg.tests", "pkg.examples"} <= got)
        self.assertFalse({"tests", "docs", "scripts", "conftest", "test_issue"} & got)   # 설정이 설치 대상으로 적지 않은 배포 폴더 바로 아래

    def test_dev_dirs_are_read_when_config_is_unclear(self):
        unclear = [
            {"pyproject.toml": ""},                                                     # 자동 탐색
            {"setup.py": "from setuptools import setup, find_packages\nsetup(packages=find_packages())\n"},
            {"pyproject.toml": '[tool.setuptools]\npackages = ["pkg"]\n', "hatch_build.py": ""},  # 빌드 훅
            {"pyproject.toml": '[build-system]\nbuild-backend = "flit_core.buildapi"\n'},           # 모르는 빌드 도구
        ]
        for config in unclear:
            self.assertTrue({"tests", "docs", "scripts", "conftest"} <= self._indexed(config), config)

    def test_dev_dir_listed_as_package_is_read(self):
        got = self._indexed({"setup.py": 'setup(packages=["pkg", "scripts"], py_modules=["conftest"])\n'})
        self.assertTrue({"scripts", "conftest"} <= got)
        self.assertFalse({"tests", "docs"} & got)

    def test_installed_names_patterns(self):
        cases = {
            '[tool.setuptools.packages.find]\nwhere = ["src"]\ninclude = ["pkg*"]\n': ["pkg*"],
            '[tool.hatch.build.targets.wheel]\npackages = ["src/pkg"]\n': ["pkg"],
            '[tool.poetry]\npackages = [{include = "pkg", from = "src"}]\n': ["pkg"],
            '[tool.setuptools.packages.find]\nwhere = ["lib"]\ninclude = ["pkg*"]\n': None,
            '[tool.setuptools]\npackage-dir = {"pkg" = "lib"}\npackages = ["pkg"]\n': None,
        }
        for toml, want in cases.items():
            self.assertEqual(_installed_names({"pyproject.toml": toml}, ""), want, toml)

    def test_seed_filter_still_skips_tests(self):
        # 수정 커밋이 함께 고친 시험 코드는 취약점 본체가 아니다 — 시작점을 고를 때는 여전히 뺀다
        self.assertTrue(is_skipped("pkg/tests/helpers.py"))
        self.assertTrue(is_skipped("pkg/test_x.py"))
        self.assertFalse(is_skipped("pkg/core.py"))

    def test_unparsed_files_are_recorded(self):
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/old.py": 'print "py2"\n'})
        self.assertEqual(idx.unparsed, ["pkg/old.py"])


TYPECHECK = """\
import abc
from typing import Protocol, runtime_checkable


def vuln():
    return 1


class Hooked(abc.ABC):
    @classmethod
    def __subclasshook__(cls, C):
        return vuln()


def checks_hooked(x):
    return isinstance(x, Hooked)


@runtime_checkable
class Runner(Protocol):
    def run(self): ...


class Impl:
    @property
    def run(self):
        return vuln()


def checks_runner(x):
    return isinstance(x, Runner)


def allowed_types():
    vuln()
    return (int,)


def checks_call(x):
    return isinstance(x, allowed_types())


def catches():
    try:
        pass
    except Hooked:
        pass
"""


class TypeCheckRules(unittest.TestCase):
    """종류 검사(isinstance)가 몰래 실행하는 코드는 약한 연결로 잇는다(D-022)."""

    @classmethod
    def setUpClass(cls):
        cls.r = trace(Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": TYPECHECK}), ["pkg.m.vuln"])

    def test_subclasshook_runs_on_isinstance(self):
        self.assertIn("pkg.m.checks_hooked", self.r.reached)
        self.assertNotIn("pkg.m.checks_hooked", self.r.strong)

    def test_protocol_check_reads_members_on_old_python(self):
        # 파이썬 3.11 이하는 Protocol 검사에서 hasattr(x, "run")으로 property를 실행한다
        self.assertIn("pkg.m.checks_runner", self.r.reached)
        self.assertNotIn("pkg.m.checks_runner", self.r.strong)

    def test_expression_in_second_argument_runs(self):
        self.assertIn("pkg.m.checks_call", self.r.strong)

    def test_except_clause_is_not_a_link(self):
        # except는 메타클래스·__subclasshook__를 거치지 않는다(CPython PyType_IsSubtype)
        self.assertNotIn("pkg.m.catches", self.r.reached)


GETATTR = """\
def vuln():
    return 1


class Proxy:
    def __getattr__(self, name):
        return vuln()


class Watched:
    def __getattribute__(self, name):
        return vuln()

    def size(self):
        return 1


def reads_unknown(x):
    return x.anything


def reads_by_name(x):
    return getattr(x, "anything")


class Holder:
    def __init__(self):
        self.p = Proxy()

    def known_missing(self):
        return self.p.anything


def known_watched(w: Watched):
    return w.size()


def plain():
    return 1
"""


class GetattrRules(unittest.TestCase):
    """없는 속성을 읽으면 __getattr__, 속성을 읽을 때마다 __getattribute__가 실행된다(D-023)."""

    @classmethod
    def setUpClass(cls):
        cls.r = trace(Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": GETATTR}), ["pkg.m.vuln"])

    def test_unknown_object_attribute_is_weak(self):
        for q in ("pkg.m.reads_unknown", "pkg.m.reads_by_name"):
            self.assertIn(q, self.r.reached, q)
            self.assertNotIn(q, self.r.strong, q)

    def test_known_class_missing_attribute_is_weak(self):
        # 인스턴스 속성일 수도 있어 확정이 아니다
        self.assertIn("pkg.m.Holder.known_missing", self.r.reached)
        self.assertNotIn("pkg.m.Holder.known_missing", self.r.strong)

    def test_getattribute_on_known_class_is_strong(self):
        self.assertIn("pkg.m.known_watched", self.r.strong)

    def test_no_attribute_no_link(self):
        self.assertNotIn("pkg.m.plain", self.r.reached)


if __name__ == "__main__":
    unittest.main()
