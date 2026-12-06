"""신뢰성 검토(docs/진입점추적_신뢰성검토.md §2)에서 찾은 누락 구멍 — 1단계(아는 구멍 막기)의 시험.

모든 예제는 "고장 난 함수 vuln을 실제로 실행하는 공개 함수가 후보(reached)에 있어야 한다"를 본다.
약한 연결(판단 불가)이어도 통과다 — 누락만 아니면 된다(D-020).
"""

import unittest

from onlywhatmatters.entrypoints import Index, changed_lines, entry_points, patch_seeds, trace

BASE = {"pyproject.toml": "", "pkg/__init__.py": ""}


def run(src, seed="pkg.m.vuln", extra=None):
    idx = Index({**BASE, **(extra or {}), "pkg/m.py": src})
    return idx, trace(idx, [seed])


VULN = "def vuln():\n    return 1\n\n\n"


class FailSafe(unittest.TestCase):
    def test_long_expression_does_not_crash(self):
        # 문자열 + 를 수백 번 이은 식에서 분석 전체가 멈추지 않고, 그 파일을 "읽지 못한 파일"로 남긴다
        src = VULN + "X = " + " + ".join(["'a'"] * 3000) + "\n\n\ndef user():\n    return vuln()\n"
        idx, r = run(src)
        self.assertIn("pkg.m.user", r.reached)
        self.assertIn("pkg/m.py", idx.unparsed)


class Seeds(unittest.TestCase):
    def seeds(self, old, patch):
        idx = Index({**BASE, "pkg/m.py": old})
        o, _ = changed_lines(patch)
        return idx.defs_at("pkg/m.py", o)

    def test_decorator_line(self):
        old = "def helper():\n    return 1\n\n\n@app.route('/x')\ndef endpoint():\n    return 2\n"
        patch = "@@ -5,2 +5,2 @@\n-@app.route('/x')\n+@app.route('/x', auth=True)\n def endpoint():\n"
        self.assertIn("pkg.m.endpoint", self.seeds(old, patch))

    def test_second_definition_of_same_name(self):
        old = "import sys\nif sys.version_info > (3,):\n    def f():\n        return 1\nelse:\n    def f():\n        return 2\n"
        patch = "@@ -7,1 +7,1 @@\n-        return 2\n+        return 3\n"
        self.assertIn("pkg.m.f", self.seeds(old, patch))

    def test_multiple_assignment(self):
        old = "A = B = {'x': 1}\n"
        patch = "@@ -1,1 +1,1 @@\n-A = B = {'x': 1}\n+A = B = {'x': 2}\n"
        self.assertTrue({"pkg.m.A", "pkg.m.B"} <= self.seeds(old, patch))

    def test_class_attribute(self):
        old = "class V:\n    schemes = ['http']\n\n    @classmethod\n    def check(cls, u):\n        return u in cls.schemes\n"
        patch = "@@ -2,1 +2,1 @@\n-    schemes = ['http']\n+    schemes = ['https']\n"
        self.assertIn("pkg.m.V.schemes", self.seeds(old, patch))

    def test_top_level_statement(self):
        old = "def handler():\n    return 1\n\n\napp.add_url_rule('/x', handler)\n"
        patch = "@@ -5,1 +5,1 @@\n-app.add_url_rule('/x', handler)\n+app.add_url_rule('/x', handler, auth=True)\n"
        self.assertIn("pkg.m", self.seeds(old, patch))


class ImportTime(unittest.TestCase):
    def test_package_init_runs_vulnerable_code(self):
        init = "from .m import api, _setup\n_setup()\n"
        src = VULN + "def _setup():\n    vuln()\n\n\ndef api():\n    return 2\n"
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": init, "pkg/m.py": src})
        r = trace(idx, ["pkg.m.vuln"])
        mods = entry_points(idx, r)["즉시 조치"]["modules"]
        self.assertIn("pkg", mods)                 # import pkg만 해도 실행된다

    def test_module_level_assignment_runs_at_import(self):
        src = VULN + "TABLE = vuln()\n"
        idx, r = run(src)
        self.assertIn("pkg.m", entry_points(idx, r)["즉시 조치"]["modules"])


class ClsConstruction(unittest.TestCase):
    SRC = ("class C:\n    def __init__(self, s):\n        self.s = s\n\n    @classmethod\n    def from_str(cls, s):\n        return cls(s)\n\n"
           "    def clone(self):\n        return type(self)(self.s)\n\n    def copy(self):\n        return self.__class__(self.s)\n\n\n"
           "def load(s):\n    return C.from_str(s)\n")

    def test_cls_call(self):
        _, r = run(self.SRC, seed="pkg.m.C.__init__")
        for q in ("pkg.m.C.from_str", "pkg.m.load", "pkg.m.C.clone", "pkg.m.C.copy"):
            self.assertIn(q, r.reached, q)

    def test_inherited_classmethod_builds_subclass(self):
        src = ("class Base:\n    @classmethod\n    def create(cls, d):\n        return cls(d)\n\n\n"
               "class Sub(Base):\n    def __init__(self, d):\n        self.d = d\n\n\ndef make(d):\n    return Sub.create(d)\n")
        _, r = run(src, seed="pkg.m.Sub.__init__")
        self.assertIn("pkg.m.Base.create", r.reached)


DUNDER = {
    "for __next__": ("def __iter__(self):\n        return self\n    def __next__(self):\n        vuln()\n        raise StopIteration", "for _ in x:\n        pass"),
    "목록 축약": ("def __iter__(self):\n        vuln()\n        return iter([])", "return [a for a in x]"),
    "list(x)": ("def __iter__(self):\n        vuln()\n        return iter([])", "return list(x)"),
    "join": ("def __iter__(self):\n        vuln()\n        return iter([])", "return ', '.join(x)"),
    "풀어 담기": ("def __iter__(self):\n        vuln()\n        return iter([1, 2])", "a, b = x\n    return a"),
    "f(*x)": ("def __iter__(self):\n        vuln()\n        return iter([])", "return print(*x)"),
    "yield from": ("def __iter__(self):\n        vuln()\n        return iter([])", "yield from x"),
    "in → __iter__": ("def __iter__(self):\n        vuln()\n        return iter([])", "return 1 in x"),
    "if x": ("def __bool__(self):\n        vuln()\n        return True", "if x:\n        return 1"),
    "not x": ("def __len__(self):\n        vuln()\n        return 0", "return not x"),
    "print": ("def __str__(self):\n        vuln()\n        return ''", "print(x)"),
    "format": ("def __format__(self, spec):\n        vuln()\n        return ''", "return '{}'.format(x)"),
    "%": ("def __str__(self):\n        vuln()\n        return ''", "return '%s' % x"),
    "로그": ("def __str__(self):\n        vuln()\n        return ''", "log.info('%s', x)"),
    "open": ("def __fspath__(self):\n        vuln()\n        return 'a'", "return open(x)"),
    "dict 키": ("def __hash__(self):\n        vuln()\n        return 1", "return {x: 1}"),
    "sorted": ("def __lt__(self, o):\n        vuln()\n        return True", "return sorted(x)"),
    "속성 쓰기": ("def __setattr__(self, n, v):\n        vuln()", "x.a = 1"),
    "index": ("def __index__(self):\n        vuln()\n        return 0", "return [1, 2][x]"),
    "missing": ("def __missing__(self, k):\n        vuln()", "return x['k']"),
    "pickle": ("def __reduce__(self):\n        vuln()\n        return (int, ())", "return pickle.dumps(x)"),
    "deepcopy": ("def __deepcopy__(self, memo):\n        vuln()\n        return self", "return copy.deepcopy(x)"),
    "match": ("@property\n    def kind(self):\n        vuln()\n        return 1", "match x:\n        case object(kind=1):\n            return 1"),
}
ASYNC = {
    "async with": ("async def __aenter__(self):\n        vuln()\n    async def __aexit__(self, *a):\n        pass", "async with x:\n        pass"),
    "async for": ("def __aiter__(self):\n        return self\n    async def __anext__(self):\n        vuln()\n        raise StopAsyncIteration", "async for _ in x:\n        pass"),
    "await": ("def __await__(self):\n        vuln()\n        yield", "await x"),
}


class SyntaxDunders(unittest.TestCase):
    def test_syntax_triggered_methods(self):
        cases = {k: (c, f"def user(x):\n    {u}\n") for k, (c, u) in DUNDER.items()}
        cases.update({k: (c, f"async def user(x):\n    {u}\n") for k, (c, u) in ASYNC.items()})
        for name, (cls_body, user) in cases.items():
            with self.subTest(name):
                src = "import pickle\nimport copy\n\n\n" + VULN + f"class T:\n    {cls_body}\n\n\n" + user
                _, r = run(src)
                self.assertIn("pkg.m.user", r.reached)

    def test_metaclass_call(self):
        src = (VULN + "class Meta(type):\n    def __call__(cls, *a):\n        vuln()\n        return super().__call__(*a)\n\n\n"
               "class T(metaclass=Meta):\n    pass\n\n\ndef user():\n    return T()\n")
        _, r = run(src)
        self.assertIn("pkg.m.user", r.reached)

    def test_descriptors(self):
        for body, use in (("def __get__(self, obj, owner):\n        return vuln()", "return h.attr"),
                          ("def __set__(self, obj, v):\n        vuln()", "h.attr = 1")):
            with self.subTest(use):
                src = VULN + f"class D:\n    {body}\n\n\nclass T:\n    attr = D()\n\n\ndef user(h):\n    {use}\n"
                _, r = run(src)
                self.assertIn("pkg.m.user", r.reached)


class Registration(unittest.TestCase):
    def test_singledispatch_register(self):
        src = (VULN + "from functools import singledispatch\n\n\n@singledispatch\ndef process(x):\n    return x\n\n\n"
               "@process.register(int)\ndef _process_int(x):\n    return vuln()\n")
        _, r = run(src)
        self.assertIn("pkg.m.process", r.reached)

    def test_table_registration_and_dispatch(self):
        src = (VULN + "HANDLERS = {}\n\n\ndef register(name, fn):\n    HANDLERS[name] = fn\n\n\n"
               "def handle_upload():\n    return vuln()\n\n\nregister('upload', handle_upload)\n\n\n"
               "def dispatch(name):\n    return HANDLERS[name]()\n")
        _, r = run(src)
        self.assertIn("pkg.m.dispatch", r.reached)

    def test_globals_dispatch(self):
        src = VULN + "def cmd_upload():\n    return vuln()\n\n\ndef main(x):\n    return globals()['cmd_' + x]()\n"
        _, r = run(src)
        self.assertIn("pkg.m.main", r.reached)


class Scope(unittest.TestCase):
    def test_default_with_same_name(self):
        src = (VULN + "def find_user():\n    return vuln()\n\n\n"
               "def requires_auth(function, find_user=find_user):\n    return find_user()\n")
        _, r = run(src)
        self.assertIn("pkg.m.requires_auth", r.reached)

    def test_import_fallback(self):
        impl = VULN + "def escape(s):\n    return vuln()\n"
        src = ("try:\n    from ._speedups import escape\nexcept ImportError:\n    from ._native import escape\n\n\n"
               "class Markup:\n    def format(self, s):\n        return escape(s)\n")
        idx = Index({**BASE, "pkg/_native.py": impl, "pkg/m.py": src})
        r = trace(idx, ["pkg._native.vuln"])
        self.assertIn("pkg.m.Markup.format", r.reached)


class LazyExposure(unittest.TestCase):
    IMPL = VULN + "def api():\n    return vuln()\n"

    def public(self, init):
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": init, "pkg/_impl.py": self.IMPL})
        r = trace(idx, ["pkg._impl.vuln"])
        ep = entry_points(idx, r)
        return {n for g in ("즉시 조치", "판단 불가") for k in ("functions", "classes", "factories") for n in ep[g][k]}, idx

    def test_branch_import_in_getattr(self):
        names, idx = self.public("def __getattr__(name):\n    if name == 'api':\n        from ._impl import api\n        return api\n    raise AttributeError(name)\n")
        self.assertIn("pkg._impl.api", names)      # 비공개 모듈이지만 pkg.api로 노출된다

    def test_getattr_from_module(self):
        names, _ = self.public("from . import _impl\n\n\ndef __getattr__(name):\n    return getattr(_impl, name)\n")
        self.assertIn("pkg._impl.api", names)

    def test_all_extended(self):
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": "from .core import *\n",
                     "pkg/core.py": "from ._impl import api\n__all__ = []\n__all__ += ['api']\n", "pkg/_impl.py": self.IMPL})
        r = trace(idx, ["pkg._impl.vuln"])
        ep = entry_points(idx, r)
        names = {n for g in ("즉시 조치", "판단 불가") for k in ("functions",) for n in ep[g][k]}
        self.assertIn("pkg._impl.api", names)


class Bases(unittest.TestCase):
    def test_with_metaclass_base(self):
        src = (VULN + "def with_metaclass(meta, *bases):\n    return meta('tmp', bases, {})\n\n\n"
               "class Base:\n    def run(self):\n        return vuln()\n\n\nclass Child(with_metaclass(type, Base)):\n    pass\n")
        _, r = run(src)
        self.assertIn("pkg.m.Child", r.reached)

    def test_alias_base(self):
        src = (VULN + "class _RealBase:\n    def run(self):\n        return vuln()\n\n\nBase = _RealBase\n\n\nclass Client(Base):\n    pass\n")
        _, r = run(src)
        self.assertIn("pkg.m.Client", r.reached)


class Aliases(unittest.TestCase):
    def test_alias_variable_as_seed(self):
        src = ("class FullLoader:\n    pass\n\n\nDefaultLoader = FullLoader\n\n\n"
               "def load(s, Loader=DefaultLoader):\n    return Loader(s)\n")
        _, r = run(src, seed="pkg.m.DefaultLoader")
        self.assertIn("pkg.m.load", r.reached)

    def test_rebinding_wrapper(self):
        impl = VULN + "def parse(s):\n    return vuln()\n"
        src = "from ._impl import parse\n\n\ndef deprecated(f):\n    return f\n\n\nparse = deprecated(parse)\n"
        user = "from .m import parse\n\n\ndef load(s):\n    return parse(s)\n"
        idx = Index({**BASE, "pkg/_impl.py": impl, "pkg/m.py": src, "pkg/u.py": user})
        r = trace(idx, ["pkg._impl.vuln"])
        self.assertIn("pkg.u.load", r.reached)


if __name__ == "__main__":
    unittest.main()


class BenchmarkRules(unittest.TestCase):
    """2단계(PyCG 벤치마크)에서 찾아 일반 규칙으로 고친 것 — 언어 기능 단위 예제."""

    def reached(self, src, user="pkg.m.user", seed="pkg.m.vuln", extra=None):
        _, r = run(src, seed=seed, extra=extra)
        return user in r.reached

    def test_module_level_with_header(self):
        src = VULN + "class S:\n    def __enter__(self):\n        return vuln()\n    def __exit__(self, *a):\n        pass\n\n\nwith S() as s:\n    pass\n"
        self.assertTrue(self.reached(src, user="pkg.m"))

    def test_stored_then_called_at_import(self):
        src = VULN + "results = {f(): 1 for f in (vuln,)}\n"
        self.assertTrue(self.reached(src, user="pkg.m"))

    def test_monkey_patch(self):
        mailer = "def send():\n    return 1\n\n\ndef notify():\n    return send()\n"
        src = VULN + "from . import mailer\n\n\ndef fake_send():\n    return vuln()\n\n\nmailer.send = fake_send\n"
        _, r = run(src, extra={"pkg/mailer.py": mailer})
        self.assertIn("pkg.mailer.notify", r.reached)

    def test_super_in_diamond(self):
        src = (VULN + "class Base:\n    def setup(self):\n        pass\n\n\nclass Left(Base):\n    def setup(self):\n        super().setup()\n\n\n"
               "class Right(Base):\n    def setup(self):\n        vuln()\n\n\nclass Both(Left, Right):\n    pass\n")
        self.assertTrue(self.reached(src, user="pkg.m.Left.setup"))

    def test_eval_literal_code(self):
        self.assertTrue(self.reached(VULN + "def user():\n    return eval('vuln()')\n"))

    def test_fstring_repr(self):
        src = VULN + "class T:\n    def __repr__(self):\n        return vuln()\n\n\ndef user(x):\n    return f'{x!r}'\n"
        self.assertTrue(self.reached(src))

    def test_nested_class(self):
        src = VULN + "class Outer:\n    class Inner:\n        def work(self):\n            return vuln()\n\n\ndef user():\n    return Outer.Inner().work()\n"
        self.assertTrue(self.reached(src))

    def test_metaclass_new_runs_at_class_definition(self):
        src = VULN + "class Meta(type):\n    def __new__(m, n, b, d):\n        vuln()\n        return super().__new__(m, n, b, d)\n\n\nclass T(metaclass=Meta):\n    pass\n"
        self.assertTrue(self.reached(src, user="pkg.m"))

    def test_init_subclass_runs_at_subclass_definition(self):
        src = VULN + "class Plugin:\n    def __init_subclass__(cls, **kw):\n        vuln()\n\n\nclass Mine(Plugin):\n    pass\n"
        self.assertTrue(self.reached(src, user="pkg.m"))

    def test_annotation_is_not_trusted(self):
        src = (VULN + "class Robot:\n    def speak(self):\n        return 1\n\n\nclass Parrot:\n    def speak(self):\n        return vuln()\n\n\n"
               "def user(x: Robot):\n    return x.speak()\n")
        self.assertTrue(self.reached(src))

    def test_property_function_pair(self):
        src = (VULN + "class C:\n    def get_size(self):\n        return vuln()\n    size = property(get_size)\n\n\n"
               "def user(c):\n    return c.size\n")
        self.assertTrue(self.reached(src))

    def test_attribute_target_is_not_a_variable(self):
        idx = Index({**BASE, "pkg/m.py": "import os\nos.environ['X'] = '1'\n"})
        self.assertNotIn("pkg.m.os", idx.defs)    # 점 앞 이름을 모듈 변수로 잘못 만들지 않는다


class MainGuard(unittest.TestCase):
    def test_main_block_does_not_run_at_import(self):
        # if __name__ == "__main__": 안의 호출은 import 때 실행되지 않는다 — "import만 해도 실행"으로 잇지 않는다
        src = VULN + "def run_server():\n    return vuln()\n\n\nif __name__ == '__main__':\n    run_server()\n"
        idx, r = run(src)
        self.assertNotIn("pkg.m", entry_points(idx, r)["즉시 조치"]["modules"])
        self.assertIn("pkg.m.run_server", r.strong)


class MacroBenchmarkHoles(unittest.TestCase):
    """PyCG 큰 예제(개발 배치 40개)에서 찾은 구멍 — 2단계 마무리(D-024)."""

    def reached(self, files, seed, user):
        idx = Index({**BASE, **files})
        return user in trace(idx, [seed]).reached, user in trace(idx, [seed]).strong

    def test_getattr_self_in_base_reaches_subclass_methods(self):
        # 부모의 getattr(self, 'visit_%s' % 종류)가 자식 클래스 메서드를 부른다(jmespath) — 판단 불가로라도 닿아야 한다
        src = ("class Visitor:\n    def visit(self, node):\n        return getattr(self, 'visit_%s' % node['type'])(node)\n\n\n"
               "class Tree(Visitor):\n    def visit_field(self, node):\n        return 1\n")
        self.assertTrue(self.reached({"pkg/m.py": src}, "pkg.m.Tree.visit_field", "pkg.m.Visitor.visit")[0])

    def test_bound_method_of_module_object_registered(self):
        # register(style, func=converter.to_x) — 모듈 변수 객체의 메서드를 등록 함수에 넘김(pypinyin)
        files = {"pkg/style.py": "_registry = {}\n\n\ndef register(style, func=None):\n    _registry[style] = func\n\n\n"
                                 "def convert(p, style):\n    return _registry[style](p)\n",
                 "pkg/bopo.py": "from pkg.style import register\n\n\nclass Conv:\n    def to_x(self, p):\n        return p\n\n\n"
                                "converter = Conv()\nregister('b', func=converter.to_x)\n"}
        self.assertTrue(self.reached(files, "pkg.bopo.Conv.to_x", "pkg.style.convert")[0])

    def test_mixin_method_wins_in_subclass_mro(self):
        # class Identifier(NameAliasMixin, TokenList): TokenList 메서드의 self.get_alias()가 믹스인 쪽을 부른다(sqlparse)
        src = ("class NameAliasMixin:\n    def get_alias(self):\n        return 1\n\n\n"
               "class TokenList:\n    def get_alias(self):\n        return None\n\n    def get_name(self):\n        return self.get_alias()\n\n\n"
               "class Identifier(NameAliasMixin, TokenList):\n    pass\n")
        # 하위 클래스 쪽 메서드로 가는 연결(재정의)은 5단계에서 판단 불가로 내렸다 — 닿기만 하면 된다
        self.assertTrue(self.reached({"pkg/m.py": src}, "pkg.m.NameAliasMixin.get_alias", "pkg.m.TokenList.get_name")[0])

    def test_instance_attribute_overridden_by_subclass_property(self):
        # 부모는 self.spec: HookSpec | None = None, 자식은 같은 이름 property(pluggy)
        src = ("class HookSpec:\n    pass\n\n\nclass HookCaller:\n    def __init__(self):\n        self.spec: HookSpec | None = None\n\n"
               "    def has_spec(self):\n        return self.spec is not None\n\n\n"
               "class Subset(HookCaller):\n    @property\n    def spec(self):\n        return 2\n")
        self.assertTrue(self.reached({"pkg/m.py": src}, "pkg.m.Subset.spec", "pkg.m.HookCaller.has_spec")[0])

    def test_try_except_alternate_import(self):
        # try: from ._speed import f / except ImportError: from ._pure import f — 뒤쪽 정의가 취약해도 이름을 쓰는 곳이 후보
        files = {"pkg/_speed.py": "def f(x):\n    return x\n", "pkg/_pure.py": "def f(x):\n    return x\n",
                 "pkg/api.py": "try:\n    from pkg._speed import f\nexcept ImportError:\n    from pkg._pure import f\n\n\n"
                               "def run(x):\n    return f(x)\n"}
        self.assertTrue(self.reached(files, "pkg._pure.f", "pkg.api.run")[0])

    def test_lazy_loader_attach(self):
        files = {"pkg/__init__.py": "import lazy_loader as lazy\n__getattr__, __dir__, __all__ = lazy.attach("
                                    "__name__, submodules=['io'], submod_attrs={'core': ['f']})\n",
                 "pkg/core.py": "def f():\n    return 1\n", "pkg/io.py": "def g():\n    return 2\n",
                 "pkg/user.py": "import pkg\n\n\ndef h():\n    return pkg.f() + pkg.io.g()\n"}
        self.assertTrue(self.reached(files, "pkg.core.f", "pkg.user.h")[0])
        self.assertTrue(self.reached(files, "pkg.io.g", "pkg.user.h")[0])


class InsertedLines(unittest.TestCase):
    """줄만 추가된 곳의 시작점(patch_seeds) — MoreFixes 대조(외부 정답 검증 3단계)."""
    OLD = "def a():\n    return 1\n\n\ndef b():\n    return 2\n"

    def seeds(self, new, patch):
        old_idx, new_idx = Index({**BASE, "pkg/m.py": self.OLD}), Index({**BASE, "pkg/m.py": new})
        return patch_seeds(old_idx, new_idx, "pkg/m.py", "pkg/m.py", patch)

    def test_new_function_between_does_not_seed_previous(self):
        new = "def a():\n    return 1\n\n\ndef c():\n    return 3\n\n\ndef b():\n    return 2\n"
        patch = "@@ -3,0 +4,4 @@\n+\n+def c():\n+    return 3\n+\n"
        self.assertNotIn("pkg.m.a", self.seeds(new, patch))

    def test_line_appended_at_function_end_still_seeds(self):
        new = "def a():\n    check()\n    return 1\n\n\ndef b():\n    return 2\n"
        patch = "@@ -1,2 +1,3 @@\n def a():\n+    check()\n     return 1\n"
        self.assertIn("pkg.m.a", self.seeds(new, patch))

    def test_line_added_after_last_statement(self):
        new = "def a():\n    x = 1\n    return x\n\n\ndef b():\n    return 2\n"
        old_patch = "@@ -1,2 +1,3 @@\n def a():\n-    return 1\n+    x = 1\n+    return x\n"
        self.assertIn("pkg.m.a", self.seeds(new, old_patch))

    def test_decorator_added(self):
        new = "def a():\n    return 1\n\n\n@login_required\ndef b():\n    return 2\n"
        patch = "@@ -4,0 +5,1 @@\n+@login_required\n"
        self.assertIn("pkg.m.b", self.seeds(new, patch))


class RebindingSeeds(unittest.TestCase):
    """본시험 진짜 누락: import 줄을 지우고 같은 이름 함수를 직접 만든 수정 — 그 이름을 쓰는 정의가 시작점(본시험 뒤 수정)."""
    OLD = ("from xml.sax.saxutils import escape\n\n\nclass Server:\n    def render(self, req):\n        return escape(req)\n\n"
           "    def other(self, escape):\n        return escape\n\n\ndef unrelated():\n    return 1\n")
    NEW = ("class Server:\n    def render(self, req):\n        return escape(req)\n\n"
           "    def other(self, escape):\n        return escape\n\n\ndef unrelated():\n    return 1\n\n\n"
           "def escape(data):\n    return data.replace('\"', '&quot;')\n")

    def seeds(self, old, new):
        from onlywhatmatters.entrypoints import diff_patch
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        return patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", diff_patch(old, new))

    def test_removed_import_seeds_its_readers(self):
        s = self.seeds(self.OLD, self.NEW)
        self.assertIn("pkg.m.Server.render", s)
        self.assertNotIn("pkg.m.Server.other", s)       # 매개변수로 가린 같은 이름
        self.assertNotIn("pkg.m.unrelated", s)

    def test_new_function_shadowing_builtin(self):
        old = "def load(p):\n    return open(p)\n"
        new = "def load(p):\n    return open(p)\n\n\ndef open(p):\n    return safe_open(p)\n"
        self.assertIn("pkg.m.load", self.seeds(old, new))

    def test_import_line_extended_does_not_seed_old_name_readers(self):
        old = "from json import loads\n\n\ndef a(s):\n    return loads(s)\n"
        new = "from json import dumps, loads\n\n\ndef a(s):\n    return loads(s)\n"
        self.assertEqual(set(), self.seeds(old, new))    # loads가 가리키는 것은 그대로다

    def test_import_target_changed_seeds_readers(self):
        old = "from json import loads\n\n\ndef a(s):\n    return loads(s)\n"
        new = "from safejson import loads\n\n\ndef a(s):\n    return loads(s)\n"
        self.assertEqual({"pkg.m.a"}, self.seeds(old, new))

    def test_brand_new_helper_seeds_nothing_extra(self):
        old = "def a():\n    return 1\n"
        new = "def a():\n    return 1\n\n\ndef helper():\n    return 2\n"
        self.assertEqual(set(), self.seeds(old, new))


class SeedFileRules(unittest.TestCase):
    def test_seed_in_test_folder_is_ordinary_seed(self):
        # 폴더·파일 이름으로 시작점을 빼거나 약하게 하지 않는다(D-033) — 시험 코드 같은 무관한 시작점은 LLM 단계가 거른다
        idx = Index({**BASE, "pkg/m.py": "def user():\n    return 1\n", "tests/test_helpers.py": "def check():\n    return 1\n"})
        r = trace(idx, ["tests.test_helpers.check"])
        self.assertIn("tests.test_helpers.check", r.strong)

    def test_foreign_source_by_file_type(self):
        from onlywhatmatters.entrypoints import is_foreign_source
        self.assertTrue(is_foreign_source("src/_speedups.c"))       # 파이썬 밖 프로그램 소스 → 정보 부족 근거
        self.assertTrue(is_foreign_source("rust/src/lib.rs"))
        self.assertTrue(is_foreign_source("pkg/templates/page.HTML"))
        self.assertTrue(is_foreign_source("src/new_lang.zig"))     # 처음 보는 확장자도 정보 부족 쪽으로
        self.assertFalse(is_foreign_source("README.txt"))           # 문서·데이터는 기록만
        self.assertFalse(is_foreign_source("pkg/allowed_hosts.json"))
        self.assertFalse(is_foreign_source("CHANGELOG"))
        self.assertFalse(is_foreign_source("docs/logo.png"))

    def test_empty_patch_rebuilt_from_sources(self):
        from onlywhatmatters.entrypoints import diff_patch
        old, new = "def a():\n    return 1\n", "def a():\n    return 2\n"
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        self.assertEqual({"pkg.m.a"}, patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", diff_patch(old, new)))


class CrashGuards(unittest.TestCase):
    def test_base_alias_from_call_attribute(self):
        # _Distribution = get_dist().Distribution 처럼 이름 경로가 아닌 별칭을 부모로 써도 색인이 멈추지 않는다
        src = "import setuptools\n_D = setuptools.dist_factory().Distribution\n\n\nclass Distribution(_D):\n    pass\n"
        idx = Index({**BASE, "pkg/m.py": src})
        self.assertIn("pkg.m.Distribution", idx.defs)


class MockRound1Misses(unittest.TestCase):
    """모의고사 1회차 독립 판정에서 나온 진짜 누락 2건."""

    def test_class_field_reaches_class_users(self):
        # 고친 것이 클래스 필드 — 그 클래스(하위 클래스 포함)로 객체를 만드는 곳이 후보여야 한다(fides)
        src = ("class Schema:\n    url: str = None\n\n\nclass CreateWithId(Schema):\n    id: str = None\n\n\n"
               "def create_default(data):\n    return CreateWithId(**data)\n")
        idx, r = run(src, seed="pkg.m.Schema.url")
        self.assertIn("pkg.m.create_default", r.reached)

    def test_percent_format_with_locals(self):
        # "%(IPv6address)s" % locals() — 문자열 안 이름으로 모듈 변수를 쓴다(oauthlib uri_validate)
        src = ('IPv6address = r"[0-9a-f:]+"\nhost = "(%(IPv6address)s)" % locals()\n\n\n'
               "import re\n\n\ndef is_absolute_uri(u):\n    return re.match(host, u)\n")
        idx, r = run(src, seed="pkg.m.IPv6address")
        self.assertIn("pkg.m.host", r.reached)
        self.assertIn("pkg.m.is_absolute_uri", r.reached)

    def test_str_format_with_globals(self):
        src = 'A = "a"\nB = "{A}-x".format(**globals())\n\n\ndef use():\n    return B\n'
        idx, r = run(src, seed="pkg.m.A")
        self.assertIn("pkg.m.use", r.reached)


class SourceDir(unittest.TestCase):
    """배포 설정의 소스 뿌리(package_dir) — lib/ 아래 패키지도 사용자가 쓰는 이름(ansible…)으로 붙인다."""
    MOD = {"lib/ansible/__init__.py": "", "lib/ansible/utils.py": "def edit_file():\n    return 1\n"}

    def test_setup_py_package_dir(self):
        idx = Index({"setup.py": "from setuptools import setup\nsetup(name='ansible', package_dir={'': 'lib'}, packages=['ansible'])\n", **self.MOD})
        self.assertIn("ansible.utils.edit_file", idx.defs)

    def test_setup_cfg_package_dir(self):
        idx = Index({"setup.cfg": "[options]\npackage_dir =\n    =lib\npackages = find:\n", **self.MOD})
        self.assertIn("ansible.utils.edit_file", idx.defs)

    def test_pyproject_package_dir(self):
        idx = Index({"pyproject.toml": '[tool.setuptools.package-dir]\n"" = "lib"\n', **self.MOD})
        self.assertIn("ansible.utils.edit_file", idx.defs)

    def test_src_layout_still_works(self):
        idx = Index({"pyproject.toml": "", "src/pkg/__init__.py": "", "src/pkg/a.py": "def f():\n    return 1\n"})
        self.assertIn("pkg.a.f", idx.defs)


class AliasCycle(unittest.TestCase):
    def test_private_modules_reexporting_each_other(self):
        # 비공개 모듈이 서로를 다시 내보내도(jax) 공개 경로 모으기가 끝없이 길어지지 않는다
        from onlywhatmatters.entrypoints import aliases, ALIAS_PATHS_PER_MODULE
        files = {**BASE, "pkg/__init__.py": "from pkg import _a as a\n",
                 "pkg/_a.py": "from pkg import _b as b\n\n\ndef f():\n    return 1\n",
                 "pkg/_b.py": "from pkg import _a as a\n\n\ndef g():\n    return 2\n"}
        al = aliases(Index(files))
        self.assertIn("pkg.a.f", al["pkg._a.f"])
        self.assertIn("pkg.a.b.g", al["pkg._b.g"])
        self.assertTrue(all(len(v) <= ALIAS_PATHS_PER_MODULE for v in al.values()))
        self.assertFalse(any("a.b.a" in x for v in al.values() for x in v))


class MockRound2Miss(unittest.TestCase):
    def test_conditional_star_imports(self):
        # if/elif로 백엔드를 고르는 별표 import — 뒤쪽 분기의 함수가 고쳐져도 그 이름을 쓰는 곳이 후보(keras backend)
        files = {**BASE,
                 "pkg/backend/__init__.py": "import os\nB = os.environ.get('B')\nif B == 'cntk':\n    from .cntk_backend import *\n"
                                            "elif B == 'theano':\n    from .theano_backend import *\nelse:\n    from .tf_backend import *\n",
                 "pkg/backend/cntk_backend.py": "def conv(x):\n    return 1\n",
                 "pkg/backend/theano_backend.py": "def conv(x):\n    return 2\n",
                 "pkg/backend/tf_backend.py": "def conv(x):\n    return 3\n",
                 "pkg/layers.py": "from pkg import backend as K\n\n\ndef layer(x):\n    return K.conv(x)\n"}
        idx = Index(files)
        for seed in ("pkg.backend.tf_backend.conv", "pkg.backend.theano_backend.conv", "pkg.backend.cntk_backend.conv"):
            self.assertIn("pkg.layers.layer", trace(idx, [seed]).reached, seed)


class NewFieldSeed(unittest.TestCase):
    def test_new_field_appended_seeds_class(self):
        # 클래스 끝에 새 필드를 덧붙인 수정 — 그 클래스가 시작점(bigflow BuildImageCacheParams.vault_endpoint_verify)
        old = "class Params:\n    a: int = 1\n    b: str = ''\n\n\ndef build(p):\n    return Params(**p)\n"
        new = "class Params:\n    a: int = 1\n    b: str = ''\n    verify: bool = True\n\n\ndef build(p):\n    return Params(**p)\n"
        patch = "@@ -3,0 +4,1 @@\n+    verify: bool = True\n"
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        self.assertIn("pkg.m.Params", patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch))

    def test_new_function_does_not_seed_neighbor(self):
        old = "def a():\n    return 1\n"
        new = "def a():\n    return 1\n\n\ndef b():\n    return 2\n"
        patch = "@@ -2,0 +3,4 @@\n+\n+\n+def b():\n+    return 2\n"
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        self.assertEqual(set(), patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch))

    def test_new_override_method_seeds_parent_method(self):
        # 기존 하위 클래스에 부모 메서드를 덮어쓰는 새 메서드 — 부모 메서드를 부르는 곳이 후보(pandas#51)
        base = ("class Index:\n    def _wrap(self, x):\n        return x\n\n    def join(self, o):\n        return self._wrap(o)\n\n\n"
                "class Cat(Index):\n    def other(self):\n        return 1\n")
        new = base + "\n    def _wrap(self, x):\n        return list(x)\n"
        patch = "@@ -11,0 +12,3 @@\n+\n+    def _wrap(self, x):\n+        return list(x)\n"
        oi, ni = Index({**BASE, "pkg/m.py": base}), Index({**BASE, "pkg/m.py": new})
        seeds = patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch)
        self.assertIn("pkg.m.Index._wrap", seeds)
        self.assertIn("pkg.m.Index.join", trace(oi, seeds).reached)

    def test_new_helper_method_does_not_seed_class(self):
        old = "class C:\n    def a(self):\n        return 1\n"
        new = old + "\n    def helper(self):\n        return 2\n"
        patch = "@@ -3,0 +4,3 @@\n+\n+    def helper(self):\n+        return 2\n"
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        self.assertEqual(set(), patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch))


class MockRound3Regressions(unittest.TestCase):
    """모의고사 3회차에서 찾은 퇴보 — 2회차 뒤 빈 줄·주석 거르기가 끼워 넣은 줄과 새 메서드 규칙까지 건드렸다."""

    def test_insert_below_comment_seeds_function(self):
        # 주석 바로 아래에 줄을 끼운 수정 — 앞 줄(주석)을 건너뛰고 가장 가까운 코드 줄로 정의를 찾는다(ansible create_file)
        old = "def create(f):\n    check(f)\n\n    # open editor\n    call(f)\n"
        patch = "@@ -4,1 +4,2 @@\n     # open editor\n+    old = umask(0o77)\n     call(f)\n"
        oi = Index({**BASE, "pkg/m.py": old})
        self.assertEqual({"pkg.m.create"}, patch_seeds(oi, None, "pkg/m.py", "pkg/m.py", patch))

    def test_insert_between_blank_and_comment_seeds_function(self):
        old = "def edit(f):\n    check(f)\n\n    # decrypt\n    read(f)\n"
        patch = "@@ -3,0 +4,2 @@\n+    # set umask\n+    old = umask(0o77)\n"
        oi = Index({**BASE, "pkg/m.py": old})
        self.assertEqual({"pkg.m.edit"}, patch_seeds(oi, None, "pkg/m.py", "pkg/m.py", patch))

    def test_new_method_already_called_seeds_class(self):
        # 고치기 전 코드가 이미 부르던 이름의 메서드를 더한 수정(덕 타이핑) — 그 클래스가 시작점(pandas#15155 _reverse_indexer)
        old = ("class Cat:\n    def a(self):\n        return 1\n\n\n"
               "def group(values):\n    return values._rev()\n")
        new = ("class Cat:\n    def a(self):\n        return 1\n\n    def _rev(self):\n        return 2\n\n\n"
               "def group(values):\n    return values._rev()\n")
        patch = "@@ -3,0 +4,3 @@\n+\n+    def _rev(self):\n+        return 2\n"
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        self.assertEqual({"pkg.m.Cat"}, patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch))


class SeedReasons(unittest.TestCase):
    """시작점마다 잡힌 이유(LLM 단계, D-034) — 몸통이 안 바뀐 간접 시작점을 가려낸다. 돌려주는 시작점은 그대로여야 한다."""

    def reasons(self, old, new, patch=None):
        from onlywhatmatters.entrypoints import diff_patch
        oi, ni = Index({**BASE, "pkg/m.py": old}), Index({**BASE, "pkg/m.py": new})
        patch = patch or diff_patch(old, new)
        why = {}
        seeds = patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch, why=why)
        self.assertEqual(seeds, patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", patch))   # why를 넘겨도 결과는 같다
        self.assertEqual(set(why), seeds)
        return why

    def test_direct(self):
        self.assertEqual({"pkg.m.a": "직접"}, self.reasons("def a():\n    return 1\n", "def a():\n    return 2\n"))

    def test_rebound_name_readers(self):
        old = "from json import loads\n\n\ndef a(s):\n    return loads(s)\n"
        new = "from safejson import loads\n\n\ndef a(s):\n    return loads(s)\n"
        self.assertEqual({"pkg.m.a": "이름 다시 묶임"}, self.reasons(old, new))

    def test_override_parent_and_class(self):
        base = ("class Index:\n    def _wrap(self, x):\n        return x\n\n    def join(self, o):\n        return self._wrap(o)\n\n\n"
                "class Cat(Index):\n    def other(self):\n        return 1\n")
        new = base + "\n    def _wrap(self, x):\n        return list(x)\n"
        why = self.reasons(base, new, "@@ -11,0 +12,3 @@\n+\n+    def _wrap(self, x):\n+        return list(x)\n")
        self.assertEqual("덮어쓴 부모", why["pkg.m.Index._wrap"])
        self.assertEqual("새 메서드", why["pkg.m.Cat"])

    def test_new_field(self):
        old = "class Params:\n    a: int = 1\n"
        new = "class Params:\n    a: int = 1\n    verify: bool = True\n"
        self.assertEqual({"pkg.m.Params": "새 필드"}, self.reasons(old, new, "@@ -2,0 +3,1 @@\n+    verify: bool = True\n"))

    def test_direct_wins_over_indirect(self):
        # 같은 함수가 import 변경(간접)으로도, 자기 줄 변경(직접)으로도 잡히면 직접
        old = "from json import loads\n\n\ndef a(s):\n    return loads(s)\n"
        new = "from safejson import loads\n\n\ndef a(s):\n    return loads(s.strip())\n"
        self.assertEqual({"pkg.m.a": "직접"}, self.reasons(old, new))



class PlainSubmoduleImport(unittest.TestCase):
    def test_import_dotted_without_alias_runs_submodule(self):
        # import pkg.boot는 이름 pkg만 묶지만 pkg.boot의 최상위 코드를 실행한다(5단계 중 발견한 누락)
        idx = Index({**BASE, "pkg/boot.py": "from pkg.m import vuln\nvuln()\n", "pkg/m.py": "def vuln():\n    return 1\n",
                     "pkg/api.py": "import pkg.boot\n"})
        t = trace(idx, ["pkg.m.vuln"])
        self.assertIn("pkg.api", t.strong)


class ExamFalseLinks(unittest.TestCase):
    """본시험 감사에서 "잘못"(소스에 없는 연결)으로 나온 네 종류 — 즉시 조치로 이어지면 안 된다(본시험 뒤 수정)."""

    def test_comprehension_variable_is_not_module_variable(self):
        src = VULN + "names = [str(i) for i in 'abc']\ni = vuln()\n"
        idx, r = run(src, seed="pkg.m.vuln")
        self.assertIn("pkg.m.i", r.strong)
        self.assertNotIn("pkg.m.names", r.reached)       # 대괄호 안 i는 아래 모듈 변수 i가 아니다

    def test_for_loop_variable_still_module_level(self):
        # 평범한 for 문은 바깥 이름을 그대로 쓴다 — 바깥 i를 읽는 코드와 잇는 기존 동작 유지
        src = VULN + "i = vuln()\nfor k in 'ab':\n    print(i)\n"
        idx, r = run(src, seed="pkg.m.vuln")
        self.assertIn("pkg.m", r.reached)

    def test_data_passed_to_non_registration_method_is_weak(self):
        src = VULN + "class Reg:\n    def convert(self, v):\n        return v\n\n\nR = Reg()\nx = vuln()\n\n\ndef f():\n    return R.convert(x)\n"
        idx, r = run(src, seed="pkg.m.vuln")
        self.assertNotIn("pkg.m.R", r.strong)            # R이 x를 실행에 쓰는 게 아니다
        self.assertIn("pkg.m.f", r.strong)               # f는 x를 실제로 읽는다

    def test_object_passed_to_registration_method_stays_strong(self):
        src = VULN + "class App:\n    def include_router(self, r):\n        pass\n\n\napp = App()\nrouter = vuln()\napp.include_router(router)\n"
        idx, r = run(src, seed="pkg.m.vuln")
        self.assertIn("pkg.m.app", r.strong)

    def test_function_shadowing_submodule(self):
        # pkg/sub/__init__.py가 from .ask import ask로 하위 모듈 이름을 함수로 다시 묶는다 → ask(…) 호출은 함수
        extra = {"pkg/sub/__init__.py": "from .ask import ask\n",
                 "pkg/sub/ask.py": "from pkg.m import vuln\nX = vuln()\n\n\ndef ask(q):\n    return q\n"}
        src = VULN + "def g():\n    from pkg.sub import ask\n    return ask(1)\n"
        idx, r = run(src, seed="pkg.m.vuln", extra=extra)
        self.assertNotIn("pkg.m.g", r.strong)            # ask 함수를 부를 뿐, ask 모듈 최상위 코드(X = vuln())를 실행하지 않는다

    def test_string_format_percent_is_not_rmod(self):
        src = ("class Num:\n    def __rmod__(self, o):\n        return vuln()\n\n\n" + VULN +
               "def check(x):\n    v = Num()\n    raise ValueError('bad: %s' % v)\n")   # v의 클래스를 아는 경우(확정 연결이 생기던 모양)
        idx, r = run(src, seed="pkg.m.Num.__rmod__")
        self.assertNotIn("pkg.m.check", r.strong)


class ConstBranch(unittest.TestCase):
    """부르는 곳이 넘긴 상수로는 들어갈 수 없는 분기 → 즉시 조치가 아니라 판단 불가(지우지 않음). 본시험 감사 과대."""
    SRC = (VULN + "def simplify(e, rational=None):\n    if rational is None:\n        vuln()\n    return e\n\n\n"
           "def never(e):\n    return simplify(e, rational=False)\n\n\n"
           "def maybe(e):\n    return simplify(e)\n\n\n"
           "def passthru(e, r):\n    return simplify(e, rational=r)\n")

    def test_constant_blocks_branch(self):
        idx, r = run(self.SRC)
        self.assertIn("pkg.m.simplify", r.strong)
        self.assertNotIn("pkg.m.never", r.strong)
        self.assertIn("pkg.m.never", r.reached)           # 지우지 않는다
        self.assertIn("pkg.m.maybe", r.strong)            # 기본값 None이면 들어간다
        self.assertIn("pkg.m.passthru", r.strong)         # 값을 모르면 확실한 쪽 그대로

    def test_condition_passed_up_one_level(self):
        src = self.SRC + "\n\ndef outer(e, fast=True):\n    if not fast:\n        return simplify(e)\n    return e\n\n\ndef top():\n    return outer(1)\n"
        idx, r = run(src)
        self.assertIn("pkg.m.outer", r.strong)
        self.assertNotIn("pkg.m.top", r.strong)           # fast=True(기본값)면 simplify를 부르지 않는다
        self.assertIn("pkg.m.top", r.reached)

    def test_unconditional_call_elsewhere_keeps_strong(self):
        src = VULN + "def f(flag=False):\n    if flag:\n        vuln()\n    vuln()\n\n\ndef g():\n    return f(False)\n"
        idx, r = run(src)
        self.assertIn("pkg.m.g", r.strong)
