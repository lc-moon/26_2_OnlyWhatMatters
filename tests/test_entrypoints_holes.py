"""신뢰성 검토(docs/진입점추적_신뢰성검토.md §2)에서 찾은 누락 구멍 — 1단계(아는 구멍 막기)의 시험.

모든 예제는 "고장 난 함수 vuln을 실제로 실행하는 공개 함수가 후보(reached)에 있어야 한다"를 본다.
약한 연결(판단 불가)이어도 통과다 — 누락만 아니면 된다(D-020).
"""

import unittest

from onlywhatmatters.entrypoints import Index, changed_lines, entry_points, trace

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
