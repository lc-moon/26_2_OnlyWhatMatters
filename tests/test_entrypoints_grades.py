"""5단계(즉시 조치 다듬기) 시험 — 실제보다 강하게 이은 연결을 약한 연결(판단 불가)로 내리는 규칙.

내린 이름도 후보(reached)에는 그대로 남아야 한다 — 등급만 바뀌고 누락은 생기지 않는다(D-020).
"""

import unittest

from onlywhatmatters import entrypoints
from onlywhatmatters.entrypoints import Index, trace

BASE = {"pyproject.toml": "", "pkg/__init__.py": ""}


def run(src, seed):
    idx = Index({**BASE, "pkg/m.py": src})
    return trace(idx, [seed])


class Switch:
    """5단계 규칙을 모두 끈 뒤 주어진 것만 잠깐 켠다(규칙 하나씩의 효과를 본다)."""
    def __init__(self, **kw):
        self.kw, self.old = kw, {}

    def __enter__(self):
        self.old = {k: entrypoints.FEATURES[k] for k in (*entrypoints.STEP5_RULES, *self.kw)}
        entrypoints.FEATURES.update({k: False for k in entrypoints.STEP5_RULES})
        entrypoints.FEATURES.update(self.kw)

    def __exit__(self, *a):
        entrypoints.FEATURES.update(self.old)


FACTORY = """
class Client:
    def __init__(self):
        self.n = 0

    def risky(self):
        return eval("1")


def make_client():
    return Client()
"""


class FactoryNeedsCtor(unittest.TestCase):
    def test_method_seed_factory_is_weak(self):
        # 보통 메서드를 고쳤다 — make_client()로 객체를 받기만 해서는 risky가 실행되지 않는다
        with Switch(factory_needs_ctor=True):
            t = run(FACTORY, "pkg.m.Client.risky")
        self.assertIn("pkg.m.Client", t.strong)            # 클래스는 그대로 즉시 조치(사용자 단계에서 메서드 이름과 대조)
        self.assertNotIn("pkg.m.make_client", t.strong)
        self.assertIn("pkg.m.make_client", t.reached)      # 지우지 않고 판단 불가로

    def test_switch_off_keeps_old_behavior(self):
        with Switch(factory_needs_ctor=False):
            t = run(FACTORY, "pkg.m.Client.risky")
        self.assertIn("pkg.m.make_client", t.strong)

    def test_passthrough_function_is_weak_even_for_constructor(self):
        # 받은 객체를 그대로 돌려주기만 함 — 객체를 만들지 않으므로 생성자를 고쳤어도 실행되지 않는다
        src = FACTORY + "\n\ndef instrument(c: Client) -> Client:\n    c.n = 1\n    return c\n"
        with Switch(factory_needs_ctor=True):
            t = run(src, "pkg.m.Client.__init__")
        self.assertIn("pkg.m.make_client", t.strong)
        self.assertNotIn("pkg.m.instrument", t.strong)
        self.assertIn("pkg.m.instrument", t.reached)

    def test_constructor_seed_factory_stays_strong(self):
        # 생성자를 고쳤다 — 객체를 만드는 것 자체가 고친 코드를 실행한다
        with Switch(factory_needs_ctor=True):
            t = run(FACTORY, "pkg.m.Client.__init__")
        self.assertIn("pkg.m.make_client", t.strong)

    def test_subclass_of_method_reached_class_factory_is_weak(self):
        src = FACTORY + "\n\nclass Sub(Client):\n    pass\n\n\ndef make_sub():\n    return Sub()\n"
        with Switch(factory_needs_ctor=True):
            t = run(src, "pkg.m.Client.risky")
        self.assertIn("pkg.m.Sub", t.strong)
        self.assertNotIn("pkg.m.make_sub", t.strong)
        self.assertIn("pkg.m.make_sub", t.reached)

    def test_also_reached_through_constructor_restores_factory(self):
        # 고친 함수를 보통 메서드와 생성자가 모두 부른다 — 생성자 쪽 길이 있으니 객체반환함수는 즉시 조치
        src = ("def vuln():\n    return 1\n\n\nclass Client:\n    def risky(self):\n        return vuln()\n\n"
               "    def __init__(self):\n        vuln()\n\n\ndef make_client():\n    return Client()\n")
        with Switch(factory_needs_ctor=True):
            t = run(src, "pkg.m.vuln")
        self.assertIn("pkg.m.make_client", t.strong)


OVERRIDE = """
class Base:
    def decode(self, data):
        return self.value(data)

    def value(self, data):
        return data


class Risky(Base):
    def value(self, data):
        return eval(data)


class Plain(Base):
    pass


def decode(data):
    return Plain().decode(data)
"""


class OverrideWeak(unittest.TestCase):
    def test_override_link_is_weak(self):
        # Base.decode의 self.value()는 Risky 객체일 때만 Risky.value를 부른다
        with Switch(override_weak=True):
            t = run(OVERRIDE, "pkg.m.Risky.value")
        self.assertNotIn("pkg.m.Base.decode", t.strong)
        self.assertIn("pkg.m.Base.decode", t.reached)
        self.assertIn("pkg.m.decode", t.reached)

    def test_switch_off_keeps_old_behavior(self):
        with Switch(override_weak=False):
            t = run(OVERRIDE, "pkg.m.Risky.value")
        self.assertIn("pkg.m.Base.decode", t.strong)

    def test_class_of_fixed_method_stays_strong(self):
        with Switch(override_weak=True):
            t = run(OVERRIDE, "pkg.m.Risky.value")
        self.assertIn("pkg.m.Risky", t.strong)


REGISTER = """
class Handler:
    def __init__(self):
        self.n = 0

    def handle(self):
        return eval("1")


def serve(app):
    app.add_handler(Handler)
"""


class ClassRegNeedsCtor(unittest.TestCase):
    def test_method_seed_registration_is_weak(self):
        # 보통 메서드를 고친 클래스를 넘기기만 했다 — 받은 쪽이 handle을 부를지는 모른다
        with Switch(class_reg_needs_ctor=True):
            t = run(REGISTER, "pkg.m.Handler.handle")
        self.assertNotIn("pkg.m.serve", t.strong)
        self.assertIn("pkg.m.serve", t.reached)

    def test_constructor_seed_registration_stays_strong(self):
        with Switch(class_reg_needs_ctor=True):
            t = run(REGISTER, "pkg.m.Handler.__init__")
        self.assertIn("pkg.m.serve", t.strong)

    def test_switch_off_keeps_old_behavior(self):
        with Switch(class_reg_needs_ctor=False):
            t = run(REGISTER, "pkg.m.Handler.handle")
        self.assertIn("pkg.m.serve", t.strong)


REF = """
def vuln():
    return eval("1")


def wrap():
    original = vuln
    return original


def register(registry):
    registry.add(vuln)
"""


class RefWeak(unittest.TestCase):
    def test_value_reference_is_weak_argument_stays_strong(self):
        with Switch(ref_weak=True):
            t = run(REF, "pkg.m.vuln")
        self.assertNotIn("pkg.m.wrap", t.strong)
        self.assertIn("pkg.m.wrap", t.reached)
        self.assertIn("pkg.m.register", t.strong)          # 다른 호출에 넘기는 등록은 그대로

    def test_variable_read_and_pure_alias_stay_strong(self):
        # 고친 것이 데이터(모듈 변수)면 읽는 것이 곧 사용이다(picklescan _unsafe_globals). x = f 별칭은 부르면 f가 실행된다
        src = ("BAD = {'os.system'}\n\n\ndef check(name):\n    return name in BAD\n\n\n"
               "def vuln():\n    return 1\n\n\nalias = vuln\n")
        with Switch(ref_weak=True):
            self.assertIn("pkg.m.check", run(src, "pkg.m.BAD").strong)
            self.assertIn("pkg.m.alias", run(src, "pkg.m.vuln").strong)


class SecondRound(unittest.TestCase):
    """5단계 재감사(무작위 60개 중 과대 49)에서 나온 원인들."""

    def test_nested_callback_body_is_weak(self):
        src = ("def vuln(x):\n    return eval(x)\n\n\ndef create_app(router):\n    @router.get('/file')\n"
               "    def route(x):\n        return vuln(x)\n    return router\n\n\ndef direct(x):\n"
               "    def helper():\n        return vuln(x)\n    return helper()\n")
        with Switch(nested_weak=True):
            t = run(src, "pkg.m.vuln")
        self.assertNotIn("pkg.m.create_app", t.strong)     # 라우트로 등록만 함
        self.assertIn("pkg.m.create_app", t.reached)
        self.assertIn("pkg.m.direct", t.strong)            # 안쪽 함수를 직접 부름

    def test_call_from_sibling_callback_does_not_count_as_direct(self):
        # 다른 안쪽 함수(콜백)가 부르는 것은 바깥 함수가 직접 부르는 것이 아니다
        src = ("def vuln(x):\n    return eval(x)\n\n\ndef setup(bus):\n    @bus.on('a')\n"
               "    def file(x):\n        return vuln(x)\n\n    @bus.on('b')\n    def old(x):\n"
               "        return file(x)\n    return bus\n")
        with Switch(nested_weak=True):
            t = run(src, "pkg.m.vuln")
        self.assertNotIn("pkg.m.setup", t.strong)
        self.assertIn("pkg.m.setup", t.reached)


class RouteStrong(unittest.TestCase):
    """웹 라우트로 등록한 처리 함수 — 서버를 띄우면 외부 요청으로 실행되므로 즉시 조치로 둔다."""
    SRC = ("from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\ndef vuln(x):\n    return eval(x)\n\n\n"
           "@router.get('/x')\ndef handler(x):\n    return vuln(x)\n\n\nTOOLS = [vuln]\n\n\n"
           "def create_app(app):\n    @app.get('/file')\n    def file(x):\n        return vuln(x)\n    return app\n")

    def test_route_registration_stays_strong_with_ref_weak(self):
        with Switch(ref_weak=True, nested_weak=True, route_strong=True):
            t = run(self.SRC, "pkg.m.vuln")
        self.assertIn("pkg.m.router", t.strong)            # 모듈 수준 라우트
        self.assertIn("pkg.m.create_app", t.strong)        # 앱을 만들며 등록한 안쪽 라우트
        self.assertNotIn("pkg.m.TOOLS", t.strong)          # 목록에 담기만 함

    def test_switch_off_makes_routes_weak(self):
        with Switch(ref_weak=True, nested_weak=True, route_strong=False):
            t = run(self.SRC, "pkg.m.vuln")
        for q in ("pkg.m.router", "pkg.m.create_app"):
            self.assertNotIn(q, t.strong)
            self.assertIn(q, t.reached)

    def test_method_to_class_is_weak_but_method_caller_strong(self):
        src = FACTORY + "\n\ndef use():\n    c = Client()\n    return c.risky()\n"
        with Switch(method_class_weak=True):
            t = run(src, "pkg.m.Client.risky")
        self.assertNotIn("pkg.m.Client", t.strong)
        self.assertIn("pkg.m.Client", t.reached)
        self.assertIn("pkg.m.use", t.strong)

    def test_constructor_to_class_stays_strong(self):
        with Switch(method_class_weak=True):
            t = run(FACTORY, "pkg.m.Client.__init__")
        self.assertIn("pkg.m.Client", t.strong)

    def test_function_level_import_is_weak(self):
        idx = Index({**BASE, "pkg/boot.py": "from pkg.m import vuln\nvuln()\n",
                     "pkg/m.py": "def vuln():\n    return 1\n",
                     "pkg/api.py": "import pkg.boot\n\n\ndef lazy():\n    import pkg.boot\n    return 1\n"})
        with Switch(func_import_weak=True):
            t = trace(idx, ["pkg.m.vuln"])
        self.assertIn("pkg.api", t.strong)                 # 모듈 최상위 import는 그대로
        self.assertNotIn("pkg.api.lazy", t.strong)
        self.assertIn("pkg.api.lazy", t.reached)

    def test_property_reference_stays_strong(self):
        src = ("def vuln():\n    return 1\n\n\nclass C:\n    @property\n    def value(self):\n        return vuln()\n\n\n"
               "def read(c: C):\n    return c.value\n")
        with Switch(ref_weak=True):
            t = run(src, "pkg.m.vuln")
        self.assertIn("pkg.m.read", t.strong)

    def test_test_module_is_weak(self):
        idx = Index({**BASE, "pkg/m.py": "def vuln():\n    return 1\n",
                     "pkg/tests/test_m.py": "from pkg.m import vuln\n\n\ndef test_vuln():\n    vuln()\n"})
        with Switch(test_weak=True):
            t = trace(idx, ["pkg.m.vuln"])
        self.assertNotIn("pkg.tests.test_m.test_vuln", t.strong)
        self.assertIn("pkg.tests.test_m.test_vuln", t.reached)

    def test_demo_folder_is_weak(self):
        idx = Index({**BASE, "pkg/m.py": "def vuln():\n    return 1\n",
                     "pkg/demo/chat/run.py": "from pkg.m import vuln\n\ndemo = vuln()\n"})
        with Switch(test_weak=True):
            t = trace(idx, ["pkg.m.vuln"])
        self.assertNotIn("pkg.demo.chat.run.demo", t.strong)
        self.assertIn("pkg.demo.chat.run.demo", t.reached)


class FrameworkEntry(unittest.TestCase):
    """프레임워크가 객체에 대해 부르는 메서드는 생성자처럼 — 그 클래스를 쓰거나 등록하면 실행된다."""

    def test_call_method_class_and_registration_strong(self):
        # 미들웨어 객체의 __call__은 요청마다 불린다(mcp-atlassian UserTokenMiddleware)
        src = ("def vuln():\n    return 1\n\n\nclass Token:\n    def __call__(self, scope):\n        return vuln()\n\n\n"
               "def build(app):\n    app.add_middleware(Token)\n")
        with Switch(method_class_weak=True, class_reg_needs_ctor=True, framework_entry=True):
            t = run(src, "pkg.m.vuln")
        self.assertIn("pkg.m.Token", t.strong)
        self.assertIn("pkg.m.build", t.strong)
        with Switch(method_class_weak=True, class_reg_needs_ctor=True, framework_entry=False):
            t = run(src, "pkg.m.vuln")
        self.assertNotIn("pkg.m.Token", t.strong)

    def test_private_method_called_by_other_class_stays_weak(self):
        # 다른 클래스가 부르는 비공개 메서드도 클래스를 쓰는 것만으로는 실행되지 않는다(감사에서 대부분 내부 도우미였음)
        src = ("def vuln():\n    return 1\n\n\nclass Handler:\n    def _execute(self):\n        return vuln()\n\n\n"
               "class Delegate:\n    def execute(self, handler: Handler):\n        return handler._execute()\n")
        with Switch(method_class_weak=True, framework_entry=True):
            t = run(src, "pkg.m.Handler._execute")
        self.assertNotIn("pkg.m.Handler", t.strong)
        self.assertIn("pkg.m.Delegate.execute", t.strong)   # 메서드를 부르는 곳은 그대로 즉시

    def test_returned_closure_is_not_inner(self):
        # 돌려주는 안쪽 함수는 받은 쪽이 부른다(werkzeug loader, 데코레이터 wrapper). 넘기기만 하는 콜백은 그대로 약함
        src = ("def vuln(x):\n    return x\n\n\ndef get_loader(base):\n    def loader(path):\n        return vuln(path)\n"
               "    return loader\n\n\ndef setup(bus):\n    def cb(path):\n        return vuln(path)\n    bus.on(cb)\n")
        with Switch(nested_weak=True, returned_closure=True):
            t = run(src, "pkg.m.vuln")
        self.assertIn("pkg.m.get_loader", t.strong)
        self.assertNotIn("pkg.m.setup", t.strong)
        self.assertIn("pkg.m.setup", t.reached)


class Defaults(unittest.TestCase):
    """기본 설정(인자로 넘김·돌려주는 안쪽 함수는 끔 — 콜백 등록은 즉시 조치로, 돌려주는 안쪽 함수는 판단 불가로 둔다)."""

    def test_chosen_rules_are_on_by_default(self):
        on = {k for k in entrypoints.STEP5_RULES if entrypoints.FEATURES[k]}
        # test_weak은 본시험 뒤 꺼 둠(D-033: 폴더·파일 이름으로 등급을 낮추지 않는다)
        self.assertEqual(on, set(entrypoints.STEP5_RULES) - {"arg_weak", "returned_closure", "test_weak"})

    def test_method_seed_keeps_direct_caller_only(self):
        src = FACTORY + "\n\ndef use():\n    c = Client()\n    return c.risky()\n"
        t = run(src, "pkg.m.Client.risky")
        self.assertIn("pkg.m.use", t.strong)                 # 메서드를 직접 부름
        for q in ("pkg.m.Client", "pkg.m.make_client"):     # 클래스·객체반환함수는 판단 불가로
            self.assertNotIn(q, t.strong)
            self.assertIn(q, t.reached)

    def test_callback_registration_stays_strong(self):
        t = run(REF, "pkg.m.vuln")
        self.assertIn("pkg.m.register", t.strong)


if __name__ == "__main__":
    unittest.main()
