"""공개 이름 확인(12/5, D-041) 뒤 고친 엔진 빈틈의 시험 — 부른 쪽 문맥으로 연결 강도를 정하는 규칙 세 가지.

- with_enter: `with C() as v: v.m()`을 확정 호출로 잇는다(C.__enter__가 self를 돌려줄 때)
- override_self_ctx: 부모 메서드의 self.m()이 하위 클래스 m으로 가는 재정의 연결도, 그 하위 클래스 메서드가 self로 부르면 확정
- depends_direct: Depends(f) 기본값으로만 f에 닿은 함수를 매개변수를 채워 직접 부르면 f는 실행되지 않음

어느 경우든 후보(reached)에서는 빠지지 않는다 — 등급만 바뀐다(D-020).
"""

import unittest

from onlywhatmatters import entrypoints
from onlywhatmatters.entrypoints import Index, trace

BASE = {"pyproject.toml": "", "pkg/__init__.py": ""}


def run(src, seed):
    idx = Index({**BASE, "pkg/m.py": src})
    return trace(idx, [seed])


class Off:
    def __init__(self, name):
        self.name, self.old = name, None

    def __enter__(self):
        self.old = entrypoints.FEATURES[self.name]
        entrypoints.FEATURES[self.name] = False

    def __exit__(self, *a):
        entrypoints.FEATURES[self.name] = self.old


WITH = """
class Session:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def request(self):
        return eval("1")


def get():
    with Session() as s:
        return s.request()
"""


class WithEnter(unittest.TestCase):
    def test_with_variable_method_is_strong(self):
        t = run(WITH, "pkg.m.Session.request")
        self.assertIn("pkg.m.get", t.strong)

    def test_switch_off_keeps_it_weak(self):
        with Off("with_enter"):
            t = run(WITH, "pkg.m.Session.request")
        self.assertNotIn("pkg.m.get", t.strong)
        self.assertIn("pkg.m.get", t.reached)

    def test_enter_returning_other_object(self):
        # __enter__가 다른 클래스 객체를 돌려주면 그 클래스의 메서드로 잇는다(같은 이름 Session.request는 확정이 아님)
        src = WITH.replace("    def __enter__(self):\n        return self",
                           "    def __enter__(self):\n        return Conn()") + \
            "\n\nclass Conn:\n    def request(self):\n        return 2\n"
        t = run(src, "pkg.m.Session.request")
        self.assertNotIn("pkg.m.get", t.strong)
        self.assertIn("pkg.m.get", t.reached)
        t2 = run(src, "pkg.m.Conn.request")
        self.assertIn("pkg.m.get", t2.strong)

    def test_unknown_enter_stays_weak(self):
        # __enter__가 색인에 없으면(바깥 패키지의 부모) 무엇을 돌려줄지 몰라 지금처럼 추정
        src = "import contextlib\n\n\nclass Session(contextlib.AbstractContextManager):\n" \
              "    def request(self):\n        return eval('1')\n\n\n" \
              "def get():\n    with Session() as s:\n        return s.request()\n"
        t = run(src, "pkg.m.Session.request")
        self.assertNotIn("pkg.m.get", t.strong)
        self.assertIn("pkg.m.get", t.reached)


OVERRIDE = """
class Base:
    def engine(self):
        return self.uri()

    def middle(self):
        return self.engine()

    def uri(self):
        return "x"


class Hook(Base):
    def uri(self):
        return eval("1")

    def connect(self):
        return self.engine()

    def deep(self):
        return self.middle()


class Other(Base):
    def go(self):
        return self.engine()


def free(b: Base):
    return b.engine()
"""


HOOK2 = """

class Hook2(Hook):
    def via_local(self):
        b = Base()
        return b.engine()

    def via_super(self):
        return super().engine()
"""


class OverrideSelfContext(unittest.TestCase):
    def test_subclass_method_calling_inherited_is_strong(self):
        t = run(OVERRIDE, "pkg.m.Hook.uri")
        self.assertIn("pkg.m.Hook.connect", t.strong)
        self.assertIn("pkg.m.Hook.deep", t.strong)      # 부모 메서드끼리 self로 두 단계 이어져도 self는 Hook

    def test_parent_and_others_stay_weak(self):
        t = run(OVERRIDE, "pkg.m.Hook.uri")
        for q in ("pkg.m.Base.engine", "pkg.m.Base.middle", "pkg.m.Other.go", "pkg.m.free"):
            self.assertNotIn(q, t.strong, q)
            self.assertIn(q, t.reached, q)

    def test_switch_off_keeps_it_weak(self):
        with Off("override_self_ctx"):
            t = run(OVERRIDE, "pkg.m.Hook.uri")
        self.assertNotIn("pkg.m.Hook.connect", t.strong)
        self.assertIn("pkg.m.Hook.connect", t.reached)

    def test_value_reference_is_not_upgraded(self):
        # 부모 메서드가 self.m을 부르지 않고 값으로만 담으면(d["k"] = self.uri) 하위 클래스가 불러도 m은 실행되지 않는다
        src = OVERRIDE.replace("        return self.uri()", "        return {'k': self.uri}")
        t = run(src, "pkg.m.Hook.uri")
        self.assertNotIn("pkg.m.Hook.connect", t.strong)
        self.assertIn("pkg.m.Hook.connect", t.reached)

    def test_other_object_receiver_stays_weak(self):
        # 하위 클래스 메서드라도 self가 아닌 새 부모 객체로 부르면 그 객체의 self는 Base다 → Hook.uri는 실행되지 않음
        src = OVERRIDE + HOOK2
        t = run(src, "pkg.m.Hook.uri")
        self.assertNotIn("pkg.m.Hook2.via_local", t.strong)
        self.assertIn("pkg.m.Hook2.via_local", t.reached)
        self.assertIn("pkg.m.Hook2.via_super", t.strong)   # super()는 받는 객체가 self(Hook2 ⊂ Hook)

    def test_parent_method_with_other_object_stays_weak(self):
        # 부모 메서드 안에서 새 객체로 부르는 길은 self 조건을 잇지 못한다
        src = OVERRIDE.replace("    def middle(self):\n        return self.engine()",
                               "    def middle(self):\n        b = Base()\n        return b.engine()")
        t = run(src, "pkg.m.Hook.uri")
        self.assertNotIn("pkg.m.Hook.deep", t.strong)
        self.assertIn("pkg.m.Hook.connect", t.strong)

    def test_unconditional_path_reopens(self):
        # 조건부로 먼저 닿았어도 다른 강한 길(직접 호출)로 닿으면 조건 없이 이어 간다
        src = OVERRIDE + "\n\ndef direct():\n    h = Hook()\n    return h.uri()\n\n\ndef via_engine():\n    return Base().engine()\n"
        t = run(src, "pkg.m.Hook.uri")
        self.assertIn("pkg.m.direct", t.strong)
        self.assertNotIn("pkg.m.via_engine", t.strong)


DEPENDS = """
def Depends(f):
    return f


def check():
    return eval("1")


def route(user=Depends(check)):
    return user


def internal():
    return route(user="admin")


def internal2():
    return route()
"""


class DependsDirect(unittest.TestCase):
    def test_filled_parameter_call_is_weak(self):
        t = run(DEPENDS, "pkg.m.check")
        self.assertIn("pkg.m.route", t.strong)
        self.assertNotIn("pkg.m.internal", t.strong)
        self.assertIn("pkg.m.internal", t.reached)
        self.assertIn("pkg.m.internal2", t.strong)      # 채우지 않으면 Depends가 실행된다(그런 호출은 그대로 강함)

    def test_switch_off_keeps_it_strong(self):
        with Off("depends_direct"):
            t = run(DEPENDS, "pkg.m.check")
        self.assertIn("pkg.m.internal", t.strong)

    def test_unknown_kwargs_stays_strong(self):
        src = DEPENDS + "\n\ndef internal3(**kw):\n    return route(**kw)\n"
        t = run(src, "pkg.m.check")
        self.assertIn("pkg.m.internal3", t.strong)


if __name__ == "__main__":
    unittest.main()
