"""최종 채점 뒤 엔진 수정(12/7) 시험.

- call_attr: C().m()·f().m() — 만든 객체의 클래스를 알면 x = C(); x.m()처럼 C.m을 확정 호출로
- ctor_other: C의 __new__·메타클래스 __call__이 다른 클래스 객체를 분명히 돌려주면 두 규칙 모두 예전처럼 추정
- ctor_external: C(또는 조상)의 부모·메타클래스가 패키지 밖이면 확정 연결에 더해 예전의 같은 이름 추정도 남김
  (zope 인터페이스 IFoo(obj)가 다른 클래스의 어댑터를 돌려주는 경우 — 12/7 DB 비교에서 찾은 누락)

어느 경우든 후보(reached)에서는 빠지지 않는다 — 등급만 바뀐다.
"""

import unittest

from tests.test_entrypoints_gaps2 import Off, run

SRC = """
class Parser:
    def parse(self, s):
        return eval(s)


class Other:
    def parse(self, s):
        return s


def make():
    return Parser()


def direct(s):
    return Parser().parse(s)


def via_factory(s):
    return make().parse(s)


def via_var(s):
    p = Parser()
    return p.parse(s)


class Swap:
    def __new__(cls, *a):
        return Other()

    def parse(self, s):
        return eval(s)


def swapped(s):
    return Swap().parse(s)


def swapped_var(s):
    x = Swap()
    return x.parse(s)


class Plain:
    def __new__(cls, *a):
        return super().__new__(cls)

    def parse(self, s):
        return eval(s)


def plain(s):
    return Plain().parse(s)


class Meta(type):
    def __call__(cls, *a):
        return Other()


class ByMeta(metaclass=Meta):
    def parse(self, s):
        return eval(s)


class ByMetaChild(ByMeta):
    pass


def by_meta(s):
    return ByMetaChild().parse(s)


class Base:
    def __new__(cls, *a):
        return Sub()

    def parse(self, s):
        return s


class Sub(Base):
    def parse(self, s):
        return eval(s)


def returns_subclass(s):
    return Base().parse(s)
"""


class CallAttr(unittest.TestCase):
    def test_direct_constructor(self):
        t = run(SRC, "pkg.m.Parser.parse")
        self.assertIn("pkg.m.direct", t.strong)

    def test_through_factory(self):
        t = run(SRC, "pkg.m.Parser.parse")
        self.assertIn("pkg.m.via_factory", t.strong)

    def test_variable_rule_unchanged(self):
        t = run(SRC, "pkg.m.Parser.parse")
        self.assertIn("pkg.m.via_var", t.strong)

    def test_no_guess_to_same_name_elsewhere(self):
        # 클래스를 알면 다른 클래스의 같은 이름(Other.parse)으로 추정 연결하지 않는다
        t = run(SRC, "pkg.m.Other.parse")
        self.assertNotIn("pkg.m.direct", t.reached)

    def test_switch_off(self):
        with Off("call_attr"):
            t = run(SRC, "pkg.m.Parser.parse")
        self.assertNotIn("pkg.m.direct", t.strong)
        self.assertIn("pkg.m.direct", t.reached)
        self.assertIn("pkg.m.via_var", t.strong)


class CtorOther(unittest.TestCase):
    def test_new_returns_other_class_is_weak(self):
        t = run(SRC, "pkg.m.Swap.parse")
        self.assertNotIn("pkg.m.swapped", t.strong)
        self.assertIn("pkg.m.swapped", t.reached)

    def test_variable_rule_also_weak(self):
        t = run(SRC, "pkg.m.Swap.parse")
        self.assertNotIn("pkg.m.swapped_var", t.strong)
        self.assertIn("pkg.m.swapped_var", t.reached)

    def test_super_new_stays_strong(self):
        # super().__new__(cls)는 자기 클래스 객체 — 모르는 식은 다르다고 보지 않는다
        t = run(SRC, "pkg.m.Plain.parse")
        self.assertIn("pkg.m.plain", t.strong)

    def test_metaclass_call_inherited(self):
        t = run(SRC, "pkg.m.ByMeta.parse")
        self.assertNotIn("pkg.m.by_meta", t.strong)
        self.assertIn("pkg.m.by_meta", t.reached)

    def test_subclass_is_not_other(self):
        # 하위 클래스를 돌려주면 재정의(Sub.parse)로 이어진다 — 확정 연결은 Base.parse로 그대로
        t = run(SRC, "pkg.m.Base.parse")
        self.assertIn("pkg.m.returns_subclass", t.strong)
        t = run(SRC, "pkg.m.Sub.parse")
        self.assertIn("pkg.m.returns_subclass", t.reached)

    def test_switch_off(self):
        with Off("ctor_other"):
            t = run(SRC, "pkg.m.Swap.parse")
        self.assertIn("pkg.m.swapped", t.strong)


IFACE = """
from zope.interface import Interface


class IExporter(Interface):
    def export(ctx):
        "선언만"


class FolderExporter:
    def export(self, ctx):
        return eval(ctx)


class Local:
    def export(self, ctx):
        return ctx


def export_site(site, ctx):
    IExporter(site).export(ctx)


def export_var(site, ctx):
    e = IExporter(site)
    e.export(ctx)


def export_local(ctx):
    Local().export(ctx)
"""


class CtorExternal(unittest.TestCase):
    def test_interface_call_keeps_guess(self):
        # 패키지 밖 부모(Interface) — IExporter 확정 연결만 두면 진짜 구현(FolderExporter.export)으로 가는 길을 잃는다
        t = run(IFACE, "pkg.m.FolderExporter.export")
        self.assertIn("pkg.m.export_site", t.reached)
        self.assertNotIn("pkg.m.export_site", t.strong)

    def test_variable_rule_keeps_guess(self):
        t = run(IFACE, "pkg.m.FolderExporter.export")
        self.assertIn("pkg.m.export_var", t.reached)

    def test_in_package_class_no_guess(self):
        # 부모가 모두 패키지 안(또는 없음)이면 예전처럼 추정하지 않는다
        t = run(IFACE, "pkg.m.FolderExporter.export")
        self.assertNotIn("pkg.m.export_local", t.reached)

    def test_switch_off_loses_path(self):
        with Off("ctor_external"):
            t = run(IFACE, "pkg.m.FolderExporter.export")
        self.assertNotIn("pkg.m.export_site", t.reached)


if __name__ == "__main__":
    unittest.main()
