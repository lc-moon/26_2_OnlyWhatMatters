"""엔진 빈틈 2차(12/6) 시험 — 판단 불가로 내려간 이름을 올리는 규칙 둘, 과대·오탐을 내리는 규칙 둘.

- attr_default: self.x.m()에서 x의 기본값이 패키지 안 클래스를 직접 만드는 식이면 그 클래스의 m을 확정 호출로
- hook_slot: 부모가 비워 두고 하위 클래스에 맡긴 메서드를 구현하면 메서드→클래스를 강하게
- factory_existing: 이미 만든 객체(self 속성)를 돌려주기만 하는 함수는 생성자 실행으로 잇지 않음
- const_args: 고친 줄이 읽는 매개변수에 글자 상수만 넘기는 호출은 약한 연결

어느 경우든 후보(reached)에서는 빠지지 않는다 — 등급만 바뀐다(D-020).
"""

import unittest

from onlywhatmatters import entrypoints
from onlywhatmatters.entrypoints import Index, diff_patch, patch_seeds, trace

BASE = {"pyproject.toml": "", "pkg/__init__.py": ""}


def index(src):
    return Index({**BASE, "pkg/m.py": src})


def run(src, seed, watch=None):
    idx = index(src)
    if watch:
        idx.seed_watch = watch
    return trace(idx, [seed])


class Off:
    value = False

    def __init__(self, name):
        self.name, self.old = name, None

    def __enter__(self):
        self.old = entrypoints.FEATURES[self.name]
        entrypoints.FEATURES[self.name] = self.value

    def __exit__(self, *a):
        entrypoints.FEATURES[self.name] = self.old


class On(Off):
    value = True


SERDE = """
class Proto:
    def loads(self, b):
        ...


class Json(Proto):
    def loads(self, b):
        return eval(b)


class Compat:
    def __init__(self, s):
        self.s = s

    def loads(self, b):
        return 1


def wrap(s):
    if not hasattr(s, "loads"):
        return Compat(s)
    return s


class Saver:
    serde: Proto = Json()

    def __init__(self, serde: Proto = None):
        self.serde = wrap(serde or self.serde)

    def get(self, b):
        return self.serde.loads(b)


class Enc:
    def __init__(self, serde: Proto = Json()):
        self.serde = serde

    def loads(self, b):
        return self.serde.loads(b)


class Typed:
    def __init__(self, serde: Proto):
        self.serde = serde

    def loads(self, b):
        return self.serde.loads(b)
"""


class AttrDefault(unittest.TestCase):
    def test_class_body_default_through_wrapper(self):
        # 클래스 본문 기본값 Json()이 `serde or self.serde` → 받은 값을 그대로 돌려주는 포장 함수를 거쳐 담긴다
        t = run(SERDE, "pkg.m.Json.loads")
        self.assertIn("pkg.m.Saver.get", t.strong)

    def test_parameter_default(self):
        t = run(SERDE, "pkg.m.Json.loads")
        self.assertIn("pkg.m.Enc.loads", t.strong)

    def test_type_hint_only_stays_weak(self):
        # 타입 표시(Protocol)로만 아는 객체는 어느 구현이 올지 모른다 → 지금처럼 판단 불가
        t = run(SERDE, "pkg.m.Json.loads")
        self.assertNotIn("pkg.m.Typed.loads", t.strong)
        self.assertIn("pkg.m.Typed.loads", t.reached)

    def test_wrapper_other_branch_not_default(self):
        # 포장 함수가 다른 클래스로 감싸는 가지(Compat)는 기본값으로 치지 않는다
        idx = index(SERDE)
        self.assertEqual(idx.attr_default_classes("pkg.m.Saver", "serde"), {"pkg.m.Json"})

    def test_switch_off(self):
        with Off("attr_default"):
            t = run(SERDE, "pkg.m.Json.loads")
        self.assertNotIn("pkg.m.Saver.get", t.strong)
        self.assertIn("pkg.m.Saver.get", t.reached)


HOOK = """
import abc


class Base(abc.ABC):
    @abc.abstractmethod
    def get_tuple(self):
        ...

    def get(self):
        return self.get_tuple()


class Mem(Base):
    def get_tuple(self):
        return eval("x")


class Plain:
    def helper(self):
        return eval("x")


class Mixin:
    def __call__(self, r):
        if hasattr(self, "process"):
            return self.process(r)


class Mw(Mixin):
    def process(self, r):
        return eval(r)


class NotImpl:
    def run(self):
        raise NotImplementedError("하위 클래스가 구현")


class Impl(NotImpl):
    def run(self):
        return eval("y")
"""


class HookSlot(unittest.TestCase):
    """hook_slot은 감사(과대 10·잘못 10 / 20)로 기본 꺼 둠 — 켰을 때의 동작만 시험한다."""

    def test_default_off(self):
        self.assertFalse(entrypoints.FEATURES["hook_slot"])
        t = run(HOOK, "pkg.m.Mem.get_tuple")
        self.assertNotIn("pkg.m.Mem", t.strong)
        self.assertIn("pkg.m.Mem", t.reached)

    def test_abstract_method(self):
        with On("hook_slot"):
            t = run(HOOK, "pkg.m.Mem.get_tuple")
        self.assertIn("pkg.m.Mem", t.strong)

    def test_optional_hook_called_by_parent(self):
        # 부모가 정의 없이 hasattr 뒤 self.process()로 부르는 자리
        with On("hook_slot"):
            t = run(HOOK, "pkg.m.Mw.process")
        self.assertIn("pkg.m.Mw", t.strong)

    def test_not_implemented_slot(self):
        with On("hook_slot"):
            t = run(HOOK, "pkg.m.Impl.run")
        self.assertIn("pkg.m.Impl", t.strong)

    def test_ordinary_method_stays_weak(self):
        with On("hook_slot"):
            t = run(HOOK, "pkg.m.Plain.helper")
        self.assertNotIn("pkg.m.Plain", t.strong)
        self.assertIn("pkg.m.Plain", t.reached)


CHAIN = """
class Group:
    def __init__(self, parent=None):
        self.parent_group: Group = parent

    def child_id(self, x):
        return "id-" + x

    def name(self):
        return self.parent_group.child_id("a")

    def parent(self):
        return self.parent_group


def use(g: Group):
    return g.name()
"""


class SelfAttrChain(unittest.TestCase):
    def test_three_part_call_is_not_the_attribute(self):
        # self.parent_group.child_id(...)는 문자열을 돌려준다 — Group 객체를 돌려주는 함수가 아니다
        idx = index(CHAIN)
        self.assertNotIn("pkg.m.Group", idx.returns.get("pkg.m.Group.name", set()))

    def test_two_part_still_works(self):
        idx = index(CHAIN.replace("        return self.parent_group\n", "        return self.child_obj()\n")
                    + "\n\nclass Group2(Group):\n    def child_obj(self):\n        return Group()\n")
        self.assertIn("pkg.m.Group", idx.returns.get("pkg.m.Group2.child_obj", set()))


FACT = """
class Conn:
    def __init__(self):
        eval("connect")


class Cursor:
    def __init__(self, conn: Conn):
        self._conn = conn

    @property
    def connection(self) -> Conn:
        return self._conn


def connect() -> Conn:
    return Conn()


class Lazy:
    def __init__(self):
        self._c = None

    @property
    def conn(self) -> Conn:
        if self._c is None:
            self._c = Conn()
        return self._c
"""


class FactoryExisting(unittest.TestCase):
    def test_returning_existing_object_is_weak(self):
        t = run(FACT, "pkg.m.Conn.__init__")
        self.assertNotIn("pkg.m.Cursor.connection", t.strong)
        self.assertIn("pkg.m.Cursor.connection", t.reached)

    def test_constructing_function_stays_strong(self):
        t = run(FACT, "pkg.m.Conn.__init__")
        self.assertIn("pkg.m.connect", t.strong)

    def test_lazy_creation_stays_strong(self):
        # 처음 읽을 때 만드는 property는 Conn() 호출 연결로 그대로 강하다
        t = run(FACT, "pkg.m.Conn.__init__")
        self.assertIn("pkg.m.Lazy.conn", t.strong)

    def test_switch_off(self):
        with Off("factory_existing"):
            t = run(FACT, "pkg.m.Conn.__init__")
        self.assertIn("pkg.m.Cursor.connection", t.strong)


CONST = """
class Config:
    def _check(self, name, label):
        if label == "option" and not name.isalnum():
            raise ValueError(name)

    def set_value(self, section, option, value):
        self._check(section, "section")
        self._check(option, "option")
        return value


def write_fixed(cfg: Config, path):
    cfg.set_value("core", "worktree", path)


def write_user(cfg: Config, opt):
    cfg.set_value("core", opt, 1)


def write_mixed(cfg: Config, opt):
    cfg.set_value("core", "a", 1)
    cfg.set_value("core", opt, 1)


def outer(opt):
    write_user(Config(), opt)


def outer_fixed():
    write_user(Config(), "x")
"""

WATCH = {"pkg.m.Config._check": frozenset({"name", "label"})}


class ConstArgs(unittest.TestCase):
    def test_constant_call_is_weak(self):
        t = run(CONST, "pkg.m.Config._check", WATCH)
        self.assertIn("pkg.m.Config.set_value", t.strong)       # 사용자가 직접 부르면 값이 바깥에서 온다
        self.assertNotIn("pkg.m.write_fixed", t.strong)
        self.assertIn("pkg.m.write_fixed", t.reached)

    def test_parameter_passed_up(self):
        t = run(CONST, "pkg.m.Config._check", WATCH)
        self.assertIn("pkg.m.write_user", t.strong)
        self.assertIn("pkg.m.outer", t.strong)
        self.assertNotIn("pkg.m.outer_fixed", t.strong)         # 두 단계 위에서 글자 상수
        self.assertIn("pkg.m.outer_fixed", t.reached)

    def test_any_open_site_keeps_strong(self):
        t = run(CONST, "pkg.m.Config._check", WATCH)
        self.assertIn("pkg.m.write_mixed", t.strong)

    def test_without_watch_nothing_changes(self):
        t = run(CONST, "pkg.m.Config._check")
        self.assertIn("pkg.m.write_fixed", t.strong)

    def test_switch_off(self):
        with Off("const_args"):
            t = run(CONST, "pkg.m.Config._check", WATCH)
        self.assertIn("pkg.m.write_fixed", t.strong)

    def test_patch_seeds_records_params_read(self):
        old = CONST.replace('        if label == "option" and not name.isalnum():\n            raise ValueError(name)\n',
                            "        return None\n")
        o, n = index(old), index(CONST)
        patch_seeds(o, n, "pkg/m.py", "pkg/m.py", diff_patch(old, CONST))
        self.assertEqual(o.seed_watch.get("pkg.m.Config._check"), frozenset({"name", "label"}))

    def test_patch_reading_self_is_not_watched(self):
        new = CONST.replace("        if label ==", "        if self.strict and label ==")
        old = CONST
        o, n = index(old), index(new)
        patch_seeds(o, n, "pkg/m.py", "pkg/m.py", diff_patch(old, new))
        self.assertIsNone(o.seed_watch.get("pkg.m.Config._check"))


TWO_CONDS = """
class Base:
    def f(self):
        return self.m()


class A(Base):
    def m(self):
        return eval("a")

    def use_a(self):
        return self.f()


class B(Base):
    def m(self):
        return eval("b")
"""


class SelfConditionsOrder(unittest.TestCase):
    """재정의 연결의 "self가 X여야 함" 조건이 두 길(A·B)에서 따로 오면, 처음 온 조건 하나만 남기던 때는
    시작점 집합의 처리 순서(실행마다 바뀜)에 따라 use_a가 즉시였다가 아니었다(12/6 재현: 씨앗 18개 중 4개)."""

    def test_any_condition_resolves(self):
        for seeds in (["pkg.m.A.m", "pkg.m.B.m"], ["pkg.m.B.m", "pkg.m.A.m"]):
            t = trace(index(TWO_CONDS), seeds)
            self.assertIn("pkg.m.A.use_a", t.strong)

    def test_merge_mark(self):
        from onlywhatmatters.entrypoints import _merge_mark
        m = {}
        _merge_mark(m, "x", ("self", frozenset({"B"})))
        _merge_mark(m, "x", ("self", frozenset({"A"})))
        self.assertEqual(m["x"], ("self", frozenset({"A", "B"})))
        _merge_mark(m, "x", None)
        self.assertIsNone(m["x"])


if __name__ == "__main__":
    unittest.main()
