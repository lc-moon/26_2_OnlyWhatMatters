"""본시험 변환기 시험 — 봉인 자료 없이 가짜 예제로 형식 읽기만 확인한다(공개 문서의 형식대로 만든 예제)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import final_exam as fe  # noqa: E402

OLD = "def f(x):\n    return x\n\n\ndef g():\n    return 1\n"
DIFF = """diff --git a/pkg/m.py b/pkg/m.py
index 1..2 100644
--- a/pkg/m.py
+++ b/pkg/m.py
@@ -1,2 +1,3 @@
 def f(x):
-    return x
+    y = x
+    return y
diff --git a/tests/test_m.py b/tests/test_m.py
new file mode 100644
--- /dev/null
+++ b/tests/test_m.py
@@ -0,0 +1,2 @@
+def test_f():
+    assert True
"""


class Patch(unittest.TestCase):
    def test_split_and_apply(self):
        fs = fe.split_diff(DIFF)
        self.assertEqual([f["filename"] for f in fs], ["pkg/m.py", "tests/test_m.py"])
        self.assertEqual([f["status"] for f in fs], ["modified", "added"])
        self.assertTrue(fs[0]["patch"].startswith("@@"))
        self.assertEqual(fe.apply_patch(OLD, fs[0]["patch"]),
                         "def f(x):\n    y = x\n    return y\n\n\ndef g():\n    return 1\n")
        self.assertEqual(fe.apply_patch("", fs[1]["patch"]), "def test_f():\n    assert True\n")

    def test_shifted_hunk(self):
        # 적힌 줄 번호보다 두 줄 아래에 같은 문맥이 있으면 거기에 적용한다(본시험에서 패치 적용 실패 2건)
        fs = fe.split_diff(DIFF)
        self.assertEqual(fe.apply_patch("# a\n# b\n" + OLD, fs[0]["patch"]),
                         "# a\n# b\ndef f(x):\n    y = x\n    return y\n\n\ndef g():\n    return 1\n")

    def test_mismatch_raises(self):
        fs = fe.split_diff(DIFF)
        with self.assertRaises(ValueError):
            fe.apply_patch("def f(x):\n    return 2\n", fs[0]["patch"])

    def test_failing_tests_formats(self):
        got = fe.failing_tests_swe(["tests/test_a.py::TestX::test_y[1-2]", "tests/test_b.py::test_z",
                                    "test_q (admin_views.tests.AdminViewTest)", "test_issue_123"])
        self.assertEqual(got, [("tests/test_a.py", "TestX.test_y"), ("tests/test_b.py", "test_z"),
                               ("tests/admin_views/tests.py", "AdminViewTest.test_q")])


SRC = '''def foo():
    pass


class A:
    def m(self):
        pass


def caller():
    foo()  # $ pt,tt=foo
    A().m()  # $ tt=A.m SPURIOUS: pt=foo MISSING: pt=A.m
    other()  # $ pt="other.py:bar"
'''


class CodeQL(unittest.TestCase):
    def test_expectations(self):
        got = fe.codeql_expectations(SRC)
        self.assertIn((11, "foo"), got)
        self.assertIn((12, "A.m"), got)
        self.assertNotIn((12, "foo"), got)         # SPURIOUS는 정답이 아니다
        self.assertIn((13, "other.py:bar"), got)

    def test_graph_names(self):
        cg = fe.codeql_graph({"main.py": SRC, "other.py": "def bar():\n    pass\n"})
        self.assertEqual(sorted(set(cg["main.caller"])), ["main.A.m", "main.foo", "other.bar"])


if __name__ == "__main__":
    unittest.main()
