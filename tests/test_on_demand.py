"""DB 항목 그때 만들기(scripts/on_demand.py) — 꺼짐·정보 없음·같은 묶음 한 번·하루 상한·실패. LLM·네트워크 없이 가짜로."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import on_demand as od  # noqa: E402


class FillTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (od.STATE, od._groups, od._build, od.du.group_args, os.environ.copy())
        od.STATE = Path(self.tmp.name) / "state.json"
        # 묶음: A(별칭 A2)·B는 커밋 있음, C는 GitHub 수정 커밋 없음, M은 악성
        groups = {"A": [{"id": "A"}, {"id": "A2"}], "B": [{"id": "B"}], "C": [{"id": "C"}], "MAL-1": [{"id": "MAL-1"}]}
        alias = {"A2": "A"}
        od._groups = lambda: (lambda i: alias.get(i, i), groups, {})
        od.du.group_args = lambda g, es, m, b: (g, [] if g == "C" else [f"https://github.com/o/r/commit/{g}"], "pkg", {}, {})
        self.built = []
        od._build = lambda rep, *a: (self.built.append(rep), ("실패", "") if rep == "B" and self.fail else ("만듦", ""))[1]
        self.fail = False
        os.environ["OWM_ON_DEMAND"] = "1"
        os.environ.pop("OWM_ON_DEMAND_DAILY", None)

    def tearDown(self):
        od.STATE, od._groups, od._build, od.du.group_args, env = self.saved
        os.environ.clear()
        os.environ.update(env)
        self.tmp.cleanup()

    def fill(self, ids):
        return od.fill(ids, log=lambda *_: None)

    def test_off_by_default(self):
        del os.environ["OWM_ON_DEMAND"]
        self.assertEqual(self.fill(["A"]), {"A": "꺼짐"})
        self.assertEqual(self.built, [])

    def test_no_info(self):
        self.assertEqual(self.fill(["C", "MAL-1", "없는-ID"]), {"C": "정보 없음", "MAL-1": "정보 없음", "없는-ID": "정보 없음"})
        self.assertEqual(self.built, [])

    def test_same_group_once(self):
        self.assertEqual(self.fill(["A", "A2"]), {"A": "만듦", "A2": "만듦"})
        self.assertEqual(self.built, ["A"])

    def test_daily_cap(self):
        os.environ["OWM_ON_DEMAND_DAILY"] = "1"
        self.assertEqual(self.fill(["A", "B"]), {"A": "만듦", "B": "상한"})
        self.assertEqual(self.fill(["B"]), {"B": "상한"})            # 같은 날 다시 불러도 상한
        self.assertEqual(self.built, ["A"])

    def test_failure_counts_toward_cap(self):
        os.environ["OWM_ON_DEMAND_DAILY"] = "1"
        self.fail = True
        self.assertEqual(self.fill(["B"]), {"B": "실패"})
        self.assertEqual(self.fill(["B"]), {"B": "상한"})            # 실패를 되풀이해 상한을 우회하지 않는다

    def test_exception_is_failure(self):
        od._build = lambda *a: (_ for _ in ()).throw(OSError("소스 내용이 섞일 수 있는 메시지"))
        self.assertEqual(self.fill(["A"]), {"A": "실패"})
        self.assertNotIn("소스", od.STATE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
