"""취약 함수 → 공개 이름 확인(scripts/llm_entry_check.py)의 등급 매기기 시험 — 추적·LLM 없이 가짜 결과로 규칙만 본다."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import llm_entry_check as C  # noqa: E402

# 커밋 두 개: 첫 커밋은 seed_a만 즉시 출발, 둘째 커밋은 LLM이 seed_b를 판단 불가로 보냄
COMMITS = [
    {"seeds": {"seed_a", "seed_x"}, "now": {"seed_a", "Api.open"}, "unsure": {"seed_x", "Api.close"}},
    {"seeds": {"seed_b"}, "now": set(), "unsure": {"seed_b", "Api.close", "Api.save"}},
]


class GradeAfter(unittest.TestCase):
    def test_strong_from_immediate_start(self):
        self.assertEqual(C.grade_after(["Api.open"], COMMITS), "즉시")

    def test_immediate_seed_itself(self):
        self.assertEqual(C.grade_after(["seed_a"], COMMITS), "즉시")

    def test_seed_sent_to_unsure_is_not_lost(self):
        # LLM이 '취약'으로 안 고른 시작점도 지워지지 않고 판단 불가로 남는다
        self.assertEqual(C.grade_after(["seed_b"], COMMITS), "판단불가")
        self.assertEqual(C.grade_after(["seed_x"], COMMITS), "판단불가")

    def test_any_commit_strong_wins(self):
        # 한 커밋에서라도 즉시면 즉시(이름의 정의가 여럿이면 가장 급한 것)
        self.assertEqual(C.grade_after(["Api.close", "Api.open"], COMMITS), "즉시")
        self.assertEqual(C.grade_after(["Api.save"], COMMITS), "판단불가")

    def test_not_reached(self):
        self.assertEqual(C.grade_after(["Other"], COMMITS), "없음")


class Verdict(unittest.TestCase):
    def test_risky_name(self):
        self.assertEqual(C.verdict("취약 경로 위", "즉시"), "즉시 유지")
        self.assertEqual(C.verdict("취약 경로 위", "판단불가"), "덜 급하게")
        self.assertEqual(C.verdict("취약 경로 위", "없음"), "사라짐")

    def test_noise_name(self):
        self.assertEqual(C.verdict("잡음", "판단불가"), "잡음 덜어냄")
        self.assertEqual(C.verdict("잡음", "즉시"), "잡음 남음(지나침)")


if __name__ == "__main__":
    unittest.main()
