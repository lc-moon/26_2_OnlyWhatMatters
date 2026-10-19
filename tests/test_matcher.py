"""② 취약 버전 판정의 경계값 테스트. 실행: python -m unittest discover tests"""

import unittest

from onlywhatmatters.deps import normalize
from onlywhatmatters.matcher import affects, fixed_versions, in_ranges, in_versions


def eco(*events):
    return [{"type": "ECOSYSTEM", "events": list(events)}]


class InRanges(unittest.TestCase):
    def test_introduced_0_fixed(self):
        r = eco({"introduced": "0"}, {"fixed": "1.2"})
        self.assertTrue(in_ranges("1.1.9", r))
        self.assertFalse(in_ranges("1.2", r))       # fixed와 같은 버전은 이미 고쳐짐
        self.assertFalse(in_ranges("1.2.1", r))

    def test_introduced_lower_bound(self):
        r = eco({"introduced": "1.0"}, {"fixed": "2.0"})
        self.assertFalse(in_ranges("0.9", r))
        self.assertTrue(in_ranges("1.0", r))        # introduced와 같은 버전부터 취약

    def test_last_affected_inclusive(self):
        r = eco({"introduced": "0"}, {"last_affected": "1.5"})
        self.assertTrue(in_ranges("1.5", r))        # last_affected는 그 버전까지 포함
        self.assertFalse(in_ranges("1.5.1", r))

    def test_unfixed_is_open_ended(self):
        self.assertTrue(in_ranges("99.0", eco({"introduced": "1.0"})))

    def test_events_out_of_order(self):
        # 스키마는 정렬을 권장할 뿐 강제하지 않는다 → 정렬해서 평가해야 한다
        r = eco({"fixed": "1.2"}, {"introduced": "1.0"})
        self.assertTrue(in_ranges("1.1", r))
        self.assertFalse(in_ranges("1.3", r))

    def test_multiple_ranges(self):
        r = eco({"introduced": "1.3.3"}, {"fixed": "1.3.5"}) + eco({"introduced": "1.4.0"}, {"fixed": "1.4.2"})
        self.assertTrue(in_ranges("1.3.4", r))
        self.assertFalse(in_ranges("1.3.9", r))      # 두 구간 사이는 안전
        self.assertTrue(in_ranges("1.4.1", r))

    def test_limit(self):
        r = eco({"introduced": "0"}, {"limit": "2.0"})
        self.assertTrue(in_ranges("1.9", r))
        self.assertFalse(in_ranges("2.0", r))

    def test_git_range_ignored(self):
        r = [{"type": "GIT", "repo": "https://github.com/x/y", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}]
        self.assertFalse(in_ranges("1.0", r))

    def test_invalid_version(self):
        self.assertFalse(in_ranges("not-a-version", eco({"introduced": "0"})))


class InVersions(unittest.TestCase):
    def test_equivalent_spelling(self):
        self.assertTrue(in_versions("1.0", ["1.0.0"]))   # 표기만 다른 같은 버전
        self.assertFalse(in_versions("1.0.1", ["1.0.0"]))


class Affects(unittest.TestCase):
    entry = {"id": "TEST-1", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "Some_Package"},
        "ranges": eco({"introduced": "0"}, {"fixed": "2.0"}),
        "versions": ["1.0", "1.5"],
    }]}

    def test_name_normalized(self):
        self.assertTrue(affects(self.entry, "some-package", "1.9", normalize))   # versions엔 없지만 범위에 듦

    def test_other_package(self):
        self.assertFalse(affects(self.entry, "other", "1.0", normalize))

    def test_fixed_versions(self):
        self.assertEqual({str(v) for v in fixed_versions(self.entry, "some-package", "1.0", normalize)}, {"2.0"})


if __name__ == "__main__":
    unittest.main()
