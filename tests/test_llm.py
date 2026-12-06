"""LLM 단계(D-034) 시험 — 실제 API는 부르지 않는다. 가짜 응답·가짜 답으로 규칙만 본다.

가장 중요한 성질: LLM이 무엇이라 답하든 시작점은 하나도 지워지지 않고, '여유 있음'(전체 시작점에서 안 닿는 이름)은
LLM 전과 같다. 즉시 조치에서 판단 불가로 옮겨질 수는 있어도 여유 있음으로 떨어지지는 않는다.
"""

import itertools
import json
import os
import tempfile
import unittest
from types import SimpleNamespace as NS

from onlywhatmatters import llm
from onlywhatmatters.entrypoints import Index, diff_patch, format_only, patch_seeds, trace
from onlywhatmatters.llm_tags import (FLAG_MISMATCH_CODE, FLAG_MISMATCH_LLM, FLAG_NO_VULN, FLAG_PENDING, advisory_names,
                                      commit_mismatch, lookup, split_seeds, two_traces)

SRC = """
def vuln(x):
    return eval(x)


def helper(x):
    return x.strip()


def unrelated():
    return 1


def api(x):
    return vuln(helper(x))


def other_api():
    return unrelated()


def lonely():
    return 0
"""
ADV = {"ids": ["CVE-1", "GHSA-a"], "summary": "pkg.m.vuln evaluates input", "details": ["`vuln()` runs eval on user input."]}
SIB = {"ids": ["CVE-2"], "summary": "another bug", "details": ["helper is weak"]}


def material(seeds=("pkg.m.helper", "pkg.m.unrelated", "pkg.m.vuln"), why=None, advs=(ADV, SIB)):
    why = why or {}
    return llm.build_material(list(advs), "fix eval", [{"file": "pkg/m.py", "patch": "@@ -1 +1 @@\n-a\n+b\n"}],
                              [{"name": q, "kind": "function", "why": why.get(q, "직접"), "body": "def f(): pass"} for q in seeds])


def answer(labels, advs=None, extra=(), match="예"):
    """labels: {시작점 번호(1부터): 꼬리표}. 빠진 번호는 답에 없는 것."""
    advs = advs or {}
    return {"status": "완료", "answer": {
        "seeds": [{"id": f"S{i}", "label": lab, "advisories": advs.get(i, ["A1"]), "reason": "r"} for i, lab in labels.items()],
        "extra_names": [{"name": n, "advisories": ["A1"], "reason": "r"} for n in extra],
        "condition": "c", "diff_matches_advisory": match, "non_py_core": "해당 없음"}}


class Material(unittest.TestCase):
    def test_same_material_whichever_advisory_asks(self):
        # 같은 커밋을 가리키는 두 취약점 어느 쪽에서 만들어도 재료(=저장 열쇠)가 같다 → 커밋당 1회 호출
        a, b = material(advs=(ADV, SIB)), material(advs=(SIB, ADV))
        self.assertEqual(llm.material_key(a), llm.material_key(b))

    def test_alias_group_once(self):
        self.assertEqual(1, len(material(advs=(ADV, ADV))["advisories"]))

    def test_long_body_keeps_first_line(self):
        m = llm.build_material([ADV], "", [], [{"name": "pkg.m.f", "kind": "function", "body": "def f():\n" + "x\n" * 20000}])
        self.assertTrue(m["seeds"][0]["body"].startswith("def f():"))
        self.assertIn("생략", m["seeds"][0]["body"])

    def test_long_diff_cut_marked(self):
        m = llm.build_material([ADV], "", [{"file": "a.py", "patch": "+x\n" * 40000}], [], diff_max=10000)
        self.assertIn("생략", m["diffs"][0]["patch"])
        self.assertLess(len(m["diffs"][0]["patch"]), 20000)

    def test_only_public_fields(self):
        # 재료 칸은 정해져 있다 — 사용자 코드가 들어갈 칸이 없다
        self.assertEqual({"advisories", "message", "diffs", "seeds", "non_py"}, set(material()))
        p = llm.request_params(material())
        self.assertEqual(llm.MODEL, p["model"])
        self.assertIn("S3", p["messages"][0]["content"])


def fake_msg(stop="end_turn", text="{}", category=None):
    return NS(stop_reason=stop, model=llm.MODEL, usage=NS(input_tokens=1000, output_tokens=100),
              content=[NS(type="thinking"), NS(type="text", text=text)], stop_details=NS(category=category))


class ReadMessage(unittest.TestCase):
    def test_ok(self):
        r = llm.read_message(fake_msg(text=json.dumps({"seeds": []})))
        self.assertEqual("완료", r["status"])
        self.assertAlmostEqual(0.006, r["cost"])          # 1000×$4 + 100×$20, 100만 토큰당

    def test_refusal_not_complete(self):
        r = llm.read_message(fake_msg("refusal", "", "cyber"))
        self.assertEqual(("거절", "cyber"), (r["status"], r["detail"]))

    def test_truncated_not_complete(self):
        self.assertEqual("잘림", llm.read_message(fake_msg("max_tokens", '{"seeds": ['))["status"])

    def test_bad_json(self):
        self.assertEqual("형식 오류", llm.read_message(fake_msg(text="not json"))["status"])

    def test_batch_half_price(self):
        self.assertAlmostEqual(0.003, llm.read_message(fake_msg(text="{}"), batch=True)["cost"])

    def test_store_keeps_only_complete(self):
        with tempfile.TemporaryDirectory() as d:
            s = llm.Store(os.path.join(d, "a.sqlite"))
            self.assertFalse(s.put("k1", llm.read_message(fake_msg("refusal", ""))))
            self.assertIsNone(s.get("k1"))
            self.assertTrue(s.put("k2", llm.read_message(fake_msg(text='{"seeds": []}'))))
            self.assertEqual({"seeds": []}, s.get("k2"))
            old = dict(llm.read_message(fake_msg(text='{"seeds": []}')), prompt_version="옛 판")
            s.put("k3", old)
            self.assertIsNone(s.get("k3"))                  # 프롬프트가 바뀌면 옛 답을 쓰지 않는다
            s.db.close()


class Split(unittest.TestCase):
    # 재료의 시작점은 이름 순: S1 helper, S2 unrelated, S3 vuln
    T = {"CVE-1"}

    def test_normal(self):
        p = split_seeds(material(), answer({1: "보조 변경", 2: "무관", 3: "취약"}), self.T)
        self.assertEqual(({"pkg.m.vuln"}, {"pkg.m.helper", "pkg.m.unrelated"}), (p.immediate, p.other))
        self.assertFalse(p.fallback)

    def test_missing_seed_is_unknown(self):
        p = split_seeds(material(), answer({3: "취약"}), self.T)
        self.assertEqual({"pkg.m.vuln", "pkg.m.helper", "pkg.m.unrelated"}, p.immediate)

    def test_unknown_goes_immediate(self):
        p = split_seeds(material(), answer({1: "모름", 2: "무관", 3: "취약"}), self.T)
        self.assertIn("pkg.m.helper", p.immediate)

    def test_indirect_always_immediate(self):
        m = material(why={"pkg.m.unrelated": "이름 다시 묶임"})
        p = split_seeds(m, answer({1: "무관", 2: "무관", 3: "취약"}), self.T)
        self.assertIn("pkg.m.unrelated", p.immediate)

    def test_vuln_only_for_other_advisory_falls_back(self):
        # '취약'이 다른 권고문(A2) 것뿐 → 대상 취약점에는 취약이 없음 → 코드 결과 그대로 + 정보 부족
        p = split_seeds(material(), answer({1: "취약", 2: "무관", 3: "무관"}, advs={1: ["A2"]}), self.T)
        self.assertTrue(p.fallback)
        self.assertIn(FLAG_NO_VULN, p.flags)
        self.assertEqual(3, len(p.immediate))

    def test_no_advisory_number_counts_for_target(self):
        p = split_seeds(material(), answer({1: "무관", 2: "무관", 3: "취약"}, advs={3: []}), self.T)
        self.assertEqual({"pkg.m.vuln"}, p.immediate)

    def test_llm_says_mismatch(self):
        p = split_seeds(material(), answer({1: "무관", 2: "무관", 3: "취약"}, match="아니오"), self.T)
        self.assertTrue(p.fallback)
        self.assertIn(FLAG_MISMATCH_LLM, p.flags)

    def test_code_says_mismatch(self):
        p = split_seeds(material(), answer({1: "무관", 2: "무관", 3: "취약"}), self.T, mismatch=True)
        self.assertTrue(p.fallback)
        self.assertIn(FLAG_MISMATCH_CODE, p.flags)

    def test_failures_fall_back_pending(self):
        for res in (None, {"status": "거절", "answer": None}, {"status": "잘림"}, {"status": "오류"},
                    {"status": "완료", "answer": "깨짐"}):
            p = split_seeds(material(), res, self.T)
            self.assertTrue(p.fallback)
            self.assertIn(FLAG_PENDING, p.flags)
            self.assertEqual(3, len(p.immediate))

    def test_bad_label_and_duplicate(self):
        res = answer({1: "무관", 2: "무관", 3: "취약"})
        res["answer"]["seeds"][0]["label"] = "안전"                       # 없는 꼬리표 → 모름
        res["answer"]["seeds"].append({"id": "S2", "label": "취약", "advisories": [], "reason": "r"})   # 같은 시작점에 다른 답
        p = split_seeds(material(), res, self.T)
        self.assertIn("pkg.m.helper", p.immediate)
        self.assertIn("pkg.m.unrelated", p.immediate)

    def test_extra_names(self):
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": SRC, "pkg/n.py": "def lonely():\n    pass\n"})
        find = lambda n: lookup(idx, n)   # noqa: E731
        res = answer({1: "무관", 2: "무관", 3: "무관"}, extra=["pkg.m.api", "pkg.m.made_up", "lonely"])
        p = split_seeds(material(), res, self.T, find)
        self.assertEqual({"pkg.m.api"}, p.extra)                        # 소스에 하나로 맞음 → 즉시 출발, 취약으로 침
        self.assertFalse(p.fallback)
        self.assertEqual({("pkg.m.made_up", "소스에 없음"), ("lonely", "여러 곳(2)")}, set(p.extra_recorded))


class NeverSafeFromLLM(unittest.TestCase):
    """어떤 꼬리표 조합이어도 (1) 시작점이 사라지지 않고 (2) 여유 있음 집합이 LLM 전과 같다."""

    def test_all_label_combinations(self):
        idx = Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": SRC})
        seeds = ["pkg.m.helper", "pkg.m.unrelated", "pkg.m.vuln"]
        base = trace(idx, set(seeds))
        before = set(base.reached) | set(base.strong)
        everyone = set(idx.defs)
        labels = ("취약", "보조 변경", "다른 취약점", "무관", "모름")
        for combo in itertools.product(labels, repeat=3):
            for match in ("예", "아니오"):
                p = split_seeds(material(), answer(dict(enumerate(combo, 1)), match=match), {"CVE-1"})
                self.assertEqual(set(seeds), p.immediate | p.other, combo)
                now, unsure, _, _ = two_traces(idx, p, seeds)
                self.assertEqual(everyone - before, everyone - (now | unsure), combo)   # 여유 있음은 그대로
                self.assertTrue(set(base.strong) - now <= unsure, combo)                 # 즉시에서 빠진 것은 판단 불가로


class Mismatch(unittest.TestCase):
    def test_names_from_text(self):
        got = advisory_names(["Calling `parse_url()` or pkg.util.load(x) in utils.py; see github.com, ensure (it)"])
        self.assertTrue({"parse_url", "pkg.util.load"} <= got)
        self.assertNotIn("utils.py", got)
        self.assertNotIn("github.com", got)
        self.assertNotIn("ensure", got)

    def test_mismatch_rule(self):
        hits = {"load": ["pkg.m.api"], "x": []}
        self.assertFalse(commit_mismatch(hits, {"pkg.m.vuln"}, {"pkg.m.api"}))    # 시작점에서 거슬러 올라가 닿음 → 정상
        self.assertTrue(commit_mismatch(hits, {"pkg.m.unrelated"}, {"pkg.m.other_api"}))
        self.assertFalse(commit_mismatch({"x": [], "y": ["a", "b"]}, set(), set()))  # 소스에 하나로 맞는 이름이 없으면 판단 안 함


def seeds_of(old, new):
    """고치기 전·후 pkg/m.py → (시작점, 이유 전부, 형식만인 시작점)."""
    oi = Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": old})
    ni = Index({"pyproject.toml": "", "pkg/__init__.py": "", "pkg/m.py": new})
    reasons = {}
    seeds = patch_seeds(oi, ni, "pkg/m.py", "pkg/m.py", diff_patch(old, new), reasons=reasons)
    fmt = {q for q in seeds if reasons.get(q) == {"직접"} and format_only(oi, ni, q)}
    return seeds, reasons, fmt


class FormatOnly(unittest.TestCase):
    """형식만 바뀐 시작점(구문 트리가 같음)은 LLM에 묻지 않고 판단 불가에서 출발한다. 확실할 때만 그렇게 본다."""

    def test_reformat_is_format_only(self):
        old = "def f(a, b):\n    x = {'k': a,\n         'v': b}  # 주석\n    return x\n\n\ndef g(a):\n    return a + 1\n"
        new = 'def f(a, b):\n    x = {"k": a, "v": b}\n    return x\n\n\ndef g(a):\n    return a + 2\n'
        seeds, _, fmt = seeds_of(old, new)
        self.assertEqual({"pkg.m.f", "pkg.m.g"}, seeds)
        self.assertEqual({"pkg.m.f"}, fmt)                  # g는 실제로 바뀜

    def test_dedent_out_of_if_is_not_format_only(self):
        # 글자는 같아도 들여쓰기로 문장이 if 밖으로 나가면 실행이 달라진다 → 구문 트리가 달라 형식만이 아니다
        old = "def f(user):\n    if user.admin:\n        check(user)\n        grant(user)\n"
        new = "def f(user):\n    if user.admin:\n        check(user)\n    grant(user)\n"
        seeds, _, fmt = seeds_of(old, new)
        self.assertEqual({"pkg.m.f"}, seeds)
        self.assertEqual(set(), fmt)

    def test_decorator_and_default_count(self):
        old = "@cache\ndef f(a=1):\n    return a\n\n\ndef g(a=1):\n    return a\n"
        new = "def f(a=1):\n    return a\n\n\ndef g(a=2):\n    return a\n"
        self.assertEqual(set(), seeds_of(old, new)[2])

    def test_same_name_twice_is_skipped(self):
        # if/else로 같은 이름을 두 번 정의하면 어느 쪽끼리 비교할지 확실하지 않다 → 형식만으로 보지 않는다
        old = "import sys\nif sys.version_info > (3,):\n    def f(a):\n        return a\nelse:\n    def f(a):\n        return  a\n"
        new = "import sys\nif sys.version_info > (3,):\n    def f(a):\n        return a\nelse:\n    def f(a):\n        return a\n"
        seeds, _, fmt = seeds_of(old, new)
        self.assertEqual(set(), fmt)

    def test_rebound_name_is_not_format_only(self):
        # 몸통은 형식만 바뀌었지만 읽는 이름(join)이 가리키는 대상이 바뀜 → 동작이 바뀐다. 이유가 '직접'만이 아니므로 제외
        old = "from os.path import join\n\n\ndef f(a):\n    return join(a,'x')\n"
        new = "from posixpath import join\n\n\ndef f(a):\n    return join(a, 'x')\n"
        seeds, reasons, fmt = seeds_of(old, new)
        self.assertIn("pkg.m.f", seeds)
        self.assertEqual({"직접", "이름 다시 묶임"}, reasons["pkg.m.f"])
        self.assertEqual(set(), fmt)

    def test_format_only_not_sent_and_starts_unsure(self):
        seeds = [{"name": q, "kind": "function", "body": "def f(): pass"} for q in ("pkg.m.helper", "pkg.m.vuln")]
        seeds.append({"name": "pkg.m.unrelated", "kind": "function", "body": "def f(): pass", "format_only": True})
        m = llm.build_material([ADV], "", [], seeds)
        self.assertEqual(["pkg.m.helper", "pkg.m.vuln"], [s["name"] for s in m["seeds"]])   # LLM에 보내지 않음
        self.assertEqual(["pkg.m.unrelated"], m["format_only"])
        p = split_seeds(m, answer({1: "무관", 2: "취약"}), {"CVE-1"})
        self.assertEqual({"pkg.m.vuln"}, p.immediate)
        self.assertEqual({"pkg.m.helper", "pkg.m.unrelated"}, p.other)
        self.assertEqual("형식만", p.tags["pkg.m.unrelated"][0])
        fb = split_seeds(m, None, {"CVE-1"})                 # LLM 답이 없어 코드 결과로 돌아가도 형식만은 판단 불가
        self.assertEqual({"pkg.m.helper", "pkg.m.vuln"}, fb.immediate)
        self.assertEqual({"pkg.m.unrelated"}, fb.other)

    def test_no_new_fields_without_format_only(self):
        # 형식만·잘림이 없으면 재료 칸이 전과 같다 → 저장 열쇠(해시)가 바뀌지 않는다
        self.assertEqual({"advisories", "message", "diffs", "seeds", "non_py"}, set(material()))


class CutDiff(unittest.TestCase):
    """diff가 한도를 넘어 잘리면, 바뀐 줄이 잘렸을 수 있는 시작점은 LLM 답과 상관없이 '모름'(즉시 출발)."""

    def mat(self):
        # 파일마다 최소 2000자는 남는다 → 앞 조각 뒤에 문맥 줄 1000개(3000자)를 둬서 뒤 조각(b)이 잘리게 한다
        patch = ("@@ -1,1003 +1,1003 @@\n def a():\n-    return 1\n+    return 2\n" + " #\n" * 1000
                 + "@@ -10000,3 +10000,3 @@\n def b():\n-    return 1\n+    return 2\n")
        seeds = [{"name": "pkg.m.a", "kind": "function", "body": "def a(): ...", "path": "pkg/m.py", "lines": [1, 2]},
                 {"name": "pkg.m.b", "kind": "function", "body": "def b(): ...", "path": "pkg/m.py", "lines": [10000, 10001]},
                 {"name": "pkg.m.c", "kind": "function", "body": "def c(): ...", "path": "pkg/other.py", "lines": [1, 2]},
                 {"name": "pkg.m.d", "kind": "function", "body": "def d(): ..."}]       # 위치를 모름
        return llm.build_material([ADV], "", [{"file": "pkg/m.py", "patch": patch}], seeds, diff_max=60)

    def test_cut_seeds_listed(self):
        m = self.mat()
        self.assertIn("생략", m["diffs"][0]["patch"])
        self.assertNotIn("def b", m["diffs"][0]["patch"])
        self.assertEqual(["pkg.m.b", "pkg.m.d"], m["cut"])   # a는 다 보임, c는 다른 파일(잘리지 않음)

    def test_cut_overrides_llm(self):
        p = split_seeds(self.mat(), answer({1: "취약", 2: "무관", 3: "무관", 4: "보조 변경"}), {"CVE-1"})
        self.assertEqual({"pkg.m.a", "pkg.m.b", "pkg.m.d"}, p.immediate)
        self.assertEqual({"pkg.m.c"}, p.other)
        self.assertEqual("모름", p.tags["pkg.m.b"][0])
        self.assertIn("LLM 답: 무관", p.tags["pkg.m.b"][2])

    def test_no_cut_under_limit(self):
        self.assertNotIn("cut", llm.build_material([ADV], "", [{"file": "pkg/m.py", "patch": "@@ -1 +1 @@\n-a\n+b\n"}],
                                                   [{"name": "pkg.m.a", "kind": "function", "body": ""}]))


if __name__ == "__main__":
    unittest.main()
