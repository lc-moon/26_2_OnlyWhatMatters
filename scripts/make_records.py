"""미리 만들기(1차판) — LLM 단계 재료와 저장된 LLM 답으로 DB 항목을 만들어 data/records/에 둔다.

    python scripts/make_records.py 13 09            정답 20건(ours) 중 고른 사례의 DB 항목
    python scripts/make_records.py --list           만들 수 있는 사례(재료·답 유무)

- 출발점 나누기와 추적은 채점(llm_entry_check)과 같다: 저장된 답(회차 r3)으로 split_seeds → 추적 두 번
- LLM을 새로 부르지 않는다. 답이 없으면 split_seeds가 정한 대로 코드 결과(전체 시작점 즉시 출발)로 만든다
- 네트워크 없음: 라이브러리 소스는 캐시에 있는 것만 읽는다. 라이브러리 코드는 ast로 읽기만 한다
- 재료가 남긴 "색인 못 한 고친 파일"·".py 밖 변경"·"diff 없음"은 정보 부족(여유 있음 금지)으로 넣는다(D-027·D-033)
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import llm_entry_check as C  # noqa: E402
import llm_eval as E  # noqa: E402
from onlywhatmatters.entrypoints import Index, select_files  # noqa: E402
from onlywhatmatters.llm_tags import commit_mismatch, lookup, split_seeds  # noqa: E402
from onlywhatmatters.usercode import RECORDS_DIR, build_entry, save_entry  # noqa: E402

DS, RND = "ours", "r3"


def make(cid):
    d, reach = E.load(DS, cid)
    ids = set(d["advisory"]["ids"])
    out = []
    for c in d["commits"]:
        owner, repo = c["repo"].split("/")
        idx = Index(select_files(C.cached_source(owner, repo, c["parent"]), d["package"]))
        seeds = [s["name"] for s in c["seeds"]]
        ap = E.OUT / "runs" / RND / DS / f"{cid}__{c['sha'][:7]}.json"
        res = json.loads(ap.read_text(encoding="utf-8")) if ap.exists() else None
        r = reach.get(c["sha"]) or {}
        idx.seed_watch = {q: frozenset(v) for q, v in (r.get("watch") or {}).items() if v}
        mismatch = commit_mismatch(r.get("adv_hits") or {}, seeds, (r.get("all") or {}).get("reached", set()))
        plan = split_seeds(E.mat_of(d, c), res if len(E.llm_seeds(c)) >= 2 else None, ids,
                           lambda n, idx=idx: lookup(idx, n), mismatch)
        if c.get("non_py"):
            plan.flags.append(f"정보 부족: .py가 아닌 파일 {len(c['non_py'])}개가 바뀜")
        if c.get("no_patch"):
            plan.flags.append("정보 부족: diff를 받지 못한 파일이 있음")
        entry = build_entry(idx, d["package"], ids, f"{c['repo']}@{c['sha'][:7]}", plan, set(seeds),
                            lost_files=c.get("unnamed") or [])
        path = save_entry(entry, RECORDS_DIR)
        grades = [e["grade"] for e in entry["defs"].values()]
        out.append(f"{cid} {d['package']} {c['sha'][:7]}: 즉시 {grades.count('즉시 조치')} · 판단 불가 "
                   f"{grades.count('판단 불가')} · 표시 {plan.flags or '-'} → {path.name}")
    return out


def main():
    args = sys.argv[1:]
    if args == ["--list"]:
        for p in sorted((E.OUT / "materials" / DS).glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            print(p.stem, d.get("package"), [len(c["seeds"]) for c in d["commits"]])
        return
    for cid in args:
        for line in make(cid):
            print(line)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
