"""미리 만들기(1차판) — LLM 단계 재료와 저장된 LLM 답으로 DB 항목을 만들어 data/records/에 둔다.

    python scripts/make_records.py 13 09            정답 20건(ours) 중 고른 사례의 DB 항목
    python scripts/make_records.py --list           만들 수 있는 사례(재료·답 유무)
    python scripts/make_records.py --prebuild [--jobs=6]   미리 만들기 범위 전부(우리 정답 20건 + 문제-정답 쌍)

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
from onlywhatmatters.llm_tags import Plan, commit_mismatch, lookup, split_seeds  # noqa: E402
from onlywhatmatters.usercode import RECORDS_DIR, build_entry, save_entry  # noqa: E402

DS, RND = "ours", "r3"


def make(cid, ds=DS, rnd=RND):
    """ds·rnd: 재료 묶음과 답 회차(하루 갱신은 daily·daily)."""
    d, reach = E.load(ds, cid)
    ids = set(d["advisory"]["ids"])
    out = []
    for c in d["commits"]:
        owner, repo = c["repo"].split("/")
        idx = Index(select_files(C.cached_source(owner, repo, c["parent"]), d["package"]))
        seeds = [s["name"] for s in c["seeds"]]
        ap = E.answer_file(rnd, ds, cid, c["sha"])
        res = json.loads(ap.read_text(encoding="utf-8")) if ap.exists() else None
        r = reach.get(c["sha"]) or {}
        idx.seed_watch = {q: frozenset(v) for q, v in (r.get("watch") or {}).items() if v}
        mismatch = commit_mismatch(r.get("adv_hits") or {}, seeds, (r.get("all") or {}).get("reached", set()))
        n_llm = len(E.llm_seeds(c))
        if n_llm > E.LLM_SEED_CAP:
            # 시작점이 너무 많은 커밋(릴리스 묶음 등) — LLM을 부르지 않았고 어느 것이 취약한지 모른다.
            # 전부 즉시 출발이면 패키지 전체가 즉시 조치가 되어 경고로서 의미가 없으므로, 전부 판단 불가 출발 + 정보 부족
            plan = Plan(immediate=set(), other=set(seeds), fallback=True,
                        flags=[f"정보 부족: 수정 커밋이 너무 큼(시작점 {n_llm}개) — 정밀 분석 안 함"])
        else:
            plan = split_seeds(E.mat_of(d, c), res if n_llm >= 2 else None, ids,
                               lambda n, idx=idx: lookup(idx, n), mismatch)
        if c.get("non_py"):
            plan.flags.append(f"정보 부족: .py가 아닌 파일 {len(c['non_py'])}개가 바뀜")
        if c.get("no_patch"):
            plan.flags.append("정보 부족: diff를 받지 못한 파일이 있음")
        entry = build_entry(idx, d["package"], ids, f"{c['repo']}@{c['sha'][:7]}", plan, set(seeds),
                            lost_files=c.get("unnamed") or [])
        # 설명문용 취약 조건 — LLM이 공개 권고문·커밋만 보고 쓴 한 문장(답이 없으면 비워 둠)
        entry["condition"] = ((res or {}).get("answer") or {}).get("condition") or ""
        path = save_entry(entry, RECORDS_DIR)
        grades = [e["grade"] for e in entry["defs"].values()]
        out.append(f"{cid} {d['package']} {c['sha'][:7]}: 즉시 {grades.count('즉시 조치')} · 판단 불가 "
                   f"{grades.count('판단 불가')} · 표시 {plan.flags or '-'} → {path.name}")
    return out


def prebuild_targets():
    """미리 만들기 범위(사용자 결정): 우리 정답 20건 + 문제-정답 쌍(다듬기 몫 ghsa_a·patcheval, 최종 몫 ghsa_b)."""
    out = [("ours", p.stem, "r3") for p in sorted((E.OUT / "materials" / "ours").glob("*.json"))]
    out += [(ds, cid, "r3") for ds, cid in E.pair_cases()]
    out += [(ds, cid, "final") for ds, cid in E.pair_cases(datasets=("ghsa_b",))]
    return out


def _job(t):
    ds, cid, rnd = t
    try:
        return "\n".join(make(cid, ds, rnd))
    except Exception as ex:                       # 소스 캐시 없음 등 — 그 사례만 건너뛰고 알린다
        return f"{ds}/{cid}: 못 만듦 {type(ex).__name__}: {str(ex)[:150]}"


def prebuild(jobs):
    from concurrent.futures import ProcessPoolExecutor, as_completed
    todo = prebuild_targets()
    print(f"미리 만들기 {len(todo)}건, 동시 {jobs}", flush=True)
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(_job, t) for t in todo]
        for i, f in enumerate(as_completed(futs), 1):
            print(f"[{i}/{len(futs)}] {f.result()}", flush=True)


def main():
    args = sys.argv[1:]
    if args[:1] == ["--prebuild"]:
        prebuild(next((int(a.split("=", 1)[1]) for a in args if a.startswith("--jobs=")), 6))
        return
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
