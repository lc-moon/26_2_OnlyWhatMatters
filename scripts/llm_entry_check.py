"""취약 함수 → 공개 이름 확인 — LLM 전에 시작점·즉시 조치였던 공개 이름이 LLM 뒤에도 즉시 조치로 남는지 실제로 추적해 본다.

    py scripts/llm_entry_check.py list                                  대상 사례·이름, 답이 없어 새로 부를 커밋(LLM·추적 없음)
    py scripts/llm_entry_check.py call [--jobs=N]                       답이 없는 커밋만 LLM 호출(회차 r3 = 프롬프트 v3)
    py scripts/llm_entry_check.py trace [--jobs=N] [--only=사례ID,...] [--redo]  실제 추적 → work/llm/entry_check/<자료>/<사례>.json
                                                                        (--redo: 이미 한 사례도 다시, 지난번 오래 걸린 것부터)
    py scripts/llm_entry_check.py report                                이름별 LLM 전·후 등급 집계

- 대상 이름(세 묶음). LLM 전 등급(재료의 전체 시작점 추적)이 시작점·즉시인 것만 — 판단 불가 이하는 LLM 때문에 나빠질 수 없다
  · 우리 정답: 사람이 쓴 공개 이름(eval/candidates.csv → 재료의 정답)
  · 회귀 테스트 증거: 수정 커밋이 추가·수정한 시험 함수가 부르는 라이브러리 이름(모의고사 3회차가 모은 것, work/mock/round3_<자료>.json)
  · 짝 아닌 큐레이터 정답: ghsa_a 중 짝 사례(llm_eval.pair_cases)가 아닌 사례의 큐레이터 기록
- 판정: eval/entry_truth_judgement.csv에 '잡음'인 이름은 판단 불가로 떨어지면 맞음, 즉시로 남으면 지나침.
  그 밖의 이름은 취약 경로 위 — 판단 불가로 떨어지면 '덜 급하게'(안전으로 빠지지는 않는다). '사례 제외'인 사례는 뺀다
- LLM 뒤 등급: 저장한 답으로 시작점을 나누고(split_seeds) 서비스와 같은 추적 두 번(two_traces)으로 매긴다.
  즉시 출발점에서 강하게 닿으면 즉시, 전체 시작점에서 닿기만 하면 판단 불가. LLM에 물을 시작점이 2개 미만인 커밋은 나누지 않는다
- 떨어진 이름은 LLM 전 강한 경로의 출발 시작점을 다시 넣어 추적해 본다 → 그 시작점에 LLM이 붙인 꼬리표가 원인
- 네트워크 없음: 소스는 캐시(work/src)에 있는 것만 읽고, 없으면 오류로 남긴다. 라이브러리 코드는 ast로 읽기만 한다
"""

import csv
import json
import re
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import llm_eval as E  # noqa: E402
import measure_entrypoints as m  # noqa: E402
import mock_exam  # noqa: E402,F401  (소스 캐시를 ~/owm-external/work/src로 돌린다)
from onlywhatmatters.entrypoints import Index, path_of, select_files, trace  # noqa: E402
from onlywhatmatters.llm_tags import commit_mismatch, lookup, split_seeds, two_traces  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JUDGE = ROOT / "eval" / "entry_truth_judgement.csv"
OUTD = E.OUT / "entry_check"
RND = "r3"                                   # LLM 단계 마지막 회차(프롬프트 v3)의 답을 쓰고, 없는 커밋만 같은 회차로 부른다
DATASETS = ("ours", "ghsa_a", "patcheval", "newcve_a")
FINAL = False                                # --final: 최종 채점 시험 B(본시험 몫, 답은 Batch 회차 final)


def use_final():
    """최종 채점 시험 B: newcve_b 회귀 테스트 증거(본시험이 모은 것) + ghsa_b 짝 아닌 큐레이터 정답."""
    global OUTD, RND, DATASETS, FINAL
    OUTD, RND, DATASETS, FINAL = E.OUT / "entry_check_final", "final", ("newcve_b", "ghsa_b"), True
ORDER = ["시작점", "즉시", "판단불가", "없음"]


# ── 대상 ──────────────────────────────────────────────

def judgements():
    """{(자료, 사례, 이름): (판정, 규칙, 근거)}. 이름이 '*'이고 판정이 '사례 제외'면 사례 전체를 뺀다."""
    if not JUDGE.exists():
        return {}
    with open(JUDGE, encoding="utf-8-sig") as f:
        return {(r["dataset"], r["case"], r["name"]): (r["judgement"], r["rule"], r["reason"]) for r in csv.DictReader(f)}


def defs_of(q):
    return list(q) if isinstance(q, list) else ([q] if q else [])


def grade_before(q, d, reach):
    """LLM 전 등급 — 재료에 저장한 전체 시작점 추적으로."""
    if any(q == s["name"] for c in d["commits"] for s in c["seeds"]):
        return "시작점"
    if any(q in (reach.get(c["sha"]) or {}).get("all", {}).get("strong", set()) for c in d["commits"]):
        return "즉시"
    if any(q in (reach.get(c["sha"]) or {}).get("all", {}).get("reached", set()) for c in d["commits"]):
        return "판단불가"
    return "없음"


def best(grades):
    return min(grades, key=ORDER.index) if grades else "정의 못 찾음"


def llm_called(d):
    return any(len(E.llm_seeds(c)) >= 2 for c in d["commits"])


def targets():
    """→ {(자료, 사례): [{"name", "defs", "group", "before", "judge"}]} — LLM 전 등급이 시작점·즉시인 이름만."""
    judge, skip = judgements(), E.excluded()
    pairs = set(E.pair_cases(datasets=("ghsa_b",) if FINAL else ("ghsa_a", "patcheval")))
    out = defaultdict(list)
    for ds in DATASETS:
        mock = {}
        if ds != "ours":
            p = (E.EXT / "work" / "final_v3" / f"{ds}.json") if FINAL else (E.EXT / "work" / "mock" / f"round3_{ds}.json")
            mock = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        for p in sorted((E.OUT / "materials" / ds).glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            cid = d["id"]
            if f"{ds}/{cid}" in skip or (ds, cid, "*") in judge or not d.get("advisory") or not llm_called(d):
                continue
            _, reach = E.load(ds, cid)
            names = []
            if ds == "ours":
                names += [(n, defs_of(q), "우리 정답") for n, q in d.get("truth") or []]
            else:
                names += [(q, [q], "회귀 테스트 증거") for q in sorted((mock.get(cid) or {}).get("evidence") or {})]
                if ds in ("ghsa_a", "ghsa_b") and (ds, cid) not in pairs:
                    names += [(n, defs_of(q), "짝 아닌 큐레이터 정답") for n, q in d.get("truth") or []]
            seen = set()
            for n, qs, g in names:
                if (n, g) in seen:                 # 큐레이터 기록은 커밋마다 같은 이름을 되풀이한다
                    continue
                seen.add((n, g))
                before = best([grade_before(q, d, reach) for q in qs])
                if before in ("시작점", "즉시"):
                    j = judge.get((ds, cid, n))
                    out[(ds, cid)].append({"name": n, "defs": qs, "group": g, "before": before,
                                           "judge": j[0] if j else "취약 경로 위"})
    return dict(out)


def answer_path(ds, cid, c):
    return E.OUT / "runs" / RND / ds / f"{re.sub(r'[^\w.-]', '_', cid)}__{c['sha'][:7]}.json"


def missing_calls(tg):
    """답이 없는 커밋(LLM에 물을 시작점이 2개 이상인데 회차 답 파일이 없음)."""
    out = []
    for ds, cid in tg:
        d, _ = E.load(ds, cid)
        out += [(ds, cid, c["sha"][:7]) for c in d["commits"]
                if len(E.llm_seeds(c)) >= 2 and not answer_path(ds, cid, c).exists()]
    return out


# ── 등급 매기기(순수 함수 — 시험 대상) ─────────────────────────

def grade_after(qs, commits):
    """LLM 뒤 등급. commits: [{"seeds": 전체 시작점, "now": 즉시 조치 이름, "unsure": 판단 불가 이름}]
    즉시 출발한 시작점은 now에 들어 있다(two_traces의 첫 추적이 시작점 자신을 포함)."""
    gs = []
    for q in qs:
        if any(q in c["now"] for c in commits):
            gs.append("즉시")
        elif any(q in c["unsure"] or q in c["seeds"] for c in commits):
            gs.append("판단불가")
        else:
            gs.append("없음")
    return best(gs)


def verdict(judge, after):
    """판정과 LLM 뒤 등급 → 결과 분류."""
    if judge == "잡음":
        return "잡음 덜어냄" if after != "즉시" else "잡음 남음(지나침)"
    return "즉시 유지" if after == "즉시" else ("덜 급하게" if after == "판단불가" else "사라짐")


# ── 실제 추적 ──────────────────────────────────────────

def cached_source(owner, repo, sha):
    if not (m.SRC_DIR / f"{owner}__{repo}__{sha[:12]}" / ".complete").exists():
        raise RuntimeError(f"소스 캐시 없음 {owner}/{repo}@{sha[:12]}")
    return m.fetch_source(owner, repo, sha, {})


def trace_case(ds, cid, names):
    t0 = time.time()
    d, reach = E.load(ds, cid)
    target_ids = set(d["advisory"]["ids"])
    res_out = {"case": f"{ds}/{cid}", "package": d.get("package"), "commits": [], "names": [], "errors": [], "sanity": []}
    per_commit, ctx = [], []
    for c in d["commits"]:
        owner, repo = c["repo"].split("/")
        try:
            idx = Index(select_files(cached_source(owner, repo, c["parent"]), d["package"]))
        except Exception as e:
            res_out["errors"].append(f"{c['sha'][:7]}: {type(e).__name__}: {e}"[:300])
            continue
        seeds = [s["name"] for s in c["seeds"]]
        if any(q not in idx.defs for q in seeds):
            res_out["errors"].append(f"{c['sha'][:7]}: 재료의 시작점이 색인에 없음 — 재료와 엔진이 다름")
            continue
        mat = E.mat_of(d, c)
        ap = answer_path(ds, cid, c)
        res = json.loads(ap.read_text(encoding="utf-8")) if ap.exists() else None
        asked = len(E.llm_seeds(c)) >= 2
        r = reach.get(c["sha"]) or {}
        idx.seed_watch = {q: frozenset(v) for q, v in (r.get("watch") or {}).items() if v}   # (const_args) 재료가 남긴 것
        mismatch = commit_mismatch(r.get("adv_hits") or {}, seeds, (r.get("all") or {}).get("reached", set()))
        plan = split_seeds(mat, res if asked else None, target_ids, lambda n, idx=idx: lookup(idx, n), mismatch)
        now, unsure, _, _ = two_traces(idx, plan, seeds)
        t_all = trace(idx, set(seeds))
        # 재료와 같은 결과인가(같은 엔진·같은 소스면 같아야 한다)
        old = r.get("all") or {}
        if set(t_all.strong) != old.get("strong", set()) or set(t_all.reached) != old.get("reached", set()):
            res_out["sanity"].append(f"{c['sha'][:7]}: 전체 시작점 추적이 재료와 다름")
        per_commit.append({"seeds": set(seeds), "now": now, "unsure": unsure})
        ctx.append((c, idx, plan, t_all))
        res_out["commits"].append({
            "sha": c["sha"][:7], "asked": asked, "answer": res is not None and res.get("status") == "완료",
            "fallback": plan.fallback, "flags": plan.flags, "extra": sorted(plan.extra),
            "seeds": [{"name": q, "start": "즉시" if q in plan.immediate else "판단불가",
                       "label": plan.tags.get(q, ("(묻지 않음)",))[0]} for q in seeds]})
    for nm in names:
        after = grade_after(nm["defs"], per_commit) if per_commit else "오류"
        row = {**nm, "after": after, "result": verdict(nm["judge"], after) if per_commit else "오류"}
        if nm["before"] in ("시작점", "즉시") and after not in ("즉시", "오류"):
            row["drop"] = drop_cause(nm["defs"], ctx)
        res_out["names"].append(row)
    res_out["seconds"] = round(time.time() - t0, 1)
    return res_out


def drop_cause(qs, ctx):
    """떨어진 이름: LLM 전 강한 경로의 출발 시작점과 그 꼬리표, 그 시작점 하나를 즉시 출발에 더하면 돌아오는가."""
    out = []
    for c, idx, plan, t_all in ctx:
        for q in qs:
            if q in {s["name"] for s in c["seeds"]}:
                out.append({"commit": c["sha"][:7], "def": q, "seed": q, "label": plan.tags.get(q, ("?",))[0], "path": [],
                            "restored": None})
                continue
            if q not in t_all.strong:
                continue
            path = path_of(t_all, q, True)
            s0 = path[0][0]
            t = trace(idx, set(plan.immediate) | plan.extra | {s0})
            out.append({"commit": c["sha"][:7], "def": q, "seed": s0, "label": plan.tags.get(s0, ("?",))[0],
                        "path": [f"{n} [{lab}]" for n, lab in path], "restored": q in t.strong})
    return out


def trace_job(args):
    ds, cid, names, final = args
    if final:                                    # 작업 프로세스는 모듈을 새로 읽으므로 --final 설정을 여기서 다시 건다
        use_final()
    safe = re.sub(r"[^\w.-]", "_", cid)
    p = OUTD / ds / f"{safe}.json"
    try:
        r = trace_case(ds, cid, names)
    except Exception as e:
        r = {"case": f"{ds}/{cid}", "names": [], "errors": [f"엔진 오류: {type(e).__name__}: {e}"[:300]]}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(r, ensure_ascii=False, indent=1, default=sorted), encoding="utf-8")
    return f"{ds}/{cid} 이름 {len(r['names'])} 오류 {len(r['errors'])} 어긋남 {len(r.get('sanity', []))} {r.get('seconds', '-')}초"


# ── 명령 ──────────────────────────────────────────────

def cmd_list():
    tg = targets()
    c = Counter((x["group"], x["judge"]) for v in tg.values() for x in v)
    print(f"사례 {len(tg)}건, 이름 {sum(len(v) for v in tg.values())}개")
    for k, n in sorted(c.items()):
        print(f"  {k[0]} / {k[1]}: {n}")
    for g in ("우리 정답", "회귀 테스트 증거", "짝 아닌 큐레이터 정답"):
        print(f"  {g} 사례 {sum(any(x['group'] == g for x in v) for v in tg.values())}건")
    mc = missing_calls(tg)
    print(f"답이 없어 새로 부를 커밋 {len(mc)}개 {dict(Counter(x[0] for x in mc))}")
    for x in mc:
        print("  ", *x)


def cmd_call(jobs):
    tg = targets()
    todo = sorted({(ds, cid) for ds, cid, _ in missing_calls(tg)})
    print(f"회차 {RND}: 사례 {len(todo)}건, 지금까지 ${E.spent():.2f} / 상한 ${E.BUDGET}", flush=True)
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        for line in ex.map(lambda a: E.run_one(RND, *a), todo):
            print(line, flush=True)
    print(f"끝: 합계 ${E.spent():.2f}, 남은 답 없는 커밋 {len(missing_calls(tg))}개", flush=True)


def cmd_trace(jobs, only, redo=False):
    tg = targets()
    todo = [(ds, cid, v) for (ds, cid), v in sorted(tg.items()) if not only or cid in only]
    path = lambda t: OUTD / t[0] / f"{re.sub(r'[^\w.-]', '_', t[1])}.json"   # noqa: E731
    todo = [t for t in todo if only or redo or not path(t).exists()]

    def prev_seconds(t):                         # 지난번 오래 걸린 사례부터(끝 무렵 큰 사례 하나만 혼자 도는 것을 막음)
        try:
            return json.loads(path(t).read_text(encoding="utf-8")).get("seconds") or 0
        except (OSError, ValueError):
            return 0
    todo.sort(key=lambda t: -prev_seconds(t))
    print(f"추적 {len(todo)}건(이미 한 사례는 건너뜀)", flush=True)
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(trace_job, (*t, FINAL)) for t in todo]
        for f in as_completed(futs):
            print(f.result(), flush=True)
    print("끝", flush=True)


def cmd_report():
    tg = targets()
    rows, errs, sanity, unasked = [], [], [], []
    for (ds, cid) in sorted(tg):
        p = OUTD / ds / f"{re.sub(r'[^\w.-]', '_', cid)}.json"
        if not p.exists():
            errs.append(f"{ds}/{cid}: 추적 결과 없음")
            continue
        r = json.loads(p.read_text(encoding="utf-8"))
        errs += [f"{ds}/{cid}: {e}" for e in r.get("errors", [])]
        sanity += [f"{ds}/{cid}: {e}" for e in r.get("sanity", [])]
        unasked += [f"{ds}/{cid} {c['sha']}" for c in r.get("commits", []) if c["asked"] and not c["answer"]]
        rows += [(ds, cid, x) for x in r["names"]]
    print(f"사례 {len(tg)}건, 이름 {len(rows)}개")
    if errs or sanity or unasked:
        print("확인할 것:", *errs, *sanity, *[f"답 없음 {u}" for u in unasked], sep="\n  ")
    print(f"\n{'묶음':<14}{'판정':<10}{'이름':>5}  결과")
    for g in ("우리 정답", "회귀 테스트 증거", "짝 아닌 큐레이터 정답"):
        for j in ("취약 경로 위", "잡음"):
            xs = [x for _, _, x in rows if x["group"] == g and x["judge"] == j]
            if xs:
                print(f"{g:<14}{j:<10}{len(xs):>5}  {dict(Counter(x['result'] for x in xs))}")
    print("\n떨어진 이름(취약 경로 위인데 즉시가 아님):")
    for ds, cid, x in rows:
        if x["judge"] != "잡음" and x["result"] not in ("즉시 유지",):
            print(f"  [{x['group']}] {ds}/{cid} {x['name']} {x['before']}→{x['after']}")
            for dr in x.get("drop", []):
                print(f"      {dr['commit']} 출발 {dr['seed']} 꼬리표={dr['label']} 넣으면 돌아옴={dr['restored']}")
    print("\n잡음인데 즉시로 남은 이름(지나침):")
    for ds, cid, x in rows:
        if x["result"] == "잡음 남음(지나침)":
            print(f"  [{x['group']}] {ds}/{cid} {x['name']}")
    (OUTD / "report.json").write_text(json.dumps([{"case": f"{ds}/{cid}", **x} for ds, cid, x in rows],
                                                 ensure_ascii=False, indent=1), encoding="utf-8")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opt = dict(a[2:].split("=", 1) for a in sys.argv[1:] if a.startswith("--") and "=" in a)
    jobs = int(opt.get("jobs", 3))
    only = set(opt["only"].split(",")) if opt.get("only") else None
    cmd = args[0] if args else "list"
    if "--final" in sys.argv:
        use_final()
        if cmd == "call":                        # 최종 채점 답은 Batch로만 받는다(llm_eval.py batch final ghsa_b newcve_b)
            print("최종 채점은 llm_eval.py batch/collect로 부른다")
            return
    if cmd == "list":
        cmd_list()
    elif cmd == "call":
        cmd_call(jobs)
    elif cmd == "trace":
        cmd_trace(jobs, only, redo="--redo" in sys.argv)
    elif cmd == "report":
        cmd_report()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
