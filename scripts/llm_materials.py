"""LLM 단계 재료 모으기 — 채점 자료마다 LLM에 보낼 재료와 채점용 추적 결과를 **한 번만** 만들어 저장한다(D-034·D-036).

    py scripts/llm_materials.py build [자료...] [--jobs=N] [--only=사례ID,...]   자료: ours ghsa_a patcheval newcve_a (기본 전부)
                                                                              최종 채점용: ghsa_b newcve_b (이름으로만)
    py scripts/llm_materials.py sizes                       diff·본문 크기 분포(한도를 정하는 근거)

LLM은 부르지 않는다(비용 0). 무거운 일(라이브러리 소스 받기·색인·추적)은 여기서 끝내고, 다듬기 채점은 저장한 것만 읽는다.
- 재료(공개 자료만, 사용자 코드 없음): 권고문(별칭 묶음)·같은 커밋을 가리키는 다른 취약점 권고문·커밋 설명문·.py diff·
  .py 밖 파일 이름·시작점과 잡힌 이유·시작점의 고치기 전 본문 → work/llm/materials/<자료>/<사례>.json
- 채점용: 시작점 전체로 한 추적, 기본 활성 → work/llm/reach/<자료>/<사례>.pkl.gz
  (다듬기 채점은 시작점끼리 직접 비교하므로 시작점 하나씩 한 추적은 만들지 않는다. 최종 채점은 실제로 다시 추적한다)
- 정답: 큐레이터 기록·PatchEval은 취약 함수(정의로 맞춤), 우리 정답은 사용자가 부르는 공개 이름
결과는 OneDrive 밖 ~/owm-external/work/llm/에 둔다.
"""

import csv
import gzip
import json
import pickle
import re
import sys
import time
import zipfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import measure_entrypoints as m  # noqa: E402
import mock_exam as mx  # noqa: E402  (소스 캐시를 ~/owm-external/work/src로 돌린다)
from analyze_osv import CANDIDATES_PATH, github_headers  # noqa: E402
from external_data import EXT, RAW  # noqa: E402
from onlywhatmatters.entrypoints import (DIST_MARKERS, Index, default_enabled, diff_patch, format_only,  # noqa: E402
                                         is_foreign_source, patch_seeds, select_files, trace)
from onlywhatmatters.llm_tags import advisory_names, lookup  # noqa: E402

OUT = EXT / "work" / "llm"
DATASETS = ("ours", "ghsa_a", "patcheval", "newcve_a")
FINAL = ("ghsa_b", "newcve_b")      # 최종 채점용(본시험 몫, D-036) — 기본 목록에는 넣지 않고 이름으로 부른다
COMMIT_KEY = re.compile(r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})")


# ── OSV 권고문: 별칭 묶음과 커밋 → 취약점 묶음 ─────────────────────

def osv_groups(zip_path=None):
    """덤프 → (항목 ID·별칭 → 묶음 대표, 묶음 → 항목들, 커밋 열쇠 → 묶음들). zip_path: 다른 스냅샷(하루 갱신)."""
    entries = {}
    with zipfile.ZipFile(zip_path or RAW / "osv" / "PyPI_all.zip") as zf:
        for n in zf.namelist():
            e = json.loads(zf.read(n))
            if not e.get("withdrawn"):
                entries[e["id"]] = e
    par = {}

    def find(x):
        par.setdefault(x, x)
        while par[x] != x:
            par[x] = par[par[x]]
            x = par[x]
        return x
    for i, e in entries.items():
        for a in e.get("aliases") or []:
            par[find(a)] = find(i)
    members = defaultdict(list)
    for i in entries:
        members[find(i)].append(entries[i])
    by_commit = defaultdict(set)
    for i, e in entries.items():
        for r in e.get("references") or []:
            mm = COMMIT_KEY.search(r.get("url", ""))
            if mm:
                by_commit[commit_key(*mm.groups())].add(find(i))
    return find, members, by_commit


def commit_key(owner, repo, sha):
    return (owner.lower(), repo.lower().removesuffix(".git"), sha[:7].lower())


def advisory(es):
    """별칭 묶음의 항목들 → 권고문 하나. GHSA를 앞에 두고, 서로 다른 설명문은 모두 싣는다(같은 글은 한 번)."""
    es = sorted(es, key=lambda e: (not e["id"].startswith("GHSA"), e["id"]))
    ids = sorted({e["id"] for e in es} | {a for e in es for a in e.get("aliases") or []})
    summary = next((e.get("summary") for e in es if e.get("summary")), "")
    details, seen = [], set()
    for e in es:
        d = (e.get("details") or "").strip()
        if d and d not in seen:
            seen.add(d)
            details.append(d)
    pub = min((e.get("published") or "") for e in es) or ""
    return {"ids": ids, "summary": summary, "details": details, "published": pub[:10]}


# ── 사례 목록 ─────────────────────────────────────────

def cases(name, osv_by_id):
    """(사례 ID, 권고문 찾을 ID, 커밋 URL들, 패키지, 정답, 정답 종류)."""
    if name == "ours":
        with open(CANDIDATES_PATH, encoding="utf-8-sig") as f:
            for n, row in enumerate(csv.DictReader(f), 1):
                urls = [c.split(" ", 1)[-1] for c in row["fix_commit_url"].split("; ") if c]
                ans = [a.strip() for a in row["my_answer_function"].split(";") if a.strip()]
                yield f"{n:02d}", row["osv_id"], urls, row["package_name"], ans, "공개 이름"
    elif name in FINAL:
        import final_exam as fx
        for cid, urls, pkg, cur, _, _ in fx.cases(name, osv_by_id):
            yield cid, cid, urls or [], pkg, cur, ("취약 함수" if cur else "회귀 시험")
    else:
        for cid, urls, pkg, cur, _ in mx.cases(name, osv_by_id):
            yield cid, cid, urls, pkg, cur, ("취약 함수" if cur else "회귀 시험")


# ── 사례 하나 ─────────────────────────────────────────

def body_of(idx, files, q):
    d = idx.defs[q]
    lines = files.get(d.path, "").splitlines()
    return "\n".join(lines[max(d.lineno, 1) - 1:d.end or len(lines)])


def analyze(owner, repo, sha, pkg, H, adv_texts=()):
    """수정 커밋 하나 → 시작점(이유 포함)·재료·추적. mock_exam.analyze_commit과 같은 방법에 이유(why)를 더했다."""
    meta = mx.commit_meta(owner, repo, sha, H)
    if not meta.get("parents"):
        return {"error": "부모 커밋 없음"}
    parent = meta["parents"][0]["sha"]
    old_files = m.fetch_source(owner, repo, parent, H)
    new_files = m.fetch_source(owner, repo, meta["sha"], H)
    old_idx = Index(select_files(old_files, pkg))
    changed = [f["filename"] for f in meta.get("files", []) if f["filename"].endswith(".py")]
    new_idx = Index({p: s for p, s in new_files.items() if p in changed or p.rsplit("/", 1)[-1] in DIST_MARKERS},
                    all_paths=list(new_files))
    seeds, why, reasons, diffs, non_py, other, no_patch = set(), {}, {}, [], [], [], []
    for f in meta.get("files", []):
        fn = f["filename"]
        if not fn.endswith(".py"):
            (non_py if is_foreign_source(fn) else other).append(fn)
            continue
        prev = f.get("previous_filename", fn)
        patch = f.get("patch") or ""
        if not patch:
            if prev in old_files or fn in new_files:
                patch = diff_patch(old_files.get(prev, ""), new_files.get(fn, ""))
            else:
                no_patch.append(fn)
                continue
        diffs.append({"file": fn, "old_file": prev, "status": f["status"], "patch": patch})
        seeds |= patch_seeds(old_idx, new_idx, prev, fn, patch, old_side=f["status"] != "added", why=why, reasons=reasons)
    seed_info = []
    for q in sorted(seeds):
        d = old_idx.defs[q]
        info = {"name": q, "kind": d.kind, "path": d.path, "lines": [d.lineno, d.end],
                "why": why.get(q, "직접"), "body": body_of(old_idx, old_files, q)}
        # 형식만 바뀐 시작점 — 몸통이 직접 바뀐 이유 하나로만 잡힌 것만 본다(간접 이유가 섞이면 구조가 같아도 동작이 바뀐다)
        if reasons.get(q) == {"직접"} and format_only(old_idx, new_idx, q):
            info["format_only"] = True
        seed_info.append(info)
    t = trace(old_idx, seeds)
    # 코드 대조용: 대상 권고문에 나온 이름 → 소스의 정의 후보. 목록 밖 이름 확인용: 정의 이름표(채점 때 색인 없이 근사)
    adv_hits = {n: lookup(old_idx, n) for n in advisory_names(adv_texts)}
    reach = {"all": {"strong": set(t.strong), "reached": set(t.reached)}, "adv_hits": adv_hits,
             "names": {q: d.kind for q, d in old_idx.defs.items()},
             "default_enabled": default_enabled(old_idx, t, seeds),
             # (const_args) 시작점마다 고친 줄이 읽는 매개변수 — 새 색인으로 다시 추적할 때 되살린다(재료 해시에는 안 들어감)
             "watch": {q: sorted(old_idx.seed_watch[q]) for q in seeds if old_idx.seed_watch.get(q)}}
    mat = {"repo": f"{owner}/{repo}", "sha": meta["sha"], "parent": parent,
           "message": meta.get("commit", {}).get("message", ""),
           "diffs": diffs, "non_py": non_py, "other_files": other, "no_patch": no_patch,
           "unnamed": [p for p in changed if p in old_idx.unnamed], "unparsed": sorted(old_idx.unparsed),
           "seeds": seed_info}
    return {"mat": mat, "reach": reach, "old_idx": old_idx}


def build_case(ds, cid, adv_id, urls, pkg, truth, truth_kind, adv, siblings):
    t0 = time.time()
    H = github_headers()
    out = {"dataset": ds, "id": cid, "package": pkg, "advisory": adv, "truth_kind": truth_kind, "commits": [], "errors": []}
    reach, rs, seen = {}, [], set()
    for u in urls:
        mm = COMMIT_KEY.search(u)
        if not mm:
            continue
        owner, repo, sha = mm.groups()
        repo = repo.removesuffix(".git")
        if commit_key(owner, repo, sha) in seen:
            continue
        seen.add(commit_key(owner, repo, sha))
        try:
            r = analyze(owner, repo, sha, pkg, H, [(adv or {}).get("summary", "")] + list((adv or {}).get("details", [])))
        except Exception as e:                   # 받기 실패도 결과다(정보 부족 근거)
            out["errors"].append(f"{owner}/{repo}@{sha[:10]}: {type(e).__name__}: {e}"[:300])
            continue
        if "error" in r:
            out["errors"].append(r["error"])
            continue
        r["mat"]["siblings"] = siblings.get(commit_key(owner, repo, sha), [])
        out["commits"].append(r["mat"])
        reach[r["mat"]["sha"]] = r["reach"]
        rs.append({"old_idx": r["old_idx"]})
    # 정답을 고치기 전 소스의 정의로 맞춘다
    if truth and rs:
        if truth_kind == "공개 이름":
            mapped = []
            for a in truth:
                q = next((r["old_idx"].resolve(a) for r in rs if r["old_idx"].resolve(a)), None)
                mapped.append((a, q))
            out["truth"] = mapped
        elif truth_kind == "취약 함수":
            out["truth"] = [(n, list(q) if isinstance(q, tuple) else q) for n, q in mx.curated_defs(rs, truth)]
    out["seconds"] = round(time.time() - t0, 1)
    return out, reach


def run_one(args):
    ds, cid, *rest = args
    try:
        out, reach = build_case(ds, cid, *rest)
    except Exception as e:
        out, reach = {"dataset": ds, "id": cid, "errors": [f"엔진 오류: {type(e).__name__}: {e}"[:300]], "commits": []}, {}
    safe = re.sub(r"[^\w.-]", "_", cid)
    (OUT / "materials" / ds).mkdir(parents=True, exist_ok=True)
    (OUT / "reach" / ds).mkdir(parents=True, exist_ok=True)
    (OUT / "materials" / ds / f"{safe}.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    with gzip.open(OUT / "reach" / ds / f"{safe}.pkl.gz", "wb") as f:
        pickle.dump(reach, f)
    n_seeds = sum(len(c["seeds"]) for c in out["commits"])
    return f"{ds} {cid} 커밋 {len(out['commits'])} 시작점 {n_seeds} 오류 {len(out['errors'])} {out.get('seconds', '-')}초"


def build(names, jobs, only=None):
    find, members, by_commit = osv_groups()
    osv_by_id = mx.osv_entries()
    jobs_args = []
    for ds in names:
        for cid, adv_id, urls, pkg, truth, kind in cases(ds, osv_by_id):
            if only and cid not in only:
                continue
            g = find(adv_id)
            if g not in members and adv_id in osv_by_id:   # 별칭으로만 아는 ID
                g = find(osv_by_id[adv_id]["id"])
            adv = advisory(members[g]) if g in members else None
            if adv is None and ds == "patcheval":   # 덤프에 없으면 PatchEval이 준 설명을 권고문으로
                x = next(x for x in json.loads((mx.SPLITS / "mock" / "patcheval.json").read_text(encoding="utf-8")) if x["cve_id"] == cid)
                adv = {"ids": [cid], "summary": "", "details": [x["cve_description"]], "published": ""}
            sib = {}
            for u in urls:
                mm = COMMIT_KEY.search(u)
                if not mm:
                    continue
                k = commit_key(*mm.groups())
                sib[k] = [advisory(members[o]) for o in sorted(by_commit.get(k, set()) - {g})]
            jobs_args.append((ds, cid, adv_id, urls, pkg, truth, kind, adv, sib))
    # 지난번 오래 걸린 사례부터 넣는다 — 큰 사례가 끝 무렵에 시작하면 다른 일이 다 끝난 뒤에도 혼자 돈다
    def prev_seconds(a):
        p = OUT / "materials" / a[0] / f"{re.sub(r'[^\w.-]', '_', a[1])}.json"
        try:
            return json.loads(p.read_text(encoding="utf-8")).get("seconds") or 0
        except (OSError, ValueError):
            return final_seconds.get((a[0], a[1]), 0)   # 처음 만드는 최종용은 본시험(엔진만) 사례 시간으로
    final_seconds = {}
    for ds in set(names) & set(FINAL):
        p = EXT / "work" / "final_v3" / f"{ds}.json"
        if p.exists():
            final_seconds.update({(ds, k): v.get("seconds") or 0
                                  for k, v in json.loads(p.read_text(encoding="utf-8")).items()})
    jobs_args.sort(key=lambda a: -prev_seconds(a))
    print(f"사례 {len(jobs_args)}개, 동시 {jobs}", flush=True)
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(run_one, a) for a in jobs_args]
        for i, f in enumerate(as_completed(futs), 1):
            try:
                print(f"[{i}/{len(futs)}] {f.result()}", flush=True)
            except Exception as e:
                print(f"[{i}/{len(futs)}] 실패 {type(e).__name__}: {e}", flush=True)
    print(f"끝 {round((time.time() - t0) / 60, 1)}분", flush=True)


def sizes():
    """diff·본문 크기 분포(문자 수) — 한도를 정하는 근거. LLM 대상(시작점 2개 이상)인 커밋만."""
    import statistics as st
    rows = []
    for p in sorted((OUT / "materials").glob("*/*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        for c in d["commits"]:
            if len(c["seeds"]) < 2:
                continue
            diff = sum(len(x["patch"]) for x in c["diffs"])
            bodies = [len(s["body"]) for s in c["seeds"]]
            sib = sum(len(a["summary"]) + sum(len(t) for t in a["details"]) for a in c["siblings"])
            adv = sum(len(t) for t in (d["advisory"] or {}).get("details", []))
            rows.append({"case": f"{d['dataset']}/{d['id']}", "seeds": len(c["seeds"]), "diff": diff, "body_max": max(bodies),
                         "body_sum": sum(bodies), "siblings": len(c["siblings"]), "sib_chars": sib, "adv": adv,
                         "total": diff + sum(bodies) + sib + adv + len(c["message"])})
    def q(xs, f):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(len(xs) * f))]
    print(f"LLM 대상 커밋 {len(rows)}개 (문자 수, 대략 토큰 = 문자/3.5)")
    for k in ("seeds", "diff", "body_max", "body_sum", "siblings", "sib_chars", "adv", "total"):
        xs = [r[k] for r in rows]
        print(f"  {k:<9} 중앙 {st.median(xs):>9} 90% {q(xs, .9):>9} 95% {q(xs, .95):>9} 최대 {max(xs):>9}")
    for r in sorted(rows, key=lambda r: -r["total"])[:8]:
        print("  큰 것:", r)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    jobs = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--jobs=")), 1)
    only = next((set(a.split("=", 1)[1].split(",")) for a in args if a.startswith("--only=")), None)
    args = [a for a in args if not a.startswith("--")]
    if not args or args[0] not in ("build", "sizes"):
        print(__doc__)
        return
    if args[0] == "build":
        build(args[1:] or list(DATASETS), jobs, only)
    else:
        sizes()


if __name__ == "__main__":
    main()
