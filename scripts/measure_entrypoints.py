"""진입점 코드 추적의 재현율 측정 — 정답 20건에서 "코드만으로 사람이 쓴 정답 이름을 몇 개 찾나".

    py scripts/measure_entrypoints.py          20건 전부
    py scripts/measure_entrypoints.py 4 19     4·19번만 (CSV 행 순서, 1부터)
    py scripts/measure_entrypoints.py --off=registration,types  규칙을 끄고 측정(entrypoints.FEATURES)
    py scripts/measure_entrypoints.py --on=override_weak --out=result_x  결과를 data/entrypoints/result_x.json에(여럿 동시 실행용)
    py scripts/measure_entrypoints.py --on=evidence_guess       기본으로 끈 규칙을 켜고 비교

LLM은 부르지 않는다(비용 0). 수정 커밋 diff만 입력으로 받아 onlywhatmatters/entrypoints.py로 추적한다.
- 소스: 수정 커밋과 그 부모(고치기 전) 커밋의 공개 저장소 tarball → data/src/에 .py·.pyi와 배포 표시 파일만 캐시(git 제외)
- 추적은 고치기 전 소스에서 한다(사용자가 쓰는 취약 버전의 코드). 취약 패키지와 그 의존 배포 패키지만 본다
- 등급: 강한 연결로만 닿음 = 즉시 조치 / 약한 연결이 낌 = 판단 불가 (D-016)
- eval/candidates.csv는 읽기만 한다. 결과는 data/entrypoints/result.json,
  정답 보강용 검토 목록(코드가 즉시 조치로 찾았는데 정답에 없는 이름)은 data/entrypoints/review.md
"""

import csv
import json
import sys
import tarfile
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyze_osv import CANDIDATES_PATH, GH_COMMIT_RE, ROOT, github_headers  # noqa: E402
from onlywhatmatters import entrypoints  # noqa: E402
from onlywhatmatters.entrypoints import (DIST_MARKERS, Index, default_enabled, entry_points, is_coincidental,  # noqa: E402
                                         diff_patch, is_foreign_source, patch_seeds, path_of, public_names, select_files, trace)

SRC_DIR = ROOT / "data" / "src"
OUT_DIR = ROOT / "data" / "entrypoints"
REVIEW_PER_CASE = 15


def fetch_source(owner, repo, sha, headers):
    """그 커밋 시점 저장소의 .py·.pyi와 배포 표시 파일 → {경로: 소스}. 한 번 받으면 data/src/에서 읽는다."""
    cache = SRC_DIR / f"{owner}__{repo}__{sha[:12]}"
    done = cache / ".complete"
    if not done.exists():
        url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}"
        with requests.get(url, headers=headers, stream=True, timeout=600) as r:
            r.raise_for_status()
            with tarfile.open(fileobj=r.raw, mode="r|gz") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                    if not (rel.endswith((".py", ".pyi")) or rel.rsplit("/", 1)[-1] in DIST_MARKERS):
                        continue
                    dst = cache / rel
                    try:
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes(tf.extractfile(m).read())
                    except OSError:
                        continue                 # 윈도우에서 쓸 수 없는 파일 이름(역슬래시 등) — 그 파일만 건너뛴다
        cache.mkdir(parents=True, exist_ok=True)  # .py가 하나도 없는 저장소(다른 언어)여도 완료 표시를 남긴다
        done.write_text("ok")
    files = {}
    for p in cache.rglob("*"):
        if p.is_file() and p.name != ".complete":
            try:
                files[p.relative_to(cache).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                # 백신이 읽는 도중 격리한 파일 등(impacket 예제 스크립트 — Microsoft Defender). 빼면 조용히 사라지므로
                # 문법 오류가 나는 내용(\0)으로 남겨 "읽지 못한 파일"이 되게 한다 → 엔진은 판단 불가로 올린다(D-021)
                files[p.relative_to(cache).as_posix()] = "\0"
    return files


def _path(t, q, strong=True):
    return " → ".join(f"[{lab}] {n}" if lab != "시작" else n for n, lab in path_of(t, q, strong))


def measure(row, headers):
    pkg = row["package_name"]
    answers = [a.strip() for a in row["my_answer_function"].split(";") if a.strip()]
    res = {"answers": answers, "seeds": [], "non_py": [], "modes": {}, "review": []}
    strong, reached, dead, canon = set(), set(), set(), {}
    cand = {"즉시 조치": set(), "판단 불가": set()}
    methods = {"즉시 조치": set(), "판단 불가": set()}
    for c in [x for x in row["fix_commit_url"].split("; ") if x]:
        owner, repo, sha = GH_COMMIT_RE.search(c).groups()
        meta = requests.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", headers=headers, timeout=60).json()
        parent = meta["parents"][0]["sha"]
        old_src, new_src = fetch_source(owner, repo, parent, headers), fetch_source(owner, repo, meta["sha"], headers)
        old_idx = Index(select_files(old_src, pkg))
        new_idx = Index(select_files(new_src, pkg))
        seeds = set()
        for f in meta.get("files", []):
            fn = f["filename"]
            if not fn.endswith(".py"):
                if is_foreign_source(fn):            # 파이썬 밖 프로그램 소스만(문서·데이터는 판단을 바꾸지 않음, D-033)
                    res["non_py"].append(fn)
                continue
            patch = f.get("patch") or diff_patch(old_src.get(f.get("previous_filename", fn), ""), new_src.get(fn, ""))
            if fn in old_idx.unnamed:            # 모듈 이름을 못 붙여 색인에서 빠진 파일 — 시작점을 잃는다(D-027: 여유 있음 금지)
                res.setdefault("unnamed_seed_files", []).append(fn)
            # 지운·바꾼 줄, 정의 안에 끼어든 추가 줄, 고친 후 쪽에서 고치기 전에도 있던 정의(patch_seeds)
            seeds |= patch_seeds(old_idx, new_idx, f.get("previous_filename", fn), fn, patch,
                                 old_side=f["status"] != "added")
        res["seeds"] += sorted(seeds)
        for a in answers:                        # 정답 이름을 고치기 전 소스의 실제 정의로 맞춘다
            q = old_idx.resolve(a) or new_idx.resolve(a)
            if q and q in old_idx.defs:
                canon.setdefault(a, q)
        t = trace(old_idx, seeds)
        res.setdefault("default_enabled", [])
        res["default_enabled"] += [f"{v} ← {q}" for v, q in default_enabled(old_idx, t, seeds)]
        strong |= set(t.strong)
        reached |= set(t.reached)
        dead |= set(t.dead_ends)
        ep = entry_points(old_idx, t)
        res["unparsed"] = sorted(set(res.get("unparsed", [])) | set(ep["unparsed"]))
        for g in cand:
            cand[g] |= {q for k in ("classes", "factories", "functions") for q in ep[g][k]}
            methods[g] |= set(ep[g]["method_names"])
        # 정답 보강용: 즉시 조치로 찾았는데 정답에 없는 이름 — 경로가 짧은 순
        answer_defs = set(canon.values())
        extra = sorted((q for q in public_names(old_idx, t.strong) if q not in answer_defs),
                       key=lambda q: (t.strong[q][0], q))
        res["review"] += [{"name": q, "depth": t.strong[q][0], "path": _path(t, q)} for q in extra[:REVIEW_PER_CASE]]
        res.setdefault("weak_why", {})
        for a, q in canon.items():
            if q in t.reached and q not in t.strong:
                res["weak_why"][a] = {"우연 의심": is_coincidental(t, q), "경로": _path(t, q, strong=False)}
    res["unresolved_answers"] = [a for a in answers if a not in canon]
    for grade, pool in (("즉시 조치", strong), ("즉시+판단 불가", reached)):
        found = [a for a, q in canon.items() if q in pool]
        res["modes"][grade] = {"found": found, "missed": [a for a in canon if a not in found]}
    res["coincidental"] = [a for a, w in res.get("weak_why", {}).items() if w["우연 의심"]]
    # 기본 활성이면 패키지를 쓰는 사용자 전부가 즉시 조치 — 정답 이름도 모두 즉시 조치로 센다(따로 표시)
    if res.get("default_enabled"):
        res["modes"]["즉시 조치(기본 활성 반영)"] = {"found": list(canon), "missed": []}
    res["candidates"] = {g: len(v) for g, v in cand.items()}
    res["method_names"] = {g: len(v) for g, v in methods.items()}
    res["dead_ends"] = sorted(dead)
    return res


def _measure_timed(row, headers, features=None):
    """measure + 걸린 시간(초). 동시 실행 때는 자식 프로세스에 규칙 스위치(--off/--on)를 그대로 넘긴다."""
    import time
    if features:
        entrypoints.FEATURES.update(dict(features))
    t0 = time.time()
    r = measure(row, headers)
    r["seconds"] = round(time.time() - t0, 1)
    return r


def write_review(results):
    lines = ["# 정답 보강 검토 목록", "",
             "코드 추적이 **즉시 조치**(확정 호출로만 이어짐)로 찾았는데 정답(`eval/candidates.csv`)에 없는 공개 이름.",
             f"건마다 경로가 짧은 순으로 최대 {REVIEW_PER_CASE}개. 정답에 넣을지는 사람이 판단한다(정답 파일은 사람만 고친다).",
             "넣으면 note에 `코드 추적에서 발견`을 붙인다. 넣지 않을 이름이면 코드가 잘못 이은 것인지 확인한다.", ""]
    for n, r in sorted(results.items(), key=lambda x: int(x[0])):
        if not r["review"]:
            continue
        lines += [f"## {int(n):02d}. {r['package']}", ""]
        for x in r["review"]:
            lines.append(f"- [ ] `{x['name']}` (깊이 {x['depth']})  \n  {x['path']}")
        lines.append("")
    (OUT_DIR / "review.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with open(CANDIDATES_PATH, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    args = sys.argv[1:]
    out_name = next((a.split("=", 1)[1] for a in args if a.startswith("--out=")), None)
    args = [a for a in args if not a.startswith("--out=")]
    for a in [a for a in args if a.startswith(("--off", "--on"))]:
        for name in a.split("=", 1)[1].split(","):
            entrypoints.FEATURES[name] = a.startswith("--on")
        args.remove(a)
    print("규칙:", ", ".join(f"{k}={'켬' if v else '끔'}" for k, v in entrypoints.FEATURES.items()))
    jobs = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--jobs=")), 1)
    args = [a for a in args if not a.startswith("--jobs=")]
    picks = [int(a) for a in args] or range(1, len(rows) + 1)
    headers = github_headers()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / f"{out_name or 'result'}.json"
    results = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
    if jobs > 1:
        # 건마다 따로 돌려 동시에 잰다. 오래 걸린 건부터 넣어야 끝 무렵 큰 건 하나만 혼자 도는 일이 없다 —
        # 지난 결과의 건별 시간(seconds), 없으면 판단 불가 후보 수로 가늠한다
        prev = {}
        for p in sorted(OUT_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime):
            try:
                for k, v in json.loads(p.read_text(encoding="utf-8")).items():
                    if isinstance(v, dict) and "candidates" in v:
                        prev[k] = v.get("seconds") or v["candidates"].get("판단 불가", 0) / 1000
            except (ValueError, AttributeError):
                continue
        picks = sorted(picks, key=lambda n: -prev.get(str(n), 0))
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(max_workers=jobs) as ex:
            futs = {n: ex.submit(_measure_timed, rows[n - 1], headers, list(entrypoints.FEATURES.items())) for n in picks}
            done = {n: f.result() for n, f in futs.items()}
    for n in picks:
        row = rows[n - 1]
        r = done[n] if jobs > 1 else _measure_timed(row, headers)
        results[str(n)] = {"package": row["package_name"], **r}
        out_path.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        a, u = len(r["answers"]), len(r["unresolved_answers"])
        s, w = (len(r["modes"][g]["found"]) for g in ("즉시 조치", "즉시+판단 불가"))
        print(f"{n:02d} {row['package_name']:<24} 고친정의 {len(r['seeds'])} 정답 {a}(못맞춤 {u})  "
              f"즉시조치로 찾음 {s}/{a - u}  판단불가까지 {w}/{a - u}(우연 의심 {len(r['coincidental'])})  "
              f"후보 즉시 {r['candidates']['즉시 조치']} 판단불가 {r['candidates']['판단 불가']}  막힘 {len(r['dead_ends'])}"
              + (f"  읽지 못한 파일 {len(r['unparsed'])}" if r.get("unparsed") else "")
              + (f"  이름 못 붙인 수정 파일 {len(r['unnamed_seed_files'])}" if r.get("unnamed_seed_files") else "")
              + (f"  .py밖 {len(r['non_py'])}" if r["non_py"] else ""), flush=True)
    if not out_name:                             # 동시 실행 때 검토 목록이 서로 덮어쓰지 않게 기본 실행에서만
        write_review(results)
    summarize(results)


def summarize(results):
    """범위 안(.py 수정이 있는) 건 전체 합계 — 단계별 비교용 한 줄."""
    import statistics as st
    ins = [v for v in results.values() if v["seeds"]]
    A = sum(len(v["answers"]) - len(v["unresolved_answers"]) for v in ins)
    s = sum(len(v["modes"]["즉시 조치"]["found"]) for v in ins)
    sd = sum(len(v["modes"].get("즉시 조치(기본 활성 반영)", v["modes"]["즉시 조치"])["found"]) for v in ins)
    de = [v["package"] for v in ins if v.get("default_enabled")]
    w = sum(len(v["modes"]["즉시+판단 불가"]["found"]) for v in ins)
    c = sum(len(v["coincidental"]) for v in ins)
    cs = [v["candidates"]["즉시 조치"] for v in ins]
    cw = [v["candidates"]["판단 불가"] for v in ins]
    print(f"합계 {len(ins)}건 정답 {A}: 즉시 조치 {s}(기본 활성 반영 {sd}, 기본 활성 {de}) / 판단 불가까지 {w}(우연 의심 {c}, 실제 경로 {w - c}) / "
          f"후보 즉시 중앙 {st.median(cs)} 최대 {max(cs)} · 판단 불가 중앙 {st.median(cw)} 최대 {max(cw)} 합 {sum(cw)}")


if __name__ == "__main__":
    main()
