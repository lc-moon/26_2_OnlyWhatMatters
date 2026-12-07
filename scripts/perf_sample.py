"""성과 측정 — 실제 공개 저장소에서 우리 도구가 판정을 얼마나 덜어 주나.

    py scripts/perf_sample.py collect [--pages=2]   DB 항목이 있는 패키지마다 GitHub 코드 검색 → 후보 → 100개 뽑기
    py scripts/perf_sample.py redraw                 모은 후보에서 도구가 읽지 않는 파일 이름을 빼고 다시 뽑기
    py scripts/perf_sample.py judge [--jobs=4]      뽑은 저장소를 받아 판정(즉시 조치/판단 불가/여유 있음) → 소스 삭제
    py scripts/perf_sample.py report                분포 표와 여유 있음 표본(사람 확인용) 목록

뽑는 기준(A):
- DB 항목이 있는 취약점의 취약 버전을 requirements*.txt에 `==`로 고정한 저장소만(버전이 확정돼야 판정이 의미 있다)
- 포크, 같은 파일을 그대로 복사한 저장소(파일 내용이 같음), 패키지 자체의 복사본(저장소 이름 = 패키지 이름), archived는 뺀다
- 고정 씨앗으로 패키지 순서와 후보 순서를 섞고, 패키지마다 한 개씩 돌아가며 뽑는다(패키지당 최대 10개, 모두 100개).
  검색 결과는 GitHub의 관련도 순이라 '전체 GitHub에서 무작위'는 아니다 — 검색에 걸린 후보 안에서 무작위다

보안: 받은 파일은 실행하지 않는다. .py와 의존성 파일만 풀어 ast·텍스트로 읽고, 판정이 끝나면 지운다.
결과에는 판정·경로만 남긴다(소스 없음).
"""

import hashlib
import io
import json
import random
import re
import shutil
import sys
import tarfile
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyze_osv import github_headers  # noqa: E402
from onlywhatmatters import __main__ as M, deps, matcher, osvdb, usercode  # noqa: E402

OUT = Path.home() / "owm-external" / "work" / "perf"
SEED = 20261207
TOTAL, PER_PKG = 100, 10
FETCH_PER_PKG, CAND_PER_PKG = 100, 40     # 패키지마다 내용까지 받아 볼 검색 결과 수, 모을 후보 수
MAX_FILE = 1_000_000                      # 이보다 큰 파일은 풀지 않는다(생성된 코드·데이터)
def tool_reads(path):
    """우리 도구가 읽는 requirements 파일 이름인가(deps.find_dependency_files와 같은 규칙).
    GitHub의 filename: 검색은 'auto-requirements.txt'처럼 이름 끝만 같아도 걸린다 — 그런 저장소는 도구가 아니라
    파일 이름을 재게 되므로 뺀다"""
    name = path.rsplit("/", 1)[-1].lower()
    return name.startswith("requirements") and name.endswith(".txt")


DEP_NAME = re.compile(r"^(requirements.*\.txt|pyproject\.toml|uv\.lock|poetry\.lock|pylock(\..*)?\.toml)$", re.I)


def db_packages():
    """DB 항목(data/records)이 있는 패키지 → 그 항목들의 취약점 ID 합."""
    out = {}
    for e in usercode.load_entries():
        out.setdefault(deps.normalize(e["package"]), set()).update(e["vuln_ids"])
    return out


def search(q, page, h):
    """GitHub 코드 검색 한 쪽. 코드 검색은 분당 10회라 6.5초씩 쉰다. 2차 한도(403/429)면 기다렸다 다시."""
    for _ in range(5):
        r = requests.get("https://api.github.com/search/code", headers=h, params={"q": q, "per_page": 100, "page": page}, timeout=60)
        time.sleep(6.5)
        if r.status_code in (403, 429):
            time.sleep(int(r.headers.get("Retry-After", 60)))
            continue
        if r.status_code == 422:          # 1,000개 넘는 쪽 등
            return []
        r.raise_for_status()
        return r.json().get("items", [])
    return []


def raw_url(html_url):
    # https://github.com/o/r/blob/<커밋>/경로 → https://raw.githubusercontent.com/o/r/<커밋>/경로
    return html_url.replace("https://github.com/", "https://raw.githubusercontent.com/", 1).replace("/blob/", "/", 1)


def pinned_hits(text, pkg, recs):
    """requirements 내용에서 pkg의 `==` 고정 버전과, 그 버전이 걸리는 DB 항목 취약점 ID들."""
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "requirements.txt"
        p.write_text(text, encoding="utf-8", errors="replace")
        try:
            rows = deps.parse_requirements(p, Path(d))
        except Exception:
            return None, []
    for r in rows or []:
        if r.name == pkg and r.version:
            hit = sorted({rec["id"] for rec in recs if matcher.affects(rec, pkg, r.version, deps.normalize)})
            return r.version, hit
    return None, []


def cmd_collect(args):
    pages = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--pages=")), 2)
    OUT.mkdir(parents=True, exist_ok=True)
    h = github_headers()
    pkgs = db_packages()
    db = osvdb.load(only=set(pkgs))
    cand_path = OUT / "candidates.json"
    cands = json.loads(cand_path.read_text(encoding="utf-8")) if cand_path.exists() else {}
    seen_hash = {c["hash"] for cs in cands.values() for c in cs}
    for n, (pkg, ids) in enumerate(sorted(pkgs.items()), 1):
        if pkg in cands:
            continue
        # DB 항목이 있는 취약점의 OSV 기록(ID 또는 별칭이 겹치는 것)
        recs = [r for r in db.vulns.get(pkg, []) if ({r["id"], *r.get("aliases", [])} & ids)]
        found, looked, repos = [], 0, set()
        for page in range(1, pages + 1):
            items = search(f'"{pkg}" filename:requirements.txt', page, h)
            for it in items:
                if looked >= FETCH_PER_PKG or len(found) >= CAND_PER_PKG:
                    break
                repo = it["repository"]
                name = repo["full_name"]
                if repo.get("fork") or name in repos or deps.normalize(repo["name"]) == pkg or not tool_reads(it["path"]):
                    continue
                looked += 1
                try:
                    r = requests.get(raw_url(it["html_url"]), timeout=30)
                except requests.RequestException:
                    continue
                if r.status_code != 200 or len(r.content) > MAX_FILE:
                    continue
                digest = hashlib.sha256(r.content).hexdigest()
                if digest in seen_hash:       # 같은 파일을 그대로 복사한 저장소
                    continue
                version, hit = pinned_hits(r.text, pkg, recs)
                if not hit:
                    continue
                commit = it["html_url"].split("/blob/", 1)[1].split("/", 1)[0]
                seen_hash.add(digest)
                repos.add(name)
                found.append({"repo": name, "path": it["path"], "commit": commit, "package": pkg,
                              "version": version, "vuln_ids": hit, "hash": digest})
            if len(items) < 100 or looked >= FETCH_PER_PKG or len(found) >= CAND_PER_PKG:
                break
        cands[pkg] = found
        cand_path.write_text(json.dumps(cands, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[{n}/{len(pkgs)}] {pkg}: 후보 {len(found)} (내용 확인 {looked})", flush=True)
    draw(cands, h)


def cmd_redraw(args):
    """모은 후보에서 도구가 읽지 않는 파일 이름을 빼고 다시 뽑는다(검색은 다시 하지 않음)."""
    cands = json.loads((OUT / "candidates.json").read_text(encoding="utf-8"))
    before = sum(len(v) for v in cands.values())
    cands = {p: [c for c in v if tool_reads(c["path"])] for p, v in cands.items()}
    print(f"후보 {before} → {sum(len(v) for v in cands.values())} (도구가 읽지 않는 파일 이름 뺌)")
    (OUT / "candidates.json").write_text(json.dumps(cands, ensure_ascii=False, indent=1), encoding="utf-8")
    draw(cands, github_headers())


def archived(name, h):
    r = requests.get(f"https://api.github.com/repos/{name}", headers=h, timeout=30)
    return r.status_code != 200 or r.json().get("archived", False)


def draw(cands, h):
    """고정 씨앗으로 섞고, 패키지마다 한 개씩 돌아가며 뽑는다(패키지당 최대 PER_PKG, 모두 TOTAL)."""
    rng = random.Random(SEED)
    order = sorted(p for p in cands if cands[p])
    rng.shuffle(order)
    pools = {p: rng.sample(cands[p], len(cands[p])) for p in order}
    picked, taken, used_repos = [], {p: 0 for p in order}, set()
    while len(picked) < TOTAL and any(pools[p] and taken[p] < PER_PKG for p in order):
        for p in order:
            while pools[p] and taken[p] < PER_PKG and len(picked) < TOTAL:
                c = pools[p].pop(0)
                if c["repo"] in used_repos or archived(c["repo"], h):
                    continue
                picked.append(c)
                taken[p] += 1
                used_repos.add(c["repo"])
                break
    (OUT / "repos.json").write_text(json.dumps(picked, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"뽑음 {len(picked)}개 · 패키지 {sum(1 for p in taken if taken[p])}개 · 후보 {sum(len(v) for v in cands.values())}")


def fetch_tree(c, dest):
    """그 커밋의 저장소 tarball에서 .py와 의존성 파일만 dest에 푼다(실행하지 않음). 경로 밖으로 나가는 이름은 버린다."""
    url = f"https://codeload.github.com/{c['repo']}/tar.gz/{c['commit']}"
    with requests.get(url, stream=True, timeout=120) as r:
        r.raise_for_status()
        with tarfile.open(fileobj=r.raw, mode="r|gz") as tar:
            for m in tar:
                if not m.isfile() or m.size > MAX_FILE:
                    continue
                parts = m.name.split("/")[1:]          # 맨 앞 '저장소-커밋/' 폴더를 뗀다
                if not parts or any(p in ("", "..") for p in parts) or m.name.startswith("/"):
                    continue
                if not (parts[-1].endswith(".py") or DEP_NAME.match(parts[-1])):
                    continue
                out = dest.joinpath(*parts)
                if dest.resolve() not in out.resolve().parents:
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(tar.extractfile(m).read())


def judge_one(c):
    """저장소 하나 판정 → 취약점마다 등급. 받은 소스는 끝나면 지운다."""
    dest = Path(tempfile.mkdtemp(prefix="owm_perf_"))
    try:
        fetch_tree(c, dest)
        dependencies, _ = deps.collect(dest)
        _, _, _, vulnerable, *_ = M.analyze(dest)
        verdicts = M.judge_code(dest, vulnerable, dependencies)
        rows = []
        for (name, rep), res in verdicts.items():
            rows.append({"package": name, "rep": rep, "ids": res.vuln_ids, "grade": res.grade,
                         "has_entry": not any("DB 항목 없음" in f for f in res.floors), "floors": res.floors,
                         # 사용자 코드에서 찾은 곳: 경로·줄·등급·사유만(소스 없음). 판단 불가의 사유가 여기 있을 때가 많다
                         "hits": [[h.path, h.line, h.grade, h.reason] for h in res.hits[:10]]})
        return {**{k: c[k] for k in ("repo", "path", "commit", "package", "version", "vuln_ids")}, "rows": rows}
    except Exception as ex:          # 메시지에 소스가 섞일 수 있어 종류만 남긴다
        return {**{k: c[k] for k in ("repo", "commit", "package")}, "error": type(ex).__name__}
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def cmd_judge(args):
    jobs = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--jobs=")), 4)
    picked = json.loads((OUT / "repos.json").read_text(encoding="utf-8"))
    with ProcessPoolExecutor(jobs) as ex:
        results = list(ex.map(judge_one, picked))
    (OUT / "judged.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"판정 {sum('rows' in r for r in results)} · 오류 {sum('error' in r for r in results)}")


def cmd_report(args):
    results = json.loads((OUT / "judged.json").read_text(encoding="utf-8"))
    from collections import Counter
    target = Counter()   # 뽑은 이유가 된 취약점(DB 항목 있음)의 등급 — 저장소마다 가장 급한 등급 하나
    every = Counter()    # 그 저장소에서 나온 DB 항목 있는 취약점 전부
    safe = []
    order = {usercode.NOW: 0, usercode.UNSURE: 1, usercode.SAFE: 2}
    for r in results:
        if "rows" not in r:
            continue
        mine = [x for x in r["rows"] if x["package"] == r["package"] and set(x["ids"]) & set(r["vuln_ids"]) and x["has_entry"]]
        if mine:
            target[min((x["grade"] for x in mine), key=order.get)] += 1
        for x in r["rows"]:
            if x["has_entry"]:
                every[x["grade"]] += 1
                if x["grade"] == usercode.SAFE:
                    safe.append({"repo": r["repo"], "commit": r["commit"], "package": x["package"], "ids": x["ids"]})
    print("저장소별(뽑은 이유 취약점):", dict(target))
    print("DB 항목 있는 취약점 전부:", dict(every))
    (OUT / "safe_sample.json").write_text(json.dumps(safe, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"여유 있음 {len(safe)}건 → {OUT / 'safe_sample.json'}")


if __name__ == "__main__":
    cmd, rest = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    {"collect": cmd_collect, "redraw": cmd_redraw, "judge": cmd_judge, "report": cmd_report}.get(cmd, lambda a: print(__doc__))(rest)
