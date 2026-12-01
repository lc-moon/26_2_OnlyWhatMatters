"""외부 정답 자료 받기·나누기·봉인 (D-024, 계획: docs/외부정답_검증계획.md §2·§8).

    py scripts/external_data.py fetch            자료를 모두 받는다(이미 받은 것은 건너뜀)
    py scripts/external_data.py fetch pycg vul4py 몇 개만
    py scripts/external_data.py split            사전 등록 규칙(씨앗 20261130)으로 나누고 봉인한다
    py scripts/external_data.py status           무더기별 건수만 보인다

- 자료는 OneDrive 밖 EXT(기본 ~/owm-external, 환경변수 OWM_EXTERNAL)에 둔다. 저장소에는 넣지 않는다
- **봉인 자료는 내용을 출력하지 않는다.** 건수와 파일 해시만 남긴다(과적합 방지 — 본시험 전에 아무도 보지 않음)
- 내려받은 코드는 실행하지 않는다. 압축을 풀 때도 .py·.json·.toml·.csv·.txt·.md·.rs·.ml·.yml만 꺼낸다
"""

import csv
import hashlib
import io
import json
import os
import random
import re
import sys
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_osv import github_headers  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXT = Path(os.environ.get("OWM_EXTERNAL", Path.home() / "owm-external"))
RAW, SEALED, SPLITS = EXT / "raw", EXT / "sealed", EXT / "splits"
SEED = 20261130
KEEP_SUFFIXES = (".py", ".pyi", ".json", ".toml", ".csv", ".txt", ".md", ".rs", ".ml", ".yml", ".yaml", ".sh", ".info")
TEST_PATH = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$")

# 고정한 출처(커밋 SHA로 고정할 수 있는 것은 고정)
PYCG_SHA = "b9c8fdfc6ce1b62ed2c3c46a4b6d93b321edcd1f"
CODEQL_SHA = "117209c03510a6197ad0ada8bbce32d402211f32"
CODEQL_DIR = "python/ql/test/experimental/library-tests"
OSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"
SWEBENCH_ROWS = "https://datasets-server.huggingface.co/rows?dataset={ds}&config=default&split=test&offset={off}&length=100"
GHSA_SHAS = Path(os.environ.get("GHSA_SHAS", ""))   # 2025-02 취약 함수 삭제 커밋 목록(조사 때 만든 파일)


def H():
    return github_headers()


def get(url, **kw):
    r = requests.get(url, headers=kw.pop("headers", None) or H(), timeout=kw.pop("timeout", 120), **kw)
    r.raise_for_status()
    return r


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def untar(url, dest, keep_prefixes=None):
    """GitHub 압축본에서 필요한 글자 파일만 꺼낸다(실행 파일·바이너리는 꺼내지 않음, 경로 탈출 막음)."""
    dest.mkdir(parents=True, exist_ok=True)
    with requests.get(url, headers=H(), stream=True, timeout=600) as r:
        r.raise_for_status()
        with tarfile.open(fileobj=r.raw, mode="r|gz") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                if keep_prefixes and not rel.startswith(keep_prefixes):
                    continue
                if not rel.endswith(KEEP_SUFFIXES) and not rel.endswith(".zip"):
                    continue
                out = (dest / rel).resolve()
                if dest.resolve() not in out.parents:
                    continue                     # 경로 탈출(../) 막기
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(tf.extractfile(m).read())
    (dest / ".complete").write_text(datetime.now().isoformat())


def done(path):
    return (path / ".complete").exists()


# ── 받기 ─────────────────────────────────────────────
def fetch_pycg():
    d = RAW / "pycg"
    if not done(d):
        untar(f"https://codeload.github.com/vitsalis/PyCG/tar.gz/{PYCG_SHA}", d, ("evaluation/",))
    return d


def fetch_jarvis():
    d = SEALED / "jarvis_all"                    # macro가 본시험이라 통째로 봉인 폴더에 받고, micro 신규분만 split에서 꺼낸다
    if not done(d):
        untar("https://codeload.github.com/pythonJaRvis/pythonJaRvis.github.io/tar.gz/HEAD", d, ("Jarvis/dataset", "Jarvis/ground_truth"))
    return d


def fetch_headergen():
    d = RAW / "headergen"
    if not done(d):
        untar("https://codeload.github.com/secure-software-engineering/HeaderGen/tar.gz/HEAD", d,
              ("callsites-jupyternb-micro-benchmark/",))
    return d


def fetch_codeql():
    d = SEALED / "codeql"
    if done(d):
        return d
    d.mkdir(parents=True, exist_ok=True)
    base = f"https://api.github.com/repos/github/codeql/contents/{CODEQL_DIR}?ref={CODEQL_SHA}"
    dirs = [x["path"] for x in get(base).json() if x["type"] == "dir" and x["name"].startswith("CallGraph")]
    stack = list(dirs)
    while stack:
        p = stack.pop()
        for x in get(f"https://api.github.com/repos/github/codeql/contents/{p}?ref={CODEQL_SHA}").json():
            if x["type"] == "dir":
                stack.append(x["path"])
            elif x["name"].endswith(KEEP_SUFFIXES + (".ql", ".expected", ".qlref")):
                out = d / x["path"]
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(get(x["download_url"]).content)
    (d / ".complete").write_text(CODEQL_SHA)
    return d


def fetch_pysa():
    d = RAW / "pysa"
    if done(d):
        return d
    d.mkdir(parents=True, exist_ok=True)
    srcs = {"pyrefly_call_graph.rs": ("pyrefly-org/pyrefly", "pyrefly/lib/test/pysa/call_graph.rs"),
            "pyre_callGraphTest.ml": ("meta/pyre-check", "source/interprocedural/test/callGraphTest.ml")}
    pins = {}
    for name, (repo, path) in srcs.items():
        sha = get(f"https://api.github.com/repos/{repo}/commits?path={path}&per_page=1").json()[0]["sha"]
        (d / name).write_bytes(get(f"https://raw.githubusercontent.com/{repo}/{sha}/{path}").content)
        pins[name] = f"{repo}@{sha}"
    (d / "pins.json").write_text(json.dumps(pins, indent=1))
    (d / ".complete").write_text("ok")
    return d


def fetch_patcheval():
    d = RAW / "patcheval"
    if not done(d):
        d.mkdir(parents=True, exist_ok=True)
        data = get("https://raw.githubusercontent.com/bytedance/PatchEval/main/patcheval/datasets/patcheval_verified.json").json()
        py = [x for x in data if x.get("programming_language") == "Python"]
        (d / "patcheval_python.json").write_text(json.dumps(py, ensure_ascii=False, indent=1), encoding="utf-8")
        (d / ".complete").write_text("ok")
    return d


def fetch_vul4py():
    d = SEALED / "vul4py"
    if not done(d):
        untar("https://codeload.github.com/tabudz/vul4py/tar.gz/HEAD", d, ("dataset/",))
    return d


def fetch_bugsinpy():
    d = SEALED / "bugsinpy_all"                  # 일부가 예비(봉인)라 통째로 봉인 폴더에 받는다
    if not done(d):
        untar("https://codeload.github.com/soarsmu/BugsInPy/tar.gz/HEAD", d, ("projects/",))
    return d


def fetch_pybughive():
    d = RAW / "pybughive"
    if not done(d):
        d.mkdir(parents=True, exist_ok=True)
        (d / "pybughive_current.json").write_bytes(
            get("https://raw.githubusercontent.com/pybughive/pybughive/HEAD/dataset/pybughive_current.json").content)
        (d / ".complete").write_text("ok")
    return d


def fetch_swebench():
    d = SEALED / "swebench_verified"
    if done(d):
        return d
    d.mkdir(parents=True, exist_ok=True)
    for ds in ("princeton-nlp%2FSWE-bench_Verified", "SWE-bench%2FSWE-bench_Verified"):
        try:
            rows, off = [], 0
            while True:
                j = requests.get(SWEBENCH_ROWS.format(ds=ds, off=off), timeout=120).json()
                batch = [r["row"] for r in j.get("rows", [])]
                rows += batch
                off += len(batch)
                if not batch or off >= j.get("num_rows_total", 0):
                    break
            if rows:
                break
        except (requests.RequestException, ValueError, KeyError):
            continue
    (d / "rows.json").write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    (d / ".complete").write_text("ok")
    return d


def fetch_osv():
    d = RAW / "osv"
    if not done(d):
        d.mkdir(parents=True, exist_ok=True)
        with requests.get(OSV_URL, stream=True, timeout=600) as r:
            r.raise_for_status()
            with open(d / "PyPI_all.zip", "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    f.write(chunk)
        (d / ".complete").write_text(datetime.now().isoformat())
    return d


def fetch_ghsa_history():
    """2025-02에 GitHub 봇이 지운 취약 함수 기록을, 지운 커밋의 diff에서 되살린다. 결과는 봉인 폴더에 통째로 둔다
    (절반이 본시험이라 — A 절반만 split에서 꺼낸다)."""
    d = SEALED / "ghsa_history"
    if done(d):
        return d
    if not GHSA_SHAS.is_file():
        raise SystemExit("GHSA_SHAS 환경변수로 삭제 커밋 목록 파일을 주어야 한다")
    d.mkdir(parents=True, exist_ok=True)
    out = {}
    for line in GHSA_SHAS.read_text().split("\n"):
        sha = line.split()[0] if line.strip() else ""
        if not sha:
            continue
        for f in get(f"https://api.github.com/repos/github/advisory-database/commits/{sha}").json().get("files", []):
            m = re.search(r"(GHSA-[\w-]+)\.json$", f["filename"])
            if not m or not f.get("patch"):
                continue
            removed = "\n".join(l[1:] for l in f["patch"].splitlines() if l.startswith("-") and not l.startswith("---"))
            funcs = re.findall(r'"([^"]+)"', " ".join(re.findall(r'"affected_functions"\s*:\s*\[(.*?)\]', removed, re.S)))
            if funcs:
                out.setdefault(m.group(1), {"path": f["filename"], "functions": []})["functions"] += funcs
    (d / "affected_functions.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    (d / ".complete").write_text("ok")
    return d


FETCHERS = {"pycg": fetch_pycg, "jarvis": fetch_jarvis, "headergen": fetch_headergen, "codeql": fetch_codeql,
            "pysa": fetch_pysa, "patcheval": fetch_patcheval, "vul4py": fetch_vul4py, "bugsinpy": fetch_bugsinpy,
            "pybughive": fetch_pybughive, "swebench": fetch_swebench, "osv": fetch_osv, "ghsa": fetch_ghsa_history}


# ── 나누기·봉인 ──────────────────────────────────────
def osv_index():
    """새로 받은 OSV PyPI 덤프 → {id: 항목}, 별칭 묶음 {id: {같은 취약점 id들}}."""
    entries = {}
    with zipfile.ZipFile(RAW / "osv" / "PyPI_all.zip") as zf:
        for n in zf.namelist():
            e = json.loads(zf.read(n))
            entries[e["id"]] = e
    groups = {}
    for i, e in entries.items():
        g = {i, *e.get("aliases", [])}
        for a in list(g):
            g |= groups.get(a, set())
        for a in g:
            groups[a] = g
    return entries, groups


def ids_of(x, groups):
    return groups.get(x, {x})


def our20():
    rows = list(csv.DictReader(open(ROOT / "eval" / "candidates.csv", encoding="utf-8-sig")))
    return {r["osv_id"] for r in rows} | {r["cve_alias"] for r in rows if r["cve_alias"]}, {r["package_name"].lower() for r in rows}


def commit_urls(e):
    return [r["url"] for r in e.get("references", []) if r.get("type") in ("FIX", "WEB") and re.search(r"github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40}", r["url"])]


def changes_tests(url):
    m = re.search(r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})", url)
    try:
        files = get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/commits/{m.group(3)}").json().get("files", [])
    except requests.RequestException:
        return False
    return any(TEST_PATH.search(f["filename"]) and f["filename"].endswith(".py") for f in files)


def write_split(name, split, items):
    """무더기 하나를 쓴다. sealed·reserve는 봉인 폴더로 가고, 출력·manifest에는 건수와 해시만 남긴다."""
    base = (SEALED if split in ("sealed", "reserve") else SPLITS) / split
    base.mkdir(parents=True, exist_ok=True)
    p = base / f"{name}.json"
    p.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"split": split, "count": len(items), "file": str(p), "sha256": sha256(p)}


def split():
    rng = random.Random(SEED)
    entries, groups = osv_index()
    ours, our_pkgs = our20()
    our_ids = set().union(*(ids_of(i, groups) for i in ours))
    manifest = {"seed": SEED, "created": datetime.now().isoformat(), "datasets": {}}
    M = manifest["datasets"]

    # 1) 본시험 쪽 CVE 묶음부터 정한다(겹치면 본시험 우선)
    vul = list(csv.DictReader(open(SEALED / "vul4py" / "dataset" / "vul4py.csv", encoding="utf-8")))
    vul = [r for r in vul if not (ids_of(r["vuln_id"], groups) & our_ids)]
    M["vul4py"] = write_split("vul4py", "sealed", vul)
    sealed_ids = set().union(*(ids_of(r["vuln_id"], groups) for r in vul)) if vul else set()

    ghsa = json.loads((SEALED / "ghsa_history" / "affected_functions.json").read_text(encoding="utf-8"))
    ghsa = {k: v for k, v in ghsa.items() if k in entries or any(a in entries for a in ids_of(k, groups))}  # PyPI만
    keys = sorted(k for k in ghsa if not (ids_of(k, groups) & our_ids))
    rng.shuffle(keys)
    half = len(keys) // 2
    ghsa_b = [{"id": k, **ghsa[k]} for k in keys[half:]]
    M["ghsa_b"] = write_split("ghsa_b", "sealed", ghsa_b)
    sealed_ids |= set().union(*(ids_of(x["id"], groups) for x in ghsa_b)) if ghsa_b else set()

    # 2) 새 CVE 묶음: 2026년 공개, GitHub 수정 커밋, 그 커밋이 시험 파일을 바꿈, 정답 20건 제외
    pool = sorted(i for i, e in entries.items()
                  if e.get("published", "").startswith("2026") and not e.get("withdrawn") and not i.startswith("MAL-")
                  and commit_urls(e) and not (ids_of(i, groups) & our_ids))
    seen_group, uniq = set(), []
    for i in pool:                                 # 같은 취약점의 별칭 항목은 하나만
        g = frozenset(ids_of(i, groups))
        if g not in seen_group:
            seen_group.add(g)
            uniq.append(i)
    a_order = uniq[:]
    rng.shuffle(a_order)
    new_a = []
    for i in a_order:
        if len(new_a) == 30:
            break
        if ids_of(i, groups) & sealed_ids:
            continue
        if any(changes_tests(u) for u in commit_urls(entries[i])):
            new_a.append(i)
    pkg = lambda i: {a["package"]["name"].lower() for a in entries[i].get("affected", []) if a.get("package")}
    patch = json.loads((RAW / "patcheval" / "patcheval_python.json").read_text(encoding="utf-8"))
    mock_pkgs = our_pkgs | set().union(*(pkg(i) for i in new_a)) | {x["repo"].split("/")[-1].lower() for x in patch}
    rest = sorted((i for i in uniq if i not in new_a), key=lambda i: entries[i].get("published", ""), reverse=True)
    rest = sorted(rest, key=lambda i: bool(pkg(i) & mock_pkgs))   # 처음 보는 패키지 먼저(같은 조건이면 최근 순 유지)
    new_b = []
    for i in rest:
        if len(new_b) == 30:
            break
        if any(changes_tests(u) for u in commit_urls(entries[i])):
            new_b.append(i)
    M["newcve_b"] = write_split("newcve_b", "sealed", [{"id": i, "commits": commit_urls(entries[i]), "packages": sorted(pkg(i))} for i in new_b])
    sealed_ids |= set().union(*(ids_of(i, groups) for i in new_b)) if new_b else set()
    M["newcve_a"] = write_split("newcve_a", "mock", [{"id": i, "commits": commit_urls(entries[i]), "packages": sorted(pkg(i))} for i in new_a])

    # 3) 모의고사 CVE 묶음(본시험과 겹치면 뺌)
    ghsa_a = [{"id": k, **ghsa[k]} for k in keys[:half] if not (ids_of(k, groups) & sealed_ids)]
    M["ghsa_a"] = write_split("ghsa_a", "mock", ghsa_a)
    patch = [x for x in patch if not (ids_of(x["cve_id"], groups) & (sealed_ids | our_ids))]
    M["patcheval"] = write_split("patcheval", "mock", patch)

    # 4) 일반 버그 자료
    bugs = []
    for info in sorted((SEALED / "bugsinpy_all" / "projects").glob("*/bugs/*/bug.info")):
        bugs.append({"project": info.parts[-4], "bug": info.parts[-2]})
    practice = [b for b in bugs if b["project"].lower() in ("scrapy", "tornado")]
    others = [b for b in bugs if b not in practice]
    rng.shuffle(others)
    M["bugsinpy_practice"] = write_split("bugsinpy_practice", "practice", practice)
    M["bugsinpy_mock"] = write_split("bugsinpy_mock", "mock", others[: len(others) // 2])
    M["bugsinpy_reserve"] = write_split("bugsinpy_reserve", "reserve", others[len(others) // 2:])
    hive = json.loads((RAW / "pybughive" / "pybughive_current.json").read_text(encoding="utf-8"))
    M["pybughive"] = {"split": "mock", "count": len(hive) if isinstance(hive, list) else len(hive.get("projects", hive)),
                      "file": str(RAW / "pybughive" / "pybughive_current.json")}
    swe = json.loads((SEALED / "swebench_verified" / "rows.json").read_text(encoding="utf-8"))
    order = sorted(r["instance_id"] for r in swe)
    rng.shuffle(order)
    M["swebench_test"] = write_split("swebench_test", "sealed", order[:50])
    M["swebench_reserve"] = write_split("swebench_reserve", "reserve", order[50:])

    # 5) 호출 관계 벤치마크(무더기는 자료 단위로 정해져 있다 — §2 표)
    M["pycg_micro"] = {"split": "practice", "dir": str(RAW / "pycg" / "evaluation" / "micro-benchmark")}
    M["pycg_macro"] = {"split": "practice(개발 배치)·mock(보류 배치)", "dir": str(RAW / "pycg" / "evaluation" / "macro-benchmark")}
    M["headergen_new"] = {"split": "mock", "dir": str(RAW / "headergen")}
    M["pysa"] = {"split": "mock", "dir": str(RAW / "pysa")}
    M["jarvis"] = {"split": "micro 신규 mock · macro sealed", "dir": str(SEALED / "jarvis_all")}
    M["codeql"] = {"split": "sealed", "dir": str(SEALED / "codeql"),
                   "files": sum(1 for p in (SEALED / "codeql").rglob("*") if p.is_file())}
    M["opened_sealed_files"] = []                  # 변환기 개발 때문에 연 본시험 파일(점수에서 뺀다)
    SPLITS.mkdir(parents=True, exist_ok=True)
    (SPLITS / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    status()


def status():
    m = json.loads((SPLITS / "manifest.json").read_text(encoding="utf-8"))
    print(f"씨앗 {m['seed']} · 만든 때 {m['created'][:16]}")
    for name, v in m["datasets"].items():
        if isinstance(v, dict):
            print(f"  {name:20s} {v['split']:32s} {v.get('count', v.get('files', '')):>5}")


def export_mock():
    """봉인 폴더 안에 함께 든 모의고사 몫만 봉인 밖(splits/mock)으로 꺼낸다(12/1 사용자 승인).
    0단계에서 BugsInPy·Jarvis 원본을 통째로 봉인해 모의고사 몫의 상세 정보까지 갇혔다. 예비·본시험 몫은 읽지 않고,
    출력은 건수만 남긴다.
    - BugsInPy: splits/mock/bugsinpy_mock.json의 (프로젝트, 버그 번호)만 — project.info·bug.info·run_test.sh 글자 그대로
    - Jarvis: 작은 예제 중 PyCG 작은 예제와 내용이 다른 사례(신규)만 — 큰 예제(macro, 본시험)는 건드리지 않는다"""
    out = []
    root = SEALED / "bugsinpy_all" / "projects"
    for x in json.loads((SPLITS / "mock" / "bugsinpy_mock.json").read_text(encoding="utf-8")):
        proj, bug = root / x["project"], root / x["project"] / "bugs" / str(x["bug"])
        item = {**x}
        for name, path in (("project.info", proj / "project.info"), ("bug.info", bug / "bug.info"), ("run_test.sh", bug / "run_test.sh")):
            item[name] = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
        out.append(item)
    M = {"bugsinpy_mock_detail": write_split("bugsinpy_mock_detail", "mock", out)}
    print(f"BugsInPy 모의고사 몫 {len(out)}건 → splits/mock/bugsinpy_mock_detail.json "
          f"(bug.info 없음 {sum(1 for i in out if not i['bug.info'])})")

    def key(d):
        return tuple(sorted((q.relative_to(d).as_posix(), q.read_text(encoding="utf-8", errors="replace").strip()) for q in d.rglob("*.py")))
    pycg = {key(cg.parent) for cg in (RAW / "pycg" / "evaluation" / "micro-benchmark" / "snippets").rglob("callgraph.json")}
    jroot = SEALED / "jarvis_all"
    micro = [cg.parent for cg in jroot.rglob("callgraph.json") if "macro" not in cg.relative_to(jroot).as_posix().lower()]
    dest = SPLITS / "mock" / "jarvis_micro_new"
    n = 0
    for d in micro:
        if key(d) in pycg:
            continue
        rel = d.relative_to(jroot)
        for q in list(d.rglob("*.py")) + [d / "callgraph.json"]:
            t = dest / rel / q.relative_to(d)
            t.parent.mkdir(parents=True, exist_ok=True)
            t.write_bytes(q.read_bytes())
        n += 1
    print(f"Jarvis 작은 예제 {len(micro)}개 중 PyCG와 내용이 다른 신규 {n}개 → splits/mock/jarvis_micro_new/")


def main():
    args = sys.argv[1:]
    if args and args[0] == "export-mock":
        export_mock()
        return
    if not args or args[0] not in ("fetch", "split", "status"):
        print(__doc__)
        return
    if args[0] == "fetch":
        for name in args[1:] or [k for k in FETCHERS if k != "ghsa" or GHSA_SHAS.is_file()]:
            print(f"받는 중: {name}", flush=True)
            p = FETCHERS[name]()
            print(f"  → {p}", flush=True)
    elif args[0] == "split":
        split()
    else:
        status()


if __name__ == "__main__":
    main()
