"""외부 정답 검증 4단계 — 모의고사(D-024). 엔진은 고치지 않고 숫자만 모은다(최대 3회 중 회차를 인자로 받음).

    py scripts/mock_exam.py run 회차 [자료...] [--jobs N]   자료: newcve_a patcheval ghsa_a pybughive bugsinpy (기본 전부), N개 동시
    py scripts/mock_exam.py report 회차

자료와 지표(계획 §4·§8)
- 사례 지표("누락 의심"): 실행 증거가 부르는 패키지 이름 중 **하나도** 후보(즉시 조치·판단 불가)에 없으면 누락 의심.
  실행 증거 = 수정 커밋이 추가·수정한 시험 함수(회귀 테스트). newcve_a·PatchEval·PyBugHive, BugsInPy는 run_test.sh의 실패 시험도
- 이름 지표: 기록된 취약 함수가 시작점이나 후보에 없으면 누락 의심. ghsa_a(큐레이터 기록), PatchEval(vul_func 위치)
- 누락 의심은 판정 전까지 "의심"이다. 판정은 독립 검토자가 한다(§5)

방법은 측정 스크립트와 같다: 수정 커밋 diff → 시작점(patch_seeds) → 고치기 전 소스에서 추적. 소스는 GitHub 압축본에서
.py만 꺼내고(실행하지 않음), 캐시는 OneDrive 밖 ~/owm-external/work/src/에 둔다. 봉인 폴더는 열지 않는다.
"""

import ast
import json
import re
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import measure_entrypoints as m  # noqa: E402
from analyze_osv import github_headers  # noqa: E402
from external_data import EXT, RAW, SPLITS  # noqa: E402
from onlywhatmatters import entrypoints as ep  # noqa: E402
from onlywhatmatters.entrypoints import (DIST_MARKERS, Index, diff_patch, is_foreign_source,  # noqa: E402
                                         patch_seeds, select_files, trace)

m.SRC_DIR = EXT / "work" / "src"                 # 소스 캐시를 OneDrive 밖으로
WORK = EXT / "work" / "mock"
COMMIT_RE = re.compile(r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})")
DEV = {"tests", "test", "testing"}


def is_test(path):
    parts = path.split("/")
    return any(p in DEV for p in parts[:-1]) or parts[-1].startswith("test_") or parts[-1].endswith("_test.py")


# ── 공통: 수정 커밋 하나 → 시작점·추적 ─────────────────────

def commit_meta(owner, repo, sha, H):
    r = requests.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", headers=H, timeout=60)
    r.raise_for_status()
    return r.json()


def analyze_commit(owner, repo, sha, pkg, H):
    meta = commit_meta(owner, repo, sha, H)
    if not meta.get("parents"):
        return {"error": "부모 커밋 없음"}
    parent = meta["parents"][0]["sha"]
    old_files = m.fetch_source(owner, repo, parent, H)
    new_files = m.fetch_source(owner, repo, meta["sha"], H)
    old_idx = Index(select_files(old_files, pkg))
    changed = [f["filename"] for f in meta.get("files", []) if f["filename"].endswith(".py")]
    # 고친 후 쪽은 바뀐 파일만 색인한다(모듈 이름은 전체 경로로 정함) — 시작점 계산에는 그 파일의 정의 범위만 쓴다
    new_idx = Index({p: s for p, s in new_files.items() if p in changed or p.rsplit("/", 1)[-1] in DIST_MARKERS},
                    all_paths=list(new_files))
    seeds, non_py, other, unnamed, no_patch = set(), [], [], [], []
    for f in meta.get("files", []):
        fn = f["filename"]
        if not fn.endswith(".py"):
            # 파이썬 밖 프로그램 소스는 정보 부족 근거(non_py), 문서·데이터·설정은 기록만(other). 이름으로 빼는 파일은 없다(D-033)
            (non_py if is_foreign_source(fn) else other).append(fn)
            continue
        prev = f.get("previous_filename", fn)
        patch = f.get("patch") or ""
        if not patch:
            # GitHub API는 큰 커밋·큰 파일이면 patch를 비워 준다 → 고치기 전·후 소스로 직접 만든다. 소스도 없으면 기록(판단 불가 근거)
            if prev in old_files or fn in new_files:
                patch = diff_patch(old_files.get(prev, ""), new_files.get(fn, ""))
            else:
                no_patch.append(fn)
                continue
        if fn in old_idx.unnamed:
            unnamed.append(fn)
        seeds |= patch_seeds(old_idx, new_idx, prev, fn, patch, old_side=f["status"] != "added")
    t = trace(old_idx, seeds)
    return {"sha": meta["sha"], "parent": parent, "old_idx": old_idx, "old_files": old_files, "new_files": new_files,
            "trace": t, "seeds": seeds, "non_py": non_py, "other_files": other, "unnamed": unnamed, "no_patch": no_patch, "files": meta.get("files", [])}


def test_funcs(src):
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return {}, None
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.ClassDef):
            for b in n.body:
                if isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and b.name.startswith("test"):
                    out[f"{n.name}.{b.name}"] = b
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test"):
            out[n.name] = n
    return out, tree


def imported(tree, idx=None):
    """시험 모듈의 import → {지역 이름: 절대 경로}. from X import *는 X의 공개 이름으로 풀고(idx가 있을 때),
    모듈 수준 ff = partial(f, ...)·ff = f 별칭도 f로 푼다(모의고사 1회차 판정: black 시험의 ff = partial(black.format_file_in_place))."""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            for a in n.names:
                if a.name == "*" and idx is not None:
                    # 그 모듈의 자기 정의와 다시 내보낸 이름(밑줄로 시작하지 않는 것)
                    for q in idx.members.get(n.module, []):
                        short = q.rsplit(".", 1)[-1]
                        if not short.startswith("_"):
                            out.setdefault(short, q)
                    for name, target in idx.imports.get(n.module, {}).items():
                        if not name.startswith("_"):
                            out.setdefault(name, target)
                    continue
                out[a.asname or a.name] = f"{n.module}.{a.name}"
        elif isinstance(n, ast.Import):
            for a in n.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
    for n in tree.body:                          # 모듈 수준 별칭
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            v = n.value
            if isinstance(v, ast.Call) and (ep._dotted(v.func) or "").rsplit(".", 1)[-1] == "partial" and v.args:
                v = v.args[0]
            d = ep._dotted(v) if isinstance(v, (ast.Name, ast.Attribute)) else None
            if d and d.split(".")[0] in out:
                head, _, rest = d.partition(".")
                out[n.targets[0].id] = out[head] + ("." + rest if rest else "")
    return out


def evidence_names(r, extra=None):
    """수정 커밋이 추가·수정한 시험 함수(와 자료가 지정한 실패 시험 extra=[(경로, 이름)])가 부르는 패키지 이름
    (고치기 전 색인의 정의, 시험 파일 정의 제외)."""
    idx, old, new = r["old_idx"], r["old_files"], r["new_files"]
    names = set()
    want = {}
    for path, qual in extra or []:
        want.setdefault(path, set()).add(qual)
    paths = {f["filename"] for f in r["files"]} | set(want)
    for path in sorted(paths):
        if not (path.endswith(".py") and (is_test(path) or path in want)) or path not in new:
            continue
        nf, tree = test_funcs(new[path])
        if tree is None:
            continue
        of, _ = test_funcs(old.get(path, "")) if path in old else ({}, None)
        changed = [fn for k, fn in nf.items() if k not in of or ast.dump(fn) != ast.dump(of[k]) or k in want.get(path, ())]
        imp = imported(tree, idx)
        setup = setup_attrs(tree, imp)
        for fn in changed:
            cls = next((k.split(".")[0] for k, v in nf.items() if v is fn and "." in k), None)
            for c in ast.walk(fn):
                if not isinstance(c, ast.Call):
                    continue
                d = ep._dotted(c.func)
                if not d:
                    continue
                if d.startswith("self.") and cls and d.split(".")[1] in setup.get(cls, {}):
                    # self.kv(...) — setUp에서 self.kv = KeyValueType(...)로 만든 객체(모의고사 2회차 판정: httpie#5)
                    attr, _, more = d[5:].partition(".")
                    d = setup[cls][attr] + ("." + more if more else "")
                head, _, rest = d.partition(".")
                if head not in imp:
                    continue
                full = imp[head] + ("." + rest if rest else "")
                for cut in range(full.count(".") + 1):   # obj.m()은 앞부분까지 줄여 가며 정의를 찾는다
                    cand = full.rsplit(".", cut)[0] if cut else full
                    q = idx.resolve(cand)
                    if q and q in idx.defs and idx.defs[q].kind != "module" and not is_test(idx.defs[q].path):
                        names.add(q)
                        break
    return names


def setup_attrs(tree, imp):
    """시험 클래스의 setUp·setUpClass·setup_method에서 self(cls).속성 = 이름(...)으로 만든 것 → {클래스: {속성: 이름 경로}}.
    import한 이름에서 시작하는 것만 남긴다."""
    out = {}
    for n in ast.walk(tree):
        if not isinstance(n, ast.ClassDef):
            continue
        attrs = {}
        for b in n.body:
            if not (isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and b.name in ("setUp", "setUpClass", "setup_method", "setup_class")):
                continue
            for a in ast.walk(b):
                if isinstance(a, ast.Assign):
                    v = a.value.func if isinstance(a.value, ast.Call) else a.value
                    d = ep._dotted(v) if isinstance(v, (ast.Name, ast.Attribute)) else None
                    if not d or d.split(".")[0] not in imp:
                        continue
                    for t in a.targets:
                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in ("self", "cls"):
                            attrs[t.attr] = d
        if attrs:
            out[n.name] = attrs
    return out


def grade(q, rs):
    if any(q in r["seeds"] for r in rs):
        return "시작점"
    if any(q in r["trace"].strong for r in rs):
        return "즉시"
    if any(q in r["trace"].reached for r in rs):
        return "판단불가"
    return "없음"


def run_commits(urls, pkg, H):
    rs = []
    for u in urls:
        mm = COMMIT_RE.search(u)
        if not mm:
            continue
        owner, repo, sha = mm.groups()
        try:
            rs.append(analyze_commit(owner, repo.removesuffix(".git"), sha, pkg, H))
        except requests.HTTPError as e:
            rs.append({"error": f"HTTP {e.response.status_code}"})
    return rs


def case_result(rs, extra=None, curated=None):
    """한 사례의 결과(직렬화 가능). extra: 자료가 지정한 실패 시험 [(경로, 이름)], curated: [(이름, 정의 qname 또는 None)]."""
    ok = [r for r in rs if "error" not in r]
    out = {"commits": len(rs), "errors": [r["error"] for r in rs if "error" in r]}
    if not ok:
        out["status"] = "분석 못함"
        return out
    out["seeds"] = sorted(set().union(*(r["seeds"] for r in ok)))
    out["non_py"] = sorted(set().union(*(r["non_py"] for r in ok)))
    out["unnamed"] = sorted(set().union(*(r["unnamed"] for r in ok)))
    out["no_patch"] = sorted(set().union(*(r.get("no_patch", []) for r in ok)))   # 고친 내용을 못 받은 파일(판단 불가 근거)
    out["other_files"] = sorted(set().union(*(r.get("other_files", []) for r in ok)))   # 문서·데이터·설정 변경(기록만)
    out["unparsed"] = sorted(set().union(*(r["old_idx"].unparsed for r in ok)))
    out["candidates"] = {"즉시": len(set().union(*(r["trace"].strong for r in ok))),
                         "판단불가까지": len(set().union(*(r["trace"].reached for r in ok)))}
    names = set().union(*(evidence_names(r, extra) for r in ok))
    ev = {q: grade(q, ok) for q in sorted(names)}
    out["evidence"] = ev
    if curated is not None:
        rank = ["시작점", "즉시", "판단불가", "없음"]
        out["curated"] = {n: (min((grade(x, ok) for x in (q if isinstance(q, tuple) else (q,))), key=rank.index) if q
                              else "이름 못 찾음") for n, q in curated}
    changed_py = {f["filename"] for r in ok for f in r["files"] if f["filename"].endswith(".py")}   # 이름으로 거르지 않음(D-033)
    # 정보 부족 근거(D-033) — 서비스에서는 이 중 하나라도 있으면 "여유 있음"을 내지 않는다. 채점 상태와 따로 남긴다
    out["info_lack"] = [why for why, hit in (
        ("시작점 없음", not out["seeds"]), (".py 밖 소스 변경", out["non_py"]),
        ("고친 파일 못 읽음", changed_py & set(out["unparsed"])), ("고친 내용 못 받음", out["no_patch"]),
        ("고친 파일 모듈 이름 못 붙임", out["unnamed"]), ("라이브러리 소스에 못 읽은 파일", out["unparsed"])) if hit]
    if not out["seeds"] and (changed_py & set(out["unparsed"]) or out["no_patch"]):
        out["status"] = "고친 파일 못 읽음"         # 파이썬 2 등 — 엔진은 읽지 못한 파일이 있으면 판단 불가로 올린다(D-021)
    elif not out["seeds"]:
        out["status"] = "시작점 없음"
    elif ev and all(v == "없음" for v in ev.values()):
        out["status"] = "누락 의심(사례)"
    elif curated is not None and any(v == "없음" for v in out["curated"].values()):
        out["status"] = "누락 의심(이름)"
    elif not ev and curated is None:
        out["status"] = "증거 없음"
    else:
        out["status"] = "통과"
    return out


def resolve_name(rs, dotted):
    """기록된 함수 이름 → 고치기 전 색인의 정의. 앞쪽(배포 이름 등)을 떼어 가며 찾는다."""
    parts = dotted.split(".")
    for r in rs:
        if "error" in r:
            continue
        idx = r["old_idx"]
        for i in range(len(parts)):
            q = idx.resolve(".".join(parts[i:]))
            if q:
                return q
        tops = {m.split(".")[0] for m in idx.trees}
        for t in tops:                           # "core.urlresolvers.reverse"처럼 최상위 패키지 이름을 뺀 기록
            q = idx.resolve(f"{t}.{dotted}")
            if q:
                return q
        cands = [q for q in idx.by_short.get(parts[-1], []) if idx.defs[q].kind != "variable"]
        if len(parts) == 1 and len(cands) == 1:  # 한 단어 이름(DeprecatedPasswordAction)은 패키지에 하나뿐일 때만
            return cands[0]
    return None


# ── 자료별 ────────────────────────────────────────────

def osv_entries():
    out = {}
    with zipfile.ZipFile(RAW / "osv" / "PyPI_all.zip") as zf:
        for n in zf.namelist():
            e = json.loads(zf.read(n))
            out[e["id"]] = e
            for a in e.get("aliases", []):
                out.setdefault(a, e)
    return out


def pkg_of(e):
    return next((a["package"]["name"] for a in e.get("affected", []) if a.get("package", {}).get("ecosystem") == "PyPI"), "")


def commits_of(e):
    return [r["url"] for r in e.get("references", []) if r.get("type") in ("FIX", "WEB") and COMMIT_RE.search(r["url"])]


def cases(name, osv):
    if name == "newcve_a":
        for x in json.loads((SPLITS / "mock" / "newcve_a.json").read_text(encoding="utf-8")):
            yield x["id"], x["commits"], (x["packages"] or [""])[0], None, None
    elif name == "ghsa_a":
        for x in json.loads((SPLITS / "mock" / "ghsa_a.json").read_text(encoding="utf-8")):
            e = osv.get(x["id"], {})
            yield x["id"], commits_of(e), pkg_of(e), x["functions"], None
    elif name == "patcheval":
        for x in json.loads((SPLITS / "mock" / "patcheval.json").read_text(encoding="utf-8")):
            urls = ast.literal_eval(x["patch_url"]) if isinstance(x["patch_url"], str) else x["patch_url"]
            vul = ast.literal_eval(x["vul_func"]) if isinstance(x["vul_func"], str) else x["vul_func"]
            pkg = x["repo"].rstrip("/").rsplit("/", 1)[-1]
            yield x["cve_id"], urls, pkg, [("@" + v["file_path"], v["start_line"], v["end_line"]) for v in vul], None
    elif name == "pybughive":
        for repo in json.loads((RAW / "pybughive" / "pybughive_current.json").read_text(encoding="utf-8")):
            for iss in repo["issues"]:
                urls = [f"https://github.com/{repo['username']}/{repo['repository']}/commit/{c['hash']}" for c in iss["commits"]]
                yield f"{repo['repository']}#{iss['id']}", urls, repo["repository"], None, None
    elif name == "bugsinpy":
        for x in json.loads((SPLITS / "mock" / "bugsinpy_mock_detail.json").read_text(encoding="utf-8")):
            info = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', (x["project.info"] or "") + chr(10) + (x["bug.info"] or "")))
            url = f"{info['github_url'].rstrip('/').removesuffix('.git')}/commit/{info['fixed_commit_id']}"
            yield f"{x['project']}#{x['bug']}", [url], x["project"], None, failing_tests(x["run_test.sh"] or "")


def failing_tests(sh):
    """BugsInPy run_test.sh → [(시험 파일 경로, Class.func 또는 func)]. pytest 노드 ID와 unittest 점 경로를 읽는다."""
    out = []
    for path, rest in re.findall(r"([\w./-]+\.py)::([\w:]+)", sh):
        out.append((path, rest.replace("::", ".")))
    for dotted in re.findall(r"unittest[^\n]*?\s([\w]+(?:\.[\w]+){2,})", sh):
        parts = dotted.split(".")
        for i in range(len(parts) - 1, 0, -1):     # 모듈 경로 / Class.test 경계는 모르므로 test로 시작하는 마디까지를 이름으로
            if parts[i].startswith("test") and i >= 1:
                mod_end = i - 1 if i >= 2 and parts[i - 1][:1].isupper() else i
                out.append(("/".join(parts[:mod_end]) + ".py", ".".join(parts[mod_end:])))
                break
    return out


def curated_defs(rs, cur):
    """기록된 취약 함수 → (표시 이름, 정의). PatchEval은 (파일, 시작 줄, 끝 줄) 위치로 받는다."""
    out = []
    for c in cur:
        if isinstance(c, tuple):
            path, s, e = c[0][1:], int(c[1]), int(c[2])
            # 위치(시작~끝 줄)가 정의 여럿을 품을 수 있다(클래스 필드 여러 개 등). 하나만 고르면 집합 순서에 따라 결과가
            # 달라지므로(2회차 rdiffweb: 1회차 title, 2회차 fingerprint) 전부 넘기고 가장 좋은 등급으로 본다
            q = None
            for r in rs:
                if "error" in r:
                    continue
                hits = r["old_idx"].defs_at(path, set(range(s, e + 1)))
                if hits:
                    q = tuple(sorted(hits))
                    break
            out.append((f"{path}:{s}", q))
        else:
            out.append((c, resolve_name(rs, c)))
    return out


def run_case(urls, pkg, cur, extra):
    """사례 하나(별도 프로세스에서도 돈다). 엔진이 멈추면 그것도 결과다(안전하게 판단 불가로 가야 함)."""
    t0 = time.time()
    try:
        rs = run_commits(urls, pkg, github_headers())
        res = case_result(rs, extra=extra, curated=curated_defs(rs, cur) if cur else None)
    except Exception as e:
        res = {"status": "엔진 오류", "error": f"{type(e).__name__}: {e}"[:300]}
    res["package"], res["seconds"] = pkg, round(time.time() - t0, 1)
    return res


def run(rnd, names, jobs=1):
    """jobs > 1이면 사례를 여러 프로세스로 동시에 돈다(사례 하나는 코어 하나를 쓴다). 결과는 끝나는 대로 저장한다."""
    from concurrent.futures import ProcessPoolExecutor, as_completed
    osv = osv_entries() if "ghsa_a" in names else {}
    WORK.mkdir(parents=True, exist_ok=True)
    todo, done_of = [], {}
    for name in names:
        out_path = WORK / f"round{rnd}_{name}.json"
        done_of[name] = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
        todo += [(name, cid, urls, pkg, cur, extra) for cid, urls, pkg, cur, extra in cases(name, osv) if cid not in done_of[name]]
    # 오래 걸리는 큰 저장소를 먼저 넣어 끝 무렵에 몇 개만 도는 시간을 줄인다(1회차 시간이 있으면 그 순서)
    prev = {}
    for p in WORK.glob("round1_*.json"):
        d = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(d, dict):              # 판정 자료(round1_suspects.json)처럼 결과가 아닌 파일은 건너뛴다
            continue
        for cid, v in d.items():
            prev[cid] = v.get("seconds", 0) if isinstance(v, dict) else 0
    todo.sort(key=lambda x: -prev.get(x[1], 60))
    print(f"할 사례 {len(todo)}건, 동시 {jobs}개", flush=True)
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = {ex.submit(run_case, urls, pkg, cur, extra): (name, cid) for name, cid, urls, pkg, cur, extra in todo}
        for i, f in enumerate(as_completed(futs), 1):
            name, cid = futs[f]
            res = f.result()
            done_of[name][cid] = res
            (WORK / f"round{rnd}_{name}.json").write_text(json.dumps(done_of[name], ensure_ascii=False, indent=1), encoding="utf-8")
            ev = res.get("evidence", {})
            print(f"{i}/{len(todo)} [{name}] {cid:28s} {res['package'][:20]:20s} {res['status']:12s} 시작점 {len(res.get('seeds', []))}"
                  f" 증거 {len(ev)}(없음 {sum(v == '없음' for v in ev.values())}) {res['seconds']}초", flush=True)


def report(rnd):
    prev = json.loads((m.ROOT / "data" / "entrypoints" / "result.json").read_text(encoding="utf-8"))
    our_pkgs = {r["package"].lower() for r in prev.values()}
    for p in sorted(WORK.glob(f"round{rnd}_*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(d, dict):              # 판정 자료(round2_hidden_names.json 등)는 결과가 아니다
            continue
        st = Counter(v["status"] for v in d.values())
        same = Counter(v["status"] for v in d.values() if v.get("package", "").lower() in our_pkgs)
        ev = Counter(g for v in d.values() for g in v.get("evidence", {}).values())
        cu = Counter(g for v in d.values() for g in v.get("curated", {}).values())
        print(f"== {p.stem}  사례 {len(d)}  {dict(st)}")
        print(f"   정답 20건과 같은 패키지: {dict(same)}")
        print(f"   실행 증거 이름 {sum(ev.values())}: {dict(ev)}")
        hidden = sum(1 for v in d.values() if v["status"] == "통과" for g in v.get("evidence", {}).values() if g == "없음")
        print(f"   통과한 사례 안에서 후보에 없는 이름(이름 단위 누락 의심, D-028): {hidden}")
        if cu:
            print(f"   기록된 취약 함수 {sum(cu.values())}: {dict(cu)}")


def main():
    a = sys.argv[1:]
    if len(a) >= 2 and a[0] == "run":
        jobs = int(a[a.index("--jobs") + 1]) if "--jobs" in a else 1
        names = [x for x in a[2:] if not x.startswith("--") and not x.isdigit()]
        run(int(a[1]), names or ["newcve_a", "patcheval", "ghsa_a", "pybughive", "bugsinpy"], jobs)
    elif len(a) >= 2 and a[0] == "report":
        report(int(a[1]))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
