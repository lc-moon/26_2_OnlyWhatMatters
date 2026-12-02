"""외부 정답 검증 7단계 — 본시험(D-024, 계획 §8). 고정한 엔진으로 봉인 자료를 한 번만 돌린다.

    py scripts/final_exam.py check                         봉인 파일 해시 확인 + 변환기가 읽은 건수(내용은 출력하지 않음)
    py scripts/final_exam.py run [자료...] [--jobs N]      자료: ghsa_b newcve_b vul4py swebench (기본 전부)
    py scripts/final_exam.py codeql                         CodeQL 호출 그래프 시험(주석 정답)으로 놓친 연결·지어낸 강한 연결
    py scripts/final_exam.py jarvis                         Jarvis 큰 예제(프로젝트 6 × 정답 갈래 3, 정답마다 소스 폴더를 자동으로 짝지음)
    py scripts/final_exam.py report                         지표 요약
    py scripts/final_exam.py suspects                       독립 판정에 넘길 누락 의심 목록
    py scripts/final_exam.py sample                         즉시 조치 감사 표본 40개(씨앗 20261130)
    py scripts/final_exam.py audit [--jobs N]               표본 → 감사 묶음(강한 경로·소스 위치)
    공통 선택: --work=폴더이름(결과 폴더, 기본 final) --tag=이름(감사 표본·묶음 파일 이름에 붙임)
              --off=규칙,규칙: entrypoints.FEATURES를 끄고 실행(규칙 효과 비교용, 동시 실행 프로세스에도 적용)
              sample --per-case: 즉시 후보가 있는 사례에서 40건을 뽑아 사례마다 1개(한 패키지 몰림 방지, 본시험 뒤 참고 감사)
    절차와 판정·감사 지시문: docs/본시험_절차.md

자료와 실행 증거(모의고사 scripts/mock_exam.py와 같은 채점 함수를 쓴다)
- ghsa_b: 큐레이터 기록의 취약 함수(이름 지표) + 수정 커밋이 바꾼 시험 함수
- newcve_b·vul4py: 수정 커밋이 추가·수정한 시험 함수(사례 지표). Vul4Py 표는 vuln_id·repo_url·fix_commit만 있다(공개 README)
- swebench: 수정 커밋이 없고 기준 커밋(base_commit)과 패치 글자(patch·test_patch)가 있다(공개 데이터 카드).
  기준 커밋 소스에 패치를 글자로 적용해 고친 후 소스를 만들고, 실패 시험(FAIL_TO_PASS)과 test_patch가 바꾼 시험을 증거로 쓴다
- CodeQL: 시험 .py의 `# $ pt=대상 tt=대상` 주석이 정답이다(InlineCallGraphTest.ql·InlineExpectationsTest.qll 공개 정의).
  `SPURIOUS:` 뒤는 틀린 연결이라 빼고, `MISSING:` 뒤는 분석이 놓친 진짜 연결이라 넣는다

봉인 자료는 run·codeql·check 때만 읽고, 화면에는 건수·지표만 낸다. 내려받은 코드는 실행하지 않는다(ast·tokenize로 읽기만).
결과는 OneDrive 밖 ~/owm-external/work/final/에 둔다.
"""

import io
import json
import random
import re
import sys
import time
import tokenize
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mock_exam as me  # noqa: E402
import measure_entrypoints as m  # noqa: E402
from analyze_osv import github_headers  # noqa: E402
from external_data import EXT, SEALED, SPLITS, sha256  # noqa: E402
from onlywhatmatters.entrypoints import (DIST_MARKERS, Index, is_foreign_source, patch_seeds,  # noqa: E402
                                         public_names, select_files, trace)

WORK = EXT / "work" / "final"
TAG = ""                                   # 감사 표본·묶음 파일 이름에 붙는 꼬리(--tag)
OFF = ()                                   # 끄고 돌릴 엔진 규칙(--off)


def _apply_off(off):
    from onlywhatmatters.entrypoints import FEATURES
    for k in off:
        FEATURES[k] = False
SEED = 20261130
DATASETS = ("ghsa_b", "newcve_b", "vul4py", "swebench")


# ── 패치 글자 다루기(SWE-bench) ─────────────────────────

def split_diff(text):
    """git diff 글자 → [{filename, previous_filename, status, patch}]. patch는 GitHub API처럼 첫 @@부터의 hunk 글자."""
    out, cur = [], None
    for line in (text or "").splitlines(keepends=True):
        if line.startswith("diff --git "):
            mm = re.match(r"diff --git a/(.+?) b/(.+?)\s*$", line)
            cur = {"previous_filename": mm.group(1), "filename": mm.group(2), "status": "modified", "patch": ""}
            out.append(cur)
        elif cur is None:
            continue
        elif not cur["patch"] and line.startswith("--- "):
            if line.strip() == "--- /dev/null":
                cur["status"] = "added"
        elif not cur["patch"] and line.startswith("+++ "):
            if line.strip() == "+++ /dev/null":
                cur["status"] = "removed"
        elif not cur["patch"] and line.startswith("rename from "):
            cur["status"] = "renamed"
        elif line.startswith("@@") or cur["patch"]:
            cur["patch"] += line
    return out


def apply_patch(old, patch):
    """hunk 글자를 옛 글자에 적용한다. 적힌 줄 번호에서 문맥이 맞지 않으면 앞뒤로 가까운 곳부터 같은 문맥을 찾는다
    (git apply·patch의 줄 밀림 허용과 같은 방식, 문맥은 그대로 맞아야 함). 어디에도 없으면 ValueError."""
    src = (old or "").splitlines(keepends=True)
    out, pos = [], 0
    lines = patch.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        h = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not h:
            i += 1
            continue
        start = int(h.group(1)) - (0 if h.group(2) == "0" else 1)
        i += 1
        body = []
        while i < len(lines) and not lines[i].startswith("@@"):
            body.append(lines[i])
            i += 1
        want = [x[1:].rstrip("\r\n") if x != "\n" else "" for x in body if x.startswith((" ", "-")) or x == "\n"]
        at = _find_block(src, want, start, pos)
        if at is None:
            raise ValueError("문맥 줄이 맞지 않음")
        out += src[pos:at]
        pos = at
        for t in body:
            if t.startswith("\\"):              # "\ No newline at end of file"
                if out and out[-1].endswith("\n"):
                    out[-1] = out[-1][:-1]
            elif t.startswith(" ") or t == "\n":
                out.append(src[pos])
                pos += 1
            elif t.startswith("-"):
                pos += 1
            elif t.startswith("+"):
                out.append(t[1:])
    out += src[pos:]
    return "".join(out)


def _find_block(src, want, start, lo):
    """src에서 want(줄 목록, 끝 공백 무시)가 시작하는 위치 — start에서 가까운 순서로, lo 앞은 보지 않는다."""
    def ok(p):
        return p + len(want) <= len(src) and all(src[p + k].rstrip("\r\n") == w for k, w in enumerate(want))
    for d in range(0, len(src) + 1):
        for p in ((start,) if d == 0 else (start - d, start + d)):
            if lo <= p <= len(src) and ok(p):
                return p
        if start - d < lo and start + d > len(src):
            break
    return None


def failing_tests_swe(tests):
    """FAIL_TO_PASS 목록 → [(시험 파일 경로, Class.func 또는 func)].
    pytest 노드 ID(path::Class::test[param])와 Django 형식(test_x (app.tests.Class))을 읽는다. 이름만 있는 것(sympy)은
    경로를 모르므로 넘긴다 — 그 시험은 보통 test_patch가 추가·수정해 증거에 이미 들어간다."""
    out = []
    for t in tests:
        if "::" in t:
            path, _, rest = t.partition("::")
            out.append((path, re.sub(r"\[.*$", "", rest).replace("::", ".")))
            continue
        mm = re.match(r"^(\w+) \(([\w.]+)\)", t)
        if mm:
            func, dotted = mm.groups()
            mod, _, cls = dotted.rpartition(".")
            if mod:
                out.append(("tests/" + mod.replace(".", "/") + ".py", f"{cls}.{func}"))
    return out


def analyze_patch(owner, repo, base, patch, test_patch, pkg, H):
    """SWE-bench 한 건: 기준 커밋 소스 + 패치 글자 → mock_exam.analyze_commit과 같은 모양의 결과."""
    old_files = m.fetch_source(owner, repo, base, H)
    fix, tst = split_diff(patch), split_diff(test_patch)
    new_files = dict(old_files)
    for f in fix + tst:
        if not f["filename"].endswith(".py"):
            continue
        if f["status"] == "removed":
            new_files.pop(f["previous_filename"], None)
            continue
        new_files[f["filename"]] = apply_patch("" if f["status"] == "added" else old_files.get(f["previous_filename"], ""), f["patch"])
    old_idx = Index(select_files(old_files, pkg))
    changed = [f["filename"] for f in fix if f["filename"].endswith(".py")]
    new_idx = Index({p: s for p, s in new_files.items() if p in changed or p.rsplit("/", 1)[-1] in DIST_MARKERS},
                    all_paths=list(new_files))
    seeds, non_py, other, unnamed = set(), [], [], []
    for f in fix:                                 # 시작점은 고친 패치에서만(test_patch는 증거용)
        fn = f["filename"]
        if not fn.endswith(".py"):
            (non_py if is_foreign_source(fn) else other).append(fn)
            continue
        if not f["patch"] or f["status"] == "removed":
            continue
        if fn in old_idx.unnamed:
            unnamed.append(fn)
        seeds |= patch_seeds(old_idx, new_idx, f["previous_filename"], fn, f["patch"], old_side=f["status"] != "added")
    return {"sha": None, "parent": base, "old_idx": old_idx, "old_files": old_files, "new_files": new_files,
            "trace": trace(old_idx, seeds), "seeds": seeds, "non_py": non_py, "other_files": other, "unnamed": unnamed, "files": fix + tst}


# ── 자료별 사례 ──────────────────────────────────────

def sealed(name):
    return json.loads((SEALED / "sealed" / f"{name}.json").read_text(encoding="utf-8"))


def cases(name, osv):
    """(사례 ID, 수정 커밋 URL 목록 또는 None, 패키지, 기록된 함수, 실패 시험, SWE-bench 행)"""
    if name == "ghsa_b":
        for x in sealed("ghsa_b"):
            e = osv.get(x["id"], {})
            yield x["id"], me.commits_of(e), me.pkg_of(e), x["functions"], None, None
    elif name == "newcve_b":
        for x in sealed("newcve_b"):
            yield x["id"], x["commits"], (x["packages"] or [""])[0], None, None, None
    elif name == "vul4py":
        for x in sealed("vul4py"):
            url = f"{x['repo_url'].rstrip('/').removesuffix('.git')}/commit/{x['fix_commit']}"
            pkg = me.pkg_of(osv.get(x["vuln_id"], {})) or x["repo_url"].rstrip("/").rsplit("/", 1)[-1]
            yield x["vuln_id"], [url], pkg, None, None, None
    elif name == "swebench":
        ids = set(sealed("swebench_test"))
        for row in json.loads((SEALED / "swebench_verified" / "rows.json").read_text(encoding="utf-8")):
            if row["instance_id"] in ids:
                f2p = row["FAIL_TO_PASS"]
                f2p = json.loads(f2p) if isinstance(f2p, str) else f2p
                yield row["instance_id"], None, row["repo"].split("/")[-1], None, failing_tests_swe(f2p), row


def immediate(r):
    """즉시 조치 공개 이름(감사 표본용) — 이름만 남기고 경로는 표본을 뽑은 뒤 다시 계산한다."""
    return sorted(public_names(r["old_idx"], r["trace"].strong))


def run_case(name, cid, urls, pkg, cur, extra, row):
    t0 = time.time()
    H = github_headers()
    try:
        if row is not None:
            owner, repo = row["repo"].split("/")
            try:
                rs = [analyze_patch(owner, repo, row["base_commit"], row["patch"], row["test_patch"], pkg, H)]
            except ValueError as e:
                rs = [{"error": f"패치 적용 실패: {e}"}]
        else:
            rs = me.run_commits(urls, pkg, H)
        res = me.case_result(rs, extra=extra, curated=me.curated_defs(rs, cur) if cur else None)
        ok = [r for r in rs if "error" not in r]
        res["immediate"] = sorted(set().union(*(immediate(r) for r in ok))) if ok else []
        # 감사 때 같은 소스를 다시 받기 위한 위치(사례 이름은 화면에 내지 않고 결과 파일에만 둔다)
        res["sources"] = ([{"repo": row["repo"], "base": row["base_commit"]}] if row is not None else [{"url": u} for u in urls or []])
    except Exception as e:
        res = {"status": "엔진 오류", "error": f"{type(e).__name__}: {e}"[:300]}
    res["package"], res["seconds"] = pkg, round(time.time() - t0, 1)
    return res


def run(names, jobs=1):
    from concurrent.futures import ProcessPoolExecutor, as_completed
    osv = me.osv_entries() if {"ghsa_b", "vul4py"} & set(names) else {}
    WORK.mkdir(parents=True, exist_ok=True)
    todo, done_of = [], {}
    for name in names:
        p = WORK / f"{name}.json"
        done_of[name] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        todo += [(name, *c) for c in cases(name, osv) if c[0] not in done_of[name]]
    print(f"할 사례 {len(todo)}건, 동시 {jobs}개", flush=True)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_apply_off, initargs=(OFF,)) as ex:
        futs = {ex.submit(run_case, *t): (t[0], t[1]) for t in todo}
        for i, f in enumerate(as_completed(futs), 1):
            name, cid = futs[f]
            res = f.result()
            done_of[name][cid] = res
            (WORK / f"{name}.json").write_text(json.dumps(done_of[name], ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"{i}/{len(todo)} [{name}] {res['status']} {res['seconds']}초", flush=True)   # 사례 이름은 내지 않는다


# ── CodeQL 주석 정답 ─────────────────────────────────

TAGS = ("pt", "tt")


def codeql_expectations(src):
    """시험 소스 → [(줄, 대상 값)]. `# $ tag=value ... SPURIOUS: ... MISSING: ...`에서 pt·tt 값 중 SPURIOUS가 아닌 것."""
    out = []
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return out
    for t in toks:
        if t.type != tokenize.COMMENT:
            continue
        body = t.string.lstrip("#").strip()
        if not body.startswith("$"):
            continue
        body = re.split(r"\s(?://|#)", body[1:], maxsplit=1)[0]
        section = ""
        for item in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', body):
            if item in ("SPURIOUS:", "MISSING:"):
                section = item
                continue
            tags, eq, value = item.partition("=")
            if section == "SPURIOUS:" or not eq:
                continue
            if any(tg in TAGS for tg in tags.split(",")):
                out.append((t.start[0], value.strip("'\"")))
    return out


def codeql_graph(files):
    """CodeQL 시험 폴더 하나 {상대 경로: 소스} → 우리 이름의 정답 호출 그래프 {부르는 정의: [불리는 정의]}."""
    idx = Index(files)
    mod_of = {p: mod for mod, (p, _, _) in idx.trees.items()}
    cg = {}
    for path, src in files.items():
        mod = mod_of.get(path)
        if not mod:
            continue
        for line, value in codeql_expectations(src):
            if value.startswith("lambda["):
                continue                         # 람다는 우리가 따로 정의로 두지 않는다(bench_callgraph와 같은 규칙)
            # 값: "다른/파일.py:이름"(다른 파일) · "12:이름"(같은 이름이 여럿이라 시작 줄을 붙임) · "이름"
            fm = re.match(r"^(.+?\.py):(.*)$", value)
            tpath, rest = (fm.group(1), fm.group(2)) if fm else (path, value)
            if tpath not in mod_of:
                continue                         # 사례 밖 파일
            lm = re.match(r"^(\d+):(.*)$", rest)
            qual = lm.group(2) if lm else rest
            callee = f"{mod_of[tpath]}.{qual}"
            if lm:
                hits = [q for q in idx.defs_at(tpath, [int(lm.group(1))]) if q.endswith("." + qual.rsplit(".", 1)[-1])]
                callee = hits[0] if hits else callee
            callers = idx.defs_at(path, [line]) or {mod}
            for c in callers:
                cg.setdefault(c, []).append(callee)
    return cg


def codeql_dirs(root):
    """시험 폴더 = 쿼리 파일(.ql)이나 쿼리를 가리키는 파일(.qlref)이 있는 폴더."""
    return sorted({p.parent for p in root.rglob("*") if p.suffix in (".ql", ".qlref")})


def codeql():
    from bench_callgraph import score
    root = SEALED / "codeql"
    tot = Counter()
    for d in codeql_dirs(root):
        files = {p.relative_to(d).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in d.rglob("*.py")}
        if not files:
            continue
        r = score(files, codeql_graph(files))
        tot["폴더"] += 1
        if r.get("unparsed"):
            tot["못 읽음"] += 1
            continue
        tot["기대 연결"] += r["total"]
        tot["놓침"] += len(r["missed"])
        tot["지어낸 강한"] += len(r["invented"])
    print(dict(tot), f"→ 놓친 비율 {tot['놓침'] / max(tot['기대 연결'], 1):.1%}")


# ── Jarvis 큰 예제 ───────────────────────────────────

def jarvis_pairs(root):
    """Jarvis 큰 예제 정답 JSON마다 소스 폴더를 짝짓는다 → [(정답 경로, 소스 뿌리, 찾은 비율)].
    정답의 부르는 쪽 이름(점으로 이은 모듈 경로)이 가장 많이 파일로 있는 폴더를 고른다. 파일·폴더 이름은 프로그램 안에서만 쓴다.
    pj 아래 6개는 프로젝트가 가져다 쓰는 라이브러리 안의 호출까지 정답에 있어 찾은 비율이 낮다(그 연결은 채점에서 사례 밖으로 빠짐)."""
    from collections import defaultdict
    gts = sorted(p for p in root.rglob("*.json")
                 if "ground_truth" in p.as_posix() and "macro" in p.as_posix().lower() and "/zip/" not in p.relative_to(root).as_posix())
    suffix = defaultdict(set)
    for p in root.rglob("*.py"):
        parts = p.relative_to(root).as_posix().split("/")
        for i in range(len(parts)):
            suffix["/".join(parts[i:])].add("/".join(parts[:i]))
    out = []
    for g in gts:
        cg = json.loads(g.read_text(encoding="utf-8", errors="replace"))
        keys = [k for k in cg if not k.startswith("<")]
        hits = Counter()
        for k in keys:
            parts = k.split(".")
            for cut in range(len(parts), 0, -1):
                mod = "/".join(parts[:cut])
                roots = suffix.get(mod + ".py", set()) | suffix.get(mod + "/__init__.py", set())
                if roots:
                    hits.update(roots)
                    break
        if hits:
            best, n = hits.most_common(1)[0]
            out.append((g, root / best if best else root, n / max(len(keys), 1)))
    return out


def jarvis():
    """갈래별로 따로 낸다 — 정답은 프로젝트 6개 × 갈래 3종(파일 이름 끝 DA·EA: 프로젝트 자체 코드, DW: 라이브러리 안 호출까지).
    갈래를 섞어 더하면 같은 연결을 여러 번 센다. DW의 라이브러리 쪽 연결은 소스가 없어 사례 밖으로 빠진다."""
    import os
    from collections import defaultdict
    from bench_callgraph import score
    by_src = defaultdict(list)
    for g, src, cov in jarvis_pairs(SEALED / "jarvis_all"):
        by_src[src].append(g)
    tot = defaultdict(Counter)
    for src, gs in by_src.items():
        files = {p.relative_to(src).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in src.rglob("*.py")}
        pre = os.path.commonprefix([g.stem for g in gs])
        for g in gs:
            t = tot[g.stem[len(pre):] or "?"]
            r = score(files, json.loads(g.read_text(encoding="utf-8", errors="replace")))
            t["프로젝트"] += 1
            if r.get("unparsed"):
                t["못 읽음"] += 1
                continue
            t["기대 연결"] += r["total"]
            t["놓침"] += len(r["missed"])
            t["지어낸 강한"] += len(r["invented"])
    for v, t in sorted(tot.items()):
        print(f"{v}: {dict(t)} → 놓친 비율 {t['놓침'] / max(t['기대 연결'], 1):.1%}")


# ── 점검·보고·표본 ───────────────────────────────────

def check():
    """봉인 파일이 나눌 때 그대로인지(해시)와, 변환기가 읽어 낸 건수만 본다. 사례 내용·이름은 출력하지 않는다."""
    man = json.loads((SPLITS / "manifest.json").read_text(encoding="utf-8"))["datasets"]
    for name in ("vul4py", "ghsa_b", "newcve_b", "swebench_test"):
        v = man[name]
        now = sha256(Path(v["file"]))
        print(f"{name:14s} 건수 {v['count']:4d} 해시 {'같음' if now == v['sha256'] else '다름!'}")
    osv = me.osv_entries()
    for name in DATASETS:
        cs = list(cases(name, osv))
        print(f"{name:10s} 사례 {len(cs):4d}  수정 커밋·패치 있음 {sum(1 for c in cs if c[1] or c[5]):4d}"
              f"  패키지 이름 있음 {sum(1 for c in cs if c[2]):4d}  기록 함수 있음 {sum(1 for c in cs if c[3]):4d}"
              f"  실패 시험 읽음 {sum(1 for c in cs if c[4]):4d}")
    root = SEALED / "codeql"
    dirs = codeql_dirs(root)
    n = sum(len(codeql_graph({p.relative_to(d).as_posix(): p.read_text(encoding="utf-8", errors="replace")
                              for p in d.rglob("*.py")})) for d in dirs)
    print(f"codeql     시험 폴더 {len(dirs)}  정답 주석에서 읽은 '부르는 정의' {n}")
    pairs = jarvis_pairs(SEALED / "jarvis_all")
    print(f"jarvis     큰 예제 정답 {len(pairs)}  소스 짝 비율 80% 이상 {sum(1 for _, _, c in pairs if c >= 0.8)}"
          f"  50% 미만(라이브러리 호출 포함) {sum(1 for _, _, c in pairs if c < 0.5)}")


def report():
    prev = json.loads((m.ROOT / "data" / "entrypoints" / "result.json").read_text(encoding="utf-8"))
    ours = {r["package"].lower() for r in prev.values()}
    for p in sorted(WORK.glob("*.json")):
        if p.stem not in DATASETS:
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        for label, sel in (("전체", lambda v: True), ("정답 20건과 같은 패키지", lambda v: v.get("package", "").lower() in ours),
                           ("처음 보는 패키지", lambda v: v.get("package", "").lower() not in ours)):
            vs = [v for v in d.values() if sel(v)]
            ev = Counter(g for v in vs for g in v.get("evidence", {}).values())
            cu = Counter(g for v in vs for g in v.get("curated", {}).values())
            hidden = sum(1 for v in vs if v["status"] == "통과" for g in v.get("evidence", {}).values() if g == "없음")
            print(f"== {p.stem} [{label}] 사례 {len(vs)} {dict(Counter(v['status'] for v in vs))}")
            print(f"   실행 증거 이름 {dict(ev)} · 통과 사례 안의 빠진 이름 {hidden}" + (f" · 기록 함수 {dict(cu)}" if cu else ""))


def sample(per_case=False):
    """즉시 조치 감사 표본 40개. 기본은 본시험 결과의 즉시 조치 후보 전체에서 씨앗으로 40개(계획 §8).
    per_case: 즉시 후보가 있는 사례에서 40건을 뽑고 사례마다 1개 — 후보가 많은 패키지 몇 개가 표본을 독차지하지 않게
    (본시험 표본 40개 중 37개가 한 패키지였다). 본시험 합격 판정에는 쓰지 않는 참고 감사용. 감사 자료는 뽑은 것만 다시 계산한다."""
    rng = random.Random(SEED)
    by_case = {}
    for name in DATASETS:
        p = WORK / f"{name}.json"
        if p.exists():
            for cid, v in json.loads(p.read_text(encoding="utf-8")).items():
                if v.get("immediate"):
                    by_case[(name, cid)] = v["immediate"]
    if per_case:
        keys = rng.sample(sorted(by_case), min(40, len(by_case)))
        picks = [(n, c, rng.choice(by_case[(n, c)])) for n, c in keys]
        what = f"즉시 후보가 있는 사례 {len(by_case)}건 중 {len(picks)}건, 사례마다 1개"
    else:
        pool = sorted((n, c, q) for (n, c), qs in by_case.items() for q in qs)
        picks = random.Random(SEED).sample(pool, min(40, len(pool)))
        what = f"즉시 조치 후보 {len(pool)}개 중 {len(picks)}개"
    out = WORK / f"audit_sample{TAG}.json"
    out.write_text(json.dumps(picks, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{what}를 뽑아 {out}에 저장")


def suspects():
    """판정에 넘길 누락 의심 — 사례 누락 의심, 이름 누락 의심, 통과한 사례 안의 빠진 이름(D-028). 화면에는 건수만."""
    out = []
    for name in DATASETS:
        p = WORK / f"{name}.json"
        if not p.exists():
            continue
        for cid, v in json.loads(p.read_text(encoding="utf-8")).items():
            missing = [q for q, g in v.get("evidence", {}).items() if g == "없음"]
            cur = [n for n, g in v.get("curated", {}).items() if g == "없음"]
            if missing or cur or v["status"] in ("시작점 없음", "엔진 오류"):
                out.append({"자료": name, "사례": cid, "패키지": v.get("package"), "결과": v["status"], "소스": v.get("sources"),
                            "후보에 없는 실행 증거 이름": missing, "후보에 없는 기록 함수": cur, "시작점": v.get("seeds", [])})
    (WORK / "suspects.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"판정할 사례 {len(out)}건: {dict(Counter(x['결과'] for x in out))}, 이름 "
          f"{sum(len(x['후보에 없는 실행 증거 이름']) + len(x['후보에 없는 기록 함수']) for x in out)}개 → {WORK / 'suspects.json'}")


def _audit_one(i, name, cid, q, urls, pkg, row):
    """표본 하나 → 감사 항목(못 만들면 None). 사례를 다시 추적해 강한 경로와 고치기 전·후 소스 위치를 붙인다."""
    from onlywhatmatters.entrypoints import path_of
    H = github_headers()
    if row is not None:
        owner, repo = row["repo"].split("/")
        rs = [analyze_patch(owner, repo, row["base_commit"], row["patch"], row["test_patch"], pkg, H)]
        patch_file = WORK / f"patches{TAG}" / f"{i}.diff"
        patch_file.parent.mkdir(parents=True, exist_ok=True)
        patch_file.write_text(row["patch"], encoding="utf-8")
        after = str(patch_file)
    else:
        rs = me.run_commits(urls, pkg, H)
    for r, u in zip(rs, urls or [None]):
        if "error" in r or q not in r["trace"].strong:
            continue
        if u:
            owner, repo, _ = me.COMMIT_RE.search(u).groups()
            after = str(m.SRC_DIR / f"{owner}__{repo.removesuffix('.git')}__{r['sha'][:12]}")
        p = path_of(r["trace"], q, strong=True)
        return {"번호": i, "패키지": pkg, "시작점": sorted(r["seeds"]),
                "고치기 전 소스": str(m.SRC_DIR / f"{owner}__{repo.removesuffix('.git')}__{r['parent'][:12]}"),
                "고친 후 소스" if u else "수정 패치": after, "후보": q,
                "경로": " → ".join(f"[{lab}] {x}" if lab != "시작" else x for x, lab in p)}
    return None


def audit(jobs=1):
    """감사 표본 → 감사 묶음(20개씩). 뽑힌 사례만 다시 추적한다(사례마다 따로라 동시에 돌린다)."""
    from concurrent.futures import ProcessPoolExecutor
    picks = json.loads((WORK / f"audit_sample{TAG}.json").read_text(encoding="utf-8"))
    osv = me.osv_entries()
    want = {(n, c) for n, c, _ in picks}
    info = {(n, c[0]): c for n in sorted({n for n, _ in want}) for c in cases(n, osv) if (n, c[0]) in want}
    args = []
    for i, (name, cid, q) in enumerate(picks, 1):
        _, urls, pkg, _, _, row = info[(name, cid)]
        args.append((i, name, cid, q, urls, pkg, row))
    with ProcessPoolExecutor(max_workers=jobs, initializer=_apply_off, initargs=(OFF,)) as ex:
        items = [x for x in ex.map(_audit_one, *zip(*args)) if x]
    for b in range(0, len(items), 20):
        (WORK / f"audit{TAG}_batch{b // 20 + 1}.json").write_text(json.dumps(items[b:b + 20], ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"감사 묶음 {len(items)}개(표본 {len(picks)}개) → {WORK}/audit{TAG}_batch*.json")


def main():
    global WORK, TAG, OFF
    a = sys.argv[1:]
    for x in a:
        if x.startswith("--work="):
            WORK = EXT / "work" / x.split("=", 1)[1]
        elif x.startswith("--off="):
            OFF = tuple(x.split("=", 1)[1].split(","))
            _apply_off(OFF)
        elif x.startswith("--tag="):
            TAG = "_" + x.split("=", 1)[1]
    jobs = int(a[a.index("--jobs") + 1]) if "--jobs" in a else 1
    if a and a[0] == "run":
        names = [x for x in a[1:] if x in DATASETS]
        run(names or list(DATASETS), jobs)
    elif a and a[0] == "sample":
        sample(per_case="--per-case" in a)
    elif a and a[0] == "audit":
        audit(jobs)
    elif a and a[0] in ("check", "codeql", "jarvis", "report", "suspects"):
        {"check": check, "codeql": codeql, "jarvis": jarvis, "report": report, "suspects": suspects}[a[0]]()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
