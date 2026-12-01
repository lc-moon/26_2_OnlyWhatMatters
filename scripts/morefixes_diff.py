"""MoreFixes와 우리 "고친 줄 → 정의"를 같은 수정 커밋에서 비교한다(외부 정답 검증 3단계, 차등 시험, D-024).

    py scripts/morefixes_diff.py sample [N]     덤프에서 파이썬 수정 커밋 N개(기본 300)를 씨앗으로 뽑아 저장
    py scripts/morefixes_diff.py compare [--show K]

- MoreFixes(v4, 2026-06, CC BY 4.0)는 수정 커밋마다 바뀐 파일(file_change: diff·고치기 전 소스)과
  도구가 뽑은 바뀐 함수(method_change)를 담은 PostgreSQL 덤프다. PostgreSQL 없이 gzip을 흘려 읽으며 COPY 줄만 푼다
- 같은 diff·같은 고치기 전 소스를 우리 엔진(patch_seeds → Index.defs_at)에 넣고, MoreFixes가 뽑은 함수와 비교한다.
  둘 다 정답은 아니다(PyVul: "바뀐 함수 = 취약 함수"는 40~51%). 어긋나는 곳에서 어느 쪽이 틀렸는지 소스로 판정해 우리 쪽 버그를 찾는다
- 모의고사·본시험·예비 무더기에 든 취약점(별칭 포함)과 그 수정 커밋은 뺀다. 봉인 파일은 ID·해시를 정규식으로만 뽑아
  메모리에서 쓰고, 출력에는 건수만 남긴다
- 덤프의 users 표(비밀번호 해시)는 읽지 않는다. 코드는 실행하지 않는다
"""

import gzip
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from external_data import EXT, SEALED, SEED, SPLITS, ids_of, osv_index  # noqa: E402
from onlywhatmatters.entrypoints import Index, patch_seeds  # noqa: E402

DUMP = EXT / "morefixes" / "dump-2026-06-20.sql.gz"
WORK = EXT / "work" / "morefixes"
SAMPLE = WORK / "sample.jsonl"
ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|PYSEC-\d{4}-\d+)\b")
HASH_RE = re.compile(r"\b[0-9a-f]{40}\b")
_ESC = {"\\": "\\", "t": "\t", "n": "\n", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}


def unescape(field):
    if field == "\\N":
        return None
    return re.sub(r"\\(.)", lambda m: _ESC.get(m.group(1), m.group(1)), field)


def copy_rows(tables):
    """덤프를 처음부터 흘려 읽으며 지정한 표의 COPY 줄을 (표, {열: 값})으로 내보낸다."""
    cur, cols = None, None
    with gzip.open(DUMP, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if cur is None:
                if line.startswith("COPY public."):
                    name = line.split()[1].split(".", 1)[1]
                    if name in tables:
                        cur = name
                        cols = [c.strip() for c in line[line.index("(") + 1:line.index(")")].split(",")]
                continue
            if line.startswith("\\."):
                cur = None
                continue
            yield cur, dict(zip(cols, (unescape(x) for x in line.rstrip("\n").split("\t"))))


def excluded():
    """모의고사·본시험·예비 무더기의 취약점 ID(별칭 묶음 전체)와 커밋 해시. 내용은 출력하지 않는다."""
    _, groups = osv_index()
    ids, hashes = set(), set()
    files = list((SPLITS / "mock").glob("*.json")) + list((SEALED / "sealed").glob("*.json")) + list((SEALED / "reserve").glob("*.json"))
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        for i in ID_RE.findall(text):
            ids |= ids_of(i, groups)
        hashes |= set(HASH_RE.findall(text))
    return ids, hashes


def sample(n):
    ex_ids, ex_hashes = excluded()
    print(f"제외: 취약점 ID {len(ex_ids):,}개, 커밋 해시 {len(ex_hashes):,}개(모의고사·본시험·예비)")
    py_hashes, cves_of = set(), defaultdict(set)
    for table, row in copy_rows({"fixes", "file_change"}):
        if table == "fixes":
            cves_of[row["hash"]].add(row["cve_id"])
        elif (row.get("programming_language") == "Python" and (row.get("filename") or "").endswith(".py")
              and row.get("code_before") and row.get("diff")):
            py_hashes.add(row["hash"])
    pool = sorted(h for h in py_hashes if h not in ex_hashes and not any(c in ex_ids for c in cves_of.get(h, ())))
    print(f"파이썬 .py를 고친 커밋 {len(py_hashes):,}개 → 제외 뒤 {len(pool):,}개")
    rng = random.Random(SEED)
    picked = set(rng.sample(pool, min(n, len(pool))))
    fcs, methods = {}, defaultdict(list)
    for table, row in copy_rows({"file_change", "method_change"}):
        if table == "file_change":
            if row["hash"] in picked and row.get("programming_language") == "Python" and (row.get("filename") or "").endswith(".py"):
                fcs[row["file_change_id"]] = {k: row.get(k) for k in ("file_change_id", "hash", "filename", "old_path", "new_path",
                                                                       "change_type", "diff", "code_before", "code_after")}
        elif row["file_change_id"] in fcs:
            methods[row["file_change_id"]].append({k: row.get(k) for k in ("name", "signature", "start_line", "end_line", "before_change")})
    WORK.mkdir(parents=True, exist_ok=True)
    with SAMPLE.open("w", encoding="utf-8") as out:
        for fid, fc in fcs.items():
            fc["cves"] = sorted(cves_of.get(fc["hash"], ()))
            fc["methods"] = methods.get(fid, [])
            out.write(json.dumps(fc, ensure_ascii=False) + "\n")
    print(f"뽑은 커밋 {len(picked)}개, 파이썬 파일 변경 {len(fcs)}개 → {SAMPLE}")


def ours(fc):
    """우리 엔진: 고치기 전 소스 하나로 색인 → 고친 줄을 품은 함수·메서드(고친 후 쪽은 고치기 전에도 있는 이름만)."""
    # 파일 하나만 색인하므로 배포 폴더를 알 수 없다 → 경로 대신 파일 이름(이름이 될 수 없는 글자는 _)으로 모듈 이름을 붙인다.
    # 그대로 두면 ajenti-core/aj/auth.py처럼 이름이 될 수 없는 폴더가 낀 파일이 통째로 빠진다
    path = re.sub(r"\W", "_", (fc["old_path"] or fc["filename"]).replace("\\", "/").rsplit("/", 1)[-1][:-3]) + ".py"
    if path[0].isdigit():
        path = "_" + path
    if path == "__init__.py":
        path = "pkg/__init__.py"                     # 파일 이름만으로는 모듈 이름이 비므로 패키지 폴더를 하나 붙인다
    old_idx = Index({path: fc["code_before"]})
    new_idx = Index({path: fc["code_after"]}) if fc.get("code_after") else None
    seeds = patch_seeds(old_idx, new_idx, path, path, fc["diff"])
    mod = next((m for m, (p, _, _) in old_idx.trees.items() if p == path), "")
    out = {}
    for q in seeds:
        d = old_idx.defs.get(q)
        if d and d.kind in ("function", "method"):
            out[q[len(mod) + 1:] if mod and q.startswith(mod + ".") else q] = (d.lineno, d.end)
    old_names = {q.rsplit(".", 1)[-1] for q, d in old_idx.defs.items() if d.kind in ("function", "method")}
    return out, old_idx.unparsed, old_names


def theirs(fc):
    """MoreFixes: 바뀐 함수 이름(lizard 표기 Class::method → Class.method). 고치기 전 쪽(before_change=True)과 고친 후 쪽을 따로."""
    before, after = {}, {}
    for m in fc["methods"]:
        name = (m["name"] or "").replace("::", ".")
        (before if m["before_change"] == "True" else after)[name] = (m["start_line"], m["end_line"])
    return before, after


def compare(show):
    rows = [json.loads(x) for x in SAMPLE.read_text(encoding="utf-8").splitlines()]
    c = Counter()
    only_ours, only_theirs = [], []
    for fc in rows:
        if fc["change_type"] not in ("ModificationType.MODIFY", "MODIFY"):
            c["수정 아님(추가·삭제·이름변경)"] += 1
            continue
        try:
            mine, unparsed, old_names = ours(fc)
        except Exception as e:                       # 우리 쪽이 멈추면 그것도 결과다
            c["우리 쪽 오류"] += 1
            only_ours.append(f"{fc['hash'][:10]} {fc['filename']}: 오류 {type(e).__name__}")
            continue
        if unparsed:
            c["우리가 못 읽은 파일"] += 1
            continue
        before, after = theirs(fc)
        # 고치기 전 쪽 함수 + 고친 후 쪽 함수 중 고치기 전 소스에도 같은 이름이 있는 것(우리도 같은 규칙으로 센다)
        tb = set(before) | {n for n in after if n.split(".")[0] in old_names}
        c["MoreFixes 고친 후에만 있는 이름"] += len({n for n in after if n.split(".")[0] not in old_names})
        # 이름 맞추기: MoreFixes(lizard)는 메서드를 클래스 없이 이름만, 함수 안의 함수는 "바깥.안"으로 적는다.
        # 우리는 함수 안의 함수를 따로 정의로 두지 않고 바깥 정의로 친다 → 우리는 마지막 마디, MoreFixes는 첫 마디로 맞춘다
        ms, ts = {n.split(".")[-1] for n in mine}, {n.split(".")[0] for n in tb}
        c["파일"] += 1
        c["우리"] += len(ms)
        c["MoreFixes"] += len(ts)
        c["같음"] += len(ms & ts)
        for n in sorted(ms - ts):
            only_ours.append(f"{fc['hash'][:10]} {fc['filename']}: {n}")
        for n in sorted(ts - ms):
            only_theirs.append(f"{fc['hash'][:10]} {fc['filename']}: {n}")
    c["우리만"], c["MoreFixes만"] = len(only_ours), len(only_theirs)
    print(dict(c))
    for title, xs in (("우리만", only_ours), ("MoreFixes만", only_theirs)):
        print(f"\n[{title}] {len(xs)}개")
        for x in xs[:show]:
            print("  ", x)
    (WORK / "compare.json").write_text(json.dumps({"counts": dict(c), "only_ours": only_ours, "only_theirs": only_theirs},
                                                  ensure_ascii=False, indent=1), encoding="utf-8")


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
    elif args[0] == "sample":
        sample(int(args[1]) if len(args) > 1 else 300)
    elif args[0] == "compare":
        compare(int(args[args.index("--show") + 1]) if "--show" in args else 20)


if __name__ == "__main__":
    main()
