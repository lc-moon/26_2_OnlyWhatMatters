"""정답 20건을 옛 버전 소스로 추적해 본다(외부 정답 검증 3단계, D-024).

    py scripts/old_versions.py          20건 전부(수정이 .py 밖인 건은 건너뜀)
    py scripts/old_versions.py 4 19     4·19번만

왜: 지금 측정은 수정 커밋의 부모(고치기 직전) 소스로 추적한다. 실제 사용자는 그보다 오래된 취약 버전을 쓴다.
옛 버전에서는 함수가 다른 곳에 있거나 이름이 다를 수 있다 → 시작점(고친 정의)이 옛 소스에 남아 있는지,
정답 이름까지 여전히 닿는지 본다. 닿지 않으면 사용자 코드 단계의 안전망(사용자 버전에 이름이 없으면 판단 불가, D-009·D-017)이 필요한 경우다.

옛 버전 고르는 규칙(결과 보기 전에 정함, 12/1)
- PyPI의 정식 릴리스(사전 공개·철회 제외) 중 영향 범위(eval/candidates.csv affected_range)에 드는 것
- 그중 마지막 영향 릴리스의 업로드 시각보다 약 1년(365일) 앞선 시각에 가장 가까운 릴리스
소스: GitHub 태그 압축본(v1.2.3 / 1.2.3 / 패키지-1.2.3 / 패키지==1.2.3 / 패키지@1.2.3 순으로 시도), 없으면 PyPI sdist(해시 확인).
  실행하지 않고 ast로 읽기만 한다. 영향 릴리스가 모두 철회됐으면 철회된 것 중에서 고른다(버전을 고정하면 설치된다)
"""

import csv
import hashlib
import io
import json
import sys
import tarfile
from datetime import datetime, timedelta
from pathlib import Path

import requests
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyze_osv import CANDIDATES_PATH, GH_COMMIT_RE, ROOT, github_headers  # noqa: E402
from measure_entrypoints import SRC_DIR, fetch_source  # noqa: E402
from onlywhatmatters.entrypoints import DIST_MARKERS, Index, entry_points, select_files, trace  # noqa: E402

OUT = ROOT / "data" / "entrypoints" / "old_versions.json"


def affected(spec_text, v):
    """affected_range("<1.2 | >=2.0, <2.1")에 v가 드는가."""
    return any(v in SpecifierSet(part.replace(" ", "")) for part in spec_text.split("|"))


def pick_old(pkg, spec_text):
    data = requests.get(f"https://pypi.org/pypi/{pkg}/json", timeout=60).json()
    rel, yanked = [], []
    for s, files in data["releases"].items():
        try:
            v = Version(s)
        except InvalidVersion:
            continue
        if v.is_prerelease or not files or not affected(spec_text, v):
            continue
        item = (v, min(datetime.fromisoformat(f["upload_time"]) for f in files))
        (yanked if all(f.get("yanked") for f in files) else rel).append(item)
    rel = rel or yanked          # 영향 버전이 모두 철회됐어도 버전을 고정하면 설치된다(pytonapi)
    if not rel:
        return None, None, None
    latest = max(rel, key=lambda x: x[1])
    target = latest[1] - timedelta(days=365)
    v, t = min(rel, key=lambda x: abs((x[1] - target).total_seconds()))
    return v, t, latest


def fetch_tag(owner, repo, pkg, v, headers):
    for tag in (f"v{v}", f"{v}", f"{pkg}-{v}", f"{pkg}=={v}", f"{pkg}@{v}", f"{pkg}-v{v}"):
        try:
            return tag, fetch_source(owner, repo, tag, headers)
        except requests.HTTPError:
            continue
    return fetch_sdist(pkg, v)


def fetch_sdist(pkg, v):
    """태그가 없으면(모노레포·다른 태그 규칙) PyPI sdist. .py·.pyi·배포 표시 파일만 data/src/에 캐시, 실행하지 않는다."""
    cache = SRC_DIR / f"pypi__{pkg}__{v}"
    done = cache / ".complete"
    if not done.exists():
        files = requests.get(f"https://pypi.org/pypi/{pkg}/{v}/json", timeout=60).json()["urls"]
        sd = next((f for f in files if f["packagetype"] == "sdist"), None)
        if sd is None:
            return None, None
        data = requests.get(sd["url"], timeout=600).content
        if hashlib.sha256(data).hexdigest() != sd["digests"]["sha256"]:
            raise SystemExit(f"{pkg} {v}: sdist 해시가 다름")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                if not (rel.endswith((".py", ".pyi")) or rel.rsplit("/", 1)[-1] in DIST_MARKERS):
                    continue
                dst = cache / rel
                if cache.resolve() not in dst.resolve().parents:
                    continue                     # 경로 탈출 막기
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(tf.extractfile(m).read())
        done.write_text("ok")
    files = {p.relative_to(cache).as_posix(): p.read_text(encoding="utf-8", errors="replace")
             for p in cache.rglob("*") if p.is_file() and p.name != ".complete"}
    return f"PyPI sdist {v}", files


def run_case(i, row, prev, headers):
    pkg = row["package_name"]
    out = {"package": pkg}
    if not prev.get("seeds"):
        out["skip"] = "시작점 없음(수정이 .py 밖)"
        return out
    v, t, latest = pick_old(pkg, row["affected_range"])
    if v is None:
        out["skip"] = "영향 범위에 드는 정식 릴리스 없음"
        return out
    out.update(version=str(v), uploaded=t.date().isoformat(), latest_affected=f"{latest[0]} ({latest[1].date()})")
    owner, repo, _ = GH_COMMIT_RE.search(row["fix_commit_url"]).groups()
    tag, files = fetch_tag(owner, repo, pkg, v, headers)
    if files is None:
        out["skip"] = "태그를 찾지 못함"
        return out
    out["tag"] = tag
    idx = Index(select_files(files, pkg))
    seeds = sorted(set(prev["seeds"]))
    present = [s for s in seeds if s in idx.defs]
    out["seeds"] = {"total": len(seeds), "present": len(present), "missing": [s for s in seeds if s not in idx.defs]}
    t_ = trace(idx, present)
    ep = entry_points(idx, t_)
    canon = {a: idx.resolve(a) for a in prev["answers"]}
    out["answers"] = {
        a: ("이름 없음" if not q or q not in idx.defs else "즉시 조치" if q in t_.strong else "판단 불가" if q in t_.reached else "놓침")
        for a, q in canon.items()}
    out["now"] = {g: prev["modes"][g]["found"] for g in ("즉시 조치", "즉시+판단 불가")}
    out["candidates"] = {g: sum(len(ep[g][k]) for k in ("classes", "factories", "functions")) for g in ("즉시 조치", "판단 불가")}
    out["candidates_now"] = prev["candidates"]
    out["unparsed"] = len(ep["unparsed"])
    return out


def main():
    picks = [int(a) for a in sys.argv[1:] if a.isdigit()]
    rows = list(csv.DictReader(open(CANDIDATES_PATH, encoding="utf-8-sig")))
    prev = json.loads((ROOT / "data" / "entrypoints" / "result.json").read_text(encoding="utf-8"))
    headers = github_headers()
    res = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() and picks else {}
    for i, row in enumerate(rows, 1):
        if picks and i not in picks:
            continue
        r = run_case(i, row, prev[str(i)], headers)
        res[str(i)] = r
        if "skip" in r:
            print(f"{i:02d} {r['package']:24s} 건너뜀: {r['skip']}", flush=True)
            continue
        st = list(r["answers"].values())
        print(f"{i:02d} {r['package']:24s} {r['version']:>10s}({r['uploaded']}, 태그 {r['tag']})  "
              f"시작점 {r['seeds']['present']}/{r['seeds']['total']}  정답 {len(st)}: 즉시 {st.count('즉시 조치')} · 판단불가 {st.count('판단 불가')}"
              f" · 놓침 {st.count('놓침')} · 이름없음 {st.count('이름 없음')}  (지금 즉시 {len(r['now']['즉시 조치'])})"
              f"  후보 즉시 {r['candidates']['즉시 조치']}/{r['candidates_now']['즉시 조치']} 판단불가 {r['candidates']['판단 불가']}/{r['candidates_now']['판단 불가']}",
              flush=True)
    OUT.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
