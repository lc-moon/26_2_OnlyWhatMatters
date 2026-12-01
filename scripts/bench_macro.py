"""PyCG 2026 큰 예제(macro-benchmark) 개발 배치 40개로 진입점 추적을 잰다(D-024 2단계).

    py scripts/bench_macro.py fetch            # 개발 배치 소스를 고정 커밋(또는 sdist 해시)대로 받는다
    py scripts/bench_macro.py run [이름...] [--show N]
    py scripts/bench_macro.py fetch --held / run --held   4단계 모의고사: 보류 배치(7·8번) 20개

- 큰 예제는 소스가 저장소에 없고 projects.toml에 커밋·sdist 해시로만 고정돼 있다.
  GitHub 커밋 압축본(codeload)이나 PyPI sdist를 받아 tarfile의 data 필터로 풀기만 한다. git도, 소스 실행도 하지 않는다
- 보류 배치(7·8번, 20개)는 모의고사용이다. 1~3단계에는 받지도 열지도 않았고, 4단계에서 --held로만 연다(D-024 §8)
- 채점은 bench_callgraph.py(작은 예제)와 같다: 정답의 A → B마다 B를 시작점으로 추적해 A가 닿는지(약한 연결 포함) 본다.
  분석 대상 패키지 안으로 가는 연결("inside")만 센다
- 정답 이름이 우리 색인과 맞지 않는 연결은 놓침과 따로 "못 맞춘 이름"으로 센다(조용히 빠지지 않게)
"""

import hashlib
import io
import json
import sys
import tarfile
import time
import tomllib
import urllib.request
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from onlywhatmatters.entrypoints import Index, trace  # noqa: E402
from bench_callgraph import canon, closure_callers  # noqa: E402

EXT = Path.home() / "owm-external"
MACRO = EXT / "raw" / "pycg" / "evaluation" / "macro-benchmark"
SRC = EXT / "raw" / "pycg_macro_src"
OUT = EXT / "work" / "macro"
HELD = {"7", "8"}


HELD_MODE = "--held" in sys.argv                 # 4단계(모의고사): 보류 배치 20개만


def projects():
    p = tomllib.loads((MACRO / "projects.toml").read_text(encoding="utf-8"))
    return {k: v for k, v in p.items() if (str(v["batch"]) in HELD) == HELD_MODE}


def _download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "bench-fetch"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def fetch():
    SRC.mkdir(parents=True, exist_ok=True)
    for name, p in projects().items():
        dest = SRC / name
        if dest.exists():
            continue
        if "sdist_url" in p:
            data = _download(p["sdist_url"])
            if hashlib.sha256(data).hexdigest() != p["sdist_sha256"]:
                raise SystemExit(f"{name}: sdist 해시가 다름")
        else:
            owner_repo = p["repository"].removeprefix("https://github.com/").rstrip("/")
            data = _download(f"https://codeload.github.com/{owner_repo}/tar.gz/{p['commit']}")
        tmp = SRC / (name + ".tmp")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            t.extractall(tmp, filter="data")          # 경로 탈출·링크·특수 파일을 막는 필터
        top = [x for x in tmp.iterdir()]
        (top[0] if len(top) == 1 and top[0].is_dir() else tmp).rename(dest)
        if tmp.exists():
            tmp.rmdir()
        print(f"{name}: {len(data):,} 바이트")


def load_files(name, p):
    """분석 대상(root 아래 packages, exclude 제외)의 .py를 root 기준 경로로 읽는다."""
    base = SRC / name
    root = base / p.get("root", ".")
    excl = [base / e for e in p.get("exclude", [])]
    files = {}
    for pkg in p["packages"]:
        target = root / pkg
        paths = [target] if target.suffix == ".py" else sorted(target.rglob("*.py"))
        for f in paths:
            if any(f == e or e in f.parents for e in excl):
                continue
            files[f.relative_to(root).as_posix()] = f.read_text(encoding="utf-8", errors="replace")
    return files


def top_modules(p):
    return {Path(x).with_suffix("").as_posix().replace("/", ".") if x.endswith(".py") else x.replace("/", ".")
            for x in p["packages"]}


def run_project(name, p):
    files = load_files(name, p)
    idx = Index(files)
    cg = json.loads((MACRO / "ground-truth" / f"{name}.json").read_text(encoding="utf-8"))
    tops = top_modules(p)
    inside = lambda n: any(n == t or n.startswith(t + ".") for t in tops)  # noqa: E731
    expected = [(a, b) for a, bs in cg.items() for b in bs if inside(b) and "<lambda" not in b]
    callers_of = closure_callers(cg)
    # 우리 색인은 src/ 배치의 "src." 접두어를 떼고 이름을 붙인다(json-repair 정답은 붙인 채로 적음)
    cn = lambda n: canon(idx, n) or (canon(idx, n[4:]) if n.startswith("src.") else None)  # noqa: E731
    missed, unmatched, invented, total = [], [], [], 0
    traced = {}
    for a, b in expected:
        ca, cb = cn(a), cn(b)
        if not ca or not cb:
            unmatched.append(f"{a} → {b}")
            continue
        if ca == cb:
            continue
        total += 1
        if cb not in traced:
            traced[cb] = trace(idx, [cb])
        if ca not in traced[cb].reached:
            missed.append(f"{a} → {b}")
    for b in {b for _, b in expected}:
        cb = cn(b)
        if not cb or cb not in traced:
            continue
        allowed = {cn(x) for x in callers_of.get(b, ())} | {cb}
        for q in traced[cb].strong:
            if idx.defs[q].kind in ("function", "method", "module") and q not in allowed:
                invented.append(f"{q} ⇒ {b}")
    return {"files": len(files), "unparsed": sorted(idx.unparsed), "total": total, "missed": missed,
            "unmatched": unmatched, "invented": sorted(set(invented)), "seeds": len(traced)}


def run(names, show):
    ps = projects()
    names = names or list(ps)
    OUT.mkdir(parents=True, exist_ok=True)
    tot = defaultdict(int)
    print(f"{'예제':22s} 파일  기대연결  놓침  못맞춘이름  지어낸강한  못읽음  시간")
    for name in names:
        t0 = time.time()
        r = run_project(name, ps[name])
        dt = time.time() - t0
        (OUT / (f"held_{name}.json" if HELD_MODE else f"{name}.json")).write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{name:22s} {r['files']:4d} {r['total']:8d} {len(r['missed']):5d} {len(r['unmatched']):10d}"
              f" {len(r['invented']):10d} {len(r['unparsed']):6d} {dt:5.0f}초", flush=True)
        for k in ("total",):
            tot[k] += r[k]
        for k in ("missed", "unmatched", "invented", "unparsed"):
            tot[k] += len(r[k])
        if show:
            for m in r["missed"][:show]:
                print("   놓침", m)
    print(f"{'합계':22s} {'':4s} {tot['total']:8d} {tot['missed']:5d} {tot['unmatched']:10d} {tot['invented']:10d}"
          f" {tot['unparsed']:6d}  → 놓친 비율 {tot['missed'] / max(tot['total'], 1):.1%}")


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
    elif args[0] == "fetch":
        fetch()
    elif args[0] == "run":
        show = int(args[args.index("--show") + 1]) if "--show" in args else 0
        names = [a for a in args[1:] if not a.startswith("--") and not a.isdigit()]   # --show 뒤 숫자·--held 제외
        run(names, show)


if __name__ == "__main__":
    main()
