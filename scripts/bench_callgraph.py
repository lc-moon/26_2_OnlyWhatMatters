"""호출 관계 벤치마크(PyCG 형식: 사례 폴더마다 .py 파일들과 callgraph.json)로 진입점 추적을 잰다(D-024 2단계).

    py scripts/bench_callgraph.py 폴더 [--show N]

- callgraph.json: {"호출하는 쪽": ["불리는 쪽", ...]}. 이름은 "모듈.함수", 모듈 최상위 코드는 "모듈"
- 놓친 연결: 정답의 A → B마다 B를 시작점으로 추적했을 때 A가 닿지 않으면(약한 연결도 아니면) 놓침.
  우리 엔진이 실제로 답하는 물음("B가 취약하면 A가 후보인가")과 같다
- 지어낸 강한 연결: B를 시작점으로 강한 연결로만 닿은 함수·메서드·모듈 중, 정답 호출 관계에서 B를 (거쳐서라도) 부르지 않는 것.
  클래스는 "메서드가 닿으면 그 클래스가 후보"라는 우리만의 표시라 세지 않는다
- 중첩 함수·람다처럼 우리가 따로 정의로 두지 않는 이름은 가장 가까운 바깥 정의로 맞춘다
- builtin(<builtin>.len)·사례 밖 모듈로 가는 연결은 뺀다. 코드는 실행하지 않고 ast로만 읽는다
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from onlywhatmatters.entrypoints import Index, trace  # noqa: E402


def load_case(d):
    files = {p.relative_to(d).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in d.rglob("*.py")}
    cg = json.loads((d / "callgraph.json").read_text(encoding="utf-8"))
    return files, cg


def canon(idx, name):
    """정답의 이름 → 우리 색인의 정의(없으면 바깥 정의로 줄여 감). 사례 밖·builtin이면 None."""
    if name.startswith("<") or not name:
        return None
    parts = name.split(".")
    while parts:
        q = ".".join(parts)
        if q in idx.defs:
            return q
        parts = parts[:-1]
    return None


def closure_callers(cg):
    """B → B를 (거쳐서라도) 부르는 모든 이름."""
    rev = defaultdict(set)
    for a, bs in cg.items():
        for b in bs:
            rev[b].add(a)
    out = {}
    for b in rev:
        seen, todo = set(), list(rev[b])
        while todo:
            x = todo.pop()
            if x not in seen:
                seen.add(x)
                todo += rev.get(x, ())
        out[b] = seen
    return out


def run_case(d):
    files, cg = load_case(d)
    return score(files, cg)


def score(files, cg):
    """소스 {경로: 글자}와 정답 호출 그래프 {부르는 쪽: [불리는 쪽]}로 놓친 연결·지어낸 강한 연결을 잰다(CodeQL 변환에서도 씀)."""
    idx = Index(files)
    if idx.unparsed:
        return {"unparsed": True}
    # 람다로 가는 연결은 뺀다 — 우리는 람다를 따로 정의로 두지 않고 그것을 담은 변수·바깥 정의로 다뤄 이름을 맞출 수 없다
    expected = [(a, b) for a, bs in cg.items() for b in bs if not b.startswith("<") and "<lambda" not in b]
    callers_of = closure_callers(cg)
    missed, total, invented = [], 0, []
    traced = {}
    for a, b in expected:
        ca, cb = canon(idx, a), canon(idx, b)
        if not ca or not cb or ca == cb:
            continue                             # 사례 밖 이름이거나, 우리 단위(바깥 정의)로는 같은 정의 안의 호출
        total += 1
        if cb not in traced:
            traced[cb] = trace(idx, [cb])
        if ca not in traced[cb].reached:
            missed.append(f"{a} → {b}")
    for b in {b for _, b in expected}:
        cb = canon(idx, b)
        if not cb or cb not in traced:
            continue
        allowed = {canon(idx, x) for x in callers_of.get(b, ())} | {cb}
        for q in traced[cb].strong:
            kind = idx.defs[q].kind
            if kind in ("function", "method", "module") and q not in allowed:
                invented.append(f"{q} ⇒ {b}")
    return {"total": total, "missed": missed, "invented": sorted(set(invented))}


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    root = Path(args[0])
    show = int(args[args.index("--show") + 1]) if "--show" in args else 0
    by_cat = defaultdict(lambda: {"cases": 0, "total": 0, "missed": 0, "invented": 0, "unparsed": 0})
    examples = defaultdict(list)
    for cg in sorted(root.rglob("callgraph.json")):
        d = cg.parent
        cat = d.relative_to(root).parts[0] if d != root else "."
        r = run_case(d)
        c = by_cat[cat]
        c["cases"] += 1
        if r.get("unparsed"):
            c["unparsed"] += 1
            continue
        c["total"] += r["total"]
        c["missed"] += len(r["missed"])
        c["invented"] += len(r["invented"])
        for m in r["missed"]:
            examples[(cat, "놓침")].append(f"{d.name}: {m}")
        for m in r["invented"]:
            examples[(cat, "지어냄")].append(f"{d.name}: {m}")
    tot = {k: sum(c[k] for c in by_cat.values()) for k in ("cases", "total", "missed", "invented", "unparsed")}
    print(f"{'범주':28s} 사례  기대연결  놓침  지어낸강한  못읽음")
    for cat, c in sorted(by_cat.items()):
        print(f"{cat:28s} {c['cases']:4d} {c['total']:8d} {c['missed']:5d} {c['invented']:10d} {c['unparsed']:6d}")
    print(f"{'합계':28s} {tot['cases']:4d} {tot['total']:8d} {tot['missed']:5d} {tot['invented']:10d} {tot['unparsed']:6d}"
          f"  → 놓친 비율 {tot['missed'] / max(tot['total'], 1):.1%}")
    if show:
        for (cat, kind), xs in sorted(examples.items()):
            print(f"\n[{cat} · {kind}] {len(xs)}건")
            for x in xs[:show]:
                print("  ", x)


if __name__ == "__main__":
    main()
