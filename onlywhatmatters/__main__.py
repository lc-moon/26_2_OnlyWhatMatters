"""CLI — 프로젝트 폴더를 받아 의존성의 취약 버전을 보고한다.

    python -m onlywhatmatters 프로젝트폴더

지금은 ①②단계(의존성 읽기 → 취약 버전 판정)까지라 Dependabot과 같은 수준이다.
"즉시 조치 / 여유 있음" 판정은 취약 함수 추출(9주차)과 호출 분석(10~11주차) 뒤에 붙는다.
"""

import argparse
import sys
from pathlib import Path

from . import deps, matcher, osvdb


def analyze(root):
    """(의존성 목록, 읽은 파일, 악성, 취약, 버전 미확정, 스냅샷)을 돌려준다."""
    dependencies, files = deps.collect(root)
    db = osvdb.load(only={d.name for d in dependencies})
    malicious, vulnerable, unknown = [], [], []
    upgrade = {}  # 이름 → 올리면 되는 버전 (검증된 경우만)
    for d in dependencies:
        # 악성 패키지: 이름이 같으면 경고한다. 등록된 버전과 일치하면 "확인", 아니면 "같은 이름으로 등록된 적 있음"
        for rec in db.malicious.get(d.name, []):
            listed = [v for a in rec.get("affected", []) for v in a.get("versions", [])]
            exact = d.version is not None and (not listed or matcher.in_versions(d.version, listed))
            malicious.append((d, rec, exact))
        if d.version is None:
            if d.name in db.vulns:  # 버전을 모르면 판정하지 않는다. 취약점이 있는 패키지만 알린다
                unknown.append((d, len(osvdb.group_ids(db.vulns[d.name]))))
            continue
        hits = [e for e in db.vulns.get(d.name, []) if matcher.affects(e, d.name, d.version, deps.normalize)]
        for rep, ids, members in osvdb.group_ids(hits):
            fixes = set().union(*(matcher.fixed_versions(m, d.name, d.version, deps.normalize) for m in members))
            vulnerable.append((d, rep, ids, min(fixes) if fixes else None))
        if not hits:
            continue
        # "이 버전으로 올리면 된다"는 말은 검증한 뒤에만 한다.
        # 후보는 이 패키지의 모든 취약점의 수정 버전(지금 버전보다 높은 것)이다 — 수정 버전 자체가
        # 나중에 나온 다른 취약점에 걸릴 수 있어서다. 낮은 것부터, 어떤 취약점에도 걸리지 않는 첫 버전을 고른다
        candidates = set().union(*(matcher.fixed_versions(e, d.name, d.version, deps.normalize)
                                   for e in db.vulns.get(d.name, [])))
        for cand in sorted(candidates):
            if not any(matcher.affects(e, d.name, str(cand), deps.normalize) for e in db.vulns.get(d.name, [])):
                upgrade[d.name] = cand
                break
    return dependencies, files, malicious, vulnerable, unknown, db.snapshot, upgrade


def report(root):
    dependencies, files, malicious, vulnerable, unknown, snapshot, upgrade = analyze(root)
    print(f"OnlyWhatMatters · {Path(root).resolve().name} · OSV 스냅샷 {snapshot}")
    if not files:
        print("\n의존성 파일이 없습니다. 버전을 알 수 없어 판정하지 않습니다.")
        print("  → `pip freeze > requirements.txt`로 설치된 패키지와 정확한 버전을 남겨 주세요.")
        return
    exact = sum(d.version is not None for d in dependencies)
    print(f"읽은 파일: {', '.join(files)}")
    print(f"패키지 {len(dependencies)}개 (버전 확정 {exact} · 미확정 {len(dependencies) - exact})")

    if malicious:
        print("\n[!] 악성 패키지 — 즉시 제거")
        for d, rec, exact_hit in malicious:
            ver = d.version or "버전 미확정"
            tag = "등록된 악성 버전과 일치" if exact_hit else "같은 이름으로 악성 버전이 등록된 적 있음"
            print(f"  {d.name} {ver}  {rec['id']}  {tag}  ({d.source})")

    print(f"\n[취약 버전] {len(vulnerable)}건")
    by_pkg = {}
    for d, rep, ids, fix in vulnerable:
        by_pkg.setdefault((d.name, d.version, d.source), []).append((rep, ids, fix))
    for (name, ver, src), items in by_pkg.items():
        hint = f" → {upgrade[name]}로 올리면 알려진 취약점 모두 해당 없음" if name in upgrade else " → 수정 버전 확인 필요"
        print(f"  {name} {ver} ({src}) — {len(items)}건{hint}")
        for rep, ids, fix in items:
            cve = next((i for i in ids if i.startswith("CVE-")), "")
            summary = (rep.get("summary") or rep.get("details", "")).strip().splitlines()[0][:60]
            print(f"    {rep['id']:<20} {cve:<16} 수정 {str(fix or '-'):<9} {summary}")

    if unknown:
        print(f"\n[버전 미확정 — 판단 불가] {len(unknown)}개 패키지에 알려진 취약점이 있지만 설치 버전을 모름")
        for d, n in unknown:
            print(f"  {d.name}  취약점 {n}건 등록  ({d.note}, {d.source})")
        print("  → lock 파일을 쓰거나 `pip freeze > requirements.txt`로 정확한 버전을 남겨 주세요.")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="python -m onlywhatmatters", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", help="분석할 프로젝트 폴더")
    args = ap.parse_args()
    if not Path(args.project).is_dir():
        sys.exit(f"폴더가 아닙니다: {args.project}")
    report(args.project)


if __name__ == "__main__":
    main()
