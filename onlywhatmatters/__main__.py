"""CLI — 프로젝트 폴더를 받아 의존성의 취약 버전을 보고한다.

    python -m onlywhatmatters 프로젝트폴더

지금은 ①②단계(의존성 읽기 → 취약 버전 판정)까지라 Dependabot과 같은 수준이다.
"즉시 조치 / 여유 있음" 판정은 취약 함수 추출(9주차)과 호출 분석(10~11주차) 뒤에 붙는다.
"""

import argparse
import sys
from pathlib import Path

from packaging.specifiers import SpecifierSet

from . import deps, matcher, osvdb


def judge_range(d, entries):
    """범위만 적힌 의존성 판정 (D-010). (취약 버전이 범위에 든 취약점 수, 확인 못 한 취약점 수, 올릴 하한)을 돌려준다."""
    groups = [{matcher.in_specifier(m, d.name, d.specifier, deps.normalize) for m in members}
              for _, _, members in osvdb.group_ids(entries)]
    hit = sum("hit" in g for g in groups)
    unsure = sum("unknown" in g and "hit" not in g for g in groups)
    floor = matcher.safe_floor(entries, d.name, deps.normalize) if hit or unsure else None
    return hit, unsure, floor


def floor_hint(d, floor):
    """선언을 고정하라고 하지 않고, 하한을 얼마로 올리면 되는지만 안내한다."""
    if floor is None:
        return "안전한 하한을 확인할 수 없음 — 수정 버전 확인 필요"
    if floor not in SpecifierSet(d.specifier):
        return f"{floor} 이상이 필요하지만 지금 범위로는 설치할 수 없음 — 상한 조정 필요"
    return f"하한을 {floor} 이상으로 올리면 알려진 취약 버전이 허용 범위에서 빠짐"


def analyze(root):
    """(의존성 목록, 읽은 파일, 악성, 취약, 버전 미확정, 스냅샷, 올릴 버전, 범위 판단 불가, 범위 해당 없음)을 돌려준다."""
    dependencies, files = deps.collect(root)
    db = osvdb.load(only={d.name for d in dependencies})
    malicious, vulnerable, unknown, ranged, clear = [], [], [], [], []
    upgrade = {}  # 이름 → 올리면 되는 버전 (검증된 경우만)
    for d in dependencies:
        # 악성 패키지: 이름이 같으면 경고한다. 등록된 버전과 일치하면 "확인", 아니면 "같은 이름으로 등록된 적 있음"
        for rec in db.malicious.get(d.name, []):
            listed = [v for a in rec.get("affected", []) for v in a.get("versions", [])]
            exact = d.version is not None and (not listed or matcher.in_versions(d.version, listed))
            malicious.append((d, rec, exact))
        if d.version is None:
            entries = db.vulns.get(d.name)
            if entries and d.specifier:  # 설치 버전은 몰라도 허용 범위와 취약 버전 목록은 대조할 수 있다
                hit, unsure, floor = judge_range(d, entries)
                if hit or unsure:
                    ranged.append((d, hit, unsure, floor))
                else:
                    clear.append(d)
            elif entries:  # 버전도 범위도 모르면 판정하지 않는다. 취약점이 있는 패키지만 알린다
                unknown.append((d, len(osvdb.group_ids(entries))))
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
    return dependencies, files, malicious, vulnerable, unknown, db.snapshot, upgrade, ranged, clear


def report(root):
    dependencies, files, malicious, vulnerable, unknown, snapshot, upgrade, ranged, clear = analyze(root)
    print(f"OnlyWhatMatters · {Path(root).resolve().name} · OSV 스냅샷 {snapshot}")
    if not files:
        print("\n의존성 파일이 없습니다. 버전을 알 수 없어 판정하지 않습니다.")
        print("  → 설치 환경에서 `pip freeze > requirements-freeze.txt`로 분석용 파일을 따로 만들어 주세요.")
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

    if ranged:
        print(f"\n[범위 지정 — 판단 불가] {len(ranged)}개 패키지: 허용 범위에 취약 버전이 있거나 확인할 수 없음 (실제 설치 버전은 모름)")
        for d, hit, unsure, floor in ranged:
            print(f"  {d.name} {d.specifier}  취약 버전 포함 {hit}건 · 확인 불가 {unsure}건  ({d.source})")
            print(f"    → {floor_hint(d, floor)}")

    if clear:
        print(f"\n[범위 지정 — 해당 없음] {len(clear)}개 패키지: 허용 범위에 알려진 취약 버전이 없음")
        for d in clear:
            print(f"  {d.name} {d.specifier}  ({d.source})")

    if unknown:
        print(f"\n[버전 미확정 — 판단 불가] {len(unknown)}개 패키지에 알려진 취약점이 있지만 설치 버전을 모름")
        for d, n in unknown:
            print(f"  {d.name}  취약점 {n}건 등록  ({d.note}, {d.source})")

    if ranged or unknown:
        print("\n  → 정확히 판정하려면 lock 파일을 두거나 `pip freeze > requirements-freeze.txt`로 분석용 파일을 따로 만들어 주세요.")
        print("    (기존 requirements.txt를 덮어쓰면 일부러 적어 둔 범위가 지워집니다)")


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
