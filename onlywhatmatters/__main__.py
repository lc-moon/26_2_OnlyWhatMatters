"""CLI — 프로젝트 폴더를 받아 의존성의 취약 버전을 보고한다.

    python -m onlywhatmatters 프로젝트폴더

의존성 읽기 → 취약 버전 판정 → 취약 버전마다 사용자 코드가 취약한 정의를 쓰는지(즉시 조치 / 판단 불가 / 여유 있음).
사용자 코드 판정은 미리 만들어 둔 DB 항목(data/records/)이 있는 취약점만 한다. 없으면 판단 불가로 알린다.
"""

import argparse
import sys
from pathlib import Path

from packaging.specifiers import SpecifierSet

from . import deps, matcher, osvdb, usercode

SHOW_HITS = 3   # 취약점마다 보여 줄 근거(파일:줄) 수
# 설치된 패키지 전체를 버전과 함께 적은 파일을 만드는 방법(따라 설치된 패키지까지 들어간다)
LOCK_HELP = [
    "  설치된 패키지 전체가 버전과 함께 적힌 파일 하나를 프로젝트 폴더에 두고 다시 검사하세요.",
    "    pip    : 앱이 실제로 돌아가는 가상환경을 켠 뒤  pip freeze > requirements-freeze.txt",
    "    uv     : uv lock      (uv.lock이 생김)",
    "    poetry : poetry lock  (poetry.lock이 생김)",
    "  기존 requirements.txt는 그대로 두세요(덮어쓰면 일부러 적어 둔 범위가 지워집니다).",
]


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


def judge_code(root, vulnerable, dependencies, records_dir=usercode.RECORDS_DIR):
    """취약 버전마다 사용자 코드 판정 → {(패키지, 대표 ID): Result}. 사용자 코드는 ast로만 읽고 실행하지 않는다."""
    out, project, loaded = {}, None, {}
    check_seeds = usercode.seed_checker()
    for d, rep, ids, _ in vulnerable:
        if d.name not in loaded:   # 같은 패키지의 취약점이 여럿이어도 항목 파일은 한 번만 푼다
            loaded[d.name] = usercode.load_entries(records_dir, d.name)
        entries = [e for e in loaded[d.name] if set(e["vuln_ids"]) & set(ids)]
        if not entries:
            out[(d.name, rep["id"])] = usercode.Result(d.name, sorted(ids), usercode.UNSURE,
                                                       floors=["DB 항목 없음 — 이 취약점의 취약 함수 정보가 아직 없음"])
            continue
        project = project or usercode.Project(root)
        results = []
        for e in entries:
            try:
                results.append(usercode.analyze(project, e, d.version, dependencies, check_seeds,
                                                usercode.check_dependents))
            except Exception as ex:   # 분석 오류 — 메시지에 소스가 섞일 수 있어 종류만 남긴다
                results.append(usercode.Result(d.name, e["vuln_ids"], usercode.UNSURE,
                                               floors=[f"분석 오류({type(ex).__name__})"]))
        # 같은 취약점의 항목이 여럿이면(수정 커밋이 여럿) 가장 급한 쪽
        order = {usercode.NOW: 0, usercode.UNSURE: 1, usercode.SAFE: 2}
        best = min(range(len(results)), key=lambda i: order[results[i].grade])
        out[(d.name, rep["id"])] = results[best]
        # 설명문: 판정은 코드가 내고, 문장은 미리 만들 때 LLM이 공개 자료로 쓴 '취약 조건'을 그대로 붙인다
        results[best].condition = entries[best].get("condition") or next(
            (e["condition"] for e in entries if e.get("condition")), "")
    return out


def code_lines(r):
    """사용자 코드 판정 한 건 → 출력 줄. 파일:줄과 라이브러리 이름만 쓴다(사용자 소스 줄은 쓰지 않는다)."""
    if not r.hits and len(r.floors) == 1:
        return [f"      → {r.grade} — {r.floors[0]}"]
    lines = [f"      → {r.grade}"]
    if r.condition and r.grade != usercode.SAFE:
        lines.append(f"        위험한 조건: {r.condition}")
    for h in r.hits[:SHOW_HITS]:
        where = f"{h.path}:{h.line}" if h.path else "(설정)"
        lines.append(f"        {where}  {h.reason}" + ("" if h.grade == r.grade else f"  [{h.grade}]"))
    if len(r.hits) > SHOW_HITS:
        lines.append(f"        … 근거 {len(r.hits) - SHOW_HITS}곳 더")
    if r.grade != usercode.NOW:
        lines += [f"        여유 있음을 막은 이유: {f}" for f in r.floors[:SHOW_HITS]]
    return lines


def needs_lock(verdicts):
    """하위 의존의 버전을 몰라 여유 있음을 내지 못한 판정이 있는가 — lock·freeze 파일을 두면 확인할 수 있다."""
    return any(f.endswith(usercode.UNLISTED_HINT) or "버전을 몰라" in f
               for r in verdicts.values() for f in r.floors)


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
    verdicts = judge_code(root, vulnerable, dependencies)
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
            for line in code_lines(verdicts[(name, rep["id"])]):
                print(line)
    lock_needed = needs_lock(verdicts)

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

    if ranged or unknown or lock_needed:
        print("\n[더 정확히 판정하려면 — 분석용 의존성 파일 만들기]")
        if ranged or unknown:
            print("  설치 버전을 몰라 판정하지 못한 패키지가 있습니다.")
        if lock_needed:
            print("  다른 패키지가 따라 설치하는 패키지의 버전을 몰라 여유 있음을 내지 못한 취약점이 있습니다.")
        for line in LOCK_HELP:
            print(line)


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
