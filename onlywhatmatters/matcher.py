"""② 취약 버전 판정 — 이 패키지·버전이 OSV 항목의 영향 범위에 드는가. 항상 같은 답이 나와야 하므로 코드가 한다.

OSV 항목은 판정 근거를 두 가지로 준다(https://ossf.github.io/osv-schema/).
- versions : 영향받는 버전을 하나씩 나열. 공개 시점까지 나온 버전만 들어 있다
- ranges   : introduced 이상 ~ fixed 미만(또는 last_affected 이하). 이후 버전도 판정할 수 있다
둘 중 하나라도 "영향 있음"이면 취약으로 본다. 어긋날 때 위험을 놓치지 않는 쪽이다.
"""

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version


def _v(s):
    try:
        return Version(s)
    except InvalidVersion:
        return None


def _event_version(ev):
    """이벤트의 버전 값. introduced "0"은 모든 버전보다 앞선다."""
    raw = next(iter(ev.values()))
    if raw == "0":
        return Version("0")
    return None if raw == "*" else _v(raw)


def in_ranges(version, ranges):
    """ECOSYSTEM·SEMVER 범위 판정. OSV 스키마 문서의 Evaluation 의사코드를 그대로 따른다.

    GIT 범위는 버전 번호가 아니라 커밋 해시라 판정할 수 없어 건너뛴다.
    이벤트를 버전순으로 정렬한 뒤 차례로 보며, introduced 이상이면 취약 상태로 켜고
    fixed 이상이거나 last_affected 초과면 끈다. limit이 있으면 그보다 낮은 버전만 대상이다.
    """
    v = _v(version)
    if v is None:
        return False
    for rng in ranges:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = [ev for ev in rng.get("events", []) if _event_version(ev) is not None or "limit" in ev]
        limits = [_event_version(ev) for ev in events if "limit" in ev]
        # limit 이벤트가 없으면 끝없는 "*"로 본다. "*"(None)가 하나라도 있으면 상한 없음
        if limits and None not in limits and not any(v < lim for lim in limits):
            continue
        vulnerable = False
        for ev in sorted((e for e in events if "limit" not in e), key=_event_version):
            at = _event_version(ev)
            if "introduced" in ev and v >= at:
                vulnerable = True
            elif "fixed" in ev and v >= at:
                vulnerable = False
            elif "last_affected" in ev and v > at:
                vulnerable = False
        if vulnerable:
            return True
    return False


def in_versions(version, versions):
    """나열된 버전과 비교. 1.0과 1.0.0처럼 표기만 다른 경우도 같은 버전으로 본다."""
    if version in versions:
        return True
    v = _v(version)
    return v is not None and any(_v(x) == v for x in versions)


def affects(entry, name, version, normalize):
    """OSV 항목 하나가 (name, version)에 영향을 주는가."""
    for aff in entry.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or normalize(pkg.get("name", "")) != name:
            continue
        if in_versions(version, aff.get("versions", [])) or in_ranges(version, aff.get("ranges", [])):
            return True
    return False


def fixed_versions(entry, name, version, normalize):
    """사용자 버전보다 높은 수정 버전들 — "몇 버전으로 올리면 되는가" 안내용."""
    v = _v(version)
    out = set()
    for aff in entry.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or normalize(pkg.get("name", "")) != name:
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                f = _v(ev.get("fixed", ""))
                if f is not None and v is not None and f > v:
                    out.add(f)
    return out


def _open_ended(ranges):
    """수정 버전 없이 끝나는 구간이 있는가. 있으면 앞으로 나올 버전까지 취약할 수 있다."""
    for rng in ranges:
        kinds = [next(iter(ev)) for ev in rng.get("events", [])]
        if kinds.count("introduced") > kinds.count("fixed") + kinds.count("last_affected"):
            return True
    return False


def in_specifier(entry, name, spec, normalize):
    """허용 범위(spec)와 OSV 항목의 관계 (D-010). 설치 버전을 모를 때 코드로 알 수 있는 만큼만 답한다.

    - "hit"     : 허용 범위에 취약 버전이 들어 있다
    - "clear"   : 허용 범위에 취약 버전이 하나도 없다고 확인했다
    - "unknown" : 확인할 수 없다 (취약 버전 목록이 없음, 해석 못 하는 버전 표기, 수정 없이 열린 구간)
    사전 배포판(rc 등)도 대조에 넣는다. 오탐이 조금 늘어도 위험을 놓치는 것보다 낫다.
    """
    allowed = SpecifierSet(spec)
    result = "clear"
    for aff in entry.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or normalize(pkg.get("name", "")) != name:
            continue
        ranges = aff.get("ranges", [])
        listed = [_v(x) for x in aff.get("versions", [])]
        # 취약 구간의 시작 버전도 취약하므로 목록과 함께 대조한다
        starts = [_event_version(ev) for rng in ranges if rng.get("type") in ("ECOSYSTEM", "SEMVER")
                  for ev in rng.get("events", []) if "introduced" in ev]
        if any(v is not None and allowed.contains(v, prereleases=True) for v in listed + starts):
            return "hit"
        # 목록에 없는 버전도 구간으로는 취약할 수 있다. 허용 범위의 시작이 취약 구간 안이면 둘은 겹친다
        if any(s.operator in (">=", ">", "~=", "==") and in_ranges(s.version.removesuffix(".*"), ranges) for s in allowed):
            return "hit"
        if not listed or None in listed or _open_ended(ranges):
            result = "unknown"
    return result


def safe_floor(entries, name, normalize):
    """하한을 이 버전으로 올리면 허용 범위에 취약 버전이 없어지는 가장 낮은 수정 버전. 없으면 None.

    수정 버전 자체는 안전해도 그 위 버전에 다른 취약점이 있을 수 있어, 후보마다 `>=후보` 전체를 다시 판정한다.
    """
    candidates = set().union(*(fixed_versions(e, name, "0", normalize) for e in entries))
    for cand in sorted(c for c in candidates if not c.is_prerelease):
        if all(in_specifier(e, name, f">={cand}", normalize) == "clear" for e in entries):
            return cand
    return None
