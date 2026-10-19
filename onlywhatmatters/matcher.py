"""② 취약 버전 판정 — 이 패키지·버전이 OSV 항목의 영향 범위에 드는가. 항상 같은 답이 나와야 하므로 코드가 한다.

OSV 항목은 판정 근거를 두 가지로 준다(https://ossf.github.io/osv-schema/).
- versions : 영향받는 버전을 하나씩 나열. 공개 시점까지 나온 버전만 들어 있다
- ranges   : introduced 이상 ~ fixed 미만(또는 last_affected 이하). 이후 버전도 판정할 수 있다
둘 중 하나라도 "영향 있음"이면 취약으로 본다. 어긋날 때 위험을 놓치지 않는 쪽이다.
"""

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
