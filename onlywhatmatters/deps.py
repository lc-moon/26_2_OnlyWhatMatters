"""① 의존성 파일 읽기 — 프로젝트 폴더에서 (패키지, 버전) 목록을 뽑는다.

사용자 코드는 읽기만 한다. 설치하거나 실행하지 않는다.

지원 형식
- requirements*.txt : `pkg==1.2.3`이면 버전 확정, 범위(`pkg>=1.0`)나 버전 없음이면 미확정
- uv.lock, poetry.lock : `[[package]]`의 name·version (간접 의존성까지 정확)
- pylock.toml, pylock.*.toml (PEP 751) : `[[packages]]`의 name·version (version은 선택 항목)
- pyproject.toml : `[project]` dependencies·optional-dependencies, `[dependency-groups]`(PEP 735),
  `[tool.poetry]` 의존성. 대부분 범위라 미확정이 많지만, 어떤 패키지를 쓰는지는 알 수 있다
  (GitHub 표본 200개 중 가장 흔한 형식이었다 — scripts/survey_dep_files.py)

같은 패키지가 여러 파일에 나오면 더 정확한 쪽을 쓴다: lock 파일 > `==` 고정 > 미확정.
"""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

# 정확도 순위 — 숫자가 클수록 믿을 만하다
LOCKED, PINNED, UNPINNED = 3, 2, 1


@dataclass
class Dependency:
    name: str            # PEP 503으로 정규화한 이름
    version: str | None  # 확정 버전. 모르면 None
    source: str          # 어느 파일에서 읽었나 (사용자에게 보여줄 상대 경로)
    accuracy: int        # LOCKED / PINNED / UNPINNED
    note: str = ""       # 미확정 사유 등
    specifier: str | None = None  # 범위로만 적힌 경우의 허용 범위(`>=2.0`). 범위를 모르면 None


def normalize(name):
    """PyPI 패키지 이름은 대소문자와 - _ . 를 구분하지 않는다 (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def find_dependency_files(root):
    """폴더에서 지원하는 의존성 파일을 찾는다. 가상환경·숨김 폴더는 건너뛴다."""
    root = Path(root)
    skip = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", "site-packages"}
    found = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in skip or part.startswith(".") for part in path.relative_to(root).parts[:-1]):
            continue
        name = path.name.lower()
        if (name.startswith("requirements") and name.endswith(".txt")) or name in ("uv.lock", "poetry.lock", "pyproject.toml") \
                or name == "pylock.toml" or (name.startswith("pylock.") and name.endswith(".toml")):
            found.append(path)
    return found


def parse_requirements(path, root, _seen=None):
    """requirements.txt 한 파일. `-r 다른파일`은 따라가서 함께 읽는다."""
    _seen = _seen or set()
    path = Path(path).resolve()
    if path in _seen:  # 서로를 포함하는 파일끼리의 무한 반복 방지
        return []
    _seen.add(path)
    rel = path.relative_to(Path(root).resolve()).as_posix()
    deps = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ")):
            inc = (path.parent / line.split(maxsplit=1)[1]).resolve()
            if inc.is_file():
                deps += parse_requirements(inc, root, _seen)
            continue
        if line.startswith("-"):  # -e(편집 설치), --index-url 같은 옵션 줄
            continue
        if (d := from_specifier(line, rel)) is not None:
            deps.append(d)
    return deps


def from_specifier(text, rel):
    """의존성 문자열 하나(`werkzeug==3.1.3`, `flask>=2.0`)를 Dependency로. 해석할 수 없으면 None."""
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None  # URL 직접 지정 등 해석할 수 없는 줄은 건너뛴다
    specs = list(req.specifier)
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        return Dependency(normalize(req.name), specs[0].version, rel, PINNED)
    why = f"범위 지정({req.specifier})" if specs else "버전 미기재"
    return Dependency(normalize(req.name), None, rel, UNPINNED, why, str(req.specifier) if specs else None)


def parse_pyproject(path, root):
    """pyproject.toml — 표준 표기(PEP 621·735)와 poetry 표기에서 의존성을 읽는다."""
    rel = Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    project = data.get("project", {})
    me = normalize(project.get("name", ""))  # extras 표기(`내프로젝트[gui]`)로 자기 자신을 가리키는 줄은 뺀다
    texts = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        texts += group
    for group in data.get("dependency-groups", {}).values():
        texts += [x for x in group if isinstance(x, str)]  # {include-group = ...}은 다른 그룹을 가리킬 뿐이다
    deps = [d for t in texts if (d := from_specifier(t, rel)) is not None and d.name != me]

    # poetry 표기는 버전 제약 문법(^, ~ 등)이 표준과 달라, 해석을 추측하지 않고 이름만 읽어 미확정으로 둔다
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        for name in table:
            if name.lower() != "python":
                deps.append(Dependency(normalize(name), None, rel, UNPINNED, "poetry 표기(버전 해석 안 함)"))
    return deps


def parse_lock(path, root):
    """uv.lock · poetry.lock · pylock.toml. 셋 다 패키지마다 name과 version을 가진다."""
    rel = Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    packages = data.get("package") or data.get("packages") or []  # uv·poetry는 단수, pylock은 복수
    deps = []
    for pkg in packages:
        name, version = pkg.get("name"), pkg.get("version")
        if not name:
            continue
        # PyPI가 아닌 곳(git·로컬 폴더·프로젝트 자신)에서 온 패키지는 버전 번호와 실제 코드가 다를 수 있다
        origin = non_pypi_origin(pkg)
        if origin == "editable":
            continue  # 분석 대상 프로젝트 자신
        if origin or not version:
            deps.append(Dependency(normalize(name), None, rel, UNPINNED,
                                   f"PyPI 외 출처({origin})" if origin else "lock에 버전 없음"))
        else:
            deps.append(Dependency(normalize(name), version, rel, LOCKED))
    return deps


def non_pypi_origin(pkg):
    """패키지가 PyPI 배포본이 아니면 출처 종류를, PyPI면 None을 돌려준다."""
    src = pkg.get("source")
    if isinstance(src, dict):
        if "editable" in src or "virtual" in src:
            return "editable"
        for kind in ("git", "path", "directory", "url"):
            if kind in src:
                return kind
        if src.get("type") in ("git", "directory", "file", "url"):  # poetry 표기
            return src["type"]
    for kind in ("vcs", "directory", "archive"):  # pylock 표기
        if kind in pkg:
            return kind
    return None


def collect(root):
    """폴더 전체를 읽어 패키지마다 가장 정확한 한 줄로 합친다. (의존성 목록, 읽은 파일 목록)"""
    files = find_dependency_files(root)
    best = {}
    for f in files:
        lower = f.name.lower()
        if lower.endswith(".txt"):
            rows = parse_requirements(f, root)
        elif lower == "pyproject.toml":
            rows = parse_pyproject(f, root)
        else:
            rows = parse_lock(f, root)
        for d in rows:
            cur = best.get(d.name)
            if cur is None or d.accuracy > cur.accuracy:
                best[d.name] = d
            elif d.accuracy == cur.accuracy == UNPINNED and d.specifier != cur.specifier:
                # 파일마다 범위가 다르면 어느 쪽으로 설치되는지 모른다. 한쪽만 보고 "해당 없음"이라 하면 위험을 놓칠 수 있다
                cur.specifier, cur.note = None, "파일마다 범위가 다름"
    return sorted(best.values(), key=lambda d: d.name), [f.relative_to(root).as_posix() for f in files]
