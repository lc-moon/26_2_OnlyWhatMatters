"""GitHub 연동 — GitHub App의 사용자 로그인 토큰만 쓴다.

왜 GitHub App인가: OAuth App에는 "비공개 저장소 읽기 전용" 권한이 없다(repo 권한은 코드 쓰기까지 준다).
GitHub App은 권한을 Contents 읽기 / Metadata 읽기로 좁힐 수 있고, 사용자 토큰은
"앱이 설치된 저장소 ∩ 그 사용자가 접근할 수 있는 저장소"로 제한된다.

저장소 받기: tarball 하나를 메모리에서 열어 의존성 파일·.py(와 가상환경 표시 pyvenv.cfg)만 임시 폴더에 쓴다.
"""

import io
import posixpath
import tarfile
import time
from pathlib import Path, PurePosixPath
from urllib.parse import urlencode

import requests

from . import config

API = "https://api.github.com"
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


class GitHubError(Exception):
    pass


# ── 로그인 ─────────────────────────────────

def authorize_url(state):
    q = {"client_id": config.GITHUB_CLIENT_ID, "redirect_uri": f"{config.PUBLIC_URL}/api/auth/callback",
         "state": state}
    return "https://github.com/login/oauth/authorize?" + urlencode(q)


def _token_request(data):
    r = requests.post("https://github.com/login/oauth/access_token", timeout=30,
                      headers={"Accept": "application/json"},
                      data={"client_id": config.GITHUB_CLIENT_ID, "client_secret": config.GITHUB_CLIENT_SECRET, **data})
    body = r.json() if r.ok else {}
    if "access_token" not in body:
        # 응답 본문에 비밀 값이 섞일 수 있어 오류 종류만 남긴다
        raise GitHubError(f"토큰을 받지 못함({body.get('error', r.status_code)})")
    now = int(time.time())
    return {"access": body["access_token"],
            "refresh": body.get("refresh_token", ""),
            # 만료를 끈 앱이면 expires_in이 없다 → 만료 없음(0)
            "expires": now + int(body["expires_in"]) if body.get("expires_in") else 0}


def exchange_code(code):
    return _token_request({"code": code, "redirect_uri": f"{config.PUBLIC_URL}/api/auth/callback"})


def refresh(refresh_token):
    return _token_request({"grant_type": "refresh_token", "refresh_token": refresh_token})


# ── API ─────────────────────────────────

def _get(token, path, **params):
    r = requests.get(API + path, headers={**HEADERS, "Authorization": f"Bearer {token}"}, params=params, timeout=30)
    if r.status_code == 404:
        raise GitHubError("저장소를 찾을 수 없거나 접근 권한이 없음")
    if not r.ok:
        raise GitHubError(f"GitHub API 오류({r.status_code})")
    return r.json()


def me(token):
    u = _get(token, "/user")
    return {"id": u["id"], "login": u["login"], "avatar": u.get("avatar_url", "")}


def can_write(repo):
    """본인이 권한을 가진 저장소 = 쓰기(push) 이상. 남의 공개 저장소(읽기만)는 분석하지 않는다(D-043)."""
    p = repo.get("permissions") or {}
    return bool(p.get("admin") or p.get("maintain") or p.get("push"))


def _repo_view(r):
    return {"full_name": r["full_name"], "private": r["private"], "default_branch": r["default_branch"],
            "pushed_at": r.get("pushed_at"), "description": r.get("description") or ""}


def my_repos(token):
    """앱이 설치된 저장소 중 본인이 쓰기 권한을 가진 것."""
    out = {}
    insts = _get(token, "/user/installations", per_page=100).get("installations", [])
    for inst in insts:
        page = 1
        while True:
            body = _get(token, f"/user/installations/{inst['id']}/repositories", per_page=100, page=page)
            repos = body.get("repositories", [])
            for r in repos:
                if can_write(r):
                    out[r["full_name"]] = _repo_view(r)
            if len(repos) < 100:
                break
            page += 1
    return sorted(out.values(), key=lambda r: r["full_name"].lower()), len(insts)


def check_repo(token, full_name):
    """분석·알림 신청 직전에 다시 확인한다(화면에서 받은 이름을 믿지 않는다)."""
    if full_name.count("/") != 1:
        raise GitHubError("저장소 이름 형식이 아님")
    r = _get(token, f"/repos/{full_name}")
    if not can_write(r):
        raise GitHubError("본인이 쓰기 권한을 가진 저장소만 분석할 수 있음")
    return _repo_view(r)


def head_sha(token, full_name, branch):
    return _get(token, f"/repos/{full_name}/commits/{branch}")["sha"]


# ── 저장소 받기 ─────────────────────────────────

DEP_EXACT = {"uv.lock", "poetry.lock", "pyproject.toml", "pylock.toml"}


def is_dep_file(name):
    """deps.find_dependency_files와 같은 기준(이름만)."""
    n = name.lower()
    return (n.startswith("requirements") and n.endswith(".txt")) or n in DEP_EXACT \
        or (n.startswith("pylock.") and n.endswith(".toml"))


def dep_files(token, full_name, branch):
    """저장소의 라이브러리 목록 파일 이름들 — 파일 이름 목록(tree)만 보고 내용은 받지 않는다.
    분석할 수 있는지 미리 알려 주는 용도. 돌려주는 값: {"files": [...], "complete": 목록이 잘리지 않았는지},
    빈 저장소는 files=[], 알 수 없으면(오류) None."""
    r = requests.get(f"{API}/repos/{full_name}/git/trees/{branch}", params={"recursive": "1"},
                     headers={**HEADERS, "Authorization": f"Bearer {token}"}, timeout=30)
    if r.status_code == 409:              # 커밋이 하나도 없는 빈 저장소
        return {"files": [], "complete": True}
    if not r.ok:
        return None
    body = r.json()
    files = sorted(e["path"] for e in body.get("tree", [])
                   if e.get("type") == "blob" and is_dep_file(e["path"].rsplit("/", 1)[-1]))
    return {"files": files[:20], "complete": not body.get("truncated")}


def _included(text, base):
    """requirements 파일 안의 `-r 다른파일`(deps.parse_requirements와 같은 해석)이 가리키는 경로들."""
    out = []
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if line.startswith(("-r ", "--requirement ")):
            out.append(posixpath.normpath(posixpath.join(base, line.split(maxsplit=1)[1])))
    return out


def _check_sizes(members, want):
    """풀기 전에 tar 머리에 적힌 크기로 상한을 본다. 넘으면 일부만 분석하지 않고 멈춘다
    (파일을 건너뛰면 그 안의 취약 함수 호출을 놓쳐 '여유 있음'으로 잘못 나올 수 있다)."""
    if len(want) > config.MAX_FILES:
        raise GitHubError(f"분석할 파일이 {config.MAX_FILES}개를 넘어 분석하지 않음")
    big = next((rel for rel in want if members[rel].size > config.MAX_FILE_MB * 1024 * 1024), None)
    if big:
        raise GitHubError(f"{config.MAX_FILE_MB}MB가 넘는 파일이 있어 분석하지 않음: {big}")
    if sum(members[rel].size for rel in want) > config.MAX_TOTAL_MB * 1024 * 1024:
        raise GitHubError(f"분석할 파일 합계가 {config.MAX_TOTAL_MB}MB를 넘어 분석하지 않음")


def fetch_sources(token, full_name, sha, dest):
    """tarball을 받아 의존성 파일·.py·pyvenv.cfg만 dest에 쓴다. 쓴 파일 수를 돌려준다.
    가상환경 폴더를 엔진이 알아보려면 pyvenv.cfg가 있어야 해서 그것도 쓴다(설정 글자 몇 줄)."""
    url = f"{API}/repos/{full_name}/tarball/{sha}"
    limit = config.MAX_ARCHIVE_MB * 1024 * 1024
    buf = io.BytesIO()
    with requests.get(url, headers={**HEADERS, "Authorization": f"Bearer {token}"}, stream=True, timeout=120) as r:
        if not r.ok:
            raise GitHubError(f"저장소를 받지 못함({r.status_code})")
        for chunk in r.iter_content(1 << 20):
            buf.write(chunk)
            if buf.tell() > limit:
                raise GitHubError(f"저장소가 {config.MAX_ARCHIVE_MB}MB를 넘어 분석하지 않음")
    buf.seek(0)
    dest = Path(dest)
    with tarfile.open(fileobj=buf, mode="r:gz") as tf:
        members = {}
        for m in tf.getmembers():
            if not m.isfile():          # 링크·장치 파일은 쓰지 않는다
                continue
            parts = PurePosixPath(m.name).parts[1:]     # 맨 앞 "소유자-저장소-커밋/" 폴더를 뗀다
            if not parts or any(p in ("", ".", "..") for p in parts) or PurePosixPath(m.name).is_absolute():
                continue
            members["/".join(parts)] = m
        want = {rel for rel in members
                if rel.endswith(".py") or is_dep_file(rel.rsplit("/", 1)[-1]) or rel.endswith("/pyvenv.cfg")
                or rel == "pyvenv.cfg"}
        _check_sizes(members, want)
        # requirements의 -r 이 가리키는 다른 .txt도 함께 써야 의존성을 빠뜨리지 않는다
        todo = [rel for rel in want if rel.lower().endswith(".txt")]
        while todo:
            rel = todo.pop()
            text = tf.extractfile(members[rel]).read().decode("utf-8", "replace")
            for inc in _included(text, posixpath.dirname(rel)):
                if inc in members and inc not in want:
                    want.add(inc)
                    _check_sizes(members, want)     # 읽기 전에 크기부터 본다
                    todo.append(inc)
        for rel in want:
            target = dest.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tf.extractfile(members[rel]).read())
    return len(want)
