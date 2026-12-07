"""개발용 시뮬레이션 서버 — 진짜 GitHub·메일 없이, 가상 사용자·가상 저장소로 처음부터 끝까지 무한 반복 시험.

    py -m backend.devserver          → http://localhost:8100   (개발 패널: http://localhost:8100/dev)

- 로그인·저장소 목록·저장소 받기를 가짜 GitHub로 바꾼다. 분석은 진짜 엔진·진짜 DB 항목으로 돈다
- 메일은 보내지 않고 backend/dev_outbox/에 저장, 개발 패널에서 열어 확인 링크를 누른다
- DB는 backend/dev.db(서비스 DB와 따로). 개발 패널의 [처음 상태로]가 전부 지운다
- 배포 서버에서는 켜지지 않는다: 이 파일을 직접 실행할 때만 켜지고, 주소가 localhost가 아니면 멈춘다
"""

import html
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = 8100
# 설정을 읽기 전에 개발용 값으로 덮는다(.env의 진짜 메일·주소를 쓰지 않게)
os.environ.update(PUBLIC_URL=f"http://localhost:{PORT}", OWM_DB_PATH=str(HERE / "dev.db"), SMTP_HOST="",
                  WATCH_SECONDS="3", OWM_ON_DEMAND="1", GITHUB_CLIENT_ID="dev", GITHUB_APP_SLUG="onlywhatmatters", SECRET_KEY=os.environ.get("SECRET_KEY") or "dev-only-secret")

from fastapi import Request  # noqa: E402
from fastapi.responses import HTMLResponse, RedirectResponse  # noqa: E402

from . import config, db, engine, github, jobs  # noqa: E402
from .main import app, confirm  # noqa: E402

if not config.PUBLIC_URL.startswith("http://localhost"):
    raise SystemExit("개발 서버는 localhost에서만 켭니다")
config.OUTBOX_DIR = HERE / "dev_outbox"
FIX = HERE / "dev_fixtures"

# ── 가상 사용자·저장소 ─────────────────────────
USERS = {
    "dev": {"id": 900001, "login": "dev-user", "avatar": "", "repos": ["demo/sample-app", "demo/clean-app", "demo/no-lock-app", "demo/no-deps-app", "demo/missing-db-app"]},
    "newbie": {"id": 900002, "login": "newbie", "avatar": "", "repos": []},
}
REPOS = {
    "demo/sample-app": {"dir": "sample-app", "versions": ["v1", "v2"], "desc": "시연 시나리오: 즉시 조치 1·판단 불가 2·여유 있음 1, PR 머지하면 werkzeug가 즉시 조치"},
    "demo/clean-app": {"dir": "clean-app", "versions": ["v1"], "desc": "알려진 취약점 없는 앱"},
    "demo/no-lock-app": {"dir": "no-lock-app", "versions": ["v1"], "desc": "버전을 고정하지 않은 requirements — 판단 불가와 lock 안내"},
    "demo/no-deps-app": {"dir": "no-deps-app", "versions": ["v1"], "desc": "라이브러리 목록 파일이 없는 앱 — 분석 버튼이 꺼진다"},
    "demo/missing-db-app": {"dir": "missing-db-app", "versions": ["v1"], "desc": "DB에 없는 취약점 3건 — 켜져 있으면 그때 만들기(가짜 fill)"},
}
STATE = {"version": {r: 0 for r in REPOS}, "vuln_salt": 0, "slow": False}
SLOW_S = 3   # [느리게 보기]: 단계마다 멈추는 초 — 진행 단계·칩이 물드는 장면을 눈으로 보려고(개발 서버에서만)


def _user(token):
    key = token.removeprefix("dev-")
    if key not in USERS:
        raise github.GitHubError("가짜 로그인이 아님")
    return USERS[key]


def _view(name):
    return {"full_name": name, "private": True, "default_branch": "main", "pushed_at": _sha(name), "description": REPOS[name]["desc"]}


def _sha(name):
    return f"{REPOS[name]['dir']}-{REPOS[name]['versions'][STATE['version'][name]]}".ljust(40, "0")


def fake_check_repo(token, name):
    if name not in _user(token)["repos"]:
        raise github.GitHubError("본인이 쓰기 권한을 가진 저장소만 분석할 수 있음")
    return _view(name)


def fake_fetch(token, name, sha, dest):
    if STATE["slow"]:
        import time
        time.sleep(SLOW_S)
    src = FIX / REPOS[name]["dir"] / REPOS[name]["versions"][STATE["version"][name]]
    shutil.copytree(src, dest, dirs_exist_ok=True)
    return sum(1 for p in Path(dest).rglob("*") if p.is_file())


github.authorize_url = lambda state: f"/dev/login?state={state}"
github.exchange_code = lambda code: {"access": f"dev-{code}", "refresh": "", "expires": 0}
github.me = lambda token: {k: v for k, v in _user(token).items() if k != "repos"}
github.my_repos = lambda token: ([_view(r) for r in _user(token)["repos"]], 1 if _user(token)["repos"] else 0)
github.check_repo = fake_check_repo
github.head_sha = lambda token, name, branch: _sha(name)
github.fetch_sources = fake_fetch


def fake_dep_files(token, name, branch):
    src = FIX / REPOS[name]["dir"] / REPOS[name]["versions"][STATE["version"][name]]
    files = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file() and github.is_dep_file(p.name))
    return {"files": files, "complete": True}


github.dep_files = fake_dep_files


FILL_S = 8   # 가짜 fill 시간(진짜는 수십 초~십여 분)


def fake_fill(ids):
    """진짜 on_demand.fill 대신: 몇 초 뒤 첫 번째는 '만듦', 나머지는 '정보 없음'(화면의 두 경우를 다 보려고).
    DB 항목을 실제로 만들지는 않으므로 다시 분석해도 판정은 그대로다."""
    import time
    time.sleep(FILL_S)
    return {i: ("만듦" if n == 0 else "정보 없음") for n, i in enumerate(ids)}


jobs.fill = fake_fill
_real_fp = engine.data_fingerprint
engine.data_fingerprint = lambda: f"{_real_fp()}-{STATE['vuln_salt']}"   # [새 취약점 흉내]가 지문을 바꾼다
_real_version, _real_code = engine.version_stage, engine.code_stage


def _slow(fn):
    def wrapped(*a, **k):
        if STATE["slow"]:
            import time
            time.sleep(SLOW_S)
        return fn(*a, **k)
    return wrapped


engine.version_stage, engine.code_stage = _slow(_real_version), _slow(_real_code)


# ── 개발 패널 ─────────────────────────
def _page(body):
    return HTMLResponse(f"""<!doctype html><meta charset="utf-8"><title>개발 패널</title>
<style>body{{font:15px/1.6 system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px}}
button,a.b{{font:inherit;padding:6px 12px;margin:2px;border:1px solid #333;border-radius:6px;background:#fff;cursor:pointer;text-decoration:none;color:#000}}
pre{{white-space:pre-wrap;background:#f4f4f4;padding:10px;border-radius:6px;font-size:13px}} h2{{margin-top:28px}}</style>
<p><b>개발 패널</b> — 가짜 GitHub·메일함. <a href="/">서비스 화면 열기 →</a></p>{body}""")


@app.get("/dev/login")
def dev_login(state: str = ""):
    btns = "".join(f'<p><a class="b" href="/api/auth/callback?code={k}&state={html.escape(state)}">{u["login"]}로 로그인</a> '
                   f'저장소 {len(u["repos"])}개</p>' for k, u in USERS.items())
    return _page(f"<h2>가짜 GitHub 로그인</h2>{btns}")


@app.get("/dev")
def dev_panel():
    repos = "".join(f'<p><b>{n}</b> 지금 {r["versions"][STATE["version"][n]]} '
                    + (f'<a class="b" href="/dev/merge?repo={n}">PR 머지(새 커밋)</a>' if len(r["versions"]) > 1 else "")
                    + "</p>" for n, r in REPOS.items())
    mails = sorted(config.OUTBOX_DIR.glob("*.eml"), reverse=True)[:6] if config.OUTBOX_DIR.is_dir() else []
    import email
    box = ""
    for p in mails:
        m = email.message_from_bytes(p.read_bytes())
        text = html.escape(m.get_payload(decode=True).decode("utf-8", "replace"))
        import re
        text = re.sub(r"(http://localhost:\d+/\S+)", r'<a href="\1">\1</a>', text)
        box += f"<pre><b>{html.escape(m['Subject'] or '')}</b> → {html.escape(m['To'] or '')}\n\n{text}</pre>"
    return _page(f"""
<h2>처음 상태로</h2><p><a class="b" href="/dev/reset">전부 지우기(로그인·분석·알림·메일함·저장소 버전)</a></p>
<h2>예시 상태 채우기</h2><p><a class="b" href="/dev/seed">dev-user로 분석·알림 상태 만들기</a>
시연 앱·깨끗한 앱·lock 없는 앱을 진짜 엔진으로 분석해 두고, 알림은 시연 앱=받는 중, 깨끗한 앱=메일 확인 대기, 나머지=없음(목록 화면 비교용)</p>
<h2>저장소</h2>{repos}
<p><a class="b" href="/dev/vuln">새 취약점 등록 흉내</a> 데이터 지문을 바꿔 감시가 "새 취약점"으로 다시 검사하게 함(지금 {STATE['vuln_salt']}번)</p>
<h2>DB에 없는 취약점 그때 만들기</h2><p><a class="b" href="/dev/ondemand">{"끄기" if config.ON_DEMAND else "켜기"}</a>
지금 {"켜짐" if config.ON_DEMAND else "꺼짐"} — 가짜 fill({FILL_S}초 뒤 첫 건 "만듦", 나머지 "정보 없음"). demo/missing-db-app으로 확인</p>
<h2>느리게 보기</h2><p><a class="b" href="/dev/slow">{"끄기" if STATE["slow"] else "켜기"}</a>
지금 {"켜짐" if STATE["slow"] else "꺼짐"} — 켜면 분석 단계마다 {SLOW_S}초씩 멈춰 진행 단계·칩이 물드는 장면을 볼 수 있음</p>
<h2>메일함 (최근 6통, 링크를 누르면 확인·해지가 동작)</h2>{box or '<p>비어 있음</p>'}""")


@app.get("/dev/merge")
def dev_merge(repo: str):
    if repo in REPOS:
        STATE["version"][repo] = min(STATE["version"][repo] + 1, len(REPOS[repo]["versions"]) - 1)
    return RedirectResponse("/dev", 303)


@app.get("/dev/ondemand")
def dev_ondemand():
    config.ON_DEMAND = not config.ON_DEMAND
    return RedirectResponse("/dev", 303)


@app.get("/dev/slow")
def dev_slow():
    STATE["slow"] = not STATE["slow"]
    return RedirectResponse("/dev", 303)


@app.get("/dev/vuln")
def dev_vuln():
    STATE["vuln_salt"] += 1
    return RedirectResponse("/dev", 303)


@app.get("/dev/seed")
def dev_seed():
    u = USERS["dev"]
    db.save_user({k: u[k] for k in ("id", "login", "avatar")}, {"access": "dev-dev", "refresh": "", "expires": 0})
    for repo in ("demo/sample-app", "demo/clean-app", "demo/no-lock-app"):
        jobs.run_analysis(db.new_analysis(u["id"], repo), u["id"], repo)      # 진짜 엔진으로 바로 분석
    token, _ = db.upsert_subscription(u["id"], "demo/sample-app", "demo@example.com")
    confirm(token)                                                             # 받는 중(기준점까지 잡힘)
    db.upsert_subscription(u["id"], "demo/clean-app", "demo@example.com")     # 메일 확인 대기
    return RedirectResponse("/dev", 303)


@app.get("/dev/reset")
def dev_reset(request: Request):
    with db.conn() as c:
        for t in ("analyses", "subscriptions", "users"):
            c.execute(f"DELETE FROM {t}")
    shutil.rmtree(config.OUTBOX_DIR, ignore_errors=True)
    STATE["version"] = {r: 0 for r in REPOS}
    STATE["vuln_salt"] = 0
    jobs.FILL.clear()
    jobs._tried.clear()
    request.session.clear()
    return RedirectResponse("/dev", 303)


if __name__ == "__main__":
    import uvicorn
    print(f"개발 서버: http://localhost:{PORT}  ·  개발 패널: http://localhost:{PORT}/dev", file=sys.stderr)
    uvicorn.run(app, host="127.0.0.1", port=PORT)
