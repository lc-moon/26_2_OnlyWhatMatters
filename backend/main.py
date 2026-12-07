"""OnlyWhatMatters 최소 서비스 — FastAPI.

    py -m uvicorn backend.main:app --port 8000      (저장소 맨 위 폴더에서)

화면(React, frontend/dist)과 API(/api/...)를 한 주소에서 낸다.
지키는 것: 모든 조회는 로그인한 사용자 것만(소유자 검증), 분석·알림 신청 직전에 GitHub에서 쓰기 권한을 다시 확인,
상태를 바꾸는 요청은 사용자 지정 헤더가 있어야 받음(다른 사이트에서 몰래 보내는 요청 차단),
접속 로그의 code·state·token 값은 가림.
"""

import json
import logging
import re
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.sessions import SessionMiddleware

from . import config, db, engine, github, jobs, mailer

log = logging.getLogger("owm")
DIST = config.ROOT / "frontend" / "dist"


class Redact(logging.Filter):
    """접속 로그의 주소에서 비밀 값(로그인 code·state, 메일 링크 token)을 가린다."""
    PAT = re.compile(r"((?:code|state|token)=)[^&\s]+")

    def filter(self, record):
        if isinstance(record.args, tuple):
            record.args = tuple(self.PAT.sub(r"\1***", a) if isinstance(a, str) else a for a in record.args)
        return True


@asynccontextmanager
async def lifespan(app):
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")   # 윈도 콘솔에서 한국어 로그가 깨지지 않게
    logging.getLogger("uvicorn.access").addFilter(Redact())
    logging.basicConfig(level=logging.INFO)
    for p in config.check():
        log.warning("설정 확인: %s", p)
    db.init()
    db.fail_unfinished()
    jobs.clean_leftovers()      # 지난번에 프로세스가 죽어 남은 받은 소스(임시 폴더)를 지운다
    stop = threading.Event()
    threading.Thread(target=jobs.watch_loop, args=(stop,), daemon=True, name="owm-watch").start()
    threading.Thread(target=jobs.fill_loop, args=(stop,), daemon=True, name="owm-fill").start()
    yield
    stop.set()


if not config.SECRET_KEY:
    raise SystemExit("backend/.env에 SECRET_KEY가 없습니다. 만들기: py -c \"import secrets;print(secrets.token_urlsafe(32))\"")

# API 문서(/docs·/openapi.json)는 공개하지 않는다 — 공격자에게 요청 목록을 그대로 보여 줄 이유가 없다
app = FastAPI(title="OnlyWhatMatters", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# 배포(https 주소)에서는 로그인 쿠키를 암호화된 연결로만 보낸다 — 로컬(http://localhost)에서는 꺼 둔다
app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, same_site="lax", max_age=8 * 3600,
                   session_cookie="owm_session", https_only=config.PUBLIC_URL.startswith("https://"))


# ── 공통 ─────────────────────────────────

def current_user(request: Request):
    uid = request.session.get("uid")
    u = db.get_user(uid) if uid else None
    if not u or not u["token_enc"]:
        raise HTTPException(401, "로그인이 필요합니다")
    return u


def same_site(x_owm: str = Header(default="")):
    """상태를 바꾸는 요청은 우리 화면이 붙이는 헤더가 있어야 받는다(다른 사이트는 이 헤더를 붙여 보낼 수 없다)."""
    if x_owm != "1":
        raise HTTPException(403, "잘못된 요청")


_hits, _hits_lock = {}, threading.Lock()


def allow(key, n, seconds):
    """같은 key로 seconds초 안에 n번까지만 허락한다(서버 하나라 메모리로 센다)."""
    now = time.time()
    with _hits_lock:
        recent = [t for t in _hits.get(key, []) if now - t < seconds]
        ok = len(recent) < n
        if ok:
            recent.append(now)
        _hits[key] = recent
        return ok


def token_of(u):
    try:
        return jobs.user_token(u["id"])
    except jobs.NeedLogin:
        raise HTTPException(401, "GitHub 로그인이 만료되었습니다. 다시 로그인해 주세요")


def checked_repo(u, repo):
    try:
        return github.check_repo(token_of(u), repo)
    except github.GitHubError as ex:
        raise HTTPException(403, str(ex))


def grade_counts(result):
    """등급별 수(저장소 목록의 작은 막대용). 버전이 범위로만·아예 안 적혀 판정하지 못한 라이브러리는 판단 불가로,
    악성 라이브러리는 즉시 조치로 센다 — 빠뜨리면 확신할 수 없는 저장소가 '문제 없음'처럼 보인다."""
    out = {}
    for p in result.get("packages", []):
        for v in p["vulns"]:
            out[v["grade"]] = out.get(v["grade"], 0) + 1
    unsure = len(result.get("ranged", [])) + len(result.get("unknown", []))
    if unsure:
        out["판단 불가"] = out.get("판단 불가", 0) + unsure
    if result.get("malicious"):
        out["즉시 조치"] = out.get("즉시 조치", 0) + len(result["malicious"])
    return out


def analysis_view(row, with_result=True):
    out = {k: row[k] for k in ("id", "repo", "sha", "status", "trigger", "error", "created", "finished")}
    result = json.loads(row["result"]) if row["result"] else None
    if with_result:
        out["result"] = result
    elif result and row["status"] == "done":
        out["counts"] = grade_counts(result)
    return out


# ── 로그인 ─────────────────────────────────

@app.get("/api/config")
def get_config(request: Request):
    uid = request.session.get("uid")
    u = db.get_user(uid) if uid else None
    logged = bool(u and u["token_enc"])
    return {
        "user": {"login": u["login"], "avatar": u["avatar"]} if logged else None,
        "install_url": f"https://github.com/apps/{config.GITHUB_APP_SLUG}/installations/new" if config.GITHUB_APP_SLUG else "",
        "mail_mode": "smtp" if config.SMTP_HOST else "file",
        "watch_seconds": config.WATCH_SECONDS,
        "ready": not config.check(),
    }


@app.get("/api/auth/login")
def login(request: Request):
    if not config.GITHUB_CLIENT_ID:
        raise HTTPException(500, "GitHub App 설정(GITHUB_CLIENT_ID)이 없습니다")
    state = secrets.token_urlsafe(24)
    request.session["oauth_state"] = state
    return RedirectResponse(github.authorize_url(state))


@app.get("/api/auth/callback")
def callback(request: Request, code: str = "", state: str = ""):
    expected = request.session.pop("oauth_state", None)
    if not code or not expected or not secrets.compare_digest(state, expected):
        return RedirectResponse("/#/login?error=state")
    try:
        tok = github.exchange_code(code)
        me = github.me(tok["access"])
    except (github.GitHubError, KeyError):
        return RedirectResponse("/#/login?error=token")
    db.save_user(me, tok)
    request.session.clear()
    request.session["uid"] = me["id"]
    return RedirectResponse("/#/repos")


@app.post("/api/auth/logout", dependencies=[Depends(same_site)])
def logout(request: Request):
    # 확인된 알림 신청이 없으면 감시에 토큰이 필요 없으니 저장한 GitHub 토큰도 지운다
    uid = request.session.get("uid")
    if uid and not any(s["confirmed"] for s in db.user_subscriptions(uid)):
        db.forget_token(uid)
    request.session.clear()
    return {"ok": True}


# ── 저장소·분석 ─────────────────────────────────

_deps_cache = {}   # (저장소, 마지막 푸시 시각) → 목록 파일 확인 결과(파일 이름만)


@app.get("/api/repos")
def repos(u=Depends(current_user)):
    try:
        items, installs = github.my_repos(token_of(u))
    except github.GitHubError as ex:
        raise HTTPException(502, str(ex))
    # 저장소마다 라이브러리 목록 파일이 있는지(파일 이름만) — 같은 커밋 시각이면 다시 묻지 않고, 여러 개는 동시에 묻는다
    tok = token_of(u)
    todo = [r for r in items if (r["full_name"], r["pushed_at"]) not in _deps_cache]
    if todo:
        with ThreadPoolExecutor(max_workers=8) as ex:
            for r, d in zip(todo, ex.map(lambda r: github.dep_files(tok, r["full_name"], r["default_branch"]), todo)):
                _deps_cache[(r["full_name"], r["pushed_at"])] = d
    for r in items:
        r["deps"] = _deps_cache.get((r["full_name"], r["pushed_at"]))
    latest = {r["repo"]: analysis_view(r, with_result=False) for r in db.latest_analyses(u["id"])}
    subs = {s["repo"]: bool(s["confirmed"]) for s in db.user_subscriptions(u["id"])}
    for r in items:
        r["latest"] = latest.get(r["full_name"])
        r["preparing"] = jobs.preparing(u["id"], r["full_name"])   # DB에 없는 취약점 정보를 준비 중
        r["subscribed"] = subs.get(r["full_name"])
    return {"repos": items, "installations": installs}


class RepoIn(BaseModel):
    repo: str


@app.post("/api/analyses", dependencies=[Depends(same_site)])
def start(body: RepoIn, u=Depends(current_user)):
    info = checked_repo(u, body.repo)
    run = db.running(u["id"], info["full_name"])
    if run:
        return {"id": run["id"]}
    return {"id": jobs.start_analysis(u["id"], info["full_name"])}


@app.get("/api/analyses/{aid}")
def analysis(aid: int, u=Depends(current_user)):
    row = db.get_analysis(u["id"], aid)        # 소유자 것이 아니면 없는 것과 같게
    if not row:
        raise HTTPException(404, "분석을 찾을 수 없습니다")
    out = analysis_view(row)
    out["fill"] = jobs.fill_view(u["id"], row["repo"], row["id"], out["result"])
    return out


# ── 알림 신청 ─────────────────────────────────

class SubIn(BaseModel):
    repo: str
    email: str


def timeline(user_id, repo):
    """감시 타임라인: 최근 분석마다 언제·왜(직접/저장소 변경/새 취약점) 했고, 즉시 조치가 몇 건이며 그중 직전에 없던 것이 몇 건인지."""
    out, prev = [], None
    for a in db.recent_analyses(user_id, repo):
        item = {"id": a["id"], "trigger": a["trigger"], "status": a["status"], "time": a["finished"] or a["created"],
                "sha": a["sha"][:7]}
        if a["status"] == "done" and a["result"]:
            now = set(engine.now_keys(json.loads(a["result"])))
            item["now"] = len(now)
            item["new"] = len(now - prev) if prev is not None else None
            prev = now
        out.append(item)
    return out


def sub_view(s):
    return {"repo": s["repo"], "email": s["email"], "confirmed": bool(s["confirmed"]),
            "last_check": s["last_check"], "last_note": s["last_note"], "now_count": len(json.loads(s["last_now"] or "[]")),
            "timeline": timeline(s["user_id"], s["repo"])}


@app.get("/api/subscriptions")
def subscriptions(u=Depends(current_user)):
    return {"subscriptions": [sub_view(s) for s in db.user_subscriptions(u["id"])]}


@app.post("/api/subscriptions", dependencies=[Depends(same_site)])
def subscribe(body: SubIn, u=Depends(current_user)):
    email = body.email.strip()
    if not mailer.valid_email(email):
        raise HTTPException(400, "이메일 주소 형식이 아닙니다")
    info = checked_repo(u, body.repo)
    # 기준점(확인할 때의 최근 분석)이 없으면 첫 검사 때 모든 즉시 조치를 '새로 생김'으로 보내게 된다 — 분석부터
    if not db.latest_done(u["id"], info["full_name"]):
        raise HTTPException(400, "이 저장소를 먼저 분석해 주세요. 분석 결과가 알림의 기준이 됩니다")
    # 확인 메일 폭탄 막기: 사용자마다 10분에 3통, 서비스 전체로 1시간에 100통(보내는 Gmail 한도·정지 대비)
    if not allow(("mail", u["id"]), 3, 600) or not allow(("mail-all",), 100, 3600):
        raise HTTPException(429, "확인 메일을 너무 자주 보냈습니다. 10분쯤 뒤에 다시 시도해 주세요")
    confirm, _ = db.upsert_subscription(u["id"], info["full_name"], email)
    where = mailer.confirm_mail(email, info["full_name"], confirm)
    return {"ok": True, "mail": "sent" if where == "sent" else "file", "file": "" if where == "sent" else where}


@app.post("/api/subscriptions/delete", dependencies=[Depends(same_site)])
def unsubscribe_mine(body: RepoIn, u=Depends(current_user)):
    db.delete_subscription(u["id"], body.repo)
    return {"ok": True}


@app.post("/api/subscriptions/check", dependencies=[Depends(same_site)])
def check_now(body: RepoIn, u=Depends(current_user)):
    """시연용: 감시 주기를 기다리지 않고 지금 다시 검사한다(바뀐 것이 없어도 검사)."""
    subs = {s["repo"]: s for s in db.user_subscriptions(u["id"])}
    s = subs.get(body.repo)
    if not s or not s["confirmed"]:
        raise HTTPException(400, "확인된 알림 신청이 없습니다")
    if not jobs.check_now(u["id"], body.repo):
        raise HTTPException(429, "이미 검사 중입니다. 끝난 뒤 다시 눌러 주세요")
    return {"ok": True}


@app.get("/api/subscriptions/confirm")
def confirm(token: str = ""):
    row = db.confirm_subscription(token) if token else None
    if not row:
        return RedirectResponse("/#/subscribe?msg=bad-link")
    # 기준점: 가장 최근 분석. 이후 검사에서 여기에 없던 즉시 조치만 알린다
    last = db.latest_done(row["user_id"], row["repo"])
    if last:
        db.update_subscription(row["id"], last_sha=last["sha"], last_fp=last["data_fp"],
                               last_now=json.dumps(engine.now_keys(json.loads(last["result"]))))
    return RedirectResponse("/#/subscribe?msg=confirmed")


@app.get("/api/subscriptions/unsubscribe")
def unsubscribe(token: str = ""):
    row = db.unsubscribe(token) if token else None
    return RedirectResponse("/#/subscribe?msg=" + ("unsubscribed" if row else "bad-link"))


# ── 화면 ─────────────────────────────────

if (DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")


@app.get("/")
def index():
    if not (DIST / "index.html").exists():
        return {"message": "화면이 아직 빌드되지 않았습니다: frontend 폴더에서 npm run build"}
    # 첫 페이지는 매번 새로 받게 한다 — 새로 배포한 화면 파일(이름에 해시가 붙음)을 바로 가리키도록
    return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-cache"})
