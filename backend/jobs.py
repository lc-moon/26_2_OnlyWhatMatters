"""백그라운드 작업 — 분석 실행과 감시(다시 검사 → 새로 즉시 조치가 된 것만 메일).

분석 한 번: 저장소 받기(의존성 파일·.py만, 임시 폴더) → 버전 대조 결과 저장 → 사용자 코드 판정 결과 저장 → 임시 폴더 삭제.
작업 큐(Redis·Celery)는 향후 계획이라 1차는 서버 안의 스레드로 돌린다.
"""

import json
import logging
import queue
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import config, db, engine, github, mailer

log = logging.getLogger("owm.jobs")
pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="owm-analysis")
_engine_lock = threading.Lock()   # 엔진은 한 번에 하나씩(캐시 파일을 같이 쓰므로)
_watch_lock = threading.Lock()


TMP_PREFIX = "owm-src-"          # 받은 소스를 두는 임시 폴더 이름 앞부분(남은 것 지울 때 이것만 지운다)
_checking, _checking_lock = set(), threading.Lock()
MAX_CHECKS = 3                    # 동시에 도는 "지금 다시 검사" 수(대기열이 끝없이 쌓이지 않게)


def clean_leftovers():
    """프로세스가 분석 도중 죽으면(메모리 부족·재시작) finally가 못 돌아 받은 소스가 남는다. 시작할 때 지운다."""
    for p in Path(tempfile.gettempdir()).glob(TMP_PREFIX + "*"):
        shutil.rmtree(p, ignore_errors=True)


def check_now(user_id, repo):
    """'지금 다시 검사': 같은 저장소가 이미 검사 중이거나 동시 검사가 많으면 거절(False)."""
    key = (user_id, repo)
    with _checking_lock:
        if key in _checking or len(_checking) >= MAX_CHECKS:
            return False
        _checking.add(key)

    def run():
        try:
            watch_once(True, key)
        finally:
            with _checking_lock:
                _checking.discard(key)
    pool.submit(run)
    return True


class NeedLogin(Exception):
    pass


def user_token(user_id):
    """저장된 토큰을 꺼낸다. 만료가 가까우면 갱신 토큰으로 새로 받는다."""
    u = db.get_user(user_id)
    if not u or not u["token_enc"]:
        raise NeedLogin()
    if u["token_expires"] and u["token_expires"] - 120 < time.time():
        ref = db.dec(u["refresh_enc"])
        if not ref:
            db.forget_token(user_id)
            raise NeedLogin()
        try:
            tok = github.refresh(ref)
        except github.GitHubError:
            db.forget_token(user_id)
            raise NeedLogin()
        db.update_token(user_id, tok)
        return tok["access"]
    return db.dec(u["token_enc"])


def run_analysis(aid, user_id, repo, sha=None):
    """분석 하나를 끝까지 돌린다. 결과(dict)를 돌려주고, 실패하면 None."""
    tmp = tempfile.mkdtemp(prefix=TMP_PREFIX)
    try:
        db.update_analysis(aid, status="fetching")
        token = user_token(user_id)
        info = github.check_repo(token, repo)      # 돌리는 순간에도 권한을 다시 확인한다
        sha = sha or github.head_sha(token, repo, info["default_branch"])
        db.update_analysis(aid, sha=sha)
        github.fetch_sources(token, repo, sha, tmp)
        with _engine_lock:
            fp = engine.data_fingerprint()
            db.update_analysis(aid, status="versions", data_fp=fp)
            result, state = engine.version_stage(tmp)
            db.update_analysis(aid, status="code", result=result)      # 버전 대조 결과를 먼저 보여 준다
            result = engine.code_stage(tmp, result, state)
        db.update_analysis(aid, status="done", result=result, finished=int(time.time()))
        schedule_fill(user_id, repo, result, aid)       # DB에 없는 취약점이 있으면(켜져 있을 때) 만들기를 맡긴다
        return result
    except NeedLogin:
        db.update_analysis(aid, status="error", error="GitHub 로그인이 만료됨 — 다시 로그인해 주세요",
                           finished=int(time.time()))
    except github.GitHubError as ex:
        db.update_analysis(aid, status="error", error=str(ex), finished=int(time.time()))
    except Exception as ex:   # 메시지·스택에 사용자 소스가 섞일 수 있어 종류만 남긴다
        log.error("분석 %s 실패: %s", aid, type(ex).__name__)
        db.update_analysis(aid, status="error", error=f"분석 오류({type(ex).__name__})", finished=int(time.time()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)    # 받은 소스는 분석 후 바로 지운다
    return None


def start_analysis(user_id, repo):
    aid = db.new_analysis(user_id, repo)
    pool.submit(run_analysis, aid, user_id, repo)
    return aid


# ── DB에 없는 취약점을 그때 만들기(D-035 캐시 미적중 실시간, 기본 꺼짐) ─────────
# 분석 결과에 "DB 항목 없음"인 취약점이 있으면 스레드 하나가 한 번에 하나씩 엔진의 on_demand.fill을 부르고,
# 하나라도 만들어지면 그 저장소를 다시 분석한다. 사용자 코드는 넘기지 않는다(공개 권고문·커밋만 LLM에 감).
# 상태는 메모리에만 둔다 — 서버를 다시 켜면 진행 중이던 준비는 사라지고, 다음 분석 때 다시 맡겨진다.
_fill_queue = queue.Queue()
FILL = {}            # (사용자, 저장소) → {"state": queued/running/done, "ids", "statuses", "from_aid", "new_aid"}
_tried = {}          # 취약점 ID → 마지막 fill 상태(같은 프로세스에서 다시 만들지 않는다. "상한"은 다음 날 다시)
_fill_lock = threading.Lock()


def missing_ids(result):
    return sorted({v["id"] for p in result.get("packages", []) for v in p["vulns"] if v.get("missing")})


def fill(ids):
    """엔진 쪽 scripts/on_demand.fill — 개발 서버는 가짜로 바꿔 끼운다."""
    scripts = str(config.ROOT / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import on_demand
    return on_demand.fill(ids)


def schedule_fill(user_id, repo, result, aid):
    if not config.ON_DEMAND:
        return
    with _fill_lock:
        ids = [i for i in missing_ids(result) if _tried.get(i) in (None, "상한")]
        key = (user_id, repo)
        if not ids or (key in FILL and FILL[key]["state"] in ("queued", "running")):
            return
        FILL[key] = {"state": "queued", "ids": ids, "statuses": {}, "from_aid": aid, "new_aid": None}
    _fill_queue.put(key)


def fill_view(user_id, repo, aid, result):
    """화면용: 이 분석에서 준비 중인 것·끝난 것. 꺼져 있으면 enabled=False(지금처럼 판단 불가 그대로)."""
    job = FILL.get((user_id, repo))
    out = {"enabled": config.ON_DEMAND, "missing": len(missing_ids(result)) if result else 0}
    if job and (job["from_aid"] == aid or job["new_aid"] == aid):
        out.update(state=job["state"], ids=job["ids"], statuses=job["statuses"],
                   new_aid=job["new_aid"] if job["from_aid"] == aid else None)
    return out


def preparing(user_id, repo):
    job = FILL.get((user_id, repo))
    return bool(job and job["state"] in ("queued", "running"))


def fill_loop(stop):
    while not stop.is_set():
        try:
            key = _fill_queue.get(timeout=1)
        except queue.Empty:
            continue
        fill_one(key)


def fill_one(key):
    """맡겨진 한 건: fill → 하나라도 만들어지면 다시 분석(알림 받는 저장소면 감시 경로로, 새 즉시 조치만 메일)."""
    job = FILL[key]
    job["state"] = "running"
    try:
        statuses = fill(job["ids"])
    except Exception as ex:
        log.error("취약 함수 정보 만들기 실패: %s", type(ex).__name__)
        statuses = {i: "실패" for i in job["ids"]}
    job["statuses"] = statuses
    _tried.update(statuses)
    user_id, repo = key
    if "만듦" in statuses.values():
        # 알림을 받는 저장소면 감시 경로로 다시 검사(새 즉시 조치만 메일), 아니면 그냥 다시 분석해 결과를 저장
        subs = [s for s in db.user_subscriptions(user_id) if s["repo"] == repo and s["confirmed"]]
        if subs:
            watch_once(True, key)
            last = db.latest_done(user_id, repo)
            job["new_aid"] = last["id"] if last and last["id"] != job["from_aid"] else None
        else:
            aid = db.new_analysis(user_id, repo, "새 정보 반영")
            run_analysis(aid, user_id, repo)
            job["new_aid"] = aid
    job["state"] = "done"
    log.info("취약 함수 정보 만들기 %s: %s", repo, statuses)


# ── 감시 ─────────────────────────────────

def _items(result, keys):
    out = []
    for p in result["packages"]:
        for v in p["vulns"]:
            if f"{p['name']}|{v['id']}" in keys:
                out.append({"package": p["name"], "version": p["version"], "upgrade": p["upgrade"], **v})
    return out


def check_subscription(sub, fp=None, force=False):
    """구독 하나: 저장소가 바뀌었거나 데이터가 바뀌었으면 저장소 전체를 다시 검사하고,
    지난번에 없던 즉시 조치만 메일로 보낸다. 돌려주는 값: 무엇을 했는지 한 줄."""
    fp = fp or engine.data_fingerprint()
    try:
        token = user_token(sub["user_id"])
        info = github.check_repo(token, sub["repo"])
        sha = github.head_sha(token, sub["repo"], info["default_branch"])
    except NeedLogin:
        return _note(sub, "GitHub 로그인 만료 — 건너뜀(다시 로그인하면 이어서 검사)")
    except github.GitHubError as ex:
        return _note(sub, f"건너뜀({ex})")
    if sha != sub["last_sha"]:
        trigger = "저장소 변경"
    elif fp != sub["last_fp"]:
        trigger = "새 취약점"
    elif force:
        trigger = "수동 검사"
    else:
        return _note(sub, "바뀐 것 없음(새 커밋·새 취약점 없음)")
    aid = db.new_analysis(sub["user_id"], sub["repo"], trigger)
    result = run_analysis(aid, sub["user_id"], sub["repo"], sha)
    if result is None:
        return _note(sub, f"{trigger}: 다시 검사 실패")
    now = engine.now_keys(result)
    new = sorted(set(now) - set(json.loads(sub["last_now"] or "[]")))
    note = f"{trigger}: 다시 검사, 즉시 조치 {len(now)}건(새로 {len(new)}건)"
    if new:
        where = mailer.alert_mail(sub["email"], sub["repo"], _items(result, set(new)),
                                  f"{config.PUBLIC_URL}/#/result/{aid}", db.unsub_token(sub), trigger)
        note += ", 메일 보냄" if where == "sent" else ", 메일 파일 저장(backend/outbox)"
    db.update_subscription(sub["id"], last_sha=sha, last_fp=engine.data_fingerprint(),
                           last_now=json.dumps(now))
    return _note(sub, note)


def _note(sub, note):
    db.update_subscription(sub["id"], last_check=int(time.time()), last_note=note)
    log.info("감시 %s: %s", sub["repo"], note)
    return note


def watch_once(force=False, only=None):
    with _watch_lock:
        fp = engine.data_fingerprint()
        out = []
        for sub in db.active_subscriptions():
            if only and (sub["user_id"], sub["repo"]) != only:
                continue
            out.append((sub["repo"], check_subscription(sub, fp, force)))
        return out


def watch_loop(stop):
    while not stop.wait(config.WATCH_SECONDS):
        try:
            watch_once()
        except Exception as ex:
            log.error("감시 실패: %s", type(ex).__name__)
