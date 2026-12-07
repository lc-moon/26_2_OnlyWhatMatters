"""서비스 DB(SQLite). 1차는 SQLite, PostgreSQL은 향후 계획.

담는 것: 사용자(GitHub id·이름·암호화한 토큰), 분석(판정·파일 경로·줄 번호 JSON), 알림 신청.
사용자 소스 코드는 담지 않는다. 모든 조회 함수는 user_id를 받아 소유자 것만 돌려준다(테넌트 격리).
"""

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager

from cryptography.fernet import Fernet, InvalidToken

from . import config

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,            -- GitHub 사용자 id
    login TEXT NOT NULL,
    avatar TEXT DEFAULT '',
    token_enc TEXT DEFAULT '',         -- 암호화한 사용자 토큰
    refresh_enc TEXT DEFAULT '',
    token_expires INTEGER DEFAULT 0,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    repo TEXT NOT NULL,
    sha TEXT DEFAULT '',
    status TEXT NOT NULL,              -- queued / fetching / versions / code / done / error
    trigger TEXT DEFAULT '직접',        -- 직접 / 저장소 변경 / 새 취약점
    error TEXT DEFAULT '',
    result TEXT DEFAULT '',            -- engine.version_stage·code_stage 결과 JSON
    data_fp TEXT DEFAULT '',           -- 분석할 때의 데이터 지문(OSV 덤프·DB 항목)
    created INTEGER NOT NULL,
    finished INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS analyses_user_repo ON analyses(user_id, repo, id);
CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    repo TEXT NOT NULL,
    email TEXT NOT NULL,
    confirmed INTEGER DEFAULT 0,
    confirm_hash TEXT DEFAULT '',      -- 확인·해지 링크의 토큰은 해시만 저장한다
    unsub_hash TEXT DEFAULT '',
    unsub_enc TEXT DEFAULT '',         -- 해지 링크는 메일마다 같은 것을 쓰려고 암호화해 둔다
    last_sha TEXT DEFAULT '',
    last_fp TEXT DEFAULT '',
    last_now TEXT DEFAULT '[]',        -- 지난 검사의 즉시 조치 목록(새로 생긴 것만 알리려고)
    last_check INTEGER DEFAULT 0,
    last_note TEXT DEFAULT '',         -- 마지막 검사가 한 일 한 줄(화면 표시용)
    created INTEGER NOT NULL,
    UNIQUE(user_id, repo)
);
"""


@contextmanager
def conn():
    """연결 하나: 끝나면 커밋(오류면 되돌림)하고 닫는다."""
    c = sqlite3.connect(config.DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()


def init():
    with _lock, conn() as c:
        c.executescript(SCHEMA)


def _fernet():
    return Fernet(config.fernet_key())


def enc(text):
    return _fernet().encrypt(text.encode()).decode() if text else ""


def dec(text):
    try:
        return _fernet().decrypt(text.encode()).decode() if text else ""
    except InvalidToken:      # SECRET_KEY가 바뀌면 옛 토큰은 못 쓴다 → 다시 로그인
        return ""


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_token():
    return secrets.token_urlsafe(32)


# ── 사용자 ─────────────────────────────────

def save_user(u, tok):
    with _lock, conn() as c:
        c.execute("""INSERT INTO users(id, login, avatar, token_enc, refresh_enc, token_expires, created)
                     VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(id) DO UPDATE SET login=excluded.login, avatar=excluded.avatar,
                       token_enc=excluded.token_enc, refresh_enc=excluded.refresh_enc,
                       token_expires=excluded.token_expires""",
                  (u["id"], u["login"], u["avatar"], enc(tok["access"]), enc(tok["refresh"]), tok["expires"],
                   int(time.time())))


def get_user(user_id):
    with conn() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def update_token(user_id, tok):
    with _lock, conn() as c:
        c.execute("UPDATE users SET token_enc=?, refresh_enc=?, token_expires=? WHERE id=?",
                  (enc(tok["access"]), enc(tok["refresh"]), tok["expires"], user_id))


def forget_token(user_id):
    with _lock, conn() as c:
        c.execute("UPDATE users SET token_enc='', refresh_enc='', token_expires=0 WHERE id=?", (user_id,))


# ── 분석 ─────────────────────────────────

def new_analysis(user_id, repo, trigger="직접"):
    with _lock, conn() as c:
        cur = c.execute("INSERT INTO analyses(user_id, repo, status, trigger, created) VALUES(?,?,?,?,?)",
                        (user_id, repo, "queued", trigger, int(time.time())))
        return cur.lastrowid


def update_analysis(aid, **fields):
    if "result" in fields and not isinstance(fields["result"], str):
        fields["result"] = json.dumps(fields["result"], ensure_ascii=False)
    keys = ", ".join(f"{k}=?" for k in fields)
    with _lock, conn() as c:
        c.execute(f"UPDATE analyses SET {keys} WHERE id=?", (*fields.values(), aid))


def get_analysis(user_id, aid):
    with conn() as c:
        return c.execute("SELECT * FROM analyses WHERE id=? AND user_id=?", (aid, user_id)).fetchone()


def latest_analyses(user_id):
    """저장소마다 가장 최근 분석 하나."""
    with conn() as c:
        return c.execute("""SELECT a.* FROM analyses a JOIN (SELECT repo, MAX(id) AS id FROM analyses
                            WHERE user_id=? GROUP BY repo) m ON a.id=m.id ORDER BY a.id DESC""",
                         (user_id,)).fetchall()


def recent_analyses(user_id, repo, n=8):
    """한 저장소의 최근 분석 n개(오래된 것부터) — 알림 화면의 감시 타임라인용."""
    with conn() as c:
        rows = c.execute("""SELECT * FROM analyses WHERE user_id=? AND repo=? ORDER BY id DESC LIMIT ?""",
                         (user_id, repo, n)).fetchall()
    return rows[::-1]


def latest_done(user_id, repo):
    with conn() as c:
        return c.execute("""SELECT * FROM analyses WHERE user_id=? AND repo=? AND status='done'
                            ORDER BY id DESC LIMIT 1""", (user_id, repo)).fetchone()


def running(user_id, repo):
    with conn() as c:
        return c.execute("""SELECT id FROM analyses WHERE user_id=? AND repo=?
                            AND status NOT IN ('done','error')""", (user_id, repo)).fetchone()


def fail_unfinished():
    """서버가 꺼질 때 돌던 분석은 이어 갈 수 없다 — 오류로 표시한다."""
    with _lock, conn() as c:
        c.execute("UPDATE analyses SET status='error', error='서버가 다시 시작되어 중단됨' "
                  "WHERE status NOT IN ('done','error')")


# ── 알림 신청 ─────────────────────────────────

def upsert_subscription(user_id, repo, email):
    """신청(또는 주소 바꾸기) → 확인 전 상태. 확인 링크용 토큰을 돌려준다(DB에는 해시만)."""
    confirm, unsub = new_token(), new_token()
    with _lock, conn() as c:
        c.execute("""INSERT INTO subscriptions(user_id, repo, email, confirmed, confirm_hash, unsub_hash, created)
                     VALUES(?,?,?,0,?,?,?)
                     ON CONFLICT(user_id, repo) DO UPDATE SET email=excluded.email, confirmed=0,
                       confirm_hash=excluded.confirm_hash, unsub_hash=excluded.unsub_hash""",
                  (user_id, repo, email, token_hash(confirm), token_hash(unsub), int(time.time())))
        c.execute("UPDATE subscriptions SET unsub_enc=? WHERE user_id=? AND repo=?", (enc(unsub), user_id, repo))
    return confirm, unsub


def confirm_subscription(token):
    with _lock, conn() as c:
        row = c.execute("SELECT * FROM subscriptions WHERE confirm_hash=?", (token_hash(token),)).fetchone()
        if row:
            c.execute("UPDATE subscriptions SET confirmed=1, confirm_hash='' WHERE id=?", (row["id"],))
        return row


def unsubscribe(token):
    with _lock, conn() as c:
        row = c.execute("SELECT * FROM subscriptions WHERE unsub_hash=?", (token_hash(token),)).fetchone()
        if row:
            c.execute("DELETE FROM subscriptions WHERE id=?", (row["id"],))
        return row


def unsub_token(row):
    return dec(row["unsub_enc"])


def user_subscriptions(user_id):
    with conn() as c:
        return c.execute("SELECT * FROM subscriptions WHERE user_id=? ORDER BY repo", (user_id,)).fetchall()


def delete_subscription(user_id, repo):
    with _lock, conn() as c:
        c.execute("DELETE FROM subscriptions WHERE user_id=? AND repo=?", (user_id, repo))


def active_subscriptions():
    with conn() as c:
        return c.execute("SELECT * FROM subscriptions WHERE confirmed=1").fetchall()


def update_subscription(sub_id, **fields):
    keys = ", ".join(f"{k}=?" for k in fields)
    with _lock, conn() as c:
        c.execute(f"UPDATE subscriptions SET {keys} WHERE id=?", (*fields.values(), sub_id))
