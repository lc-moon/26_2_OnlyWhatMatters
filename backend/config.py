"""설정 — backend/.env(커밋 안 됨)에서 읽는다. 예시는 backend/.env.example.

엔진(onlywhatmatters)은 고치지 않고, 엔진이 읽는 데이터 위치(OSV 덤프·DB 항목)만 여기서 가리킨다.
메인 폴더의 data/를 가리키면 메인이 DB 항목을 다시 만들 때 그대로 반영된다.
"""

import base64
import hashlib
import os
from pathlib import Path

from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
load_dotenv(HERE / ".env")


def _get(name, default=""):
    return os.environ.get(name, default).strip()


# GitHub App — 사용자 로그인(사용자 토큰)만 쓴다. 권한: Contents 읽기 / Metadata 읽기
GITHUB_CLIENT_ID = _get("GITHUB_CLIENT_ID")
GITHUB_CLIENT_SECRET = _get("GITHUB_CLIENT_SECRET")
GITHUB_APP_SLUG = _get("GITHUB_APP_SLUG")          # 설치 안내 링크(https://github.com/apps/<slug>)에 씀

# 서비스 주소 — GitHub App의 콜백 주소와 메일 링크에 들어간다
PUBLIC_URL = _get("PUBLIC_URL", "http://localhost:8000").rstrip("/")

# 세션 쿠키 서명·토큰 암호화 열쇠. 없으면 서버가 시작하지 않는다(아무 값이나 쓰면 위험하므로)
SECRET_KEY = _get("SECRET_KEY")

# 엔진 데이터: OSV 덤프(raw/)와 DB 항목(records/)이 든 폴더
DATA_DIR = Path(_get("OWM_DATA_DIR") or (ROOT / "data"))
RECORDS_DIR = DATA_DIR / "records"

# 서비스 자체 DB(SQLite)와 임시 폴더
DB_PATH = Path(_get("OWM_DB_PATH") or (HERE / "service.db"))
OUTBOX_DIR = HERE / "outbox"        # 메일 계정이 없을 때 보낼 메일을 .eml로 저장

# 메일 — SMTP_HOST가 비어 있으면 파일 모드
SMTP_HOST = _get("SMTP_HOST")
SMTP_PORT = int(_get("SMTP_PORT", "587") or 587)
SMTP_USER = _get("SMTP_USER")
SMTP_PASSWORD = _get("SMTP_PASSWORD")
MAIL_FROM = _get("MAIL_FROM") or SMTP_USER or "onlywhatmatters@localhost"

# 감시: 저장소 변경(마지막 커밋)·새 취약점(OSV 덤프·DB 항목) 확인 간격(분)
WATCH_SECONDS = int(_get("WATCH_SECONDS", "600") or 600)   # 시연 때는 5초처럼 짧게 둔다

# 저장소 받기 한도 — 너무 큰 저장소로 서버가 멈추지 않게(넘으면 일부만 보지 않고 분석을 멈춘다)
MAX_ARCHIVE_MB = 200
# DB에 없는 취약점을 그때 만들기(D-035 캐시 미적중 실시간). LLM 비용이 들어 기본은 꺼 둔다 — 켜려면 OWM_ON_DEMAND=1
ON_DEMAND = _get("OWM_ON_DEMAND") == "1"
# 압축 폭탄 대비: 받은 tarball은 작아도 풀면 커질 수 있다. 넘으면 일부만 보지 않고 분석을 멈춘다(빠뜨리면 '여유 있음' 오판)
MAX_FILE_MB = 5           # 풀어 쓸 파일 하나
MAX_TOTAL_MB = 200        # 풀어 쓸 파일 합계
MAX_FILES = 20000         # 풀어 쓸 파일 수


def fernet_key():
    """SECRET_KEY에서 토큰 암호화 열쇠(Fernet 형식 32바이트)를 만든다."""
    return base64.urlsafe_b64encode(hashlib.sha256(("owm-token:" + SECRET_KEY).encode()).digest())


def check():
    """서버를 띄우기 전에 빠진 설정을 알려 준다."""
    missing = [n for n in ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "SECRET_KEY") if not _get(n)]
    problems = [f"backend/.env에 {n}이(가) 없습니다" for n in missing]
    if not (DATA_DIR / "raw").is_dir():
        problems.append(f"OSV 덤프 폴더가 없습니다: {DATA_DIR / 'raw'} (OWM_DATA_DIR 확인)")
    if not RECORDS_DIR.is_dir():
        problems.append(f"DB 항목 폴더가 없습니다: {RECORDS_DIR} (OWM_DATA_DIR 확인)")
    return problems
