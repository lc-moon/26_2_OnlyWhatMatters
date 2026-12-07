"""최소 서비스(backend/) 시험 — 저장소 받기 거르기, 로그 가림, 소유자 격리. GitHub·엔진은 가짜로 바꿔 네트워크 없이 돈다."""

import io
import json
import logging
import os
import re
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_tmp = tempfile.mkdtemp(prefix="owm-test-")
os.environ.update(SECRET_KEY="test-secret", GITHUB_CLIENT_ID="cid", GITHUB_CLIENT_SECRET="cs",
                  OWM_DB_PATH=str(Path(_tmp) / "t.db"), WATCH_SECONDS="99999",
                  SMTP_HOST="")   # backend/.env에 메일 계정이 있어도 시험은 실제로 보내지 않는다(파일 모드)

from backend import config, db, github, jobs, main  # noqa: E402

config.OUTBOX_DIR = Path(_tmp) / "outbox"


def tearDownModule():
    shutil.rmtree(_tmp, ignore_errors=True)


def tar_of(files, links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo("me-repo-abc/" + name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo("me-repo-abc/" + name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return buf.getvalue()


class FakeResp:
    def __init__(self, data):
        self.data, self.ok, self.status_code = data, True, 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def iter_content(self, n):
        yield self.data


class FetchTest(unittest.TestCase):
    def fetch(self, files, links=()):
        dest = Path(tempfile.mkdtemp(dir=_tmp))
        with mock.patch.object(github.requests, "get", lambda *a, **k: FakeResp(tar_of(files, links))):
            github.fetch_sources("tok", "me/repo", "abc", dest)
        return sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())

    def test_only_deps_and_py(self):
        got = self.fetch({"app/main.py": "x=1", "requirements.txt": "a==1\n", "README.md": "hi", "notes.txt": "n",
                          "pyproject.toml": "", "sub/uv.lock": "", "pylock.dev.toml": "", ".git/config": "secret",
                          "venv/pyvenv.cfg": "home=x", "data.json": "{}"})
        self.assertEqual(got, ["app/main.py", "pylock.dev.toml", "pyproject.toml", "requirements.txt", "sub/uv.lock",
                               "venv/pyvenv.cfg"])

    def test_follows_requirement_includes(self):
        # -r 로 가리킨 파일은 이름이 requirements*가 아니어도 받아야 의존성을 빠뜨리지 않는다
        got = self.fetch({"requirements.txt": "-r base.txt\n", "base.txt": "--requirement deps/more.txt  # c\n",
                          "deps/more.txt": "b==2\n", "other.txt": "c==3\n"})
        self.assertEqual(got, ["base.txt", "deps/more.txt", "requirements.txt"])

    def test_skips_links_and_traversal(self):
        got = self.fetch({"ok.py": "", "../evil.py": ""}, links=[("link.py", "/etc/passwd")])
        self.assertEqual(got, ["ok.py"])

    def test_bomb_limits(self):
        # 풀면 커지는 저장소는 일부만 보지 않고 분석을 멈춘다(파일을 건너뛰면 호출을 놓칠 수 있다)
        with mock.patch.object(config, "MAX_FILE_MB", 0.001):
            with self.assertRaises(github.GitHubError):
                self.fetch({"big.py": "x" * 2000, "ok.py": ""})
        with mock.patch.object(config, "MAX_FILES", 2):
            with self.assertRaises(github.GitHubError):
                self.fetch({"a.py": "", "b.py": "", "c.py": ""})
        with mock.patch.object(config, "MAX_TOTAL_MB", 0.002):
            with self.assertRaises(github.GitHubError):
                self.fetch({"a.py": "x" * 1500, "b.py": "x" * 1500})
        with mock.patch.object(config, "MAX_FILE_MB", 0.001):   # -r 로 따라간 파일도 읽기 전에 본다
            with self.assertRaises(github.GitHubError):
                self.fetch({"requirements.txt": "-r big.txt\n", "big.txt": "a==1\n" * 400})


class DepFilesTest(unittest.TestCase):
    """분석 가능 여부 미리 보기: 파일 이름 목록에서 라이브러리 목록 파일만 고른다(내용은 받지 않음)."""

    def fake(self, status, body=None):
        class R:
            status_code, ok = status, status < 400
            def json(self):
                return body
        return lambda *a, **k: R()

    def test_picks_dep_files(self):
        tree = {"tree": [{"path": "app/main.py", "type": "blob"}, {"path": "requirements.txt", "type": "blob"},
                         {"path": "svc/uv.lock", "type": "blob"}, {"path": "docs", "type": "tree"}], "truncated": False}
        with mock.patch.object(github.requests, "get", self.fake(200, tree)):
            self.assertEqual(github.dep_files("t", "me/r", "main"), {"files": ["requirements.txt", "svc/uv.lock"], "complete": True})

    def test_empty_repo_and_error(self):
        with mock.patch.object(github.requests, "get", self.fake(409)):
            self.assertEqual(github.dep_files("t", "me/r", "main"), {"files": [], "complete": True})
        with mock.patch.object(github.requests, "get", self.fake(500)):
            self.assertIsNone(github.dep_files("t", "me/r", "main"))


class RedactTest(unittest.TestCase):
    def test_hides_secrets_in_access_log(self):
        rec = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s "%s %s"', (
            "127.0.0.1", "GET", "/api/auth/callback?code=abc123&state=xyz"), None)
        main.Redact().filter(rec)
        self.assertNotIn("abc123", rec.getMessage())
        self.assertNotIn("xyz", rec.getMessage())


class OwnerTest(unittest.TestCase):
    """다른 사용자의 분석·알림은 보이지 않고, 쓰기 권한이 없는 저장소는 분석·신청할 수 없다."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        users = {"c1": {"id": 1, "login": "me", "avatar": ""}, "c2": {"id": 2, "login": "other", "avatar": ""}}
        repo = {"full_name": "me/repo", "private": True, "default_branch": "main", "pushed_at": None, "description": ""}

        def check_repo(tok, name):
            if tok != "tok-c1" or name != "me/repo":
                raise github.GitHubError("본인이 쓰기 권한을 가진 저장소만 분석할 수 있음")
            return repo

        cls.patches = [mock.patch.object(github, "exchange_code", lambda c: {"access": "tok-" + c, "refresh": "", "expires": 0}),
                       mock.patch.object(github, "me", lambda t: users[t[4:]]),
                       mock.patch.object(github, "check_repo", check_repo),
                       mock.patch.object(jobs.pool, "submit", lambda *a, **k: None)]   # 분석은 돌리지 않는다
        for p in cls.patches:
            p.start()
        cls.c1, cls.c2 = TestClient(main.app), TestClient(main.app)
        cls.c1.__enter__()
        cls.c2.__enter__()
        for c, code in ((cls.c1, "c1"), (cls.c2, "c2")):
            loc = c.get("/api/auth/login", follow_redirects=False).headers["location"]
            state = re.search(r"state=([^&]+)", loc).group(1)
            c.get(f"/api/auth/callback?code={code}&state={state}", follow_redirects=False)

    @classmethod
    def tearDownClass(cls):
        cls.c1.__exit__(None, None, None)
        cls.c2.__exit__(None, None, None)
        for p in cls.patches:
            p.stop()

    def test_forged_state_rejected(self):
        loc = self.c1.get("/api/auth/callback?code=c1&state=forged", follow_redirects=False).headers["location"]
        self.assertIn("error=state", loc)

    def test_header_required(self):
        self.assertEqual(self.c1.post("/api/analyses", json={"repo": "me/repo"}).status_code, 403)

    def test_isolation(self):
        H = {"X-OWM": "1"}
        self.assertEqual(self.c2.post("/api/analyses", json={"repo": "me/repo"}, headers=H).status_code, 403)
        aid = self.c1.post("/api/analyses", json={"repo": "me/repo"}, headers=H).json()["id"]
        db.update_analysis(aid, status="done", result={"packages": []})
        self.assertEqual(self.c1.get(f"/api/analyses/{aid}").status_code, 200)
        self.assertEqual(self.c2.get(f"/api/analyses/{aid}").status_code, 404)
        self.assertEqual(self.c2.post("/api/subscriptions", json={"repo": "me/repo", "email": "a@b.co"},
                                      headers=H).status_code, 403)
        r = self.c1.post("/api/subscriptions", json={"repo": "me/repo", "email": "me@example.com"}, headers=H).json()
        self.assertEqual(r["mail"], "file")
        self.assertEqual(self.c2.get("/api/subscriptions").json()["subscriptions"], [])
        self.assertEqual(len(self.c1.get("/api/subscriptions").json()["subscriptions"]), 1)
        # 남의 알림을 지우려 해도 내 것만 지운다
        self.c2.post("/api/subscriptions/delete", json={"repo": "me/repo"}, headers=H)
        self.assertEqual(len(self.c1.get("/api/subscriptions").json()["subscriptions"]), 1)

    def test_mail_rate_limit(self):
        H = {"X-OWM": "1"}
        main._hits.clear()
        codes = [self.c1.post("/api/subscriptions", json={"repo": "me/repo", "email": "me@example.com"},
                              headers=H).status_code for _ in range(4)]
        self.assertEqual(codes, [200, 200, 200, 429])
        main._hits.clear()

    def test_subscribe_needs_analysis(self):
        H = {"X-OWM": "1"}
        main._hits.clear()
        with db.conn() as c:
            c.execute("DELETE FROM analyses WHERE user_id=1")
        r = self.c1.post("/api/subscriptions", json={"repo": "me/repo", "email": "me@example.com"}, headers=H)
        self.assertEqual(r.status_code, 400)
        aid = db.new_analysis(1, "me/repo")
        db.update_analysis(aid, status="done", result={"packages": []})

    def test_api_docs_hidden(self):
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.c1.get(path).status_code, 404, path)

    def test_token_encrypted(self):
        with db.conn() as c:
            row = c.execute("SELECT token_enc FROM users WHERE id=1").fetchone()
        self.assertNotIn("tok-c1", row["token_enc"])
        self.assertEqual(db.dec(row["token_enc"]), "tok-c1")


class JobsTest(unittest.TestCase):
    def test_check_now_rejects_duplicate(self):
        with mock.patch.object(jobs.pool, "submit", lambda *a, **k: None):   # 끝나지 않은 채로 둔다
            self.assertTrue(jobs.check_now(1, "me/repo"))
            self.assertFalse(jobs.check_now(1, "me/repo"))
        jobs._checking.clear()

    def test_clean_leftovers_only_ours(self):
        mine = tempfile.mkdtemp(prefix=jobs.TMP_PREFIX)
        other = tempfile.mkdtemp(prefix="owm-other-")
        jobs.clean_leftovers()
        self.assertFalse(Path(mine).exists())
        self.assertTrue(Path(other).exists())
        shutil.rmtree(other)

    def test_mail_tls_verifies_certificate(self):
        import ssl
        from backend import mailer
        seen = {}

        class FakeSMTP:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def starttls(self, context=None):
                seen["ctx"] = context

            def login(self, *a):
                pass

            def send_message(self, *a):
                pass

        with mock.patch.object(config, "SMTP_HOST", "smtp.example.com"), mock.patch.object(mailer.smtplib, "SMTP", FakeSMTP):
            mailer.send("a@example.com", "s", "t")
        self.assertEqual(seen["ctx"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(seen["ctx"].check_hostname)


class CountsTest(unittest.TestCase):
    def test_unpinned_is_not_shown_as_clean(self):
        # 버전을 안 적어 판정 못 한 라이브러리가 '문제 없음'으로 보이면 안 된다
        r = {"packages": [], "ranged": [{"name": "werkzeug"}], "unknown": [{"name": "numexpr"}], "malicious": []}
        self.assertEqual(main.grade_counts(r), {"판단 불가": 2})


class FillTest(unittest.TestCase):
    """DB에 없는 취약점 그때 만들기: 꺼져 있으면 아무것도 맡기지 않고, 켜져 있으면 만든 뒤 다시 분석한다."""

    R = {"packages": [{"name": "w", "vulns": [{"id": "GHSA-1", "missing": True}, {"id": "GHSA-2", "missing": False}]}]}

    def setUp(self):
        db.init()
        jobs.FILL.clear()
        jobs._tried.clear()

    def test_off_does_nothing(self):
        with mock.patch.object(config, "ON_DEMAND", False):
            jobs.schedule_fill(1, "me/repo", self.R, 10)
        self.assertEqual(jobs.FILL, {})

    def test_on_fills_then_reanalyzes_once(self):
        ran = []
        with mock.patch.object(config, "ON_DEMAND", True),                 mock.patch.object(jobs, "fill", lambda ids: {i: "만듦" for i in ids}),                 mock.patch.object(jobs, "run_analysis", lambda aid, u, r: ran.append(r)),                 mock.patch.object(jobs._fill_queue, "put", lambda k: None):
            jobs.schedule_fill(1, "me/repo", self.R, 10)
            self.assertEqual(jobs.FILL[(1, "me/repo")]["ids"], ["GHSA-1"])     # DB 항목 없는 것만
            jobs.fill_one((1, "me/repo"))
            self.assertEqual(ran, ["me/repo"])
            self.assertEqual(jobs.FILL[(1, "me/repo")]["state"], "done")
            jobs.schedule_fill(1, "me/repo", self.R, 11)                    # 이미 해 본 것은 다시 맡기지 않는다
            self.assertEqual(jobs.FILL[(1, "me/repo")]["from_aid"], 10)


class ResetTest(unittest.TestCase):
    """시연 준비용 기록 지우기는 지정한 저장소 것만 지운다."""

    def test_only_that_repo(self):
        from backend import reset
        db.init()
        db.new_analysis(9, "demo/a")
        keep = db.new_analysis(9, "demo/b")
        self.assertEqual(reset.reset("demo/a"), (1, 0))
        self.assertIsNotNone(db.get_analysis(9, keep))


if __name__ == "__main__":
    unittest.main()
