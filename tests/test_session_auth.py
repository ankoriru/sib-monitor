"""monitor.37: подписанные сессии на 30 дней с продлением при каждом визите."""
import base64
import os
import unittest
from unittest import mock

import bcrypt
from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.testclient import TestClient

import app
import session_auth

PWD = "Panel2026X"
HASH = bcrypt.hashpw(PWD.encode(), bcrypt.gensalt(rounds=4)).decode()
ADMIN_PWD = "Admin2026X"
ADMIN_HASH = bcrypt.hashpw(ADMIN_PWD.encode(), bcrypt.gensalt(rounds=4)).decode()
DAY = 86400


class TokenTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {"SESSION_SECRET": "test-secret"})
        p.start()
        self.addCleanup(p.stop)
        session_auth.set_secret_loader(None)
        self.addCleanup(session_auth.set_secret_loader, app._load_session_secret)

    def test_valid_for_30_days_since_issue(self):
        t = session_auth.make_token("panel", HASH, now=1_000_000)
        self.assertEqual(session_auth.token_issued(t, "panel", HASH, now=1_000_000 + 29 * DAY), 1_000_000)
        self.assertIsNone(session_auth.token_issued(t, "panel", HASH, now=1_000_000 + 30 * DAY + 1))

    def test_forged_old_constant_and_other_password_rejected(self):
        t = session_auth.make_token("panel", HASH)
        for bad in ("authenticated_sibur", "authenticated_admin", t[:-1] + ("0" if t[-1] != "0" else "1"),
                    t.replace(".panel.", ".admin."), None, ""):
            self.assertIsNone(session_auth.token_issued(bad, "panel", HASH))
        other = bcrypt.hashpw(b"x", bcrypt.gensalt(rounds=4)).decode()
        self.assertIsNone(session_auth.token_issued(t, "panel", other))  # смена пароля — выход

    def test_other_secret_rejected(self):
        t = session_auth.make_token("panel", HASH)
        with mock.patch.object(session_auth, "_secret", b"another"):
            self.assertIsNone(session_auth.token_issued(t, "panel", HASH))


class HttpTests(unittest.TestCase):
    """Cookie доходит до браузера и у страниц, возвращающих готовый HTMLResponse."""

    def setUp(self):
        for target, value in ((os.environ, None),):
            pass
        p = mock.patch.dict(os.environ, {"SESSION_SECRET": "test-secret"})
        p.start()
        self.addCleanup(p.stop)
        session_auth.set_secret_loader(None)
        self.addCleanup(session_auth.set_secret_loader, app._load_session_secret)
        for name, val in (("AUTH_USERNAME", "sibur"), ("AUTH_PASSWORD_HASH", HASH),
                          ("ADMIN_PASSWORD_HASH", ADMIN_HASH)):
            q = mock.patch.object(app, name, val)
            q.start()
            self.addCleanup(q.stop)
        api = FastAPI()
        api.add_middleware(session_auth.SessionCookieMiddleware)

        @api.get("/")
        def index(auth: bool = Depends(app.check_auth)):
            return HTMLResponse("<html>ok</html>")

        @api.get("/stream")
        def stream(auth: bool = Depends(app.check_auth)):
            return StreamingResponse(iter([b"ok"]), media_type="text/html")

        @api.get("/api/x")
        def x(auth: bool = Depends(app.admin_auth)):
            return {"status": "ok"}

        api.post("/admin/auth")(app.admin_login_handler)
        self.client = TestClient(api, base_url="https://testserver")

    def basic(self, pwd=PWD):
        return {"Authorization": "Basic " + base64.b64encode(f"sibur:{pwd}".encode()).decode()}

    def test_login_once_then_cookie_only(self):
        for path in ("/", "/stream"):
            with self.subTest(path=path):
                self.client.cookies.clear()
                r = self.client.get(path, headers=self.basic())
                self.assertEqual(r.status_code, 200)
                sc = r.headers.get("set-cookie", "")
                self.assertIn("session_auth=v1.panel.", sc)
                self.assertIn("Max-Age=2592000", sc)
                self.assertIn("HttpOnly", sc)
                # Повторный заход без пароля (браузер перезапущен, Basic не отправляется).
                r2 = self.client.get(path)
                self.assertEqual(r2.status_code, 200)

    def test_without_cookie_and_password_prompts(self):
        self.client.cookies.clear()
        r = self.client.get("/")
        self.assertEqual(r.status_code, 401)
        self.client.cookies.set("session_auth", "authenticated_sibur")
        self.assertEqual(self.client.get("/").status_code, 401)

    def test_visit_renews_for_another_30_days(self):
        old = session_auth.make_token("panel", HASH, now=int(app.time.time()) - 20 * DAY)
        self.client.cookies.clear()
        self.client.cookies.set("session_auth", old)
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        new = r.cookies.get("session_auth")
        self.assertTrue(new and new != old)
        self.assertGreater(session_auth.token_issued(new, "panel", HASH), int(app.time.time()) - 60)

    def test_fresh_session_not_reissued_each_request(self):
        self.client.cookies.clear()
        self.client.cookies.set("session_auth", session_auth.make_token("panel", HASH))
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("set-cookie", r.headers)

    def test_admin_login_once(self):
        self.client.cookies.clear()
        r = self.client.post("/admin/auth", json={"password": ADMIN_PWD})
        self.assertEqual(r.status_code, 200)
        self.assertIn("admin_session=v1.admin.", r.headers.get("set-cookie", ""))
        self.assertEqual(self.client.get("/api/x").status_code, 200)
        self.client.cookies.set("admin_session", "authenticated_admin")
        self.assertEqual(self.client.get("/api/x").status_code, 401)

    def test_admin_wrong_password(self):
        self.client.cookies.clear()
        r = self.client.post("/admin/auth", json={"password": "wrong"})
        self.assertEqual(r.status_code, 401)
        self.assertNotIn("set-cookie", r.headers)


if __name__ == "__main__":
    unittest.main()
