"""monitor.34: подтверждение браузером, когда защита сайта отвечает 403 и монитору, и Globalping.
Без сети, без настоящего Chromium."""
import re
import time
import unittest
from unittest import mock

import app
import browser_checks as bc
import external_checks as ec

SITE = "srm.sibur.ru"
WAF_BODY = "Forbidden\nTransaction ID: 01a2bd65-ecc4-712f-8009-e61744a32cd3\n"
LOGIN = '<form name="loginForm" action="/ui2/nwbc"><input name="sap-login-XSRF"></form>'


def waf_row(site=SITE):
    details = {"source": "globalping",
               "direct": {"status": 403},
               "external": {"verdict": "unknown", "status": 702, "waf": True, "cached": False,
                            "probes": [], "measurements": []}}
    return (site, 702, 0, "Ответ защиты сайта (WAF), доступность не подтверждена", details)


class InterpretTests(unittest.TestCase):
    def test_login_page_is_online(self):
        self.assertEqual(bc.interpret(200, LOGIN, None)[0], 200)
        self.assertEqual(bc.interpret(401, "", None)[0], 200)

    def test_protection_page_stays_unknown(self):
        self.assertEqual(bc.interpret(403, WAF_BODY, None)[0], 702)
        self.assertEqual(bc.interpret(200, "Request blocked. Support ID: 1", None)[0], 702)
        self.assertEqual(bc.interpret(None, None, None)[0], 702)
        self.assertEqual(bc.interpret(200, "   ", None)[0], 702)

    def test_real_errors_are_errors(self):
        self.assertEqual(bc.interpret(502, "Bad gateway", None)[0], 502)
        self.assertEqual(bc.interpret(403, "<h1>403 Forbidden</h1>", None)[0], 403)

    def test_content_match(self):
        pattern = re.compile("loginform")
        self.assertEqual(bc.interpret(200, LOGIN, pattern)[0], 200)
        self.assertEqual(bc.interpret(200, "<html>other</html>", pattern)[0], 701)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def runner(site, verify_ssl):
            self.calls.append((site, verify_ssl))
            return {"http": 200, "body": LOGIN, "elapsed": 1.2}
        self.checker = bc.BrowserChecker(runner)

    def test_only_waf_rows_launch_browser(self):
        rows = [("a.example", 200, .1, None), ("b.example", 0, 30, "Таймаут: запрос"),
                ("c.example", 403, .1, "HTTP 403"),
                ("d.example", 702, 0, "нет данных", {"external": {"waf": False}})]
        self.assertEqual(self.checker.apply(rows, {}, set(), None), rows)
        self.assertEqual(self.calls, [])

    def test_browser_success_makes_site_online(self):
        row = self.checker.apply([waf_row()], {SITE: True}, set(), None)[0]
        self.assertEqual(row[1], 200)
        self.assertEqual(row[2], 1.2)
        self.assertEqual(row[4]["confirmed_by"], "browser")
        self.assertEqual(row[4]["browser"]["status"], 200)
        self.assertNotIn("sap-login-XSRF", str(row))  # HTML страницы не сохраняется
        self.assertEqual(self.calls, [(SITE, True)])

    def test_browser_blocked_stays_unknown(self):
        checker = bc.BrowserChecker(lambda s, v: {"http": 403, "body": WAF_BODY, "elapsed": .3})
        row = checker.apply([waf_row()], {}, set(), None)[0]
        self.assertEqual(row[1], 702)
        self.assertTrue(row[4]["external"]["waf"])
        self.assertIn("Браузер:", row[3])

    def test_browser_error_stays_unknown(self):
        def boom(site, verify):
            raise TimeoutError("x")
        row = bc.BrowserChecker(boom).apply([waf_row()], {}, set(), None)[0]
        self.assertEqual(row[1], 702)
        self.assertIn("TimeoutError", row[4]["browser"]["reason"])

    def test_browser_real_error_is_error(self):
        checker = bc.BrowserChecker(lambda s, v: {"http": 502, "body": "bad", "elapsed": .3})
        row = checker.apply([waf_row()], {}, set(), None)[0]
        self.assertEqual(row[1], 502)
        self.assertEqual(app._public_check_error({"status": 502, "check_details": row[4]}),
                         "HTTP 502: ошибка шлюза")

    def test_cache_ten_minutes(self):
        self.checker.apply([waf_row()], {}, set(), None)
        row = self.checker.apply([waf_row()], {}, set(), None)[0]
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(row[4]["browser"]["cached"])
        self.assertEqual(row[1], 200)
        key = next(iter(self.checker.cache))
        started, result = self.checker.cache[key]
        self.checker.cache[key] = (started - bc.INTERVAL - 1, result)
        self.checker.apply([waf_row()], {}, set(), None)
        self.assertEqual(len(self.calls), 2)

    def test_one_browser_per_cycle(self):
        rows = [waf_row("a.example"), waf_row("b.example")]
        out = self.checker.apply(rows, {}, set(), None)
        self.assertEqual([r[1] for r in out], [200, 702])
        self.assertEqual(len(self.calls), 1)
        out = self.checker.apply(rows, {}, set(), None)  # следующий цикл: второй сайт
        self.assertEqual([r[1] for r in out], [200, 200])
        self.assertEqual(len(self.calls), 2)

    def test_disabled_switch(self):
        with mock.patch.object(bc, "ENABLED", False):
            rows = [waf_row()]
            self.assertEqual(self.checker.apply(rows, {}, set(), None), rows)
        self.assertEqual(self.calls, [])

    def test_ssl_setting_passed_to_browser(self):
        self.checker.apply([waf_row()], {SITE: False}, set(), None)
        self.assertEqual(self.calls, [(SITE, False)])


class ProcessingTests(unittest.TestCase):
    def test_browser_success_resolves_open_incident_and_counts_uptime(self):
        row = bc.BrowserChecker(lambda s, v: {"http": 200, "body": LOGIN, "elapsed": .5}) \
            .apply([waf_row()], {}, set(), None)[0]
        with mock.patch.object(app, "batch_buffer", []), \
                mock.patch.object(app, "send_tg_msg"), \
                mock.patch.object(app, "_send_screenshot_async"), \
                mock.patch.object(app, "_email_observe"), \
                mock.patch.object(app, "_db_incident_resolve", return_value=3) as resolve:
            last = {SITE: 403}
            app._process_site_result(SITE, row[1], row[2], 30, 100, True, last, {SITE: 9}, {},
                                     {SITE: 5}, {}, row[3], row[4])
            resolve.assert_called_once_with(SITE)
            self.assertEqual(last[SITE], 200)
            self.assertEqual(app.batch_buffer[0][1], 200)

    def test_dashboard_hides_browser_mechanism(self):
        from test_check_diagnostics import dashboard_fixture
        data = dashboard_fixture()
        row = bc.BrowserChecker(lambda s, v: {"http": 200, "body": LOGIN, "elapsed": .5}) \
            .apply([waf_row("offline.example")], {}, set(), None)[0]
        data["latest"]["offline.example"].update(status=200, check_error=row[3], check_details=row[4])
        html = app._build_body(data)
        self.assertIn('class="txt-ok">Online</span>', html)
        for text in ("Браузер", "Globalping", "Amvera"):
            self.assertNotIn(text, html)


class ProbeTests(unittest.TestCase):
    """Chromium закрывается всегда; используется общий замок со скриншотами."""

    def _fake(self, log, status=200, fail_goto=False):
        class Resp:
            def __init__(self, st): self.status = st

        class Page:
            main_frame = object()
            def on(self, *a): pass
            async def goto(self, *a, **k):
                if fail_goto:
                    raise RuntimeError("goto failed")
                return Resp(status)
            async def wait_for_load_state(self, *a, **k): pass
            async def content(self): return LOGIN

        class Ctx:
            async def new_page(self): return Page()
            async def close(self): log.append("context.close")

        class Browser:
            async def new_context(self, **k):
                log.append(("ua", "HeadlessChrome" in k.get("user_agent", "")))
                return Ctx()
            async def close(self): log.append("browser.close")

        class PW:
            def __init__(self):
                self.chromium = mock.Mock()
                async def launch(**k): return Browser()
                self.chromium.launch = launch
            async def __aenter__(self): log.append("driver.start"); return self
            async def __aexit__(self, *e): log.append("driver.stop"); return False
        return PW

    def test_probe_returns_status_and_releases_browser(self):
        log = []
        with mock.patch.object(app, "async_playwright", self._fake(log)):
            result = app.browser_probe(SITE)
        self.assertEqual(result["http"], 200)
        self.assertIn("loginForm", result["body"])
        self.assertEqual(log, ["driver.start", ("ua", False), "context.close",
                               "browser.close", "driver.stop"])

    def test_probe_error_still_releases_browser(self):
        log = []
        with mock.patch.object(app, "async_playwright", self._fake(log, fail_goto=True)):
            with self.assertRaises(RuntimeError):
                app.browser_probe(SITE)
        self.assertEqual(log[-3:], ["context.close", "browser.close", "driver.stop"])

    def test_probe_uses_screenshot_lock_without_waiting(self):
        log = []
        with mock.patch.object(app, "async_playwright", self._fake(log)), \
                mock.patch.object(app, "BROWSER_LOCK_WAIT", 0.05):
            with app._screenshot_lock:  # идёт скриншот
                with self.assertRaises(RuntimeError) as err:
                    app.browser_probe(SITE)
        self.assertEqual(str(err.exception), bc.BUSY)
        self.assertEqual(log, [])  # Chromium не запускался

    def test_busy_browser_not_cached(self):
        def busy(site, verify):
            raise RuntimeError(bc.BUSY)
        checker = bc.BrowserChecker(busy)
        row = checker.apply([waf_row()], {}, set(), None)[0]
        self.assertEqual(row[1], 702)
        self.assertEqual(checker.cache, {})


if __name__ == "__main__":
    unittest.main()
