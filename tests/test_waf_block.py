"""monitor.36: «Фильтр WAF» отдельно от простоя, увеличенный таймаут, check-host.net.
Без реальной сети, БД и Telegram."""
import asyncio
import re
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import app
import checkhost_checks as ch
import external_checks as ec
import step_timer
import waf_mode
from test_check_diagnostics import dashboard_fixture
from test_external_checks import WAF_BODY, measurement

HOST = "eshop.sibur.ru"
WAF_503 = "<html><title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/cf-chl'></script>"


def response(status, body="", headers=None):
    resp = MagicMock(status=status, headers=headers or {})
    resp.content.read = AsyncMock(return_value=body.encode())
    resp.text = AsyncMock(return_value=body)
    return resp


def session_for(resp):
    session = MagicMock()
    session.get.return_value.__aenter__ = AsyncMock(return_value=resp)
    session.get.return_value.__aexit__ = AsyncMock(return_value=False)
    return session


class WafDetectionTests(unittest.TestCase):
    def test_503_with_waf_page_or_header(self):
        self.assertTrue(ec.waf_block(503, {}, WAF_503))
        self.assertTrue(ec.waf_block(503, {}, "Service unavailable. Transaction ID: 1a2b"))
        self.assertTrue(ec.waf_block(503, {"Server": "ddos-guard"}, ""))
        self.assertTrue(ec.waf_block(503, {"cf-mitigated": "challenge"}, ""))
        self.assertTrue(ec.waf_block(503, {"X-CDN": "Imperva"}, ""))

    def test_plain_503_is_real_outage(self):
        for body in ("", "<h1>503 Service Unavailable</h1>", "Service Temporarily Unavailable",
                     "Error 503. Cloudflare Ray ID: 123"):
            with self.subTest(body=body):
                self.assertFalse(ec.waf_block(503, {"Server": "cloudflare"}, body))
        self.assertFalse(ec.waf_block(503, {"Server": "nginx"}, "x" * 70000 + "cf-chl"))

    def test_other_codes_never_waf(self):
        for status in (200, 500, 502, 504):
            self.assertFalse(ec.waf_block(status, {"cf-mitigated": "challenge"}, WAF_503))

    def test_403_detection_kept(self):
        self.assertTrue(ec.waf_block(403, {}, WAF_BODY))
        self.assertFalse(ec.waf_block(403, {}, "<h1>403 Forbidden</h1>"))

    def test_eligibility(self):
        self.assertTrue(ec.fallback_eligible(503, "HTTP 503"))
        self.assertTrue(ec.fallback_eligible(702, ec.waf_reason(503)))
        self.assertFalse(ec.fallback_eligible(702, "Не удалось получить результат"))
        self.assertFalse(ec.fallback_eligible(502, "HTTP 502"))

    def test_waf_row(self):
        self.assertTrue(ec.is_waf_row((HOST, 702, 0, ec.waf_reason(503))))
        self.assertTrue(ec.is_waf_row((HOST, 702, 0, "x", {"waf": True})))
        self.assertFalse(ec.is_waf_row((HOST, 702, 0, "Нет внешних данных")))
        self.assertFalse(ec.is_waf_row((HOST, 503, 0, ec.waf_reason(503))))


class DirectCheckTests(unittest.IsolatedAsyncioTestCase):
    async def test_direct_503_waf_is_unknown_not_down(self):
        session = session_for(response(503, WAF_503))
        row = await app.check_single_site(session, "example.org", asyncio.Semaphore(1))
        self.assertEqual(row[1], ec.UNKNOWN)
        self.assertIn(ec.WAF_REASON, row[3])

    async def test_direct_plain_503_stays_down(self):
        session = session_for(response(503, "<h1>503 Service Unavailable</h1>"))
        row = await app.check_single_site(session, "example.org", asyncio.Semaphore(1))
        self.assertEqual(row[1], 503)

    async def test_direct_403_waf_header(self):
        session = session_for(response(403, "", {"x-sucuri-block": "1"}))
        row = await app.check_single_site(session, "example.org", asyncio.Semaphore(1))
        self.assertEqual(row[1], ec.UNKNOWN)

    async def test_extended_timeout_accepted_admin_bound_kept(self):
        session = MagicMock()
        session.get.side_effect = asyncio.TimeoutError()
        await app.check_single_site(session, "example.org", asyncio.Semaphore(1), timeout_seconds=90)
        self.assertEqual(session.get.call_args.kwargs["timeout"].total, 90)
        await app.check_single_site(session, "example.org", asyncio.Semaphore(1), timeout_seconds=10000)
        self.assertEqual(session.get.call_args.kwargs["timeout"].total, 30)


class FallbackTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.checker = ec.ExternalChecker()
        self.session = MagicMock()
        self.row = (HOST, 702, 0, ec.waf_reason(503))

    async def test_direct_waf_external_503_is_unknown(self):
        self.checker.measurement = AsyncMock(
            return_value=("m", measurement(503, body="Service Unavailable")))
        rows = await self.checker.apply(self.session, [self.row], {HOST: True}, set(), None)
        self.assertEqual(rows[0][1], ec.UNKNOWN)
        self.assertTrue(rows[0][4]["waf"])
        self.assertTrue(ec.is_waf_row(rows[0]))

    async def test_direct_waf_external_ok_is_online(self):
        self.checker.measurement = AsyncMock(return_value=("m", measurement()))
        rows = await self.checker.apply(self.session, [self.row], {HOST: True}, set(), None)
        self.assertEqual(rows[0][1], 200)
        self.assertFalse(ec.is_waf_row(rows[0]))

    async def test_external_waf_503_page(self):
        self.checker.measurement = AsyncMock(return_value=("m", measurement(503, body=WAF_503)))
        rows = await self.checker.apply(
            self.session, [(HOST, 0, 0, "Таймаут: запрос")], {HOST: True}, set(), None)
        self.assertEqual(rows[0][1], ec.UNKNOWN)
        self.assertTrue(rows[0][4]["waf"])


class PresentationTests(unittest.TestCase):
    def test_public_text_and_dashboard_label(self):
        value = {"status": 702, "check_error": ec.waf_reason(503), "check_details": None}
        self.assertEqual(app._public_check_error(value), ec.WAF_PUBLIC)
        data = dashboard_fixture()
        data["latest"]["offline.example"].update(value)
        html = app._build_body(data)
        self.assertIn(ec.WAF_LABEL, html)
        self.assertNotIn(">Offline<", html)

    def test_unknown_without_waf_keeps_label(self):
        data = dashboard_fixture()
        data["latest"]["offline.example"].update(status=702, check_error="Нет внешних данных")
        html = app._build_body(data)
        self.assertIn("Не подтверждено", html)
        self.assertNotIn(ec.WAF_LABEL, html)


class WafModeTests(unittest.TestCase):
    def test_enter_extend_and_exit(self):
        mode = waf_mode.WafTimeoutMode(factor=3)
        base = {HOST: 30, "other.example": 8}
        waf = (HOST, 702, 0, ec.waf_reason(403))
        mode.observe([waf], [waf], base, 30)
        self.assertTrue(mode.active(HOST))
        self.assertEqual(mode.timeouts(base, 30), {HOST: 90, "other.example": 8})
        self.assertEqual(base[HOST], 30)  # исходная карта не меняется
        # Внешняя точка подтвердила, но прямой запрос всё ещё режется — режим остаётся.
        mode.observe([waf], [(HOST, 200, .1, "ok")], base, 30)
        self.assertTrue(mode.active(HOST))
        mode.observe([(HOST, 0, 90, "Таймаут: запрос")], [(HOST, 200, .1, "ok")], base, 30)
        self.assertTrue(mode.active(HOST))
        mode.observe([(HOST, 200, .3, None)], [(HOST, 200, .3, None)], base, 30)
        self.assertFalse(mode.active(HOST))
        self.assertEqual(mode.timeouts(base, 30), base)

    def test_cap_and_disable(self):
        mode = waf_mode.WafTimeoutMode(factor=3)
        waf = (HOST, 702, 0, ec.waf_reason(403))
        mode.observe([waf], [waf], {HOST: 60}, 30)
        self.assertEqual(mode.timeouts({HOST: 60}, 30)[HOST], waf_mode.MAX_TIMEOUT)
        off = waf_mode.WafTimeoutMode(factor=1)
        off.observe([waf], [waf], {}, 30)
        self.assertFalse(off.active(HOST))
        self.assertEqual(off.timeouts({}, 30), {})

    def test_plain_unknown_does_not_enter(self):
        mode = waf_mode.WafTimeoutMode(factor=3)
        row = (HOST, 702, 0, "Нет внешних данных")
        mode.observe([row], [row], {}, 30)
        self.assertFalse(mode.active(HOST))


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.now += seconds


def checkhost(responses, clock=None):
    clock = clock or Clock()
    checker = ch.CheckHostChecker(clock=clock, sleep=clock.sleep)
    checker.nodes, checker.nodes_at = ["ru1", "ru4"], clock()
    checker.api = AsyncMock(side_effect=responses)
    return checker, clock


def started():
    return {"ok": 1, "request_id": "abc123"}


class CheckHostInterpretTests(unittest.TestCase):
    def test_codes(self):
        res = {"ru1.node.check-host.net": [[1, 0.4, "Unauthorized", "401", "1.2.3.4"]],
               "ru4.node.check-host.net": [[0, 10, "Connection timed out", None, None]]}
        v = ch.interpret(res, False)
        self.assertEqual(v["verdict"], "available")
        self.assertEqual(v["response_time"], 0.4)
        self.assertEqual(ch.interpret({"ru1": [[1, .2, "Found", "307", "x"]]}, True)["verdict"],
                         "available")

    def test_200_needs_no_content_match(self):
        res = {"ru1": [[1, .2, "OK", "200", "x"]]}
        self.assertEqual(ch.interpret(res, False)["verdict"], "available")
        self.assertEqual(ch.interpret(res, True)["verdict"], "unknown")

    def test_errors_and_pending(self):
        self.assertEqual(ch.interpret({"ru1": [[1, .2, "Forbidden", "403", "x"]]}, False)["verdict"],
                         "unknown")
        self.assertEqual(ch.interpret({"ru1": [[1, .2, "x", "503", "x"]]}, False)["verdict"], "unknown")
        self.assertEqual(ch.interpret({"ru1": None, "ru4": [[0, 1, "x", None, None]]}, False)["verdict"],
                         "pending")
        self.assertEqual(ch.interpret(None, False)["verdict"], "unknown")


class CheckHostApplyTests(unittest.IsolatedAsyncioTestCase):
    async def test_upgrades_unknown_to_online(self):
        checker, _ = checkhost([started(), {"ru1": None},
                                {"ru1": [[1, .5, "Unauthorized", "401", "x"]]}])
        rows = await checker.apply(MagicMock(), [(HOST, 702, 0, ec.waf_reason(403), {"waf": True})], set())
        self.assertEqual(rows[0][1], 200)
        self.assertEqual(rows[0][4]["confirmed_by"], "checkhost")
        self.assertEqual(rows[0][4]["source"], "checkhost")
        params = checker.api.call_args_list[0].args[2]
        self.assertIn(("host", "https://" + HOST), params)
        self.assertIn(("node", "ru1.node.check-host.net"), params)

    async def test_never_creates_down_and_skips_other_rows(self):
        checker, _ = checkhost([started(), {"ru1": [[1, .2, "Forbidden", "403", "x"]]}])
        rows = await checker.apply(MagicMock(), [
            (HOST, 702, 0, "Нет внешних данных"), ("a.example", 200, .1, None),
            ("b.example", 503, .1, "HTTP 503")], set())
        self.assertEqual([r[1] for r in rows], [702, 200, 503])
        self.assertIn("check-host.net: HTTP 403", rows[0][3])
        self.assertEqual(checker.api.await_count, 2)

    async def test_cache_and_cycle_limit(self):
        checker, clock = checkhost([started(), {"ru1": [[1, .2, "OK", "401", "x"]]}])
        row = (HOST, 702, 0, "x")
        await checker.apply(MagicMock(), [row], set())
        rows = await checker.apply(MagicMock(), [row], set())
        self.assertEqual(rows[0][1], 200)
        self.assertTrue(rows[0][4]["checkhost"]["cached"])
        self.assertEqual(checker.api.await_count, 2)
        many, _ = checkhost([started(), {"r": [[0, 1, "x", None, None]]}] * 5)
        await many.apply(MagicMock(), [(f"s{i}.sibur.ru", 702, 0, "x") for i in range(5)], set())
        self.assertEqual(many.api.await_count, 2 * ch.MAX_PER_CYCLE)

    async def test_limit_exceeded_sets_cooldown(self):
        clock = Clock()
        checker = ch.CheckHostChecker(clock=clock, sleep=clock.sleep)
        checker.nodes, checker.nodes_at = ["ru1"], clock()
        resp = MagicMock(status=200)
        resp.json = AsyncMock(return_value={"error": "limit_exceeded"})
        rows = await checker.apply(session_for(resp), [(HOST, 702, 0, "x")], set())
        self.assertEqual(rows[0][1], 702)
        self.assertEqual(rows[0][4]["checkhost"]["api_error"], "checkhost_limit_exceeded")
        self.assertGreater(checker.cooldown, clock())
        rows = await checker.apply(session_for(resp), [("srm.sibur.ru", 702, 0, "x")], set())
        self.assertEqual(rows[0][4]["checkhost"]["api_error"], "checkhost_cooldown")

    async def test_hourly_budget(self):
        checker, _ = checkhost([])
        checker.calls.extend([checker.clock()] * ch.HOURLY_BUDGET)
        with self.assertRaises(RuntimeError):
            checker.reserve()

    async def test_gap_between_api_requests(self):
        clock = Clock()
        checker = ch.CheckHostChecker(clock=clock, sleep=clock.sleep)
        resp = MagicMock(status=200)
        resp.json = AsyncMock(return_value={"nodes": {}})
        await checker.api(session_for(resp), "/nodes/hosts")
        before = clock()
        await checker.api(session_for(resp), "/nodes/hosts")
        self.assertGreaterEqual(clock() - before, ch.MIN_GAP)

    async def test_disabled_and_private_hosts(self):
        checker, _ = checkhost([])
        rows = [("10.0.0.1", 702, 0, "x"), ("intra.local", 702, 0, "x")]
        self.assertEqual(await checker.apply(MagicMock(), rows, set()), rows)
        with patch.object(ch, "ENABLED", False):
            self.assertEqual(await checker.apply(MagicMock(), [(HOST, 702, 0, "x")], set()),
                             [(HOST, 702, 0, "x")])
        checker.api.assert_not_awaited()


class StepTimerTests(unittest.TestCase):
    def test_summary(self):
        t = step_timer.StepTimer()
        with t.step("launch"):
            pass
        self.assertIn("launch=", t.summary())
        self.assertIn("total=", t.summary())


class BrowserCheckRemovedTests(unittest.TestCase):
    def test_no_browser_availability_check(self):
        src = open(app.__file__, encoding="utf-8").read()
        for name in ("browser_checker", "_browser_probe_sync", "BROWSER STEPS", "import browser_checks"):
            self.assertNotIn(name, src)
        self.assertIn("checkhost_checks.checker.apply", src)
        self.assertIn("waf_mode.mode.observe", src)


if __name__ == "__main__":
    unittest.main()
