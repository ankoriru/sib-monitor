"""monitor.33: скриншот полностью освобождает Playwright, даже при ошибке."""
import asyncio
import threading
import unittest
from unittest import mock

import app


class FakePage:
    def __init__(self, fail_goto=False):
        self.fail_goto = fail_goto

    async def goto(self, *a, **k):
        if self.fail_goto:
            raise RuntimeError("goto failed")

    async def screenshot(self, path, **k):
        with open(path, "wb") as f:
            f.write(b"x" * 2000)


class FakeContext:
    def __init__(self, log, page):
        self.log, self.page = log, page

    async def new_page(self):
        return self.page

    async def close(self):
        self.log.append("context.close")


class FakeBrowser:
    def __init__(self, log, page, fail_context=False):
        self.log, self.page, self.fail_context = log, page, fail_context

    async def new_context(self, **k):
        if self.fail_context:
            raise RuntimeError("context failed")
        return FakeContext(self.log, self.page)

    async def close(self):
        self.log.append("browser.close")


class FakePW:
    def __init__(self, log, browser):
        self.log = log
        self.chromium = mock.Mock()
        async def launch(**k):
            log.append("launch")
            return browser
        self.chromium.launch = launch

    async def __aenter__(self):
        self.log.append("driver.start")
        return self

    async def __aexit__(self, *exc):
        self.log.append("driver.stop")
        return False


def run_with(browser_kwargs=None, page_kwargs=None):
    log = []
    page = FakePage(**(page_kwargs or {}))
    browser = FakeBrowser(log, page, **(browser_kwargs or {}))
    with mock.patch.object(app, "async_playwright", lambda: FakePW(log, browser)):
        result = app._take_screenshot_sync("example.org")
    return result, log


class ScreenshotCleanupTest(unittest.TestCase):
    def tearDown(self):
        import glob, os
        for p in glob.glob("debug_example.org_*.jpg"):
            os.remove(p)

    def test_success_stops_driver(self):
        result, log = run_with()
        self.assertTrue(result)
        self.assertEqual(log, ["driver.start", "launch", "context.close", "browser.close", "driver.stop"])

    def test_goto_error_still_releases_everything(self):
        _, log = run_with(page_kwargs={"fail_goto": True})
        self.assertIn("driver.stop", log)
        self.assertIn("browser.close", log)

    def test_context_error_closes_browser_and_driver(self):
        result, log = run_with(browser_kwargs={"fail_context": True})
        self.assertIsNone(result)
        self.assertEqual(log[-2:], ["browser.close", "driver.stop"])

    def test_screenshots_are_serialized(self):
        active, peak = [0], [0]
        lock = threading.Lock()

        def fake_run(coro):
            coro.close()
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            import time; time.sleep(0.05)
            with lock:
                active[0] -= 1
            return None

        with mock.patch.object(asyncio, "run", fake_run):
            ts = [threading.Thread(target=app._take_screenshot_sync, args=(f"s{i}",)) for i in range(4)]
            [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(peak[0], 1)

    def test_driver_not_started_without_stop(self):
        import inspect
        src = inspect.getsource(app._take_screenshot_sync)
        code = src.split('"""', 2)[2]  # без docstring
        self.assertNotIn("async_playwright().start()", code)
        self.assertIn("async with async_playwright()", code)

    def test_memory_note_format(self):
        self.assertRegex(app._memory_usage_note(), r"^rss=(\d+|\?)MiB browser_procs=\d+$")


if __name__ == "__main__":
    unittest.main()
