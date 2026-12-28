"""Подтверждение доступности настоящим браузером Chromium (monitor.34, журнал шагов — monitor.35).

Применяется только к сайтам, у которых защита сайта (WAF/anti-bot) ответила 403 и прямой
проверке монитора, и внешним точкам Globalping. Защита может пропускать браузеры и
блокировать программы по «отпечатку» клиента, поэтому подтверждение браузером — третий шаг.
Тело страницы используется только для разбора ответа и нигде не сохраняется.
"""
import contextlib
import copy
import datetime
import os
import time

import external_checks as ec

ENABLED = os.getenv("BROWSER_CHECK_ENABLED", "true").lower() == "true"
INTERVAL = 600        # не чаще раза в 10 минут на сайт
MAX_PER_CYCLE = 1     # не больше одного запуска браузера за HTTP-цикл
CONTENT_MISMATCH = 701
BUSY = "browser_busy"  # Chromium занят скриншотом: результат не кэшируется, повтор в следующем цикле


# Шаги браузерной проверки (monitor.35): по логу видно, где именно ушло время.
STEP_NAMES = {
    "lock": "ожидание Chromium",
    "driver": "запуск Playwright",
    "launch": "запуск Chromium",
    "context": "новый профиль браузера",
    "page": "новая вкладка",
    "goto": "открытие страницы",
    "networkidle": "догрузка страницы",
    "content": "чтение страницы",
    "close_context": "закрытие профиля",
    "close": "закрытие браузера",
}
ABORTED = "прервано"  # общий лимит проверки истёк, пока шёл этот шаг


class StepTimer:
    """Длительность и исход каждого шага. Шаг, на котором проверка оборвалась
    (ошибка или общий лимит), остаётся в журнале с причиной."""

    def __init__(self, clock=time.perf_counter):
        self.clock = clock
        self.started = clock()
        self.steps = []      # [name, секунды, исход, optional]
        self._current = None

    def begin(self, name, optional=False):
        self._current = [name, self.clock(), optional]

    def end(self, outcome="ok"):
        if self._current is None:
            return
        name, t0, optional = self._current
        self.steps.append([name, round(self.clock() - t0, 2), outcome, optional])
        self._current = None

    @contextlib.contextmanager
    def step(self, name, optional=False):
        self.begin(name, optional)
        try:
            yield
        except BaseException as exc:  # CancelledError = истёк общий лимит
            self.end(ABORTED if type(exc).__name__ == "CancelledError" else type(exc).__name__)
            raise
        self.end()

    def failed(self):
        """(шаг, секунды, исход) первого обязательного шага с ошибкой или незавершённого."""
        for name, secs, outcome, optional in self.steps:
            if outcome != "ok" and not optional:
                return name, secs, outcome
        if self._current is not None:
            name, t0, _ = self._current
            return name, round(self.clock() - t0, 2), ABORTED
        return None

    def seconds(self, name):
        for step_name, secs, _, _ in self.steps:
            if step_name == name:
                return secs
        return None

    def summary(self):
        parts = []
        for name, secs, outcome, _ in self.steps:
            parts.append(f"{name}={secs:.1f}s" + ("" if outcome == "ok" else f"({outcome})"))
        if self._current is not None:
            name, t0, _ = self._current
            parts.append(f"{name}={self.clock() - t0:.1f}s({ABORTED})")
        parts.append(f"total={self.clock() - self.started:.1f}s")
        return " ".join(parts)


class BrowserProbeError(Exception):
    """Ошибка браузерной проверки с шагом, на котором она случилась."""

    def __init__(self, cause, timer):
        self.cause = cause
        self.cause_name = type(cause).__name__
        self.failed = timer.failed()
        self.steps = timer.summary()
        super().__init__(f"{self.cause_name}: {cause}")


def error_reason(exc):
    failed = getattr(exc, "failed", None)
    cause = getattr(exc, "cause_name", type(exc).__name__)
    if not failed:
        return f"Ошибка браузерной проверки ({cause})"
    name, secs, outcome = failed
    label = STEP_NAMES.get(name, name)
    if outcome == ABORTED:
        return (f"Ошибка браузерной проверки (общий лимит истёк на шаге «{label}», "
                f"шаг шёл {secs:.1f} с)")
    return f"Ошибка браузерной проверки ({outcome} на шаге «{label}», {secs:.1f} с)"


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def needs_browser(row):
    """Строка результата после Globalping: «Не подтверждено» из-за ответа защиты сайта."""
    return (len(row) > 4 and row[1] == ec.UNKNOWN and isinstance(row[4], dict)
            and bool((row[4].get("external") or {}).get("waf")))


def interpret(http, body, pattern):
    """Ответ браузера -> (статус, причина). Логика та же, что у Globalping."""
    if type(http) is not int or not 100 <= http <= 599:
        return ec.UNKNOWN, "Браузер не получил ответ страницы"
    if http == ec.FORBIDDEN and ec.protection_block(body):
        return ec.UNKNOWN, "HTTP 403: ответ защиты сайта, доступность не подтверждена"
    if http == 401:
        return 200, "HTTP 401: сервер доступен, требуется авторизация"
    if http != 200:
        return http, f"HTTP {http}"
    if not isinstance(body, str) or not body.strip():
        return ec.UNKNOWN, "Браузер получил пустую страницу"
    if ec.protection_block(body):
        return ec.UNKNOWN, "Страница защиты сайта вместо содержимого"
    if pattern is not None:
        if pattern.search(body.lower()):
            return 200, "Content Match подтверждён"
        return CONTENT_MISMATCH, "Content Match: нет совпадения с шаблоном"
    return 200, "Страница открыта браузером"


class BrowserChecker:
    def __init__(self, runner):
        # runner(site, verify_ssl) -> dict(http=int|None, body=str|None, elapsed=float)
        self.runner = runner
        self.cache = {}

    def _fresh(self, site, verify_ssl, pattern):
        started = time.monotonic()
        try:
            probe = self.runner(site, verify_ssl) or {}
            status, reason = interpret(probe.get("http"), probe.get("body"), pattern)
            elapsed = probe.get("elapsed") or 0
            steps = probe.get("steps")
        except Exception as exc:
            if str(exc) == BUSY:
                return dict(status=ec.UNKNOWN, reason="Браузер занят, проверка в следующем цикле",
                            response_time=0, checked_at=utcnow(), cached=False)
            status, reason, elapsed = ec.UNKNOWN, error_reason(exc), 0
            steps = getattr(exc, "steps", None)
        result = dict(status=status, reason=reason, response_time=elapsed,
                      checked_at=utcnow(), cached=False)
        if steps:
            result["steps"] = steps
        self.cache[(site, verify_ssl, pattern.pattern if pattern else None)] = (started, result)
        return copy.deepcopy(result)

    def _cached(self, site, verify_ssl, pattern):
        saved = self.cache.get((site, verify_ssl, pattern.pattern if pattern else None))
        if saved and time.monotonic() - saved[0] < INTERVAL:
            result = copy.deepcopy(saved[1])
            result["cached"] = True
            return result
        return None

    def apply(self, results, ssl_map, cm_sites, pattern):
        if not ENABLED:
            return results
        launched, out = 0, []
        for row in results:
            if not needs_browser(row):
                out.append(row)
                continue
            site = row[0]
            verify_ssl = ssl_map.get(site, True)
            site_pattern = pattern if site in cm_sites else None
            browser = self._cached(site, verify_ssl, site_pattern)
            if browser is None:
                if launched >= MAX_PER_CYCLE:
                    out.append(row)  # подождёт следующего цикла, остаётся «Не подтверждено»
                    continue
                launched += 1
                browser = self._fresh(site, verify_ssl, site_pattern)
            print(f"[BROWSER] {site} status={browser['status']} cached={browser['cached']} "
                  f"reason={browser['reason']}"
                  + (f" steps={browser['steps']}" if browser.get("steps") else ""), flush=True)
            details = copy.deepcopy(row[4])
            details["browser"] = browser
            if browser["status"] == ec.UNKNOWN:
                note = f"{row[3]}. Браузер: {browser['reason']}"
                out.append((site, ec.UNKNOWN, row[2], note, details))
                continue
            # Браузер дал определённый результат: он и становится итогом проверки.
            details["confirmed_by"] = "browser"
            label = "Доступен в браузере" if browser["status"] == 200 else "Ошибка в браузере"
            note = f"{label}. {row[3]}. Браузер: {browser['reason']}"
            out.append((site, browser["status"], browser["response_time"], note, details))
        return out
