"""Подтверждение доступности настоящим браузером Chromium (monitor.34).

Применяется только к сайтам, у которых защита сайта (WAF/anti-bot) ответила 403 и прямой
проверке монитора, и внешним точкам Globalping. Защита может пропускать браузеры и
блокировать программы по «отпечатку» клиента, поэтому подтверждение браузером — третий шаг.
Тело страницы используется только для разбора ответа и нигде не сохраняется.
"""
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
        except Exception as exc:
            if str(exc) == BUSY:
                return dict(status=ec.UNKNOWN, reason="Браузер занят, проверка в следующем цикле",
                            response_time=0, checked_at=utcnow(), cached=False)
            status, reason, elapsed = ec.UNKNOWN, f"Ошибка браузерной проверки ({type(exc).__name__})", 0
        result = dict(status=status, reason=reason, response_time=elapsed,
                      checked_at=utcnow(), cached=False)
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
                  f"reason={browser['reason']}", flush=True)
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
