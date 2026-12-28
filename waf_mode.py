"""Увеличенный таймаут прямой проверки, пока защита сайта режет трафик монитора (monitor.36).

Сайт входит в режим, когда итог проверки — «Фильтр WAF». Пока режим действует, прямой
запрос монитора ждёт ответа в WAF_TIMEOUT_FACTOR раз дольше обычного (по умолчанию 3 раза:
30 -> 90 с, не больше MAX_TIMEOUT). Режим снимается, а таймаут возвращается к значению из
админки, как только прямая проверка снова получила обычный ответ сайта (не ответ защиты,
не 403/503 и не сетевую ошибку). Состояние хранится в памяти процесса: после перезапуска
сайт снова войдёт в режим при первом же «Фильтр WAF».

Цена: HTTP-цикл ждёт самый долгий запрос, поэтому, пока режим действует и сайт не отвечает,
цикл длится до ~MAX_TIMEOUT вместо обычных 30 с. WAF_TIMEOUT_FACTOR=1 отключает режим.
"""
import datetime
import os

import external_checks as ec


def _factor():
    try:
        value = int(os.getenv("WAF_TIMEOUT_FACTOR", "3"))
    except ValueError:
        return 3
    return value if 1 <= value <= 6 else 3


FACTOR = _factor()
MAX_TIMEOUT = 180


class WafTimeoutMode:
    def __init__(self, factor=None):
        self.factor = FACTOR if factor is None else factor
        self.sites = {}  # site -> время входа (UTC ISO)

    def active(self, site):
        return site in self.sites

    def extended(self, base):
        return min(MAX_TIMEOUT, base * self.factor)

    def timeouts(self, timeout_map, default):
        """Таймауты для прямой проверки: увеличенные для сайтов в режиме WAF."""
        out = dict(timeout_map or {})
        if self.factor <= 1:
            return out
        for site in self.sites:
            out[site] = self.extended(out.get(site, default))
        return out

    def observe(self, direct_rows, final_rows, timeout_map, default):
        """direct_rows — результаты прямой проверки, final_rows — итог после внешних проверок."""
        if self.factor <= 1:
            self.sites.clear()
            return
        direct = {row[0]: row for row in direct_rows}
        base = timeout_map or {}
        for row in final_rows:
            site = row[0]
            if ec.is_waf_row(row):
                if site not in self.sites:
                    self.sites[site] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    b = base.get(site, default)
                    print(f"[WAF MODE] {site} on: таймаут прямой проверки {b} -> "
                          f"{self.extended(b)} с", flush=True)
                continue
            if site not in self.sites:
                continue
            d = direct.get(site)
            if d is None:
                continue
            status, reason = d[1], d[3] if len(d) > 3 else None
            if status != 0 and not ec.fallback_eligible(status, reason):
                since = self.sites.pop(site)
                print(f"[WAF MODE] {site} off: сайт ответил напрямую (HTTP {status}), "
                      f"таймаут {self.extended(base.get(site, default))} -> "
                      f"{base.get(site, default)} с, режим действовал с {since}", flush=True)


mode = WafTimeoutMode()
