"""Bounded Globalping fallback for active public HTTPS monitoring targets.

No credentials/cookies are sent to monitored sites. Raw bodies are used transiently
for the existing content check and are never persisted. Globalping is a separate
measurement source, not an HTTP proxy. This process serves one monitoring worker.
"""
import asyncio
import copy
import datetime
import json
import ipaddress
import os
import re
import time
from collections import deque
from urllib.parse import urljoin, urlsplit

import aiohttp

UNKNOWN = 702
TLS_ERROR = 703
API = "https://api.globalping.io/v1/measurements"
SITES = frozenset({
    "cp.tdms.sibur.ru/cp/",
    "eshop.sibur.ru", "srm.sibur.ru", "resti.club", "lsdts.sibur.ru",
    "tms.sibur.ru", "sharefile.sibur.ru", "transportorder.sibur.ru",
})
ENABLED = os.getenv("GLOBALPING_ENABLED", "true").lower() == "true"
INTERVAL = 600
MAX_AGE = 600
HOURLY_BUDGET = 230  # Headroom under unauthenticated 250 tests/hour/IP.
PROBES = 2
MAX_RESPONSE = 2 * 1024 * 1024
MAX_HOPS = 3


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def network_failure(status, reason):
    """Never override an HTTP error, content failure or direct TLS failure."""
    return status == 0 and bool(reason) and reason.startswith((
        "Таймаут:", "DNS:", "Соединение ", "Ошибка подключения",
        "Сервер закрыл соединение",
    ))


FORBIDDEN = 403
SERVICE_UNAVAILABLE = 503
# Коды, которыми защита сайта (WAF/anti-bot/anti-DDoS) обычно отвечает адресам облачных
# дата-центров. Только вместе с признаками защиты в заголовках или теле это «режет WAF»,
# а не «сайт упал» (monitor.36).
WAF_STATUSES = frozenset({FORBIDDEN, SERVICE_UNAVAILABLE})
# Ответ защиты при прямой проверке: тот же «Не подтверждено» (702) для инцидентов и
# uptime, но отдельный статус на дашборде и в журнале — «Фильтр WAF».
WAF_BLOCK = "waf_block"
WAF_REASON = "ответ защиты сайта (WAF)"
WAF_LABEL = "Фильтр WAF"
WAF_PUBLIC = "Защита сайта (WAF) не пропускает трафик монитора; это не простой сайта"
_PROTECTION_MARKERS = re.compile(
    r"transaction id\s*:|request id\s*:|support id|incident id|event id\s*:|reference\s*#"
    r"|attention required|cloudflare|ddos-guard|qrator|incapsula|imperva|akamai"
    r"|request (was )?blocked|access denied by|web application firewall|\bwaf\b"
    r"|запрос заблокирован|доступ заблокирован")
_PROTECTION_MAX_BODY = 4096
# Однозначные признаки страниц защиты: допускаются и в длинных страницах (проверка браузера,
# капча) — обычная страница ошибки приложения их не содержит.
_STRONG_MARKERS = re.compile(
    r"cf-chl|cf_chl|just a moment\.\.\.|checking your browser|ddos-guard|qrator"
    r"|stormwall|variti|servicepipe|_incapsula_resource|incapsula incident id"
    r"|sucuri website firewall|request unsuccessful\. incapsula")
_STRONG_MAX_BODY = 65536
# Заголовки, которые ставит именно защита (а не проксируемый сайт).
_WAF_HEADERS = ("cf-mitigated", "x-sucuri-block", "x-amzn-waf-action", "x-iinfo")
# Для 503 упоминание CDN (Cloudflare, Akamai) не годится: так выглядит и настоящий простой
# сайта за CDN. Нужен номер события защиты или явный текст блокировки.
_BLOCK_503_MARKERS = re.compile(
    r"transaction id\s*:|support id|incident id|event id\s*:|request (was )?blocked"
    r"|access denied by|web application firewall|\bwaf\b|запрос заблокирован|доступ заблокирован")
_WAF_SERVERS = re.compile(r"ddos-guard|qrator|stormwall|variti|servicepipe|sucuri|incapsula|imperva")


def fallback_eligible(status, reason):
    """Внешние проверки запускаются при сетевой недоступности, при HTTP 403/503 из сети
    монитора и при ответе защиты сайта: защита часто режет адреса дата-центров."""
    return network_failure(status, reason) or status in WAF_STATUSES or direct_waf(status, reason)


def protection_block(body):
    """Ответ с признаками защиты сайта (WAF/anti-bot): номер события, имя сервиса защиты,
    страница проверки браузера. Обычная страница ошибки приложения сюда не попадает."""
    if not isinstance(body, str):
        return False
    text = body.strip().lower()
    if 0 < len(text) <= _PROTECTION_MAX_BODY and _PROTECTION_MARKERS.search(text):
        return True
    return 0 < len(text) <= _STRONG_MAX_BODY and bool(_STRONG_MARKERS.search(text))


def waf_headers(headers):
    """Заголовки ответа, которые выставляет защита сайта."""
    try:
        items = {str(k).lower(): str(v).lower() for k, v in dict(headers or {}).items()}
    except (TypeError, ValueError):
        return False
    if any(name in items for name in _WAF_HEADERS):
        return True
    if (items.get("x-cdn") or "").startswith(("incapsula", "imperva")):
        return True
    return bool(_WAF_SERVERS.search(items.get("server", "")))


def waf_block(status, headers=None, body=None):
    """HTTP 403/503 от защиты сайта, а не от самого сайта."""
    if status == FORBIDDEN:
        return waf_headers(headers) or protection_block(body)
    if status != SERVICE_UNAVAILABLE:
        return False
    if waf_headers(headers):
        return True
    text = body.strip().lower() if isinstance(body, str) else ""
    if not text or len(text) > _STRONG_MAX_BODY:
        return False
    return bool(_STRONG_MARKERS.search(text)) or (
        len(text) <= _PROTECTION_MAX_BODY and bool(_BLOCK_503_MARKERS.search(text)))


def waf_reason(status):
    return f"HTTP {status}: {WAF_REASON}, доступность не подтверждена"


def direct_waf(status, reason):
    """Прямая проверка монитора получила ответ защиты сайта (см. app.check_single_site)."""
    return status == UNKNOWN and isinstance(reason, str) and WAF_REASON in reason


def is_waf_row(row):
    """Итог проверки — «Фильтр WAF»: не подтверждено из-за защиты сайта."""
    if len(row) < 2 or row[1] != UNKNOWN:
        return False
    details = row[4] if len(row) > 4 and isinstance(row[4], dict) else {}
    return is_waf_value(UNKNOWN, details, row[3] if len(row) > 3 else None)


def is_waf_value(status, details, error=None):
    if status != UNKNOWN:
        return False
    details = details if isinstance(details, dict) else {}
    if details.get("waf") or (details.get("external") or {}).get("waf"):
        return True
    return isinstance(error, str) and WAF_REASON in error


def public_site(site):
    """Accept only public DNS names and non-sensitive paths from the active roster.

    No literal IPs, credentials, query strings, ports, local or reserved names.
    DNS is intentionally not resolved locally: that may be the failing route.
    """
    try:
        if not isinstance(site, str) or len(site) > 500:
            return False
        u = urlsplit("https://" + site)
        host = u.hostname
        if (not host or u.username or u.password or u.query or u.fragment
                or u.port is not None or site != host + u.path
                or "." not in host or len(host) > 253):
            return False
        if host.endswith((".local", ".localhost", ".internal", ".lan", ".corp",
                          ".test", ".invalid", ".example", ".arpa")):
            return False
        if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in host.split(".")):
            return False
        if any(ord(c) < 33 or ord(c) > 126 or c == "\\" for c in site):
            return False
        try:
            ipaddress.ip_address(host)
            return False
        except ValueError:
            return True
    except ValueError:
        return False


def public_redirect(host, current_path, location):
    """Only same-host HTTPS, standard port, no credentials or query strings."""
    try:
        u = urlsplit(urljoin("https://" + host + current_path, location))
        if (u.scheme != "https" or u.hostname != host or u.port not in (None, 443)
                or u.username or u.password or u.query or u.fragment):
            return None
        return u.path or "/"
    except (TypeError, ValueError):
        return None


def _host_matches(pattern, host):
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.count(".") == pattern.count(".") and host.endswith(pattern[1:])
    return pattern == host


def incomplete_chain_only(tls, host):
    """Точка Globalping не смогла проверить подпись конечного сертификата только потому,
    что сервер не отдал промежуточный (UNABLE_TO_VERIFY_LEAF_SIGNATURE). Считаем TLS
    подтверждённым, если выдавший CA — проверенный промежуточный из нашего хранилища,
    срок не истёк и имя хоста совпадает с сертификатом."""
    if tls.get("error") != "UNABLE_TO_VERIFY_LEAF_SIGNATURE":
        return False
    try:
        import tls_chain
        if not tls_chain.known_issuer(tls.get("issuer")):
            return False
        expires = datetime.datetime.fromisoformat(str(tls.get("expiresAt")).replace("Z", "+00:00"))
        if expires <= datetime.datetime.now(datetime.timezone.utc):
            return False
    except Exception:
        return False
    subject = tls.get("subject") or {}
    names = [n.strip()[4:] for n in str(subject.get("alt", "")).split(",")
             if n.strip().startswith("DNS:")] or [subject.get("CN") or ""]
    return any(_host_matches(n, host) for n in names if n)


def _tls_fresh_and_named(tls, host):
    try:
        expires = datetime.datetime.fromisoformat(str(tls.get("expiresAt")).replace("Z", "+00:00"))
        if expires <= datetime.datetime.now(datetime.timezone.utc):
            return False
    except (TypeError, ValueError):
        return False
    subject = tls.get("subject") or {}
    names = [n.strip()[4:] for n in str(subject.get("alt", "")).split(",")
             if n.strip().startswith("DNS:")] or [subject.get("CN") or ""]
    return any(_host_matches(n, host) for n in names if n)


def self_signed_acceptable(tls, host):
    """Самоподписанный сертификат (или частный корень) не считается ошибкой, если срок
    действует и имя сайта совпадает. Сайт помечается как самоподписанный."""
    try:
        import tls_chain
    except Exception:
        return False
    error = tls.get("error")
    private_ca = (error == "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
                  and not tls_chain.known_issuer(tls.get("issuer")))
    if error not in tls_chain.GLOBALPING_SELF_SIGNED_ERRORS and not private_ca:
        return False
    if not _tls_fresh_and_named(tls, host):
        return False
    tls_chain.mark_self_signed(host)
    return True


def tls_verdict(tls, host):
    """TLS-данные точки Globalping -> (дней до окончания, цепочка валидна, самоподписанный).
    None, если TLS-соединение не подтверждено."""
    if not isinstance(tls, dict) or not str(tls.get("protocol", "")).startswith("TLS"):
        return None
    try:
        expires = datetime.datetime.fromisoformat(str(tls.get("expiresAt")).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    days = int((expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds() // 86400)
    if tls.get("authorized") is True or incomplete_chain_only(tls, host):
        try:
            import tls_chain
            tls_chain.mark_trusted(host)
        except Exception:
            pass
        return days, True, False
    if self_signed_acceptable(tls, host):
        return days, None, True
    return days, False, False


def parse_measurement(data, host, path, verify_ssl, pattern):
    """Interpret probe data; require TLS evidence even if verification is disabled."""
    checked_at = data.get("createdAt")
    try:
        created = datetime.datetime.fromisoformat(checked_at.replace("Z", "+00:00"))
        age = (datetime.datetime.now(datetime.timezone.utc) - created).total_seconds()
        valid = -60 <= age < MAX_AGE
    except (AttributeError, ValueError, TypeError):
        valid = False
    if (not valid or data.get("status") != "finished" or data.get("target") != host
            or data.get("type") != "http"
            or data.get("measurementOptions", {}).get("request", {}).get("path", "/") != path):
        raise ValueError("invalid_or_stale_measurement")
    rows, redirects = [], set()
    for entry in data.get("results", []):
        result = entry.get("result") or {}
        probe = entry.get("probe") or {}
        tls = result.get("tls") or {}
        http = result.get("statusCode")
        row = {
            "country": str(probe.get("country", ""))[:8],
            "network": str(probe.get("network", ""))[:100],
            "asn": probe.get("asn"), "http": http,
            "tls_authorized": tls.get("authorized"),
            "checked_at": checked_at, "path": path,
            "status": UNKNOWN, "reason": "Нет завершённого HTTP-ответа",
        }
        total = (result.get("timings") or {}).get("total")
        row["response_time"] = total / 1000 if isinstance(total, (int, float)) else 0
        if (result.get("status") != "finished" or type(http) is not int
                or not 100 <= http <= 599):
            rows.append(row)
            continue
        if not str(tls.get("protocol", "")).startswith("TLS"):
            row["reason"] = "Нет подтверждения TLS-соединения"
        elif verify_ssl and tls.get("authorized") is not True and not incomplete_chain_only(tls, host) \
                and not self_signed_acceptable(tls, host):
            row.update(status=TLS_ERROR, reason="TLS: цепочка сертификата не подтверждена")
        elif http in (301, 302, 303, 307, 308):
            location = (result.get("headers") or {}).get("location")
            target = public_redirect(host, path, location) if isinstance(location, str) else None
            if target and target != path:
                redirects.add(target)
                row["reason"] = "Ожидается проверка страницы перенаправления"
            else:
                row["reason"] = "Нельзя безопасно проверить перенаправление"
        elif waf_block(http, result.get("headers"), result.get("rawBody")):
            # Защита сайта отвечает и внешним точкам: доступность не подтверждена,
            # но это не простой сайта.
            row.update(status=UNKNOWN, waf=True,
                       reason=f"HTTP {http}: ответ защиты сайта, доступность не подтверждена")
        elif http not in (200, 401):
            row.update(status=http, reason=f"HTTP {http}")
        elif http == 401:
            row.update(status=200, reason="HTTP 401: сервер доступен, требуется авторизация")
        elif pattern is not None:
            body = result.get("rawBody")
            if not isinstance(body, str):
                row["reason"] = "Содержимое для Content Match отсутствует"
            elif pattern.search(body.lower()):
                row.update(status=200, reason="Content Match подтверждён")
            elif result.get("truncated"):
                row["reason"] = "Содержимое усечено; Content Match не подтверждён"
            else:
                row.update(status=701, reason="Content Match: нет совпадения с шаблоном")
        else:
            row.update(status=200, reason="HTTP-ответ подтверждён")
        rows.append(row)
    return rows, redirects, checked_at


class ExternalChecker:
    def __init__(self):
        self.cache = {}
        self.spent = deque()
        self.cooldown = 0
        self.allowed_sites = set(SITES)

    def reserve(self):
        now = time.monotonic()
        while self.spent and self.spent[0] <= now - 3600:
            self.spent.popleft()
        if now < self.cooldown:
            raise RuntimeError("api_cooldown")
        if len(self.spent) + PROBES > HOURLY_BUDGET:
            raise RuntimeError("local_hourly_budget")
        self.spent.extend([now] * PROBES)

    async def api(self, session, method, url, payload=None):
        kwargs = {"timeout": aiohttp.ClientTimeout(total=12), "allow_redirects": False}
        if payload is not None:
            kwargs["json"] = payload
        async with session.request(method, url, **kwargs) as resp:
            if resp.status == 429:
                # Shared NAT IP may have other users. Never assume a full quota.
                try:
                    wait = max(60, min(3600, int(resp.headers.get("Retry-After", "3600"))))
                except ValueError:
                    wait = 3600
                self.cooldown = time.monotonic() + wait
                raise RuntimeError("api_rate_limit")
            if not 200 <= resp.status < 300:
                raise RuntimeError("api_http_" + str(resp.status))
            chunks, size = [], 0
            async for chunk in resp.content.iter_chunked(65536):
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise ValueError("api_response_too_large")
                chunks.append(chunk)
            return json.loads(b"".join(chunks))

    async def measurement(self, session, host, path):
        self.reserve()
        created = await self.api(session, "POST", API, {
            "type": "http", "target": host,
            "locations": [{"country": "RU", "limit": PROBES}],
            "measurementOptions": {
                "protocol": "HTTPS", "request": {"method": "GET", "path": path}},
        })
        mid = created.get("id", "")
        if not isinstance(mid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", mid):
            raise ValueError("invalid_measurement_id")
        for _ in range(20):
            # Respect <=2 GETs/second/measurement.
            await asyncio.sleep(1)
            data = await self.api(session, "GET", API + "/" + mid)
            if data.get("status") != "in-progress":
                return mid, data
        raise TimeoutError("measurement_deadline")

    async def tls_snapshot(self, session, host):
        """Одно измерение для SSL-цикла, когда сайт недоступен из сети монитора."""
        if not ENABLED or not public_site(host) or "/" in host:
            return None
        _, data = await self.measurement(session, host, "/")
        for entry in data.get("results", []):
            verdict = tls_verdict((entry.get("result") or {}).get("tls"), host)
            if verdict is not None:
                return verdict
        return None

    async def fresh(self, session, site, verify_ssl, pattern):
        host, _, suffix = site.partition("/")
        paths, seen, rows, ids, times = ["/" + suffix], set(), [], [], []
        for _ in range(MAX_HOPS):
            if not paths:
                break
            path = paths.pop(0)
            if path in seen:
                continue
            seen.add(path)
            mid, data = await self.measurement(session, host, path)
            ids.append(mid)
            found, redirects, stamp = parse_measurement(data, host, path, verify_ssl, pattern)
            rows.extend(found)
            times.append(stamp)
            paths.extend(sorted(redirects - seen))
            good = next((r for r in found if r["status"] == 200), None)
            if good:
                return dict(verdict="available", status=200,
                            response_time=good["response_time"], checked_at=min(times),
                            probes=rows, measurements=ids, cached=False)
        explicit = next((r for r in rows if r["status"] != UNKNOWN), None)
        result = dict(verdict="error" if explicit else "unknown",
                      status=explicit["status"] if explicit else UNKNOWN,
                      response_time=explicit["response_time"] if explicit else 0,
                      checked_at=min(times) if times else utcnow(),
                      probes=rows, measurements=ids, cached=False)
        if not explicit and any(r.get("waf") for r in rows):
            result["waf"] = True
        return result

    async def get(self, session, site, verify_ssl=True, pattern=None):
        key = (site, verify_ssl, pattern.pattern if pattern else None,
               pattern.flags if pattern else None)
        saved = self.cache.get(key)
        if saved and time.monotonic() - saved[0] < INTERVAL:
            cached = copy.deepcopy(saved[1])
            # Also check the actual measurement age, not just cache insertion.
            age = (datetime.datetime.now(datetime.timezone.utc) -
                   datetime.datetime.fromisoformat(cached["checked_at"].replace("Z", "+00:00"))).total_seconds()
            if 0 <= age < MAX_AGE:
                cached["cached"] = True
                return cached
        started = time.monotonic()
        try:
            if site not in self.allowed_sites or not public_site(site):
                raise ValueError("site_not_approved")
            result = await asyncio.wait_for(self.fresh(session, site, verify_ssl, pattern), 50)
        except Exception as exc:
            # Do not leak exception URLs, headers, bodies or tokens.
            code = str(exc) if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__
            if not re.fullmatch(r"[A-Za-z0-9_]{1,60}", code):
                code = type(exc).__name__
            result = dict(verdict="unknown", status=UNKNOWN, response_time=0,
                          checked_at=utcnow(), probes=[], measurements=[],
                          api_error=code, cached=False)
            if isinstance(exc, (aiohttp.ClientError, TimeoutError, OSError)):
                self.cooldown = max(self.cooldown, time.monotonic() + 60)
        self.cache[key] = (started, copy.deepcopy(result))
        return result

    async def apply(self, session, results, ssl_map, cm_sites, pattern):
        if not ENABLED:
            return results
        # Only the actual active roster passed by the HTTP worker is approved.
        self.allowed_sites = {row[0] for row in results if public_site(row[0])}
        semaphore = asyncio.Semaphore(3)

        async def one(row):
            site, status, elapsed, reason = row
            if site not in self.allowed_sites or not fallback_eligible(status, reason):
                return row
            direct = dict(status=status, response_time=elapsed, error=reason,
                          checked_at=utcnow(), url="https://" + site)
            async with semaphore:
                external = await self.get(
                    session, site, ssl_map.get(site, True), pattern if site in cm_sites else None)
            details = dict(source="globalping", direct=direct, external=external)
            # Защиту сайта видел монитор или внешние точки: 403/503 внешних точек без
            # признаков защиты в этом случае тоже не доказывает простой (monitor.36).
            waf = bool(direct_waf(status, reason) or external.get("waf"))
            if waf:
                details["waf"] = True
            final = external["status"]
            if waf and external["verdict"] != "available" and (
                    external["verdict"] == "unknown" or final in WAF_STATUSES):
                final = UNKNOWN
            label = {"available": "Доступен из внешней точки",
                     "error": "Ошибка внешней проверки",
                     "unknown": "Доступность не подтверждена"}[external["verdict"]]
            if waf and final == UNKNOWN:
                label = f"{WAF_LABEL}: {WAF_REASON}, доступность не подтверждена"
            specifics = sorted({p["reason"] for p in external["probes"]
                                if p["status"] != UNKNOWN or p.get("waf")})
            note = (f"{label}. Amvera: {reason}. Globalping: "
                    f"{', '.join(specifics) or external.get('api_error', 'нет HTTP-ответа')}. "
                    f"Измерение: {external['checked_at']}"
                    + (" (кэш, не старше 10 минут)" if external["cached"] else ""))
            if not ssl_map.get(site, True):
                note += ". TLS-проверка отключена в настройках сайта"
            print(f"[GLOBALPING] {site} verdict={external['verdict']} "
                  f"waf={waf} "
                  f"status={external['status']} cached={external['cached']} "
                  f"target={site} "
                  f"measurements={','.join(external['measurements'])} "
                  f"api_error={external.get('api_error', '-')}", flush=True)
            return (site, final, external["response_time"] if final != UNKNOWN else 0,
                    note, details)

        return await asyncio.gather(*(one(row) for row in results))


checker = ExternalChecker()
ssl_checker = ExternalChecker()  # отдельный экземпляр для SSL-цикла (другой поток и event loop)
