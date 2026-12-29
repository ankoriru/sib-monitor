import datetime
import ssl
import socket
import requests
import psycopg2
import json
import base64
import pytz
import threading
import time
import os
import whois
import asyncio
import aiohttp
import bcrypt
import queue
import concurrent.futures
import re
from io import StringIO
from string import Template
from html import escape
from network_diagnostics import run_diagnostics
import tls_chain
import release_digest
import email_alerts
import db_maintenance
from external_checks import checker as external_checker, UNKNOWN as CHECK_UNKNOWN
import checkhost_checks
import external_checks
import step_timer
import waf_mode
import session_auth
from psycopg2.extras import DictCursor, execute_values
from playwright.async_api import async_playwright
from fastapi import FastAPI, Request, Response, Depends, HTTPException, Cookie
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, StreamingResponse, RedirectResponse

# ============================================================================
# КОНФИГУРАЦИЯ
# ============================================================================
DATABASE_URL = os.getenv("DATABASE_URL")
TELEGRAM_TOKEN = os.getenv("TG_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TG_CHAT_ID")
TZ_MOSCOW = pytz.timezone('Europe/Moscow')
APP_VERSION = "2026.12.29-monitor.39"
LATENCY_ALERT_THRESHOLD_SECONDS = 15
# Задержка сообщается только после подтверждения: первая проверка дольше
# LATENCY_ALERT_THRESHOLD_SECONDS, каждая следующая — дольше LATENCY_CONFIRM_THRESHOLD_SECONDS;
# всего LATENCY_CONFIRM_CHECKS медленных проверок подряд (первая + четыре подтверждающие).
LATENCY_CONFIRM_THRESHOLD_SECONDS = 10
LATENCY_CONFIRM_CHECKS = 5
# Задержка заканчивается, когда ответ не дольше этого порога («скорость восстановлена»).
LATENCY_RECOVERY_THRESHOLD_SECONDS = 10
# Сайты, у которых задержка началась, но ещё не подтверждена:
# site -> (число медленных проверок подряд, время первой медленной проверки).
_latency_streak = {}
# Начало подтверждённой задержки (время первой медленной проверки) — для длительности
# в сообщении о восстановлении скорости.
_latency_started = {}
# Максимальное время отклика текущей задержки (чтобы не писать в БД каждую проверку).
_latency_max = {}
# Защита от лавины сообщений о задержке (monitor.31).
# «Скорость восстановлена» — только после LATENCY_RECOVERY_CHECKS быстрых проверок подряд;
# одиночная быстрая проверка посреди задержки её не закрывает (нет пар «задержка/восстановлена»).
LATENCY_RECOVERY_CHECKS = 3
# По одному сайту — не больше одного сообщения «ЗАДЕРЖКА» за это время; повторная задержка
# в этом окне фиксируется в истории и на панели, но в Telegram не сообщается (и её окончание тоже).
LATENCY_SITE_COOLDOWN_MINUTES = 60
# По всем сайтам — не больше LATENCY_ALERTS_PER_HOUR сообщений «ЗАДЕРЖКА» за скользящий час;
# при превышении один раз приходит уведомление о паузе.
LATENCY_ALERTS_PER_HOUR = 5
# Массовая задержка: если в одном цикле медленно (дольше LATENCY_ALERT_THRESHOLD_SECONDS)
# отвечает не меньше LATENCY_MASS_MIN_SITES сайтов и не меньше LATENCY_MASS_SHARE от успешно
# проверенных, вероятна проблема сети или самого мониторинга: сообщения по отдельным сайтам
# не отправляются, вместо них — одно общее сообщение после LATENCY_CONFIRM_CHECKS таких
# циклов подряд и одно о завершении после LATENCY_RECOVERY_CHECKS обычных циклов подряд.
LATENCY_MASS_MIN_SITES = 5
LATENCY_MASS_SHARE = 0.25
# Быстрые проверки подряд во время подтверждённой задержки: site -> число.
_latency_recovery_streak = {}
# Задержки, о которых в Telegram не сообщалось (окно по сайту, лимит, массовая задержка):
# их окончание тоже не сообщается.
_latency_silent = set()
# Время последнего сообщения «ЗАДЕРЖКА» по сайту.
_latency_last_alert = {}
# Время отправленных сообщений «ЗАДЕРЖКА» за последний час (все сайты).
_latency_alert_times = []
# Конец паузы, о которой уже сообщили (чтобы уведомление о паузе было одно).
_latency_pause_notified_until = None
# Состояние массовой задержки.
_latency_mass = {"active": False, "streak": 0, "normal": 0, "announced": False,
                 "since": None, "last_announce": None}
DEFAULT_HTTP_TIMEOUT = 30  # дольше 30 с без ответа — простой (Offline)
SSL_CONNECT_TIMEOUT = 8  # было 3 с: медленные сайты ошибочно попадали в «нет данных»
SSL_FULL_CYCLE_SECONDS = 4 * 3600
SSL_RETRY_SECONDS = 15 * 60  # повтор для сайтов без данных SSL, не ждём 4 часа
TIMEOUT_EXPERIMENT_SITES = (
    "transportorder.sibur.ru", "cp.tdms.sibur.ru/cp/",
    "bopp.sibur.ru", "eshop.sibur.ru",
    "srm.sibur.ru", "resti.club", "lsdts.sibur.ru", "tms.sibur.ru",
    "sharefile.sibur.ru",
)

SELF_MONITORING_SITES = [
    "sib-monitor-ankori.msk1.amvera.tech"
]
RETIRED_SELF_MONITORING_SITES = ("sib-monitor-ankori.amvera.io",)

# --- Флаги Telegram-оповещений (читаются из app_settings, обновляются каждый цикл воркера) ---
# TG_ALERTS_ENABLED      — алерты DOWN/UP/задержка (включая скриншоты к ним)
# TG_SSL_REPORT_ENABLED  — утренний отчёт по SSL (09:00 МСК)
TG_ALERTS_ENABLED = True
TG_SSL_REPORT_ENABLED = True
EMAIL_ALERTS_ENABLED = True  # общий выключатель e-mail оповещений (app_settings)
EMAIL_ALERT_CFG = {}  # site -> {'enabled', 'recipients', 'after_min', 'on_down', 'on_up'}; обновляется каждый цикл
EMAIL_SITE_CATEGORY = {}  # site -> название категории для письма
# Сайты, для которых оповещение по e-mail включается при первом запуске monitor.12
EMAIL_ALERT_SEED = (("srm.sibur.ru", "sap_sm@sibur.ru", 15), ("tms.sibur.ru", "sap_sm@sibur.ru", 15))
# Для этих сайтов письмо о восстановлении не отправляется и опции в админке нет (monitor.15)
EMAIL_NO_RECOVERY_SITES = email_alerts.NO_RECOVERY_SITES

# --- Content match для Ключевых сайтов ---
# re.IGNORECASE: sibur/SIBUR/Sibur/сибур/СИБУР/Сибур — любой регистр
CONTENT_MATCH_KEYWORDS = re.compile(r"sibur|сибур|логин|пароль|login|username|password|вход|войти|auth|authorization|транспорт|заказ|spnego|configured|browser|401|unauthorized|refresh", re.IGNORECASE)

# Глобальный кэш для динамического content match (обновляется из БД)
_content_match_pattern = None
_content_match_regex = CONTENT_MATCH_KEYWORDS
# Глобальный набор сайтов с content match (заполняется в check_worker)
_cm_sites_set = set()

# Deprecated: SELF_SIGNED_SITES удалён — используйте monitored_sites.ssl_verify в БД
SELF_SIGNED_SITES = set()

# --- SEC-2: BCrypt-хеширование паролей через env ---
# Хеш bcrypt начинается с «$» и содержит «$» внутри; Amvera может искажать такие
# значения переменных. Поэтому основной способ — AUTH_PASSWORD_HASH_B64 (хеш в base64).
# AUTH_PASSWORD_HASH (хеш как есть) поддерживается для совместимости.
_BCRYPT_HASH_RE = re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")


def _clean_env_value(value):
    """Убирает пробелы/переносы по краям и обрамляющие кавычки."""
    value = (value or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value


def _load_auth_password_hash(name="AUTH_PASSWORD_HASH"):
    """Возвращает (хеш, источник, ошибка) из <name>_B64 или <name>.

    Хеш — пустая строка, если не задан или неверен.
    """
    b64_name = f"{name}_B64"
    b64 = _clean_env_value(os.getenv(b64_name, ""))
    if b64:
        try:
            value = _clean_env_value(base64.b64decode(b64, validate=True).decode("utf-8"))
        except Exception:
            return "", b64_name, "значение не является корректным base64"
        source = b64_name
    else:
        value = _clean_env_value(os.getenv(name, ""))
        source = name
        if not value:
            return "", "", f"не задан ни {b64_name}, ни {name}"
    if not _BCRYPT_HASH_RE.match(value):
        return "", source, (f"значение не похоже на bcrypt-хеш (длина {len(value)}, "
                            f"ожидается 60 символов вида $2b$12$...)")
    return value, source, ""


AUTH_USERNAME = _clean_env_value(os.getenv("AUTH_USERNAME", "sibur")) or "sibur"
AUTH_PASSWORD_HASH, AUTH_HASH_SOURCE, AUTH_HASH_ERROR = _load_auth_password_hash()
if AUTH_PASSWORD_HASH:
    print(f"[AUTH] вход в панель: логин '{AUTH_USERNAME}', хеш из {AUTH_HASH_SOURCE} "
          f"({AUTH_PASSWORD_HASH[:7]}..., корректный формат)", flush=True)
else:
    print(f"[AUTH] ВНИМАНИЕ: вход в панель невозможен — {AUTH_HASH_SOURCE or 'хеш'}: "
          f"{AUTH_HASH_ERROR}", flush=True)

# --- ADMIN: пароль вкладки «Управление» — только из окружения ---
# ADMIN_PASSWORD_HASH_B64 (bcrypt-хеш в base64, основной способ) или ADMIN_PASSWORD_HASH.
# Если не задан — вход в админку невозможен (в коде пароля нет).
ADMIN_PASSWORD_HASH, ADMIN_HASH_SOURCE, ADMIN_HASH_ERROR = _load_auth_password_hash("ADMIN_PASSWORD_HASH")
if ADMIN_PASSWORD_HASH:
    print(f"[AUTH] вход в админку: хеш из {ADMIN_HASH_SOURCE} "
          f"({ADMIN_PASSWORD_HASH[:7]}..., корректный формат)", flush=True)
else:
    print(f"[AUTH] ВНИМАНИЕ: вход в админку невозможен — {ADMIN_HASH_SOURCE or 'хеш'}: "
          f"{ADMIN_HASH_ERROR}", flush=True)


def _admin_password_ok(password):
    """Проверка пароля админки; без загруженного хеша всегда False."""
    if not ADMIN_PASSWORD_HASH:
        print(f"[AUTH] отказ (админка): хеш пароля не загружен — {ADMIN_HASH_ERROR}", flush=True)
        return False
    try:
        if bcrypt.checkpw((password or "").encode("utf-8"), ADMIN_PASSWORD_HASH.encode("utf-8")):
            return True
    except Exception as e:
        print(f"[AUTH] отказ (админка): ошибка проверки ({type(e).__name__})", flush=True)
        return False
    print("[AUTH] отказ (админка): неверный пароль", flush=True)
    return False

SITES = [
    "sibur.ru", "eshop.sibur.ru", "shop.sibur.ru", "srm.sibur.ru",
    "alphapor.ru", "amur-gcc.ru", "ar24.sibur.ru",
    "bopp.sibur.ru", "carbo.sibur.ru", "carbonfootprintcalculator.sibur.ru",
    "career.sibur.ru", "catalog.sibur.ru", "coach.sibur.ru",
    "ecoball.sibur.ru", "greencity-sibur.ru", "guide.sibur.ru",
    "laika.sibur.ru", "magazine.sibur.ru", "mendeleev-smena.ru",
    "messages2.sibur.ru", "nauka.sibur.ru", "oknavdome.info",
    "photo.sibur.ru", "polylabsearch.ru", "portenergo.com",
    "rusvinyl.ru", "sharefile.sibur.ru",
    "sibur.digital", "sibur-int.com", "sibur-int.ru", "sibur-yug.ru",
    "snck.ru", "transportorder.sibur.ru", "tms.sibur.ru", "tu-sibur.ru", "vivilen.sibur.ru",
    # TDMS / STDO системы (ранее NEW_MONITORING_SITES)
    "icenter.tdms.nipigas.ru/cp/", "tdms.progress-epc.ru/cp/",
    "icenter.tdms.newresources.ru/cp/", "agpp.tdms.nipigas.ru/cp/",
    "agpp.tdms.nipigas.ru/DMS21/",
    "cp.tdms.sibur.ru/cp/", "portal-rd.rusproject.ru",
    "lsdts.sibur.ru", "extar.sibur.ru"
]

PRIORITY_SITES = [
    "sibur.ru", "eshop.sibur.ru", "shop.sibur.ru", "srm.sibur.ru", "career.sibur.ru"
]

# --- Группировка сайтов для UI (fallback, основная логика через БД) ---
KEY_SITES = ["sibur.ru", "eshop.sibur.ru", "shop.sibur.ru", "srm.sibur.ru", "career.sibur.ru", "transportorder.sibur.ru"]
STDO_SITES = ["icenter.tdms.nipigas.ru/cp/", "tdms.progress-epc.ru/cp/", "icenter.tdms.newresources.ru/cp/",
              "agpp.tdms.nipigas.ru/cp/", "agpp.tdms.nipigas.ru/DMS21/",
              "cp.tdms.sibur.ru/cp/", "portal-rd.rusproject.ru", "lsdts.sibur.ru", "extar.sibur.ru"]
EXTERNAL_SITES = [s for s in SITES if s not in KEY_SITES and s not in STDO_SITES]

app = FastAPI()


class _SlowRequestLog:
    """ASGI-middleware: пишет в лог HTTP-запросы дольше SLOW_HTTP_SEC (без изменения ответа)."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        t0 = time.monotonic()
        status = {"code": None}

        async def _send(message):
            if message.get("type") == "http.response.start":
                status["code"] = message.get("status")
            await send(message)
        try:
            await self.app(scope, receive, _send)
        finally:
            dt = time.monotonic() - t0
            if dt >= SLOW_HTTP_SEC:
                print(f"[SLOW HTTP] {dt:.1f}s {scope.get('method')} {scope.get('path')} -> {status['code']}",
                      flush=True)


app.add_middleware(session_auth.SessionCookieMiddleware)
app.add_middleware(_SlowRequestLog)


def _log_db_table_stats():
    """Одна строка [DB STATS] на таблицу при старте: размер, живые/мёртвые строки, автоочистка."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT relname, pg_size_pretty(pg_total_relation_size(relid)), n_live_tup, n_dead_tup,
                   last_autovacuum, last_autoanalyze
            FROM pg_stat_user_tables
            WHERE relname IN ('checks_agg', 'logs', 'incidents', 'latest_status')
            ORDER BY pg_total_relation_size(relid) DESC
        """)
        for name, size, live, dead, vac, ana in cur.fetchall():
            print(f"[DB STATS] {name}: size={size} live={live} dead={dead} "
                  f"last_autovacuum={vac} last_autoanalyze={ana}", flush=True)
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[DB STATS] недоступно: {type(e).__name__}: {e}", flush=True)


def _warm_dashboard_caches():
    """Прогрев тяжёлой статистики при старте, чтобы первый посетитель не ждал.

    Перед прогревом — обслуживание checks_agg, если оно положено по расписанию
    (в том числе однократный VACUUM FULL при первом запуске monitor.19).
    """
    _log_db_table_stats()
    try:
        if db_maintenance.run_if_due(get_db_connection, datetime.datetime.now(TZ_MOSCOW)):
            _log_db_table_stats()
    except Exception as e:
        print(f"[DB MAINT ERROR] старт: {type(e).__name__}: {e}", flush=True)
    for cache in (_heavy_stats, _charts_cache):
        try:
            cache.get()
        except Exception as e:
            print(f"[CACHE ERROR] {cache.name}: {type(e).__name__}: {e}", flush=True)


_loop_lag_task = None


async def _loop_lag_watchdog():
    """Пишет в лог, если event loop был занят дольше LOOP_LAG_SEC (сервер не отвечал никому)."""
    step = 0.5
    while True:
        t0 = time.monotonic()
        await asyncio.sleep(step)
        lag = time.monotonic() - t0 - step
        if lag >= LOOP_LAG_SEC:
            print(f"[LOOP LAG] event loop был занят {lag:.1f}s", flush=True)

# ============================================================================
# BATCH-BUFFER для накопления результатов (Этап 2.1)
# ============================================================================
batch_buffer = []
BATCH_SIZE = 50
BATCH_LOCK = threading.Lock()

# КЭШ DASHBOARD — храним dict с данными (не HTML-строку)
_dashboard_cache = {"data": None, "timestamp": 0, "lock": threading.Lock()}
CACHE_TTL = 30
HEAVY_STATS_TTL = int(os.getenv("HEAVY_STATS_TTL", "300"))  # с: обновление 30-дневной статистики


class _StaleCache:
    """Результат тяжёлого расчёта в памяти (monitor.18).
    Если он старше ttl — отдаётся имеющийся, а обновление идёт в фоне (не больше одного
    одновременно). Синхронно считается только самый первый раз после старта."""

    def __init__(self, name, compute, ttl, on_refresh=None):
        self.name, self.compute, self.ttl, self.on_refresh = name, compute, ttl, on_refresh
        self.data, self.timestamp = None, 0.0
        self._first_lock = threading.Lock()
        self._refreshing = threading.Lock()

    def _run(self):
        t0 = time.monotonic()
        data = self.compute()
        self.data, self.timestamp = data, time.time()
        print(f"[CACHE] {self.name} обновлено за {time.monotonic() - t0:.1f}s", flush=True)
        return data

    def refresh_in_background(self):
        if not self._refreshing.acquire(blocking=False):
            return False

        def _bg():
            try:
                self._run()
                if self.on_refresh:
                    self.on_refresh()
            except Exception as e:
                print(f"[CACHE ERROR] {self.name}: {type(e).__name__}: {e}", flush=True)
            finally:
                self._refreshing.release()
        threading.Thread(target=_bg, name=f"cache-{self.name}", daemon=True).start()
        return True

    def get(self):
        data = self.data
        if data is None:
            with self._first_lock:
                if self.data is None:
                    return self._run()
                return self.data
        if time.time() - self.timestamp > self.ttl:
            self.refresh_in_background()
        return data



# ============================================================================
# PLAYWRIGHT SCREENSHOT QUEUE — thread-safe воркер
# ============================================================================
# Screenshot rate limit (30 sec per site)
_screenshot_rate_limit = {}
_screenshot_rate_lock = threading.Lock()


def _memory_usage_note():
    """Память контейнера для строки [CHECK SUMMARY]: rss процесса и число
    процессов Chromium/Playwright. Если они копятся — это утечка (monitor.33)."""
    rss_mb = None
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_mb = int(line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        pass
    browsers = 0
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    cmd = f.read(400)
            except OSError:
                continue
            if b"chrom" in cmd or b"playwright" in cmd:
                browsers += 1
    except OSError:
        pass
    return f"rss={rss_mb if rss_mb is not None else '?'}MiB browser_procs={browsers}"


SCREENSHOT_TOTAL_TIMEOUT = 45  # секунд на весь скриншот, включая запуск и закрытие Chromium
# Не больше одного Chromium одновременно: при массовом падении сайтов параллельные
# браузеры по 100-200 МиБ быстро упираются в лимит памяти контейнера (512 МиБ).
_screenshot_lock = threading.Lock()


def _take_screenshot_sync(site):
    """Скриншот одного сайта через Playwright. Делает скриншот через 3 сек после загрузки.

    Каждый вызов обязан полностью освободить ресурсы: браузер, контекст и
    служебный процесс Playwright (driver на Node.js). До monitor.33 driver не
    останавливался (`async_playwright().start()` без `stop()`), и каждый скриншот
    оставлял в памяти процесс — память росла ступеньками до лимита контейнера."""
    import asyncio as _asyncio
    path = f"debug_{site.replace('/', '_')}_{int(time.time())}.jpg"

    timer = step_timer.StepTimer()

    async def _shoot():
        timer.begin("driver")
        async with async_playwright() as p:  # __aexit__ останавливает driver Playwright
            timer.end()
            with timer.step("launch"):
                browser = await p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-sandbox-usage", "--disable-gpu",
                          "--disable-setuid-sandbox", "--no-zygote", "--disable-dev-shm-usage"]
                )
            try:
                context = await browser.new_context(
                    viewport={'width': 1280, 'height': 720},
                    ignore_https_errors=True
                )
                try:
                    page = await context.new_page()
                    try:
                        with timer.step("goto"):
                            await page.goto(f"https://{site}", timeout=20000, wait_until="domcontentloaded")
                    except Exception as e:
                        print(f"[SCREEN WARN] {site} goto timeout/error: {e}")
                    await _asyncio.sleep(3)
                    await page.screenshot(path=path, type="jpeg", quality=80)
                    if os.path.exists(path) and os.path.getsize(path) > 1000:
                        print(f"[SCREEN OK] Screenshot saved: {path} ({os.path.getsize(path)} bytes)")
                        print(f"[SCREEN STEPS] {site} {timer.summary()}", flush=True)
                        return path
                    print(f"[SCREEN ERR] {site} screenshot too small or missing")
                    return None
                finally:
                    await context.close()
            finally:
                await browser.close()

    async def _shoot_bounded():
        return await _asyncio.wait_for(_shoot(), timeout=SCREENSHOT_TOTAL_TIMEOUT)

    with _screenshot_lock:
        try:
            return _asyncio.run(_shoot_bounded())
        except Exception as e:
            print(f"[SCREEN ERR] {site}: {type(e).__name__}: {e}")
            print(f"[SCREEN STEPS] {site} {timer.summary()}", flush=True)
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
            return None


def take_screenshot_fast(site, retries=2):
    """Скриншот с retry: если не удался, пробуем ещё через 3 сек"""
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(_take_screenshot_sync, site)
                result = future.result(timeout=60)
                if result:
                    return result
                print(f"[SCREEN RETRY] {site} attempt {attempt}/{retries} returned None")
        except Exception as e:
            last_err = e
            print(f"[SCREEN ERR] {site} attempt {attempt}/{retries}: {type(e).__name__}: {e}")
        if attempt < retries:
            time.sleep(3)
    return None


# ============================================================================
# BCrypt AUTH (SEC-2)
# ============================================================================
def _panel_session_ok(request, token):
    """Подписанная сессия панели действует 30 дней с последнего визита (monitor.37)."""
    return bool(AUTH_PASSWORD_HASH) and session_auth.check(request, "panel", AUTH_PASSWORD_HASH, token)


def _admin_session_ok(request, token):
    """Подписанная сессия админки действует 30 дней с последнего визита (monitor.37)."""
    return bool(ADMIN_PASSWORD_HASH) and session_auth.check(request, "admin", ADMIN_PASSWORD_HASH, token)


def check_auth(request: Request, response: Response, session_auth_cookie: str = Cookie(None, alias="session_auth")):
    """Аутентификация через BCrypt-хеш пароля из env + подписанная cookie-сессия на 30 дней"""
    if _panel_session_ok(request, session_auth_cookie):
        return True

    auth = request.headers.get("Authorization")
    if not auth:
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Basic realm='Sibur Monitoring'"}
        )

    try:
        scheme, credentials = auth.split()
        decoded = base64.b64decode(credentials).decode("utf-8")
        u, p = decoded.split(":", 1)

        if u != AUTH_USERNAME:
            print("[AUTH] отказ: неверный логин", flush=True)
        elif not AUTH_PASSWORD_HASH:
            print(f"[AUTH] отказ: хеш пароля не загружен — {AUTH_HASH_ERROR}", flush=True)
        else:
            if bcrypt.checkpw(p.encode('utf-8'), AUTH_PASSWORD_HASH.encode('utf-8')):
                session_auth.issue(request, "panel", AUTH_PASSWORD_HASH)
                return True
            print("[AUTH] отказ: неверный пароль", flush=True)
    except Exception as e:
        print(f"[AUTH] отказ: некорректный заголовок Authorization ({type(e).__name__})", flush=True)
    # Заголовок WWW-Authenticate нужен, чтобы браузер снова показал окно входа,
    # а не повторял сохранённый старый пароль.
    raise HTTPException(
        status_code=401,
        headers={"WWW-Authenticate": "Basic realm='Sibur Monitoring'"}
    )


# ============================================================================
# УТИЛИТЫ
# ============================================================================
def admin_check_auth(request: Request, response: Response, admin_session: str = Cookie(None)):
    """Аутентификация для вкладки Управление (пароль из ADMIN_PASSWORD_HASH_B64)"""
    if _admin_session_ok(request, admin_session):
        return True
    auth = request.headers.get("X-Admin-Auth")
    if auth:
        try:
            if _admin_password_ok(auth):
                session_auth.issue(request, "admin", ADMIN_PASSWORD_HASH)
                return True
        except Exception:
            pass
    raise HTTPException(status_code=401, detail="Admin authentication required")


def admin_auth(request: Request, response: Response, admin_session: str = Cookie(None)):
    """Универсальная аутентификация для API админки (cookie или X-Admin-Auth header)"""
    return admin_check_auth(request, response, admin_session)


def _load_session_secret():
    """Постоянный секрет подписи сессий в app_meta: создаётся один раз, переживает рестарты."""
    import secrets as _secrets
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""CREATE TABLE IF NOT EXISTS app_meta (
                key TEXT PRIMARY KEY, value TEXT, updated_at TIMESTAMP DEFAULT NOW())""")
            cur.execute("INSERT INTO app_meta (key, value) VALUES ('session_secret_v1', %s) "
                        "ON CONFLICT (key) DO NOTHING", (_secrets.token_hex(32),))
            cur.execute("SELECT value FROM app_meta WHERE key = 'session_secret_v1'")
            row = cur.fetchone()
        conn.commit()
        return row[0] if row else None
    finally:
        conn.close()


session_auth.set_secret_loader(_load_session_secret)


DB_CONNECT_TIMEOUT = 10  # с: недоступная БД не должна вешать воркеры и /health


SLOW_SQL_SEC = float(os.getenv("SLOW_SQL_SEC", "2"))        # порог записи [SLOW SQL] в лог
SLOW_HTTP_SEC = float(os.getenv("SLOW_HTTP_SEC", "3"))      # порог записи [SLOW HTTP] в лог
LOOP_LAG_SEC = float(os.getenv("LOOP_LAG_SEC", "1"))        # порог записи [LOOP LAG] в лог
_timed_cursor_classes = {}


def _sql_label(query) -> str:
    if isinstance(query, bytes):
        query = query.decode("utf-8", "replace")
    return " ".join(str(query).split())[:160]


def _timed_cursor_class(base):
    """Подкласс курсора, который пишет в лог запросы дольше SLOW_SQL_SEC."""
    cls = _timed_cursor_classes.get(base)
    if cls is None:
        class _Timed(base):
            def execute(self, query, vars=None):
                t0 = time.monotonic()
                try:
                    return super().execute(query, vars)
                finally:
                    dt = time.monotonic() - t0
                    if dt >= SLOW_SQL_SEC:
                        print(f"[SLOW SQL] {dt:.1f}s thread={threading.current_thread().name} {_sql_label(query)}",
                              flush=True)
        _Timed.__name__ = f"Timed{base.__name__}"
        cls = _timed_cursor_classes[base] = _Timed
    return cls


class _TimedConnection(psycopg2.extensions.connection):
    def cursor(self, *args, **kwargs):
        base = kwargs.get("cursor_factory") or self.cursor_factory or psycopg2.extensions.cursor
        kwargs["cursor_factory"] = _timed_cursor_class(base)
        return super().cursor(*args, **kwargs)


def get_db_connection():
    t0 = time.monotonic()
    conn = psycopg2.connect(DATABASE_URL, connect_timeout=DB_CONNECT_TIMEOUT,
                            keepalives=1, keepalives_idle=30, keepalives_interval=10,
                            keepalives_count=3, connection_factory=_TimedConnection)
    dt = time.monotonic() - t0
    if dt >= SLOW_SQL_SEC:
        print(f"[SLOW SQL] {dt:.1f}s connect thread={threading.current_thread().name}", flush=True)
    return conn


class _BadJSON:
    def __init__(self, error):
        self.error = error


async def _json_body(request: Request):
    """Читает JSON в event loop, чтобы сам обработчик мог быть синхронным (работать в пуле потоков)."""
    try:
        return await request.json()
    except Exception as e:
        return _BadJSON(e)


def _json_data(body):
    if isinstance(body, _BadJSON):
        raise body.error
    return body


def load_active_sites():
    """Читает список активных сайтов из БД. Fallback на дефолтный список. Self-monitoring исключены.
    Возвращает: (sites, categories, thresholds, ssl_verify_map, cm_enabled_map, timeout_map)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT site, site_group, alert_threshold, ssl_verify, content_match_enabled, http_timeout_seconds FROM monitored_sites WHERE is_active = TRUE ORDER BY site")
        rows = cur.fetchall()
        # Load dynamic categories from DB
        cur.execute("SELECT id, label, content_match_enabled FROM site_categories ORDER BY sort_order")
        cat_rows = cur.fetchall()
        cur.close()
        conn.close()
        if rows:
            sites = [r[0] for r in rows if r[0] not in SELF_MONITORING_SITES]
            thresholds = {r[0]: (r[2] if r[2] is not None else 5) for r in rows if r[0] not in SELF_MONITORING_SITES}
            ssl_verify_map = {r[0]: (r[3] if r[3] is not None else True) for r in rows if r[0] not in SELF_MONITORING_SITES}
            cm_enabled_map = {}
            for r in rows:
                if r[0] in SELF_MONITORING_SITES:
                    continue
                # CM: TRUE по умолчанию для всех сайтов (можно выключить в админке)
                cm_enabled_map[r[0]] = r[4] if r[4] is not None else True
            # Active sites loaded from DB
            # Build dynamic categories dict
            categories = {}
            cat_ids = [c[0] for c in cat_rows]
            for cat_id in cat_ids:
                categories[cat_id] = [r[0] for r in rows if r[1] == cat_id and r[0] not in SELF_MONITORING_SITES]
            # Sites with unknown category go to 'external'
            for r in rows:
                if r[1] not in cat_ids and r[0] not in SELF_MONITORING_SITES:
                    categories.setdefault('external', []).append(r[0])
            timeout_map = {r[0]: _effective_http_timeout(r[5]) for r in rows
                           if r[0] not in SELF_MONITORING_SITES}
            return sites, categories, thresholds, ssl_verify_map, cm_enabled_map, timeout_map
    except Exception as e:
        print(f"[WARN] Failed to load sites from DB: {e}")
    # Fallback: load settings from DB for all sites in SITES
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT site, ssl_verify, content_match_enabled, site_group, http_timeout_seconds FROM monitored_sites WHERE site = ANY(%s) AND is_active = TRUE", (list(SITES),))
        db_rows = cur.fetchall()
        db_ssl_map = {r[0]: (r[1] if r[1] is not None else True) for r in db_rows}
        # CM по умолчанию: TRUE для всех сайтов
        db_cm_map = {r[0]: (r[2] if r[2] is not None else True) for r in db_rows}
        db_timeout_map = {r[0]: _effective_http_timeout(r[4]) for r in db_rows}
        cur.close()
        conn.close()
    except Exception:
        db_ssl_map = {}
        db_cm_map = {}
        db_timeout_map = {}
    # Fallback
    all_sites = [s for s in SITES if s not in SELF_MONITORING_SITES]
    key = KEY_SITES[:]
    stdo = STDO_SITES[:]
    ext = [s for s in EXTERNAL_SITES if s not in SELF_MONITORING_SITES]
    categories = {'key': key, 'stdo': stdo, 'external': ext}
    thresholds = {s: 5 for s in all_sites}
    ssl_verify_map = {s: db_ssl_map.get(s, True) for s in all_sites}
    # Fallback CM: True для всех сайтов по умолчанию
    cm_enabled_map = {s: db_cm_map.get(s, True) for s in all_sites}
    timeout_map = {s: db_timeout_map.get(s, DEFAULT_HTTP_TIMEOUT) for s in all_sites}
    return all_sites, categories, thresholds, ssl_verify_map, cm_enabled_map, timeout_map



def load_settings():
    """Читает настройки приложения из БД. Fallback на дефолты."""
    defaults = {
        'content_match_pattern': 'sibur|сибур|логин|пароль|login|username|password|вход|войти|auth|authorization|транспорт|заказ|spnego|configured|browser|401|unauthorized|refresh',
        'category_key_label': 'Ключевые',
        'category_stdo_label': 'СТДО',
        'category_external_label': 'Внешние сайты',
        'tg_alerts_enabled': 'true',
        'tg_ssl_report_enabled': 'true',
        'email_alerts_enabled': 'true'
    }
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM app_settings")
        for row in cur.fetchall():
            defaults[row[0]] = row[1]
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[WARN] Failed to load settings: {e}")
    return defaults

def _safe_index(cur, conn, index_name, table_name, columns):
    """Создаёт индекс, если его ещё нет; игнорирует DuplicateTable/DuplicateObject"""
    try:
        cur.execute(f"""
            CREATE INDEX IF NOT EXISTS {index_name}
            ON {table_name} ({columns})
        """)
    except psycopg2.Error:
        conn.rollback()


def _column_exists(cur, table, column):
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM information_schema.columns
            WHERE table_name = %s AND column_name = %s
        )
    """, (table, column))
    return cur.fetchone()[0]


def _sync_self_monitoring_sites(cur):
    """Retire the previous hostname without deleting its measurement history."""
    cur.execute("""
        UPDATE monitored_sites SET is_active = FALSE
        WHERE site = ANY(%s) AND is_active = TRUE
    """, (list(RETIRED_SELF_MONITORING_SITES),))
    for site in SELF_MONITORING_SITES:
        cur.execute("""
            INSERT INTO monitored_sites (site, site_group, alert_threshold, is_active)
            VALUES (%s, 'self', 10, TRUE)
            ON CONFLICT (site) DO UPDATE SET
                site_group = 'self',
                is_active = TRUE,
                alert_threshold = 10
        """, (site,))


def _seed_email_alert_sites(cur):
    """Однократно включает e-mail оповещения для EMAIL_ALERT_SEED. Дальше — только из админки."""
    cur.execute("SELECT 1 FROM app_meta WHERE key = 'email_alert_seed_v1'")
    if cur.fetchone():
        return
    for site, to, after_min in EMAIL_ALERT_SEED:
        cur.execute("""
            INSERT INTO monitored_sites (site, site_group, is_active, email_alert_enabled,
                                         email_alert_to, email_alert_after_min)
            VALUES (%s, 'key', TRUE, TRUE, %s, %s)
            ON CONFLICT (site) DO UPDATE SET
                email_alert_enabled = TRUE,
                email_alert_to = EXCLUDED.email_alert_to,
                email_alert_after_min = EXCLUDED.email_alert_after_min
        """, (site, to, after_min))
    cur.execute("""
        INSERT INTO app_meta (key, value, updated_at) VALUES ('email_alert_seed_v1', %s, NOW())
        ON CONFLICT (key) DO NOTHING
    """, (APP_VERSION,))
    print(f"[INIT] E-mail alerts enabled for: {', '.join(s for s, _, _ in EMAIL_ALERT_SEED)}")


def _apply_email_no_recovery(cur):
    """Для EMAIL_NO_RECOVERY_SITES письмо о восстановлении всегда выключено (при каждом старте).
    Письмо об инциденте не трогаем: его настройка остаётся как есть (по умолчанию включено)."""
    cur.execute("UPDATE monitored_sites SET email_alert_on_up = FALSE WHERE site = ANY(%s)",
                (sorted(EMAIL_NO_RECOVERY_SITES),))


def init_db():
    """Инициализация БД с поддержкой партиционирования + incidents + health + ssl_chain"""
    conn = get_db_connection()
    cur = conn.cursor()

    # Таблица health (heartbeat worker'а)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS health (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Проверяем, существует ли уже партиционированная таблица logs
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM pg_tables
            WHERE tablename = 'logs'
            AND schemaname = 'public'
        )
    """)
    logs_exists = cur.fetchone()[0]

    if not logs_exists:
        cur.execute("""
            CREATE TABLE logs (
                site TEXT NOT NULL,
                timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                status INTEGER,
                response_time REAL,
                ssl_days INTEGER,
                domain_days INTEGER,
                ssl_chain_valid BOOLEAN
            ) PARTITION BY RANGE (timestamp)
        """)

        now = datetime.datetime.now()
        y, m = now.year, now.month
        next_y, next_m = (y, m + 1) if m < 12 else (y + 1, 1)
        next_next_y, next_next_m = (y, m + 2) if m < 11 else (y + 1, (m + 1) % 12 + 1)

        for yy, mm in [(y, m), (next_y, next_m), (next_next_y, next_next_m)]:
            mm_next = mm + 1 if mm < 12 else 1
            yy_next = yy if mm < 12 else yy + 1
            try:
                cur.execute(f"""
                    CREATE TABLE IF NOT EXISTS logs_{yy}_{mm:02d}
                    PARTITION OF logs
                    FOR VALUES FROM ('{yy}-{mm:02d}-01')
                    TO ('{yy_next}-{mm_next:02d}-01')
                """)
            except psycopg2.Error:
                conn.rollback()

        _safe_index(cur, conn, "idx_logs_site_ts", "logs", "site, timestamp DESC")
    else:
        # Миграция: добавляем ssl_chain_valid если нужно
        if not _column_exists(cur, 'logs', 'ssl_chain_valid'):
            cur.execute("ALTER TABLE logs ADD COLUMN ssl_chain_valid BOOLEAN")
        # Проверяем, что таблица партиционирована
        cur.execute("""
            SELECT pg_get_partkeydef(c.oid)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relname = 'logs' AND n.nspname = 'public'
        """)
        result = cur.fetchone()
        if result and result[0] is None:
            print("Миграция: переименование старой таблицы в logs_old")
            cur.execute("ALTER TABLE logs RENAME TO logs_old")
            cur.execute("""
                CREATE TABLE logs (
                    site TEXT NOT NULL,
                    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    status INTEGER,
                    response_time REAL,
                    ssl_days INTEGER,
                    domain_days INTEGER,
                    ssl_chain_valid BOOLEAN
                ) PARTITION BY RANGE (timestamp)
            """)
            now = datetime.datetime.now()
            y, m = now.year, now.month
            next_y, next_m = (y, m + 1) if m < 12 else (y + 1, 1)
            for yy, mm in [(y, m), (next_y, next_m)]:
                mm_next = mm + 1 if mm < 12 else 1
                yy_next = yy if mm < 12 else yy + 1
                try:
                    cur.execute(f"""
                        CREATE TABLE IF NOT EXISTS logs_{yy}_{mm:02d}
                        PARTITION OF logs
                        FOR VALUES FROM ('{yy}-{mm:02d}-01')
                        TO ('{yy_next}-{mm_next:02d}-01')
                    """)
                except psycopg2.Error:
                    conn.rollback()
            _safe_index(cur, conn, "idx_logs_site_ts", "logs", "site, timestamp DESC")

    # Таблица агрегатов
    cur.execute("""
        CREATE TABLE IF NOT EXISTS checks_agg (
            site TEXT NOT NULL,
            bucket TIMESTAMP NOT NULL,
            checks_count INTEGER DEFAULT 1,
            status_200_count INTEGER DEFAULT 0,
            avg_response_time REAL,
            min_response_time REAL,
            max_response_time REAL,
            last_ssl_days INTEGER,
            last_domain_days INTEGER,
            last_ssl_chain_valid BOOLEAN,
            PRIMARY KEY (site, bucket)
        )
    """)
    if not _column_exists(cur, 'checks_agg', 'last_ssl_chain_valid'):
        cur.execute("ALTER TABLE checks_agg ADD COLUMN last_ssl_chain_valid BOOLEAN")
    if not _column_exists(cur, 'checks_agg', 'down_sec'):
        cur.execute("ALTER TABLE checks_agg ADD COLUMN down_sec INTEGER DEFAULT 0")
        # Backfill для существующих записей — одноразовый, при создании столбца
        cur.execute("UPDATE checks_agg SET down_sec = (checks_count - status_200_count) * 60 WHERE down_sec = 0 AND checks_count > status_200_count")
        print(f"[INIT] Backfilled down_sec: {cur.rowcount} rows")
    _safe_index(cur, conn, "idx_checks_agg_bucket", "checks_agg", "bucket DESC")

    # latest_status: миграция с MATERIALIZED VIEW на обычную таблицу (избегаем блокировок REFRESH)
    cur.execute("""
        SELECT EXISTS (
            SELECT FROM pg_matviews WHERE matviewname = 'latest_status'
        )
    """)
    if cur.fetchone()[0]:
        print("[INIT] Dropping old MATERIALIZED VIEW latest_status...")
        cur.execute("DROP MATERIALIZED VIEW IF EXISTS latest_status CASCADE")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS latest_status (
            site TEXT PRIMARY KEY,
            status INTEGER,
            response_time REAL,
            ssl_days INTEGER,
            domain_days INTEGER,
            ssl_chain_valid BOOLEAN,
            timestamp TIMESTAMP
        )
    """)
    _ensure_check_error_column(cur)
    _ensure_check_details_column(cur)
    cur.execute("ALTER TABLE latest_status ADD COLUMN IF NOT EXISTS ssl_self_signed BOOLEAN")
    cur.execute("ALTER TABLE latest_status ADD COLUMN IF NOT EXISTS ssl_note TEXT")
    try:
        cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_latest_status_site ON latest_status (site)")
    except psycopg2.Error:
        conn.rollback()

    # Заполняем из logs, если пустая (при первой миграции)
    cur.execute("SELECT COUNT(*) FROM latest_status")
    if cur.fetchone()[0] == 0:
        print("[INIT] Seeding latest_status from logs...")
        cur.execute("""
            INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp)
            SELECT DISTINCT ON (site) site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp
            FROM logs ORDER BY site, timestamp DESC
            ON CONFLICT (site) DO NOTHING
        """)
        print(f"[INIT] Seeded latest_status: {cur.rowcount} rows")

    # Таблица инцидентов
    cur.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id SERIAL PRIMARY KEY,
            site TEXT NOT NULL,
            start_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            end_time TIMESTAMP,
            duration_min INTEGER,
            max_status INTEGER,
            description TEXT,
            resolved BOOLEAN DEFAULT FALSE,
            ssl_chain_valid BOOLEAN
        )
    """)
    if not _column_exists(cur, 'incidents', 'ssl_chain_valid'):
        cur.execute("ALTER TABLE incidents ADD COLUMN ssl_chain_valid BOOLEAN")
    _safe_index(cur, conn, "idx_incidents_site_start", "incidents", "site, start_time DESC")
    try:
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_unresolved
            ON incidents (resolved)
            WHERE resolved = FALSE
        """)
    except psycopg2.Error:
        conn.rollback()

    # История задержек: начало — первая медленная проверка, конец — восстановление отклика
    # (end_reason='recovered') или переход в простой ('down').
    cur.execute("""
        CREATE TABLE IF NOT EXISTS latency_events (
            id SERIAL PRIMARY KEY,
            site TEXT NOT NULL,
            start_time TIMESTAMP NOT NULL,
            confirmed_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            end_time TIMESTAMP,
            duration_min INTEGER,
            max_response REAL,
            end_reason TEXT,
            resolved BOOLEAN NOT NULL DEFAULT FALSE
        )
    """)
    _safe_index(cur, conn, "idx_latency_events_site_start", "latency_events", "site, start_time DESC")
    try:
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_latency_events_open
            ON latency_events (site) WHERE resolved = FALSE
        """)
    except psycopg2.Error:
        conn.rollback()

    # Таблица управляемых сайтов
    cur.execute("""
        CREATE TABLE IF NOT EXISTS monitored_sites (
            site TEXT PRIMARY KEY,
            site_group TEXT DEFAULT 'external',
            is_active BOOLEAN DEFAULT TRUE,
            alert_threshold INTEGER DEFAULT 5,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Миграция: добавить отсутствующие столбцы в monitored_sites
    if not _column_exists(cur, 'monitored_sites', 'site_group'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN site_group TEXT DEFAULT 'external'")
        print("[INIT] Migrated: added site_group column")
    if not _column_exists(cur, 'monitored_sites', 'is_active'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN is_active BOOLEAN DEFAULT TRUE")
        print("[INIT] Migrated: added is_active column")
    if not _column_exists(cur, 'monitored_sites', 'alert_threshold'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN alert_threshold INTEGER DEFAULT 5")
        print("[INIT] Migrated: added alert_threshold column")
    if not _column_exists(cur, 'monitored_sites', 'created_at'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
        print("[INIT] Migrated: added created_at column")
    if not _column_exists(cur, 'monitored_sites', 'ssl_verify'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN ssl_verify BOOLEAN DEFAULT TRUE")
        print("[INIT] Migrated: added ssl_verify column")
    if not _column_exists(cur, 'monitored_sites', 'content_match_enabled'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN content_match_enabled BOOLEAN DEFAULT TRUE")
        print("[INIT] Migrated: added content_match_enabled column")
    # E-mail оповещения о длительном простое (monitor.12)
    if not _column_exists(cur, 'monitored_sites', 'email_alert_enabled'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN email_alert_enabled BOOLEAN DEFAULT FALSE")
        print("[INIT] Migrated: added email_alert_enabled column")
    if not _column_exists(cur, 'monitored_sites', 'email_alert_to'):
        cur.execute("ALTER TABLE monitored_sites ADD COLUMN email_alert_to TEXT DEFAULT ''")
        print("[INIT] Migrated: added email_alert_to column")
    if not _column_exists(cur, 'monitored_sites', 'email_alert_after_min'):
        cur.execute(f"ALTER TABLE monitored_sites ADD COLUMN email_alert_after_min INTEGER DEFAULT {email_alerts.DEFAULT_AFTER_MIN}")
        print("[INIT] Migrated: added email_alert_after_min column")
    # Отдельные письма: при инциденте и при восстановлении (monitor.13), по умолчанию оба.
    for col in ('email_alert_on_down', 'email_alert_on_up'):
        if not _column_exists(cur, 'monitored_sites', col):
            cur.execute(f"ALTER TABLE monitored_sites ADD COLUMN {col} BOOLEAN DEFAULT TRUE")
            print(f"[INIT] Migrated: added {col} column")
        cur.execute(f"UPDATE monitored_sites SET {col} = TRUE WHERE {col} IS NULL")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS email_notifications (
            id SERIAL PRIMARY KEY,
            site TEXT NOT NULL,
            kind TEXT NOT NULL,
            recipients TEXT NOT NULL,
            subject TEXT,
            message_id TEXT,
            outage_start TIMESTAMP,
            sent_at TIMESTAMP NOT NULL DEFAULT NOW(),
            ok BOOLEAN NOT NULL,
            error TEXT
        )
    """)
    _safe_index(cur, conn, "idx_email_notifications_site_sent", "email_notifications", "site, sent_at DESC")
    # Fix NULL values for content_match_enabled
    cur.execute("UPDATE monitored_sites SET content_match_enabled = TRUE WHERE content_match_enabled IS NULL")
    if cur.rowcount > 0:
        print(f"[INIT] Fixed {cur.rowcount} rows with NULL content_match_enabled")
    # Таблица категорий сайтов (динамические)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS site_categories (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            content_match_enabled BOOLEAN DEFAULT FALSE,
            sort_order INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Seed default categories if empty
    cur.execute("SELECT COUNT(*) FROM site_categories")
    if cur.fetchone()[0] == 0:
        cur.execute("""
            INSERT INTO site_categories (id, label, content_match_enabled, sort_order) VALUES
                ('key', 'Ключевые', TRUE, 0),
                ('stdo', 'СТДО', FALSE, 1),
                ('external', 'Внешние сайты', FALSE, 2)
            ON CONFLICT (id) DO NOTHING
        """)
        print("[INIT] Seeded site_categories")

    # Заполняем дефолтными сайтами если таблица пустая
    cur.execute("SELECT COUNT(*) FROM monitored_sites")
    if cur.fetchone()[0] == 0:
        print("[INIT] Seeding monitored_sites with default list...")
        default_sites = [
            ("sibur.ru", "key"),
            ("eshop.sibur.ru", "key"),
            ("shop.sibur.ru", "key"),
            ("srm.sibur.ru", "key"),
            ("career.sibur.ru", "key"),
            ("alphapor.ru", "external"),
            ("amur-gcc.ru", "external"),
            ("ar24.sibur.ru", "external"),
            ("bopp.sibur.ru", "external"),
            ("carbo.sibur.ru", "external"),
            ("carbonfootprintcalculator.sibur.ru", "external"),
            ("catalog.sibur.ru", "external"),
            ("coach.sibur.ru", "external"),
            ("ecoball.sibur.ru", "external"),
            ("greencity-sibur.ru", "external"),
            ("guide.sibur.ru", "external"),
            ("laika.sibur.ru", "external"),
            ("magazine.sibur.ru", "external"),
            ("mendeleev-smena.ru", "external"),
            ("messages2.sibur.ru", "external"),
            ("nauka.sibur.ru", "external"),
            ("oknavdome.info", "external"),
            ("photo.sibur.ru", "external"),
            ("polylabsearch.ru", "external"),
            ("portenergo.com", "external"),
            ("portal-rd.rusproject.ru", "external"),
            ("rusvinyl.ru", "external"),
            ("sharefile.sibur.ru", "external"),
            ("sibur.digital", "external"),
            ("sibur-int.com", "external"),
            ("sibur-int.ru", "external"),
            ("sibur-yug.ru", "external"),
            ("snck.ru", "external"),
            ("tu-sibur.ru", "external"),
            ("transportorder.sibur.ru", "key"),
            ("vivilen.sibur.ru", "external"),
        ]
        # STDO сайты
        for s in STDO_SITES:
            default_sites.append((s, "stdo"))
        for s, group in default_sites:
            # CM по умолчанию: TRUE для всех сайтов
            cur.execute("""
                INSERT INTO monitored_sites (site, site_group, ssl_verify, content_match_enabled, is_active)
                VALUES (%s, %s, FALSE, TRUE, TRUE)
                ON CONFLICT (site) DO UPDATE SET
                    site_group = EXCLUDED.site_group,
                    ssl_verify = COALESCE(monitored_sites.ssl_verify, EXCLUDED.ssl_verify),
                    content_match_enabled = COALESCE(monitored_sites.content_match_enabled, EXCLUDED.content_match_enabled),
                    is_active = TRUE
            """, (s, group))
        print(f"[INIT] Inserted/updated {len(default_sites)} default sites")

    # Self-monitoring сайты — отдельная группа 'self'
    _sync_self_monitoring_sites(cur)
    print(f"[INIT] Self-monitoring targets: {', '.join(SELF_MONITORING_SITES)}")

    # Таблица миграций
    cur.execute("""
        CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TIMESTAMP DEFAULT NOW()
        )
    """)

    # Таблица настроек приложения
    _migrate_http_timeouts(cur)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT NOW()
        )
    """)
    cur.execute("""
        INSERT INTO app_settings (key, value) VALUES
            ('content_match_pattern', 'sibur|сибур|логин|пароль|login|username|password|вход|войти|auth|authorization|транспорт|заказ|spnego|configured|browser|401|unauthorized|refresh'),
            ('category_key_label', 'Ключевые'),
            ('category_stdo_label', 'СТДО'),
            ('category_external_label', 'Внешние сайты'),
            ('tg_alerts_enabled', 'true'),
            ('tg_ssl_report_enabled', 'true'),
            ('email_alerts_enabled', 'true')
        ON CONFLICT (key) DO NOTHING
    """)
    if cur.rowcount > 0:
        print(f"[INIT] Seeded app_settings: {cur.rowcount} defaults")
    _seed_email_alert_sites(cur)
    _apply_email_no_recovery(cur)

    conn.commit()
    cur.close()
    conn.close()


def backfill_checks_agg():
    """Предзаполнение checks_agg из существующих logs (при первом запуске)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM checks_agg")
        if cur.fetchone()[0] == 0:
            print("Backfill checks_agg из logs...")
            cur.execute("""
                INSERT INTO checks_agg (site, bucket, checks_count, status_200_count, down_sec,
                                        avg_response_time, min_response_time, max_response_time,
                                        last_ssl_days, last_domain_days, last_ssl_chain_valid)
                SELECT
                    site,
                    date_trunc('hour', timestamp)
                        + INTERVAL '5 min' * (EXTRACT(MINUTE FROM timestamp)::int / 5),
                    COUNT(*),
                    COUNT(*) FILTER (WHERE status = 200),
                    (COUNT(*) - COUNT(*) FILTER (WHERE status = 200)) * 60,
                    AVG(response_time),
                    MIN(response_time),
                    MAX(response_time),
                    MAX(ssl_days) FILTER (WHERE ssl_days IS NOT NULL),
                    MAX(domain_days) FILTER (WHERE domain_days IS NOT NULL),
                    bool_and(ssl_chain_valid) FILTER (WHERE ssl_chain_valid IS NOT NULL)
                FROM logs
                WHERE timestamp > NOW() - INTERVAL '30 days'
                GROUP BY site,
                    date_trunc('hour', timestamp)
                        + INTERVAL '5 min' * (EXTRACT(MINUTE FROM timestamp)::int / 5)
                ON CONFLICT (site, bucket) DO NOTHING
            """)
            conn.commit()
            print(f"Backfill checks_agg завершён: {cur.rowcount} записей")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Ошибка backfill checks_agg: {e}")


def _backfill_incidents():
    """Предзаполнение incidents из существующих logs (разово при первом создании таблицы). Self-monitoring исключён."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM incidents")
        if cur.fetchone()[0] == 0:
            print("Backfill incidents из logs...")
            cur.execute("""
                WITH status_changes AS (
                    SELECT site, timestamp, status,
                        CASE WHEN status != 200 AND
                            (LAG(status) OVER (PARTITION BY site ORDER BY timestamp) = 200
                             OR LAG(status) OVER (PARTITION BY site ORDER BY timestamp) IS NULL)
                        THEN 1 ELSE 0 END as is_start
                    FROM logs WHERE timestamp > NOW() - INTERVAL '30 days'
                      AND site <> ALL(%s)
                ),
                incident_groups AS (
                    SELECT site, timestamp, status,
                        SUM(is_start) OVER (PARTITION BY site ORDER BY timestamp) as grp_id
                    FROM status_changes WHERE status != 200
                ),
                incident_summary AS (
                    SELECT site,
                        MIN(timestamp) as start_time,
                        MAX(timestamp) as end_time,
                        COUNT(*) as dur,
                        MAX(status) as max_status,
                        CASE WHEN MAX(status) = 0 THEN 'Timeout'
                             WHEN MAX(status) = 502 THEN 'Bad Gateway'
                             WHEN MAX(status) = 503 THEN 'Service Unavailable'
                             WHEN MAX(status) = 701 THEN 'Content Mismatch'
                             ELSE 'Server Error' END as description
                    FROM incident_groups
                    GROUP BY site, grp_id
                    HAVING COUNT(*) >= 5
                )
                INSERT INTO incidents (site, start_time, end_time, duration_min,
                                       max_status, description, resolved, ssl_chain_valid)
                SELECT site, start_time, end_time,
                       CEIL(EXTRACT(EPOCH FROM (end_time - start_time))/60)::INT,
                       max_status, description, TRUE, NULL
                FROM incident_summary
                ORDER BY start_time
            """, (SELF_MONITORING_SITES,))
            conn.commit()
            print(f"Backfill incidents завершён: {cur.rowcount} записей")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Ошибка backfill incidents: {e}")


def ensure_partitions():
    """Автоматическое создание партиций на следующий месяц (Этап 1)"""
    conn = get_db_connection()
    cur = conn.cursor()
    now = datetime.datetime.now()
    for offset in range(3):
        yy, mm = now.year, now.month + offset
        while mm > 12:
            mm -= 12
            yy += 1
        mm_next = mm + 1 if mm < 12 else 1
        yy_next = yy if mm < 12 else yy + 1
        try:
            cur.execute(f"""
                CREATE TABLE IF NOT EXISTS logs_{yy}_{mm:02d}
                PARTITION OF logs
                FOR VALUES FROM ('{yy}-{mm:02d}-01')
                TO ('{yy_next}-{mm_next:02d}-01')
            """)
        except psycopg2.Error:
            conn.rollback()
    conn.commit()
    cur.close()
    conn.close()


# ============================================================================
# TELEGRAM
# ============================================================================
def send_tg_msg(text, photo_path=None, category='alert'):
    """Отправка в Telegram с retry (3 попытки) + логированием.
    category: 'alert' — алерты DOWN/UP/задержка (результативно выключаются флагом TG_ALERTS_ENABLED),
              'ssl_report' — утренний отчёт по SSL (TG_SSL_REPORT_ENABLED),
              'manual' — ручные действия (кнопка теста), всегда отправляется."""
    if category == 'alert' and not TG_ALERTS_ENABLED:
        print(f"[TG SKIP] Alerts disabled via admin panel. Message: {text[:60]}")
        return False
    if category == 'ssl_report' and not TG_SSL_REPORT_ENABLED:
        print(f"[TG SKIP] SSL report disabled via admin panel. Message: {text[:60]}")
        return False
    print(f"[TG SEND] Attempting to send: {text[:80]} photo={'yes' if photo_path else 'no'} token_len={len(TELEGRAM_TOKEN or '')} chat_id={TELEGRAM_CHAT_ID}")
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print(f"[TG SKIP] No token/chat_id configured. Message: {text[:60]}")
        return False
    base_url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/"
    ok = False
    for attempt in range(1, 4):
        try:
            if photo_path and os.path.exists(photo_path):
                with open(photo_path, 'rb') as f:
                    resp = requests.post(
                        base_url + "sendPhoto",
                        data={"chat_id": TELEGRAM_CHAT_ID, "caption": text},
                        files={"photo": f},
                        timeout=30
                    )
                if resp.status_code == 200:
                    print(f"[TG OK] Photo sent (attempt {attempt}) to {TELEGRAM_CHAT_ID[:5]}...: {text[:80]}")
                    ok = True
                    break
                print(f"[TG ERR] Photo attempt {attempt}: HTTP {resp.status_code} — {resp.text[:200]}")
            else:
                resp = requests.post(
                    base_url + "sendMessage",
                    json={"chat_id": TELEGRAM_CHAT_ID, "text": text},
                    timeout=10
                )
                if resp.status_code == 200:
                    print(f"[TG OK] Text sent (attempt {attempt}) to {TELEGRAM_CHAT_ID[:5]}...: {text[:80]}")
                    ok = True
                    break
                print(f"[TG ERR] Text attempt {attempt}: HTTP {resp.status_code} — {resp.text[:200]}")
        except Exception as e:
            print(f"[TG ERR] attempt {attempt}: {type(e).__name__}: {e}")
        # exponential backoff
        if attempt < 3:
            time.sleep(2 ** attempt)
    # cleanup photo in any case
    if photo_path and os.path.exists(photo_path):
        try:
            os.remove(photo_path)
        except Exception:
            pass
    return ok


# ============================================================================
# WHOIS
# ============================================================================
SSL_NOTE_DISABLED = "Проверка SSL отключена в настройках сайта"
_ssl_notes = {}  # domain -> пояснение, почему срок сертификата не определён


def _ssl_network_error(exc):
    """Сайт недоступен по сети (основная проверка невозможна): только тогда допустим Globalping.
    Ошибки TLS при установленном соединении — результат основной проверки, а не недоступность."""
    if isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError)):
        return True  # соединение оборвано посреди рукопожатия (фильтрация по пути)
    if isinstance(exc, ssl.SSLError):
        return False
    return isinstance(exc, (OSError, TimeoutError))


def _ssl_error_text(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "таймаут подключения к порту 443"
    if isinstance(exc, socket.gaierror):
        return "DNS не разрешает имя"
    if isinstance(exc, ConnectionRefusedError):
        return "порт 443 закрыт"
    if isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError)):
        return "соединение оборвано во время TLS-рукопожатия"
    if isinstance(exc, ssl.SSLError):
        return f"ошибка TLS-рукопожатия ({getattr(exc, 'reason', None) or type(exc).__name__})"
    return f"ошибка подключения ({type(exc).__name__})"


def _check_ssl_sync(domain_only, site, verify_ssl=True):
    """Синхронная SSL-проверка (для вызова через asyncio.to_thread).
    verify_ssl=False — полностью пропускаем проверку (не открываем socket).
    (-1, None) — только когда сайт недоступен по сети; причина — в _ssl_notes."""
    _ssl_notes.pop(domain_only, None)
    if not verify_ssl:
        _ssl_notes[domain_only] = SSL_NOTE_DISABLED
        return -1, None
    def _probe():
        with socket.create_connection((domain_only, 443), timeout=SSL_CONNECT_TIMEOUT) as sock:
            with tls_chain.context().wrap_socket(sock, server_hostname=domain_only) as ssock:
                cert = ssock.getpeercert()
                exp = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                return (exp - datetime.datetime.utcnow()).days, True

    def _self_signed(exc):
        # Самоподписанный сертификат не ошибка: проверяем срок и имя сайта.
        info = tls_chain.inspect_self_signed(domain_only)
        if info and info["acceptable"]:
            tls_chain.mark_self_signed(domain_only)
            return info["days"], None
        if info is None:
            _ssl_notes[domain_only] = "Не удалось прочитать сертификат"
        else:
            _ssl_notes[domain_only] = tls_chain.self_signed_problem(info)
        return (info["days"] if info else -1), False

    def _verification_failed(exc):
        _ssl_notes[domain_only] = ("Сертификат не прошёл проверку: "
                                   + str(getattr(exc, "verify_message", "") or "цепочка, срок или имя"))
        return -1, False

    def _unreachable(exc):
        if _ssl_network_error(exc):
            _ssl_notes[domain_only] = "Нет связи из сети монитора: " + _ssl_error_text(exc)
            return -1, None
        _ssl_notes[domain_only] = _ssl_error_text(exc).capitalize()
        return -1, False

    try:
        result = _probe()
        tls_chain.mark_trusted(domain_only)
        return result
    except ssl.SSLCertVerificationError as exc:
        if tls_chain.is_self_signed_error(exc):
            return _self_signed(exc)
        if tls_chain.is_missing_issuer(exc):
            # Сервер не отдал промежуточный сертификат: достраиваем цепочку по AIA, как браузер.
            if tls_chain.repair(domain_only):
                try:
                    result = _probe()
                    tls_chain.mark_trusted(domain_only)
                    return result
                except ssl.SSLCertVerificationError as exc2:
                    return _verification_failed(exc2)
                except Exception as exc2:
                    return _unreachable(exc2)
            # До публичного корня не дойти — частный (корпоративный) CA, как самоподписанный.
            return _self_signed(exc)
        return _verification_failed(exc)
    except Exception as exc:
        return _unreachable(exc)


def _check_ssl_external(domain_only):
    """Срок и статус сертификата по данным Globalping, если из сети монитора сайт недоступен.
    Возвращает (verdict | None, код ошибки | None)."""
    async def run():
        async with aiohttp.ClientSession() as session:
            return await external_checks.ssl_checker.tls_snapshot(session, domain_only)
    try:
        verdict = asyncio.run(asyncio.wait_for(run(), 45))
        return verdict, (None if verdict else "no_tls_data")
    except Exception as exc:
        code = str(exc) if isinstance(exc, (RuntimeError, ValueError)) else type(exc).__name__
        if not re.fullmatch(r"[A-Za-z0-9_]{1,60}", code or ""):
            code = type(exc).__name__
        print(f"[SSL EXTERNAL] {domain_only}: нет данных ({code})", flush=True)
        return None, code


_EXTERNAL_ERROR_TEXT = {
    "no_tls_data": "внешние точки не получили TLS-ответ",
    "api_rate_limit": "лимит запросов Globalping",
    "api_cooldown": "пауза после лимита Globalping",
    "local_hourly_budget": "исчерпан часовой лимит Globalping",
    "TimeoutError": "таймаут Globalping",
    "measurement_deadline": "таймаут Globalping",
}


def _check_ssl_with_fallback(domain_only, site, **kwargs):
    """Основная SSL-проверка из сети монитора. Globalping — только если сайт недоступен по сети
    ((-1, None) при включённой проверке), а не при ошибке сертификата."""
    verify_ssl = kwargs.get("verify_ssl", True)
    ssl_d, chain_valid = _check_ssl_sync(domain_only, site, **kwargs)
    if verify_ssl and ssl_d == -1 and chain_valid is None:
        if not external_checks.ENABLED or not external_checks.public_site(domain_only):
            return ssl_d, chain_valid
        verdict, code = _check_ssl_external(domain_only)
        if verdict:
            ssl_d, chain_valid, self_signed = verdict
            _ssl_notes.pop(domain_only, None)
            print(f"[SSL EXTERNAL] {domain_only}: ssl_days={ssl_d} chain_valid={chain_valid} "
                  f"self_signed={self_signed}", flush=True)
        else:
            base = _ssl_notes.get(domain_only, "Нет связи из сети монитора")
            _ssl_notes[domain_only] = (f"{base}; резервная проверка: "
                                       f"{_EXTERNAL_ERROR_TEXT.get(code, code)}. Повтор через 15 мин")
    return ssl_d, chain_valid


def ssl_note(domain_only):
    return _ssl_notes.get(domain_only)


def _check_whois_sync(domain_only):
    """Синхронная WHOIS-проверка (для вызова через asyncio.to_thread)"""
    try:
        import whois
        w = whois.whois(domain_only)
        exp = w.expiration_date
        if isinstance(exp, list):
            exp = exp[0]
        if exp:
            return (exp.replace(tzinfo=None) - datetime.datetime.now()).days
    except Exception:
        pass
    return -1


def get_domain_info(site):
    return _check_whois_sync(site.split('/')[0])


# ============================================================================
# АСИНХРОННЫЕ ПРОВЕРКИ САЙТОВ (Этап 2.2)
# ============================================================================
def _ensure_check_error_column(cur):
    """Аддитивная миграция: старые строки/версии приложения остаются совместимыми."""
    cur.execute("ALTER TABLE latest_status ADD COLUMN IF NOT EXISTS check_error TEXT")


def _ensure_check_details_column(cur):
    cur.execute("ALTER TABLE latest_status ADD COLUMN IF NOT EXISTS check_details JSONB")


def _validated_http_timeout(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,2}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 60:
        raise ValueError("Таймаут HTTP должен быть целым числом от 1 до 60 секунд")
    return value


def _effective_http_timeout(value):
    try:
        return _validated_http_timeout(value)
    except ValueError:
        return DEFAULT_HTTP_TIMEOUT


def _migrate_http_timeouts(cur):
    """One-time experiment, in the init transaction; never reset later admin edits."""
    cur.execute("""
        ALTER TABLE monitored_sites ADD COLUMN IF NOT EXISTS
        http_timeout_seconds INTEGER NOT NULL DEFAULT 30
        CHECK (http_timeout_seconds BETWEEN 1 AND 60)
    """)
    cur.execute("ALTER TABLE monitored_sites ALTER COLUMN http_timeout_seconds SET DEFAULT 30")
    cur.execute("""
        INSERT INTO app_meta (key, value)
        VALUES ('http_timeout_experiment_20261030_v1', '30 seconds for 10 selected sites')
        ON CONFLICT (key) DO NOTHING RETURNING key
    """)
    if cur.fetchone():
        cur.execute("""
            UPDATE monitored_sites SET http_timeout_seconds = 30
            WHERE site = ANY(%s) AND site_group != 'self'
        """, (list(TIMEOUT_EXPERIMENT_SITES),))
        print(f"[INIT] HTTP timeout experiment: {cur.rowcount} existing sites set to 30 seconds",
              flush=True)
    # 2026-11-23: таймаут HTTP 30 с для всех сайтов — однократно, ручные правки в админке
    # после этого не перезаписываются.
    cur.execute("""
        INSERT INTO app_meta (key, value)
        VALUES ('http_timeout_all_30s_20261123_v1', '30 seconds for all sites')
        ON CONFLICT (key) DO NOTHING RETURNING key
    """)
    if cur.fetchone():
        cur.execute("""
            UPDATE monitored_sites SET http_timeout_seconds = 30
            WHERE site_group != 'self'
        """)
        print(f"[INIT] HTTP timeout: {cur.rowcount} sites set to 30 seconds", flush=True)


class _SelfSignedRejected(Exception):
    """Самоподписанный сертификат, который нельзя принять (срок или имя сайта)."""


def _describe_check_error(exc, timeout_seconds=DEFAULT_HTTP_TIMEOUT):
    """Без URL, заголовков и тела ответа: не сохраняем секреты из исключений."""
    if isinstance(exc, _SelfSignedRejected):
        return str(exc)
    if isinstance(exc, (aiohttp.ClientConnectorCertificateError,
                        ssl.SSLCertVerificationError)):
        cert_error = getattr(exc, "certificate_error", exc)
        detail = getattr(cert_error, "verify_message", None)
        if detail:
            detail = " ".join(str(detail).split())[:200]
            return f"TLS: сертификат не прошёл проверку: {detail}"
        return "TLS: сертификат не прошёл проверку (срок, имя хоста или цепочка доверия)"
    if isinstance(exc, (aiohttp.ClientSSLError, ssl.SSLError)):
        return "TLS: ошибка защищённого соединения"
    os_error = getattr(exc, "os_error", exc)
    if isinstance(os_error, socket.gaierror):
        return "DNS: не удалось определить IP-адрес сайта"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return f"Таймаут: запрос не завершён в пределах {timeout_seconds} секунд"
    if isinstance(os_error, ConnectionRefusedError):
        return "Соединение отклонено сервером"
    if isinstance(os_error, ConnectionResetError):
        return "Соединение сброшено удалённой стороной"
    if isinstance(exc, aiohttp.ServerDisconnectedError):
        return "Сервер закрыл соединение до получения ответа"
    if isinstance(exc, aiohttp.TooManyRedirects):
        return "Превышено допустимое число перенаправлений"
    if isinstance(exc, aiohttp.ClientConnectorError):
        errno = getattr(os_error, "errno", None)
        return f"Ошибка подключения (код ОС: {errno})"
    return f"Ошибка запроса: {type(exc).__name__}"


def _http_error_reason(status):
    names = {403: "доступ запрещён", 404: "страница не найдена",
             429: "слишком много запросов", 500: "внутренняя ошибка сервера",
             502: "ошибка шлюза", 503: "сервис недоступен", 504: "таймаут шлюза"}
    return f"HTTP {status}: {names.get(status, 'неожиданный код ответа')}"


def _public_check_error(value):
    """Expose the result, not the network-routing mechanism or cached diagnostics."""
    status = value.get("status")
    if status == 200:
        return None
    details = value.get("check_details") or {}
    if status == CHECK_UNKNOWN and (details.get("waf") or external_checks.is_waf_value(
            status, details, value.get("check_error"))):
        return external_checks.WAF_PUBLIC
    if details.get("source") != "globalping":
        return value.get("check_error")
    if status == CHECK_UNKNOWN:
        if ((value.get("check_details") or {}).get("external") or {}).get("waf"):
            return "HTTP 403: ответ защиты сайта, доступность не подтверждена"
        return "Не удалось получить результат проверки"
    if status == 703:
        return "TLS: сертификат не прошёл проверку"
    if status == 701:
        return "Content Match: нет совпадения с шаблоном"
    if isinstance(status, int) and 100 <= status <= 599:
        return _http_error_reason(status)
    return "Не удалось получить результат проверки"


async def check_single_site(session, site, semaphore, verify_ssl=True,
                            timeout_seconds=DEFAULT_HTTP_TIMEOUT):
    """Быстрая HTTP-проверка сайта. Content match для сайтов с content_match_enabled.
    SSL+WHOIS обновляются отдельным циклом.
    verify_ssl=True → обычная проверка SSL; verify_ssl=False → SSL не проверяется."""
    check_url = f"https://{site}"
    # Увеличенный таймаут режима WAF (monitor.36) выходит за предел админки (60 с).
    if not (type(timeout_seconds) is int and 1 <= timeout_seconds <= waf_mode.MAX_TIMEOUT):
        timeout_seconds = _effective_http_timeout(timeout_seconds)
    curr_status, resp_time, check_error = 0, 0.0, None

    connector = None
    actual_session = None
    async with semaphore:
        # Очередь семафора не является временем ответа сайта.
        start = time.perf_counter()
        try:
            connector = aiohttp.TCPConnector(ssl=False) if not verify_ssl else None
            if not verify_ssl and connector:
                actual_session = aiohttp.ClientSession(connector=connector)
            else:
                actual_session = session

            async def _request(ssl_arg, total):
                curr_status, check_error = 0, None
                async with actual_session.get(check_url, timeout=aiohttp.ClientTimeout(total=total),
                                              allow_redirects=True, ssl=ssl_arg) as resp:
                    curr_status = resp.status
                    # 403/503 со страницей или заголовками защиты сайта — не простой (monitor.36).
                    if curr_status in external_checks.WAF_STATUSES:
                        try:
                            raw = await resp.content.read(65537)
                            body = raw.decode("utf-8", "replace")
                        except Exception:
                            body = ""
                        if external_checks.waf_block(curr_status, resp.headers, body):
                            return CHECK_UNKNOWN, external_checks.waf_reason(curr_status)
                    # Сначала преобразуем специальные статусы
                    if curr_status in (307, 308):
                        # 307/308 = редирект, сервер работает — считаем OK
                        curr_status = 200
                    elif curr_status == 401:
                        # 401 = сервер работает, требует авторизацию — считаем OK
                        curr_status = 200
                    if curr_status != 200:
                        check_error = _http_error_reason(curr_status)
                    # Content match для сайтов с content match enabled (только для 200)
                    if site in _cm_sites_set and curr_status == 200 and resp.status != 401:
                        try:
                            # ClientTimeout.total covers connect + redirects + body.
                            text = await resp.text()
                            text_lower = text.lower()
                            match_found = _content_match_regex.search(text_lower)
                            if match_found:
                                print(f"[CONTENT MATCH OK] {site}")
                            else:
                                curr_status = 701
                                check_error = f"Content Match: в ответе HTTP {resp.status} нет совпадения с шаблоном"
                        except Exception as e:
                            curr_status = 701
                            check_error = f"Content Match: ошибка чтения ответа ({_describe_check_error(e, timeout_seconds)})"
                return curr_status, check_error

            try:
                curr_status, check_error = await _request(
                    tls_chain.context() if verify_ssl else False, timeout_seconds)
                if verify_ssl:
                    tls_chain.mark_trusted(site.split('/')[0])
            except aiohttp.ClientConnectorCertificateError as cert_exc:
                host = getattr(cert_exc, "host", None) or site.split('/')[0]
                remaining = max(1.0, timeout_seconds - (time.perf_counter() - start))
                if verify_ssl and tls_chain.is_self_signed_error(cert_exc):
                    # Самоподписанный сертификат — не ошибка, если срок действует и имя
                    # совпадает; доступность проверяем без проверки цепочки доверия.
                    info = await asyncio.to_thread(tls_chain.inspect_self_signed, host)
                    problem = tls_chain.self_signed_problem(info)
                    if problem:
                        raise _SelfSignedRejected(problem) from cert_exc
                    tls_chain.mark_self_signed(host)
                    curr_status, check_error = await _request(False, remaining)
                elif verify_ssl and tls_chain.is_missing_issuer(cert_exc):
                    if await asyncio.to_thread(tls_chain.repair, host):
                        # Сервер (или цель перенаправления) не отдал промежуточный сертификат:
                        # цепочка достроена по AIA, как в браузере; повторяем один раз.
                        curr_status, check_error = await _request(tls_chain.context(), remaining)
                        tls_chain.mark_trusted(host)
                    else:
                        # Публичной цепочки нет — частный (корпоративный) CA: как самоподписанный.
                        accepted, info = await asyncio.to_thread(tls_chain.accept_private, host)
                        if not accepted:
                            if info is None:
                                raise
                            raise _SelfSignedRejected(tls_chain.self_signed_problem(info)) from cert_exc
                        curr_status, check_error = await _request(False, remaining)
                else:
                    raise
        except Exception as e:
            curr_status = 0
            check_error = _describe_check_error(e, timeout_seconds)
        finally:
            resp_time = time.perf_counter() - start
            if not verify_ssl and connector and actual_session is not None:
                await actual_session.close()
            elif connector is not None:
                await connector.close()

    if check_error:
        print(f"[CHECK ERR] {site}: status={curr_status} elapsed={resp_time:.2f}s "
              f"reason={check_error}", flush=True)
    return (site, curr_status, resp_time, check_error)


async def check_all_sites(sites_list, ssl_verify_map=None, timeout_map=None):
    """Параллельная HTTP-проверка всех сайтов (только status + response_time)"""
    # 30 одновременных запросов: при долгом таймауте недоступные сайты не растягивают цикл.
    semaphore = asyncio.Semaphore(30)
    ssl_map = ssl_verify_map or {}
    timeout_map = timeout_map or {}
    async with aiohttp.ClientSession() as session:
        tasks = [check_single_site(session, site, semaphore,
                                  verify_ssl=ssl_map.get(site, True),
                                  timeout_seconds=timeout_map.get(site, DEFAULT_HTTP_TIMEOUT))
                 for site in sites_list]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if not isinstance(r, Exception)]


async def check_self_monitoring():
    """Проверка self-monitoring: любой HTTP-ответ = сервер жив (status→200).
    Только полный отказ (timeout, connection error) = Offline (status=0)."""
    results = []
    async with aiohttp.ClientSession() as session:
        for site in SELF_MONITORING_SITES:
            start = time.perf_counter()
            try:
                timeout = aiohttp.ClientTimeout(total=8)
                async with session.get(f"https://{site}/", timeout=timeout, allow_redirects=True) as resp:
                    # Любой HTTP-ответ (200, 401, 403, 404, 500...) = сервер отвечает
                    status = 200 if resp.status > 0 else 0
            except Exception:
                status = 0
            results.append((site, status, time.perf_counter() - start, -1, -1, None))
    return results


# ============================================================================
# BATCH-ВСТАВКА (Этап 2.1)
# ============================================================================
def _update_checks_agg(cur, batch_data):
    """UPSERT агрегатов за 5-минутный bucket при batch-вставке"""
    from collections import defaultdict
    agg = defaultdict(lambda: {
        'cnt': 0, 'ok': 0, 'r_sum': 0.0,
        'r_min': float('inf'), 'r_max': 0.0, 'ssl': None, 'dom': None, 'ssl_chain': None
    })
    for row in batch_data:
        site, status, resp, ssl_d, dom_d, ssl_chain_valid = row[:6]
        if status == CHECK_UNKNOWN:
            continue  # Unknown is neither uptime nor downtime.
        now = datetime.datetime.now()
        bucket = now.replace(minute=(now.minute // 5) * 5, second=0, microsecond=0)
        k = (site, bucket)
        a = agg[k]
        a['cnt'] += 1
        if status == 200:
            a['ok'] += 1
        a['r_sum'] += resp
        a['r_min'] = min(a['r_min'], resp)
        a['r_max'] = max(a['r_max'], resp)
        if ssl_d is not None and ssl_d >= 0:
            a['ssl'] = ssl_d
        if dom_d is not None and dom_d >= 0:
            a['dom'] = dom_d
        if ssl_chain_valid is not None:
            a['ssl_chain'] = ssl_chain_valid
    for (site, bucket), a in agg.items():
        failed = a['cnt'] - a['ok']
        down_sec = failed * 60  # каждая проверка раз в 60 сек
        cur.execute("""
            INSERT INTO checks_agg (site, bucket, checks_count, status_200_count, down_sec,
                                    avg_response_time, min_response_time, max_response_time,
                                    last_ssl_days, last_domain_days, last_ssl_chain_valid)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (site, bucket) DO UPDATE SET
                checks_count = checks_agg.checks_count + EXCLUDED.checks_count,
                status_200_count = checks_agg.status_200_count + EXCLUDED.status_200_count,
                down_sec = checks_agg.down_sec + EXCLUDED.down_sec,
                avg_response_time = (checks_agg.avg_response_time * checks_agg.checks_count
                                     + EXCLUDED.avg_response_time * EXCLUDED.checks_count)
                                    / (checks_agg.checks_count + EXCLUDED.checks_count),
                min_response_time = LEAST(checks_agg.min_response_time, EXCLUDED.min_response_time),
                max_response_time = GREATEST(checks_agg.max_response_time, EXCLUDED.max_response_time),
                last_ssl_days = COALESCE(EXCLUDED.last_ssl_days, checks_agg.last_ssl_days),
                last_domain_days = COALESCE(EXCLUDED.last_domain_days, checks_agg.last_domain_days),
                last_ssl_chain_valid = COALESCE(EXCLUDED.last_ssl_chain_valid, checks_agg.last_ssl_chain_valid)
        """, (site, bucket, a['cnt'], a['ok'], down_sec,
              a['r_sum'] / a['cnt'], a['r_min'], a['r_max'], a['ssl'], a['dom'], a['ssl_chain']))


def _flush_batch_unlocked():
    """Внутренняя реализация flush_batch — вызывать только под BATCH_LOCK!"""
    global batch_buffer
    if not batch_buffer:
        return
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        measured_rows = [row[:6] for row in batch_buffer if row[1] != CHECK_UNKNOWN]
        if measured_rows:
            execute_values(
                cur,
                """INSERT INTO logs
                   (site, status, response_time, ssl_days, domain_days, ssl_chain_valid)
                   VALUES %s""",
                measured_rows
            )
        _update_checks_agg(cur, batch_buffer)

        # Обновляем latest_status напрямую (избегаем блокирующего REFRESH MATERIALIZED VIEW)
        # SSL/WHOIS в буфере — старый снимок для истории, не результат HTTP-проверки.
        # При конфликте эти поля обновляет только ssl_whois_worker, иначе flush
        # может затереть свежую проверку сертификата значением предыдущего цикла.
        for row in batch_buffer:
            site, status, resp_time, ssl_d, dom_d, ssl_chain_valid = row[:6]
            check_error = row[6] if len(row) > 6 else None
            cur.execute("""
                INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, check_error, timestamp)
                VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (site) DO UPDATE SET
                    status = EXCLUDED.status,
                    response_time = EXCLUDED.response_time,
                    check_error = EXCLUDED.check_error,
                    timestamp = EXCLUDED.timestamp
            """, (site, status, resp_time, ssl_d, dom_d, ssl_chain_valid, check_error))
            # Preserve both viewpoints; a later direct success clears stale fallback.
            # Old tuple callers retain their original persistence contract.
            if len(row) > 7:
                cur.execute("UPDATE latest_status SET check_details = %s::jsonb WHERE site = %s",
                            (json.dumps(row[7], ensure_ascii=False) if row[7] else None, site))

        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Ошибка batch-вставки: {e}")
    finally:
        batch_buffer.clear()


def flush_batch():
    """Сброс накопленных данных пакетом в БД — потокобезопасная обёртка."""
    with BATCH_LOCK:
        _flush_batch_unlocked()


# ============================================================================
# ИНЦИДЕНТЫ — запись из worker
# ============================================================================
def _db_incident_start(site, status, ssl_chain_valid=None, start_time=None):
    """Фиксирует начало инцидента. Если активный уже есть — обновляет max_status, не дублирует."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        description = {
            0: 'Timeout',
            403: 'Access Forbidden',
            703: 'TLS verification failed',
            502: 'Bad Gateway',
            503: 'Service Unavailable',
            701: 'Content Mismatch'
        }.get(status, 'Server Error')
        ts = start_time if start_time else datetime.datetime.now()
        # Проверяем: есть ли уже активный инцидент для этого сайта
        cur.execute("SELECT id FROM incidents WHERE site = %s AND resolved = FALSE LIMIT 1", (site,))
        existing = cur.fetchone()
        if existing:
            # Активный инцидент уже есть — обновляем max_status
            cur.execute("""
                UPDATE incidents
                SET max_status = GREATEST(COALESCE(max_status, 0), %s),
                    description = %s,
                    ssl_chain_valid = COALESCE(%s, ssl_chain_valid)
                WHERE id = %s
            """, (status, description, ssl_chain_valid, existing[0]))
            conn.commit()
            cur.close()
            conn.close()
            return
        # Активного нет — создаём новый
        cur.execute("""
            INSERT INTO incidents (site, start_time, max_status, description, ssl_chain_valid)
            VALUES (%s, %s, %s, %s, %s)
        """, (site, ts, status, description, ssl_chain_valid))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[INCIDENT START ERR] {site}: {e}")


def _db_incident_update(site, status, ssl_chain_valid=None):
    """Обновляет max_status текущего неразрешённого инцидента"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        description = {
            0: 'Timeout',
            403: 'Access Forbidden',
            703: 'TLS verification failed',
            502: 'Bad Gateway',
            503: 'Service Unavailable',
            701: 'Content Mismatch'
        }.get(status, 'Server Error')
        cur.execute("""
            UPDATE incidents
            SET max_status = GREATEST(COALESCE(max_status, 0), %s),
                description = %s,
                ssl_chain_valid = COALESCE(%s, ssl_chain_valid)
            WHERE site = %s AND resolved = FALSE
        """, (status, description, ssl_chain_valid, site))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[INCIDENT UPDATE ERR] {site}: {e}")


def _db_incident_resolve(site):
    """Закрывает открытый инцидент (сайт восстановился)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE incidents
            SET end_time = NOW(),
                duration_min = GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT),
                resolved = TRUE
            WHERE site = %s AND resolved = FALSE
            RETURNING duration_min
        """, (site,))
        rows = cur.fetchall()
        conn.commit()
        cur.close()
        conn.close()
        durations = [r[0] for r in rows if r and isinstance(r[0], int)]
        return max(durations) if durations else None
    except Exception as e:
        print(f"[INCIDENT RESOLVE ERR] {site}: {e}")
    return None


def _downtime_minutes(resolved_min=None, started_at=None, fallback_checks=0):
    """Длительность простоя для UP-уведомления: по времени, а не по счётчику проверок.
    Приоритет: длительность закрытого инцидента из БД -> время первого сбоя -> число проверок."""
    if isinstance(resolved_min, int) and not isinstance(resolved_min, bool) and resolved_min > 0:
        return resolved_min
    if isinstance(started_at, datetime.datetime):
        secs = (datetime.datetime.now() - started_at).total_seconds()
        return max(1, int(secs // 60))
    return max(1, int(fallback_checks or 0))


def _db_latency_start(site, start_time, response_time):
    """Фиксирует подтверждённую задержку. Повторно открытую запись не дублирует."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id FROM latency_events WHERE site = %s AND resolved = FALSE LIMIT 1", (site,))
        if cur.fetchone() is None:
            cur.execute("""
                INSERT INTO latency_events (site, start_time, confirmed_time, max_response)
                VALUES (%s, %s, %s, %s)
            """, (site, start_time, datetime.datetime.now(), float(response_time)))
            conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[LATENCY DB ERR] start {site}: {type(e).__name__}: {e}")


def _db_latency_update(site, response_time):
    """Обновляет максимальное время отклика открытой задержки."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE latency_events SET max_response = GREATEST(COALESCE(max_response, 0), %s)
            WHERE site = %s AND resolved = FALSE
        """, (float(response_time), site))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[LATENCY DB ERR] update {site}: {type(e).__name__}: {e}")


def _db_latency_end(site, reason):
    """Закрывает открытую задержку; возвращает длительность в минутах (минимум 1) или None."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE latency_events
            SET end_time = %s,
                duration_min = GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (%s - start_time))/60)::INT),
                end_reason = %s,
                resolved = TRUE
            WHERE site = %s AND resolved = FALSE
            RETURNING duration_min
        """, (datetime.datetime.now(), datetime.datetime.now(), reason, site))
        row = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()
        return row[0] if row else None
    except Exception as e:
        print(f"[LATENCY DB ERR] end {site}: {type(e).__name__}: {e}")
        return None


def _db_latency_open():
    """Открытые задержки (site -> время начала) — восстановление состояния после перезапуска."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT site, MIN(start_time) FROM latency_events WHERE resolved = FALSE GROUP BY site")
        rows = {r[0]: r[1] for r in cur.fetchall()}
        cur.close()
        conn.close()
        return rows
    except Exception as e:
        print(f"[LATENCY DB ERR] load: {type(e).__name__}: {e}")
        return {}


def _db_latency_recent_alerts(minutes):
    """Последнее подтверждение задержки по сайтам за окно — окно по сайту переживает перезапуск."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT site, MAX(confirmed_time) FROM latency_events
            WHERE confirmed_time > %s GROUP BY site
        """, (datetime.datetime.now() - datetime.timedelta(minutes=minutes),))
        rows = {r[0]: r[1] for r in cur.fetchall() if r[1] is not None}
        cur.close()
        conn.close()
        return rows
    except Exception as e:
        print(f"[LATENCY DB ERR] recent: {type(e).__name__}: {e}")
        return {}


def _latency_reset_state():
    """Сброс состояния защиты от лавины (для тестов)."""
    global _latency_pause_notified_until
    _latency_recovery_streak.clear()
    _latency_silent.clear()
    _latency_last_alert.clear()
    _latency_alert_times.clear()
    _latency_pause_notified_until = None
    _latency_mass.update(active=False, streak=0, normal=0, announced=False,
                         since=None, last_announce=None)


def _latency_alert_allowed(site, now=None):
    """Можно ли отправить «ЗАДЕРЖКА» по сайту: массовая задержка, окно по сайту, лимит в час.
    Возвращает (True, None) или (False, причина)."""
    global _latency_pause_notified_until
    now = now or datetime.datetime.now()
    if _latency_mass["active"]:
        return False, "mass"
    last = _latency_last_alert.get(site)
    if last is not None and now - last < datetime.timedelta(minutes=LATENCY_SITE_COOLDOWN_MINUTES):
        return False, "site_cooldown"
    hour_ago = now - datetime.timedelta(hours=1)
    _latency_alert_times[:] = [t for t in _latency_alert_times if t > hour_ago]
    if len(_latency_alert_times) >= LATENCY_ALERTS_PER_HOUR:
        resume = min(_latency_alert_times) + datetime.timedelta(hours=1)
        if _latency_pause_notified_until is None or now >= _latency_pause_notified_until:
            _latency_pause_notified_until = resume
            send_tg_msg(f"🔕 Слишком много оповещений о задержках: новые сообщения о задержках "
                        f"приостановлены до {resume.strftime('%H:%M')}. Задержки по-прежнему "
                        f"фиксируются на панели (вкладка «Инциденты»). DOWN/UP приходят как обычно.")
        return False, "hourly_limit"
    return True, None


def _latency_observe_cycle(results):
    """Определяет массовую задержку по результатам одного цикла проверок."""
    m = _latency_mass
    ok = [r for r in results if r[1] == 200]
    # Начало — по порогу задержки (15 с), продолжение — по порогу подтверждения (10 с),
    # как и у задержки отдельного сайта.
    limit = LATENCY_CONFIRM_THRESHOLD_SECONDS if m["active"] else LATENCY_ALERT_THRESHOLD_SECONDS
    slow = [r for r in ok if r[2] > limit]
    is_mass = bool(ok) and len(slow) >= LATENCY_MASS_MIN_SITES \
        and len(slow) >= LATENCY_MASS_SHARE * len(ok)
    now = datetime.datetime.now()
    if is_mass:
        m["normal"] = 0
        m["streak"] += 1
        if not m["active"]:
            m["active"] = True
            m["since"] = now
            print(f"[LATENCY MASS] start: {len(slow)}/{len(ok)} sites slow")
        recent = m["last_announce"] is not None and \
            now - m["last_announce"] < datetime.timedelta(minutes=LATENCY_SITE_COOLDOWN_MINUTES)
        if not m["announced"] and not recent and m["streak"] >= LATENCY_CONFIRM_CHECKS:
            m["announced"] = True
            m["last_announce"] = now
            send_tg_msg(f"🐢 МАССОВАЯ ЗАДЕРЖКА: {len(slow)} из {len(ok)} сайтов отвечают дольше "
                        f"{LATENCY_ALERT_THRESHOLD_SECONDS} сек. Вероятна проблема сети или самого "
                        f"мониторинга. Сообщения о задержке по отдельным сайтам приостановлены.")
    elif m["active"]:
        m["normal"] += 1
        if m["normal"] >= LATENCY_RECOVERY_CHECKS:
            if m["announced"]:
                send_tg_msg(f"⚡️ МАССОВАЯ ЗАДЕРЖКА ЗАВЕРШЕНА (длилась: "
                            f"{_downtime_minutes(started_at=m['since'])} мин.)")
            print("[LATENCY MASS] end")
            m.update(active=False, streak=0, normal=0, announced=False, since=None)
    else:
        m["streak"] = 0
    return is_mass


def _close_latency_silently(site, last_latency_map, reason):
    """Закрывает задержку без сообщения в Telegram (сайт упал или удалён из мониторинга)."""
    _latency_streak.pop(site, None)
    _latency_max.pop(site, None)
    _latency_recovery_streak.pop(site, None)
    _latency_silent.discard(site)
    if last_latency_map.get(site, False) or _latency_started.get(site) is not None:
        _latency_started.pop(site, None)
        last_latency_map[site] = False
        _db_latency_end(site, reason)
        print(f"[LATENCY END] {site} reason={reason} (без сообщения)")


def _db_incident_resolve_by_id(incident_id):
    """Закрывает инцидент по ID (ручное закрытие через админку)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE incidents
            SET end_time = NOW(),
                duration_min = GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT),
                resolved = TRUE
            WHERE id = %s AND resolved = FALSE
            RETURNING site, duration_min
        """, (incident_id,))
        row = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()
        return (row[0], row[1]) if row else None
    except Exception as e:
        print(f"[INCIDENT RESOLVE BY ID ERR] {incident_id}: {e}")
        return None


# ============================================================================
# ОБНОВЛЕНИЕ МАТЕРИАЛИЗОВАННОГО ПРЕДСТАВЛЕНИЯ (Этап 3)
# ============================================================================
def refresh_materialized_view():
    """Устарело: latest_status теперь обычная таблица, обновляется через UPSERT в flush_batch().
    Функция оставлена для совместимости, ничего не делает."""
    pass


# ============================================================================
# RETENTION POLICY / РОТАЦИЯ (Этап 1)
# ============================================================================
def rotate_logs(retention_days: int = 30):
    """Агрегация старых данных и удаление устаревших партиций"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cutoff_date = datetime.datetime.now() - datetime.timedelta(days=retention_days)

        cur.execute("""
            INSERT INTO checks_agg (site, bucket, checks_count, status_200_count,
                                   avg_response_time, min_response_time, max_response_time,
                                   last_ssl_days, last_domain_days, last_ssl_chain_valid)
            SELECT
                site,
                date_trunc('hour', timestamp)
                    + INTERVAL '5 min' * (EXTRACT(MINUTE FROM timestamp)::int / 5),
                COUNT(*),
                COUNT(*) FILTER (WHERE status = 200),
                AVG(response_time),
                MIN(response_time),
                MAX(response_time),
                MAX(ssl_days) FILTER (WHERE ssl_days IS NOT NULL),
                MAX(domain_days) FILTER (WHERE domain_days IS NOT NULL),
                bool_and(ssl_chain_valid) FILTER (WHERE ssl_chain_valid IS NOT NULL)
            FROM logs
            WHERE timestamp < %s
              AND timestamp >= %s - INTERVAL '1 day'
            GROUP BY site,
                date_trunc('hour', timestamp)
                    + INTERVAL '5 min' * (EXTRACT(MINUTE FROM timestamp)::int / 5)
            ON CONFLICT (site, bucket) DO UPDATE SET
                checks_count = checks_agg.checks_count + EXCLUDED.checks_count,
                status_200_count = checks_agg.status_200_count + EXCLUDED.status_200_count,
                avg_response_time = (checks_agg.avg_response_time * checks_agg.checks_count
                                     + EXCLUDED.avg_response_time * EXCLUDED.checks_count)
                                    / (checks_agg.checks_count + EXCLUDED.checks_count),
                min_response_time = LEAST(checks_agg.min_response_time, EXCLUDED.min_response_time),
                max_response_time = GREATEST(checks_agg.max_response_time, EXCLUDED.max_response_time),
                last_ssl_days = COALESCE(EXCLUDED.last_ssl_days, checks_agg.last_ssl_days),
                last_domain_days = COALESCE(EXCLUDED.last_domain_days, checks_agg.last_domain_days),
                last_ssl_chain_valid = COALESCE(EXCLUDED.last_ssl_chain_valid, checks_agg.last_ssl_chain_valid)
        """, (cutoff_date, cutoff_date))

        cur.execute("""
            SELECT tablename FROM pg_tables
            WHERE tablename LIKE 'logs________'
              AND tablename < 'logs_' || to_char(%s, 'YYYY_MM')
        """, (cutoff_date,))
        for row in cur.fetchall():
            tbl = row[0]
            try:
                cur.execute(f"DROP TABLE IF EXISTS {tbl} CASCADE")
            except psycopg2.Error:
                conn.rollback()

        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Ошибка ротации логов: {e}")


# ============================================================================
# CHECK WORKER (обновлённый)
# ============================================================================
def _invalidate_dashboard_cache():
    """Сбрасывает кэш dashboard для мгновенного обновления при DOWN/UP"""
    global _dashboard_cache
    with _dashboard_cache["lock"]:
        _dashboard_cache["timestamp"] = 0


def _update_worker_heartbeat():
    """Записывает метку времени последнего цикла проверок"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO health (key, value, updated)
            VALUES ('last_worker_tick', NOW()::text, NOW())
            ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                updated = NOW()
        """)
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[HEARTBEAT ERR] {e}")


def _get_ssl_whois_data(site, latest_data):
    """Читает SSL/WHOIS из latest_status (обновляется отдельным воркером)"""
    row = latest_data.get(site, {})
    return (
        row.get('ssl_days', -1),
        row.get('domain_days', -1),
        row.get('ssl_chain_valid', None)
    )


# ===== SCREENSHOT QUEUE (singleton, один фоновый поток) =====
_screenshot_queue = queue.Queue()
_screenshot_thread = None

def _screenshot_worker():
    """Фоновый поток: обрабатывает скриншоты ПО ОДНОМУ — без race condition."""
    while True:
        try:
            site, caption = _screenshot_queue.get(timeout=30)
        except queue.Empty:
            continue
        try:
            path = take_screenshot_fast(site)
            if path:
                send_tg_msg(caption, path)
            else:
                print(f"[SCREEN QUEUE] {site}: screenshot failed, skipping TG")
        except Exception as e:
            print(f"[SCREEN QUEUE ERR] {site}: {e}")
        finally:
            _screenshot_queue.task_done()

def _ensure_screenshot_thread():
    """Запускает фоновый поток если ещё не запущен."""
    global _screenshot_thread
    if _screenshot_thread is None or not _screenshot_thread.is_alive():
        _screenshot_thread = threading.Thread(target=_screenshot_worker, daemon=True)
        _screenshot_thread.start()
        print("[SCREEN QUEUE] worker thread started")

def _fmt_downtime(down_sec):
    """Форматирует время простоя: '—' если 0, 'X мин' если <60, 'X ч Y мин' если >=60."""
    if not down_sec or down_sec <= 0:
        return "—"
    mins = int(down_sec / 60)
    if mins < 60:
        return f"{mins} мин"
    hours = mins // 60
    rem_mins = mins % 60
    if rem_mins == 0:
        return f"{hours} ч"
    return f"{hours} ч {rem_mins} мин"


def _send_screenshot_async(site, caption):
    """Добавляет скриншот в очередь. Один поток обрабатывает последовательно — никаких race condition."""
    _ensure_screenshot_thread()
    _screenshot_queue.put((site, caption))
    print(f"[SCREEN QUEUE] {site} added (queue size: {_screenshot_queue.qsize()})")


def _persist_tls_marks(sites):
    """Пишет в latest_status изменения признака «самоподписанный сертификат»."""
    changes = tls_chain.drain_changes()
    if not changes:
        return
    rows = [(value, site) for site in sites for host, value in changes.items()
            if site.split('/')[0] == host]
    if not rows:
        return
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        for value, site in rows:
            cur.execute("UPDATE latest_status SET ssl_self_signed = %s WHERE site = %s", (value, site))
        conn.commit()
        cur.close()
        _invalidate_dashboard_cache()
        print(f"[TLS MARK] {', '.join(f'{s}={v}' for v, s in rows)}", flush=True)
    except Exception as e:
        # Не теряем изменения: повторим в следующем цикле.
        for value, site in rows:
            tls_chain.pending_changes.setdefault(site.split('/')[0], value)
        print(f"[TLS MARK ERR] {e}", flush=True)
    finally:
        if conn is not None:
            try:
                conn.close()  # не оставляем открытую транзакцию при ошибке
            except Exception:
                pass


# ============================================================================
# E-MAIL ОПОВЕЩЕНИЯ О ДЛИТЕЛЬНОМ ПРОСТОЕ
# ============================================================================
def _log_email_notification(kind, site, recipients, subject, ok, error, started_at, message_id):
    conn = get_db_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO email_notifications (site, kind, recipients, subject, message_id,
                                                     outage_start, ok, error)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """, (site, kind, ", ".join(recipients), subject, message_id, started_at, ok, error))
    finally:
        conn.close()


def _open_incident_id(site):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM incidents WHERE site = %s AND resolved = FALSE "
                        "ORDER BY start_time DESC LIMIT 1", (site,))
            row = cur.fetchone()
            return row[0] if row else None
    finally:
        conn.close()


email_alerter = email_alerts.EmailAlerter(
    on_result=_log_email_notification, tz=TZ_MOSCOW,
    dashboard_url=os.getenv("PUBLIC_URL", email_alerts.DEFAULT_DASHBOARD_URL),
    unknown_status=CHECK_UNKNOWN, incident_lookup=_open_incident_id)


def load_email_alert_config():
    """site -> {'enabled', 'recipients', 'after_min', 'on_down', 'on_up'} и site -> категория."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT m.site, m.email_alert_enabled, m.email_alert_to, m.email_alert_after_min,
                       COALESCE(c.label, m.site_group),
                       COALESCE(m.email_alert_on_down, TRUE), COALESCE(m.email_alert_on_up, TRUE)
                FROM monitored_sites m LEFT JOIN site_categories c ON c.id = m.site_group
                WHERE m.is_active = TRUE
            """)
            rows = cur.fetchall()
    finally:
        conn.close()
    cfg, cats = {}, {}
    for site, enabled, to, after_min, cat, on_down, on_up in rows:
        try:
            recipients = email_alerts.parse_recipients(to)
        except ValueError:
            recipients = []
        cfg[site] = {"enabled": bool(enabled), "recipients": recipients,
                     "after_min": after_min or email_alerts.DEFAULT_AFTER_MIN,
                     "on_down": bool(on_down),
                     "on_up": bool(on_up) and email_alerts.recovery_allowed(site)}
        cats[site] = cat
    return cfg, cats


def _seed_email_alerter():
    """После перезапуска: продолжить отсчёт открытых простоев и не дублировать письма."""
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT site, MIN(start_time) FROM incidents WHERE resolved = FALSE GROUP BY site")
                for site, start in cur.fetchall():
                    email_alerter.seed(site, start)
                cur.execute("""
                    SELECT DISTINCT ON (site) site, kind, outage_start, message_id, recipients
                    FROM email_notifications WHERE ok = TRUE
                    ORDER BY site, sent_at DESC
                """)
                for site, kind, start, message_id, recipients in cur.fetchall():
                    if kind == 'down':
                        email_alerter.seed(site, start, down_sent=True, message_id=message_id,
                                           recipients=email_alerts.parse_recipients(recipients))
        finally:
            conn.close()
    except Exception as e:
        print(f"[EMAIL SEED ERR] {type(e).__name__}: {e}")


def _email_observe(site, curr_status, check_error, check_details, first_fail_time):
    """Передаёт результат проверки в e-mail оповещения; ошибки не влияют на воркер."""
    try:
        cfg = EMAIL_ALERT_CFG.get(site)
        if cfg is None and curr_status != 200:
            return
        reason = _public_check_error({"status": curr_status, "check_error": check_error,
                                      "check_details": check_details})
        email_alerter.observe(site, curr_status, cfg or {}, fail_start=first_fail_time.get(site),
                              reason=reason, category=EMAIL_SITE_CATEGORY.get(site),
                              global_enabled=EMAIL_ALERTS_ENABLED)
    except Exception as e:
        print(f"[EMAIL ERR] {site}: {type(e).__name__}: {e}")


def _process_site_result(site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid,
                         last_status, fail_count, last_latency_map, thresholds, first_fail_time,
                         check_error=None, check_details=None):
    """Алерт + инцидент только при превышении порога (alert_threshold, default 5 мин).
    TG-алерт и _db_incident_start — при fail_count >= threshold.
    Скриншот в фоне — не блокирует worker."""
    try:
        sample = (site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid, check_error)
        if check_details is not None:
            sample += (check_details,)
        if curr_status != 200:
            # Задержка подтверждается только подряд идущими успешными медленными проверками.
            _latency_streak.pop(site, None)
        if curr_status == CHECK_UNKNOWN:
            # Break consecutive failures; do not declare DOWN or UP, or close incidents.
            fail_count[site] = 0
            if last_status.get(site, 200) == 200:
                # Во время активного инцидента время его начала сохраняем.
                first_fail_time.pop(site, None)
            with BATCH_LOCK:
                batch_buffer.append(sample)
            return
        changed = (curr_status != 200) or (last_status.get(site, 200) != 200)
        if changed:
            print(f"[WORKER] {site} status={curr_status} resp={round(resp_time,2)}s fail={fail_count.get(site, 0)} last={last_status.get(site, 200)}")

        if curr_status != 200:
            was_up = last_status.get(site, 200) == 200
            fail_count[site] = fail_count.get(site, 0) + 1

            if fail_count[site] == 1 and (was_up or site not in first_fail_time):
                first_fail_time[site] = datetime.datetime.now()
                print(f"[FIRST FAIL] {site} at {first_fail_time[site]}")

            _email_observe(site, curr_status, check_error, check_details, first_fail_time)
            alert_threshold = thresholds.get(site, 5)

            if fail_count[site] >= alert_threshold and was_up:
                # Порог превышен — создаём инцидент + алерт
                incident_start = first_fail_time.get(site) or datetime.datetime.now()
                print(f"[INCIDENT START] {site} fail={fail_count[site]} thr={alert_threshold} status={curr_status} (start: {incident_start})")
                _db_incident_start(site, curr_status, ssl_chain_valid, incident_start)
                print(f"[ALERT TRIGGER] {site} fail={fail_count[site]} thr={alert_threshold}")
                # Задержка переходит в простой: закрываем её без отдельного сообщения, чтобы
                # после восстановления не было пары «UP» + «СКОРОСТЬ ВОССТАНОВЛЕНА».
                _close_latency_silently(site, last_latency_map, "down")
                ok = send_tg_msg(f"🚨 DOWN: {site} (Код: {curr_status})")
                print(f"[ALERT RESULT] {site} DOWN send_tg_msg={'OK' if ok else 'FAIL'}")
                _send_screenshot_async(site, f"📸 Скриншот при падении: {site}")
                last_status[site] = curr_status
                _invalidate_dashboard_cache()
            elif fail_count[site] > alert_threshold:
                _db_incident_update(site, curr_status, ssl_chain_valid)

            with BATCH_LOCK:
                batch_buffer.append(sample)
                if len(batch_buffer) >= BATCH_SIZE:
                    _flush_batch_unlocked()
        else:
            with BATCH_LOCK:
                batch_buffer.append(sample)
                if len(batch_buffer) >= BATCH_SIZE:
                    _flush_batch_unlocked()

            _email_observe(site, curr_status, check_error, check_details, first_fail_time)
            fc = fail_count.get(site, 0)
            resolved_min = None
            if (fc >= thresholds.get(site, 5) or last_status.get(site, 200) != 200 or
                    (check_details and check_details.get("source") == "globalping"
                     and not check_details["external"]["cached"])):
                print(f"[INCIDENT RESOLVE] {site} after {fc} failed checks")
                resolved_min = _db_incident_resolve(site)

            if last_status.get(site, 200) != 200:
                duration = _downtime_minutes(resolved_min, first_fail_time.get(site), fc)
                print(f"[ALERT TRIGGER] {site} UP after {duration} min")
                ok = send_tg_msg(f"✅ UP: {site} (Был недоступен: {duration} мин.)")
                print(f"[ALERT RESULT] {site} UP send_tg_msg={'OK' if ok else 'FAIL'}")
                if not check_details or check_details.get("source") != "globalping":
                    _send_screenshot_async(site, f"📸 Скриншот при восстановлении: {site}")
                _invalidate_dashboard_cache()

            last_status[site] = 200
            fail_count[site] = 0
            first_fail_time.pop(site, None)

            if not last_latency_map.get(site, False):
                pending = _latency_streak.pop(site, None)
                if pending is not None and resp_time > LATENCY_CONFIRM_THRESHOLD_SECONDS \
                        and pending[0] + 1 < LATENCY_CONFIRM_CHECKS:
                    _latency_streak[site] = (pending[0] + 1, pending[1])
                    print(f"[LATENCY PENDING] {site} {round(resp_time, 2)}s — подтверждение "
                          f"{pending[0] + 1}/{LATENCY_CONFIRM_CHECKS}")
                elif pending is not None and resp_time > LATENCY_CONFIRM_THRESHOLD_SECONDS:
                    # Пятая подряд медленная проверка подтвердила задержку — сообщаем и фиксируем.
                    slow_since = pending[1]
                    _latency_started[site] = slow_since
                    _latency_max[site] = resp_time
                    _db_latency_start(site, slow_since, resp_time)
                    _latency_recovery_streak.pop(site, None)
                    allowed, why = _latency_alert_allowed(site)
                    if allowed:
                        ok = send_tg_msg(f"🐢 ЗАДЕРЖКА! {site}: {round(resp_time, 2)} сек.")
                        now = datetime.datetime.now()
                        _latency_last_alert[site] = now
                        _latency_alert_times.append(now)
                        _latency_silent.discard(site)
                    else:
                        _latency_silent.add(site)
                        print(f"[LATENCY SILENT] {site} {round(resp_time, 2)}s — без сообщения ({why})")
                    last_latency_map[site] = True
                elif pending is None and resp_time > LATENCY_ALERT_THRESHOLD_SECONDS:
                    _latency_streak[site] = (1, datetime.datetime.now())
                    print(f"[LATENCY PENDING] {site} {round(resp_time, 2)}s — начало, подтверждение "
                          f"1/{LATENCY_CONFIRM_CHECKS}")
            elif resp_time <= LATENCY_RECOVERY_THRESHOLD_SECONDS and \
                    _latency_recovery_streak.get(site, 0) + 1 < LATENCY_RECOVERY_CHECKS:
                # Одна быстрая проверка задержку не закрывает — ждём подтверждения.
                _latency_recovery_streak[site] = _latency_recovery_streak.get(site, 0) + 1
                print(f"[LATENCY RECOVERY PENDING] {site} {round(resp_time, 2)}s — "
                      f"{_latency_recovery_streak[site]}/{LATENCY_RECOVERY_CHECKS}")
            elif resp_time <= LATENCY_RECOVERY_THRESHOLD_SECONDS:
                _latency_recovery_streak.pop(site, None)
                if site in _latency_silent:
                    # О задержке не сообщали — и о её окончании не сообщаем.
                    _latency_silent.discard(site)
                    _latency_started.pop(site, None)
                    _latency_max.pop(site, None)
                    _db_latency_end(site, "recovered")
                    last_latency_map[site] = False
                    print(f"[LATENCY END] {site} recovered (без сообщения)")
                    return
                started = _latency_started.pop(site, None)
                _latency_max.pop(site, None)
                db_minutes = _db_latency_end(site, "recovered")
                msg = f"⚡️ СКОРОСТЬ ВОССТАНОВЛЕНА! {site}: {round(resp_time, 2)} сек."
                if started is not None:
                    msg += f" (Задержка длилась: {_downtime_minutes(started_at=started)} мин.)"
                elif db_minutes:
                    msg += f" (Задержка длилась: {db_minutes} мин.)"
                ok = send_tg_msg(msg)
                last_latency_map[site] = False
            else:
                # Медленный ответ во время задержки сбрасывает подтверждение восстановления.
                _latency_recovery_streak.pop(site, None)
                if resp_time > _latency_max.get(site, 0):
                    _latency_max[site] = resp_time
                    _db_latency_update(site, resp_time)
    except Exception as e:
        print(f"[ERR] {site}: {e}")


def _process_self_monitoring_result(site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid,
                                    last_status, fail_count, last_latency_map, first_fail_time):
    """Self-monitoring: алерт + инцидент только при пороге 10 мин.
    Скриншот в фоне — не блокирует worker."""
    try:
        SM_THRESHOLD = 10
        if curr_status != 200:
            was_up = last_status.get(site, 200) == 200
            fail_count[site] = fail_count.get(site, 0) + 1

            if fail_count[site] == 1:
                first_fail_time[site] = datetime.datetime.now()
                print(f"[SM FIRST FAIL] {site} at {first_fail_time[site]}")

            if fail_count[site] >= SM_THRESHOLD and was_up:
                # Порог 10 мин превышен — инцидент + алерт
                incident_start = first_fail_time.get(site) or datetime.datetime.now()
                print(f"[SM INCIDENT START] {site} (start: {incident_start})")
                _db_incident_start(site, curr_status, ssl_chain_valid, incident_start)
                print(f"[SM ALERT TRIGGER] {site} fail={fail_count[site]} thr={SM_THRESHOLD}")
                ok = send_tg_msg(f"🚨 [SELF-MONITORING] DOWN: {site} (Код: {curr_status})")
                print(f"[SM ALERT RESULT] DOWN {'OK' if ok else 'FAIL'}")
                _send_screenshot_async(site, f"📸 [SM] Скриншот при падении: {site}")
                last_status[site] = curr_status
                _invalidate_dashboard_cache()
            elif fail_count[site] > SM_THRESHOLD:
                _db_incident_update(site, curr_status, ssl_chain_valid)

            with BATCH_LOCK:
                batch_buffer.append((site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid))
                if len(batch_buffer) >= BATCH_SIZE:
                    _flush_batch_unlocked()
        else:
            with BATCH_LOCK:
                batch_buffer.append((site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid))
                if len(batch_buffer) >= BATCH_SIZE:
                    _flush_batch_unlocked()

            fc = fail_count.get(site, 0)
            resolved_min = None
            if fc >= SM_THRESHOLD or last_status.get(site, 200) != 200:
                resolved_min = _db_incident_resolve(site)

            if last_status.get(site, 200) != 200:
                duration = _downtime_minutes(resolved_min, first_fail_time.get(site), fc)
                print(f"[SM ALERT] {site} UP after {duration} min")
                ok = send_tg_msg(f"✅ [SELF-MONITORING] UP: {site} (Был недоступен: {duration} мин.)")
                print(f"[SM ALERT RESULT] UP {'OK' if ok else 'FAIL'}")
                _send_screenshot_async(site, f"📸 [SM] Скриншот при восстановлении: {site}")
                _invalidate_dashboard_cache()

            last_status[site] = 200
            fail_count[site] = 0
            first_fail_time.pop(site, None)
    except Exception as e:
        print(f"[SM ERR] {site}: {e}")


# Состояние HTTP-воркера по сайтам; общее с ручным закрытием инцидента (monitor.37).
_WORKER_STATE = {"last_status": {}, "fail_count": {}, "last_latency_map": {}, "first_fail_time": {}}
_SITE_STATE_LOCK = threading.RLock()


def _db_mark_site_up(site):
    """Панель сразу показывает сайт Online после ручного закрытия; история проверок не меняется."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE latest_status
            SET status = 200, check_error = NULL, check_details = NULL, timestamp = NOW()
            WHERE site = %s
        """, (site,))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[MANUAL UP ERR] latest_status {site}: {type(e).__name__}: {e}")


def manual_resolve_incident(incident_id):
    """Ручное закрытие инцидента = внеочередная проверка с результатом «сайт доступен».

    Срабатывает всё, что при обычном восстановлении: закрываются инциденты сайта, уходит
    Telegram «✅ UP» с длительностью простоя и скриншотом, письмо о восстановлении в цепочке
    письма об инциденте, сбрасываются счётчики сбоев, панель показывает Online. Если следующая
    плановая проверка снова не пройдёт, отсчёт сбоев начинается заново по обычным правилам
    (порог, новый инцидент, DOWN). Возвращает имя сайта или None, если инцидент не открыт.
    """
    with _SITE_STATE_LOCK:
        closed = _db_incident_resolve_by_id(incident_id)
        if not closed:
            return None
        site, duration_min = closed
        other_min = _db_incident_resolve(site)  # другие открытые инциденты сайта, если есть
        candidates = [m for m in (duration_min, other_min) if isinstance(m, int)]
        st = _WORKER_STATE
        first = st["first_fail_time"].get(site)
        duration = _downtime_minutes(max(candidates) if candidates else None, first,
                                     st["fail_count"].get(site, 0))
        is_self = site in SELF_MONITORING_SITES
        print(f"[MANUAL UP] {site} incident #{incident_id} closed in admin, downtime {duration} min")
        _latency_streak.pop(site, None)
        if not is_self:
            _email_observe(site, 200, None, {"source": "manual"}, st["first_fail_time"])
        prefix = "[SELF-MONITORING] " if is_self else ""
        ok = send_tg_msg(f"✅ {prefix}UP: {site} (Был недоступен: {duration} мин.) "
                         f"— инцидент закрыт вручную")
        print(f"[ALERT RESULT] {site} MANUAL UP send_tg_msg={'OK' if ok else 'FAIL'}")
        _send_screenshot_async(site, f"📸 Скриншот при ручном закрытии инцидента: {site}")
        st["last_status"][site] = 200
        st["fail_count"][site] = 0
        st["first_fail_time"].pop(site, None)
        _db_mark_site_up(site)
    _invalidate_dashboard_cache()
    return site


def check_worker():
    """Фоновый воркер: быстрые HTTP-проверки каждую минуту. SSL+WHOIS — отдельный воркер."""
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    print("[WORKER START] check_worker started")

    global SITES, KEY_SITES, STDO_SITES, EXTERNAL_SITES
    global TG_ALERTS_ENABLED, TG_SSL_REPORT_ENABLED
    global EMAIL_ALERTS_ENABLED, EMAIL_ALERT_CFG, EMAIL_SITE_CATEGORY
    _seed_email_alerter()
    # Состояние общее с ручным закрытием инцидента в админке (monitor.37).
    last_status = _WORKER_STATE["last_status"]
    fail_count = _WORKER_STATE["fail_count"]
    last_latency_map = _WORKER_STATE["last_latency_map"]
    first_fail_time = _WORKER_STATE["first_fail_time"]
    for _d in (last_status, fail_count, last_latency_map, first_fail_time):
        _d.clear()
    # Открытые задержки из БД: после перезапуска задержка не теряется и её длительность известна.
    restored_latency = _db_latency_open()
    if restored_latency:
        print(f"[LATENCY] restored open latency for {len(restored_latency)} sites")
    # Окно по сайту и часовой лимит переживают перезапуск: повторной лавины после рестарта нет.
    for _site, _t in _db_latency_recent_alerts(LATENCY_SITE_COOLDOWN_MINUTES).items():
        _latency_last_alert[_site] = _t
        _latency_alert_times.append(_t)

    # Инициализация self-monitoring состояния
    for site in SELF_MONITORING_SITES:
        last_status[site] = 200
        fail_count[site] = 0
        last_latency_map[site] = False

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    while True:
        t_start = time.time()
        try:
            # Обновляем список сайтов из БД каждый цикл
            SITES, _categories, thresholds, ssl_verify_map, cm_enabled_map, timeout_map = load_active_sites()
            # Build legacy vars for backward compat
            KEY_SITES = _categories.get('key', [])
            STDO_SITES = _categories.get('stdo', [])
            EXTERNAL_SITES = _categories.get('external', [])
            # Build content match set: all sites from categories with content_match_enabled
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT id FROM site_categories WHERE content_match_enabled = TRUE")
            cm_cats = [r[0] for r in cur.fetchall()]
            cur.close()
            conn.close()
            global _cm_sites_set
            _cm_sites_set = set()
            for cat_id in cm_cats:
                _cm_sites_set.update(_categories.get(cat_id, []))
            # Фильтруем по content_match_enabled на уровне сайта
            _cm_sites_set = {s for s in _cm_sites_set if cm_enabled_map.get(s, True)}
            # Обновляем настройки (content match pattern + флаги Telegram)
            global _content_match_pattern, _content_match_regex
            settings = load_settings()
            new_pattern = settings.get('content_match_pattern', 'sibur|сибур')
            if new_pattern != _content_match_pattern:
                try:
                    _content_match_regex = re.compile(new_pattern, re.IGNORECASE)
                    _content_match_pattern = new_pattern
                    print(f"[WORKER] Content match updated: {new_pattern}")
                except re.error as e:
                    print(f"[WORKER] Invalid content match pattern: {e}")
            # Флаги Telegram-оповещений (изменения применяются на лету, без рестарта)
            TG_ALERTS_ENABLED = str(settings.get('tg_alerts_enabled', 'true')).lower() == 'true'
            TG_SSL_REPORT_ENABLED = str(settings.get('tg_ssl_report_enabled', 'true')).lower() == 'true'
            EMAIL_ALERTS_ENABLED = str(settings.get('email_alerts_enabled', 'true')).lower() == 'true'
            try:
                EMAIL_ALERT_CFG, EMAIL_SITE_CATEGORY = load_email_alert_config()
            except Exception as e:
                print(f"[WORKER] E-mail alert config not loaded, keeping previous: {e}")
            # Защита: если thresholds пустой (например, БД пустая), fallback на 5
            if not thresholds and SITES:
                thresholds = {s: 5 for s in SITES}
                print(f"[WORKER] thresholds empty, fallback to 5 for all {len(SITES)} sites")
            # Инициализируем состояние для новых сайтов
            with _SITE_STATE_LOCK:
                for site in SITES:
                    if site not in last_status:
                        last_status[site] = 200
                        fail_count[site] = 0
                        last_latency_map[site] = site in restored_latency
                        if site in restored_latency:
                            _latency_started[site] = restored_latency.pop(site)
                # Убираем удаленные сайты
                for site in list(last_status.keys()):
                    if site not in SITES and site not in SELF_MONITORING_SITES:
                        del last_status[site]
                        del fail_count[site]
                        _close_latency_silently(site, last_latency_map, "removed")
                        del last_latency_map[site]

            # SITES loaded from DB
            print(f"[WORKER] {len(SITES)} sites loaded, {len(_categories)} categories, thresholds={len(thresholds)} sites at {datetime.datetime.now(TZ_MOSCOW).strftime('%H:%M:%S')}")
            if not SITES:
                print("[WORKER WARN] SITES is empty! Check monitored_sites table and is_active flags.")
            else:
                print(f"[WORKER] Sites: {SITES[:5]}... (total {len(SITES)})")

            # Быстрые HTTP-проверки обычных сайтов
            # Пока защита сайта режет трафик монитора, прямой запрос ждёт дольше (monitor.36).
            results = loop.run_until_complete(check_all_sites(
                SITES, ssl_verify_map,
                waf_mode.mode.timeouts(timeout_map, DEFAULT_HTTP_TIMEOUT)))
            direct_results = results
            async def with_external_fallback():
                async with aiohttp.ClientSession() as external_session:
                    rows = await external_checker.apply(
                        external_session, results, ssl_verify_map,
                        _cm_sites_set, _content_match_regex)
                    # Третий источник: check-host.net, если доступность всё ещё не подтверждена.
                    return await checkhost_checks.checker.apply(
                        external_session, rows, _cm_sites_set)
            results = loop.run_until_complete(with_external_fallback())
            waf_mode.mode.observe(direct_results, results, timeout_map, DEFAULT_HTTP_TIMEOUT)
            http_time = round(time.time() - t_start, 1)
            print(f"[WORKER] HTTP checks done: {len(results)} sites in {http_time}s")

            # Проверка доступности самого приложения; HTTP 401 также означает Online.
            self_results = loop.run_until_complete(check_self_monitoring())
            print(f"[WORKER] Self-monitoring: {len(self_results)} sites")

            # Читаем SSL/WHOIS из latest_status
            conn = get_db_connection()
            cur = conn.cursor(cursor_factory=DictCursor)
            cur.execute("SELECT site, ssl_days, domain_days, ssl_chain_valid FROM latest_status")
            latest_data = {r['site']: r for r in cur.fetchall()}
            cur.close()
            conn.close()

            # Массовая задержка (сеть/мониторинг) — до обработки сайтов.
            _latency_observe_cycle(results)

            # Обработка обычных сайтов
            for result in results:
                site, curr_status, resp_time, check_error = result[:4]
                check_details = result[4] if len(result) > 4 else {}
                ssl_d, dom_d, ssl_chain_valid = _get_ssl_whois_data(site, latest_data)
                # Site check complete; ручное закрытие инцидента не пересекается с обработкой.
                with _SITE_STATE_LOCK:
                    _process_site_result(site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid,
                                         last_status, fail_count, last_latency_map, thresholds,
                                         first_fail_time, check_error=check_error,
                                         check_details=check_details)

            # Обработка self-monitoring сайтов (алерты с порогом 10 мин)
            for site, curr_status, resp_time, ssl_d, dom_d, ssl_chain_valid in self_results:
                with _SITE_STATE_LOCK:
                    _process_self_monitoring_result(site, curr_status, resp_time, ssl_d, dom_d,
                                                    ssl_chain_valid, last_status, fail_count,
                                                    last_latency_map, first_fail_time)

            flush_batch()
            _persist_tls_marks(SITES)
            _update_worker_heartbeat()
            failed_now = sum(1 for _, st, *_ in results if st != 200)
            cycle_time = round(time.time() - t_start, 1)
            print(f"[CHECK SUMMARY] checked={len(results)} failed={failed_now} cycle_time={cycle_time}s {_memory_usage_note()}")
            # Дублируем причины рядом со сводкой: они останутся видны в хвосте логов.
            for result in results:
                site, status, elapsed, reason = result[:4]
                if reason:
                    print(f"[CHECK SUMMARY ERROR] {site}: status={status} "
                          f"elapsed={elapsed:.2f}s reason={reason}", flush=True)

        except Exception as e:
            print(f"[WORKER ERROR] {type(e).__name__}: {e}")

        # Динамический sleep: гарантируем ровно 60 сек между стартами циклов
        elapsed = time.time() - t_start
        sleep_time = max(0, 60 - elapsed)
        print(f"[WORKER] Sleeping {round(sleep_time,1)}s (elapsed={round(elapsed,1)}s)")
        time.sleep(sleep_time)


def _load_ssl_check_sites():
    """Read the SSL roster independently of the HTTP worker's startup timing."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT site, COALESCE(ssl_verify, TRUE)
                FROM monitored_sites
                WHERE is_active = TRUE
                ORDER BY site
            """)
            return list(cur.fetchall())
    finally:
        conn.close()


def ssl_whois_worker():
    """Отдельный воркер: SSL + WHOIS проверки раз в 4 часа (медленные операции)"""
    print("[SSL WORKER START] ssl_whois_worker started")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    pending_retry = set()
    next_full = 0.0
    while True:
        now = time.time()
        full = now >= next_full
        try:
            if not full and not pending_retry:
                time.sleep(max(1.0, min(SSL_RETRY_SECONDS, next_full - now)))
                continue
            t_start = time.time()
            print(f"[SSL WORKER] Starting {'SSL+WHOIS' if full else 'SSL retry'} checks at "
                  f"{datetime.datetime.now(TZ_MOSCOW).strftime('%H:%M:%S')}")

            # Не используем SITES: при старте HTTP-поток может ещё не загрузить БД.
            # Активные self-monitoring записи также входят в эту выборку.
            try:
                ssl_sites = _load_ssl_check_sites()
                print(f"[SSL WORKER] Loaded {len(ssl_sites)} active sites from database")
            except Exception as e:
                print(f"[SSL WORKER] DB error loading settings: {e}")
                print("[SSL WORKER] Skipping cycle — will retry in 60 sec")
                time.sleep(60)
                continue

            if not full:
                ssl_sites = [(s_, v_) for s_, v_ in ssl_sites if s_ in pending_retry]
            retry_next = set()
            for site, verify_ssl in ssl_sites:
                if _ssl_check_and_save(site, verify_ssl, with_whois=full):
                    retry_next.add(site)
                time.sleep(0.5)  # Небольшая пауза между сайтами
            pending_retry = retry_next
            if full:
                next_full = t_start + SSL_FULL_CYCLE_SECONDS

            elapsed = round(time.time() - t_start, 1)
            print(f"[SSL WORKER] Completed in {elapsed}s; без данных: {len(pending_retry)} "
                  f"(повтор через {SSL_RETRY_SECONDS // 60} мин)", flush=True)

        except Exception as e:
            print(f"[SSL WORKER ERROR] {e}")
            if full:
                next_full = time.time() + SSL_RETRY_SECONDS

        time.sleep(SSL_RETRY_SECONDS if pending_retry or not full else 1)


def _ssl_check_and_save(site, verify_ssl, with_whois=True):
    """SSL (+WHOIS) одного сайта и запись в БД. True — данных SSL нет, нужен повтор.
    Пустой результат не затирает последний известный срок: запоминается причина."""
    domain_only = site.split('/')[0]
    try:
        ssl_d, ssl_chain_valid = _check_ssl_with_fallback(domain_only, site, verify_ssl=verify_ssl)
    except Exception as exc:
        ssl_d, ssl_chain_valid = -1, None
        _ssl_notes[domain_only] = f"Ошибка проверки SSL ({type(exc).__name__})"
    note = ssl_note(domain_only) if ssl_d < 0 else None
    missing = verify_ssl and ssl_d < 0 and ssl_chain_valid is None
    dom_d = None
    if with_whois:
        try:
            dom_d = _check_whois_sync(domain_only)
        except Exception:
            dom_d = -1
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        if missing:
            # Сайт временно недоступен для SSL-проверки: срок и цепочку не сбрасываем.
            cur.execute("""
                INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days,
                                           ssl_chain_valid, ssl_note, timestamp)
                VALUES (%s, 200, 0.5, -1, COALESCE(%s, -1), NULL, %s, NOW())
                ON CONFLICT (site) DO UPDATE SET
                    domain_days = COALESCE(%s, latest_status.domain_days),
                    ssl_note = EXCLUDED.ssl_note
            """, (site, dom_d, note, dom_d))
        else:
            cur.execute("""
                UPDATE logs
                SET ssl_days = %s, domain_days = COALESCE(%s, domain_days), ssl_chain_valid = %s
                WHERE site = %s
                  AND timestamp = (SELECT MAX(timestamp) FROM logs WHERE site = %s)
            """, (ssl_d, dom_d, ssl_chain_valid, site, site))
            cur.execute("""
                INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days,
                                           ssl_chain_valid, ssl_note, timestamp)
                VALUES (%s, 200, 0.5, %s, COALESCE(%s, -1), %s, %s, NOW())
                ON CONFLICT (site) DO UPDATE SET
                    ssl_days = EXCLUDED.ssl_days,
                    domain_days = COALESCE(%s, latest_status.domain_days),
                    ssl_chain_valid = EXCLUDED.ssl_chain_valid,
                    ssl_note = EXCLUDED.ssl_note,
                    timestamp = EXCLUDED.timestamp
            """, (site, ssl_d, dom_d, ssl_chain_valid, note, dom_d))
        if verify_ssl and domain_only in tls_chain.tls_state:
            cur.execute("UPDATE latest_status SET ssl_self_signed = %s WHERE site = %s",
                        (tls_chain.is_self_signed(domain_only), site))
        conn.commit()
        cur.close()
        conn.close()
        _invalidate_dashboard_cache()
        print(f"[SSL RESULT] {site}: ssl_days={ssl_d} chain_valid={ssl_chain_valid} "
              f"enabled={verify_ssl} note={note or '-'} saved=true", flush=True)
    except Exception as e:
        print(f"[SSL WORKER] Failed to save SSL/WHOIS for {site}: {e}")
    return missing



# ============================================================================
# DAILY REPORT WORKER
# ============================================================================
def _send_daily_ssl_report():
    """Формирует отчёт по свежим SSL-проверкам, а не по кэшу latest_status."""
    if not TG_SSL_REPORT_ENABLED:
        return

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT site
                FROM monitored_sites
                WHERE is_active = TRUE AND site_group != 'self'
                  AND COALESCE(ssl_verify, TRUE) = TRUE
                ORDER BY site
            """)
            sites = [row[0] for row in cur.fetchall()]
    finally:
        conn.close()

    ssl_alerts = []
    for site in sites:
        # Не ждём медленного WHOIS-цикла и не выдаём старое ssl_days за свежее.
        try:
            ssl_days, chain_valid = _check_ssl_with_fallback(site.split('/')[0], site)
        except Exception as exc:
            print(f"[SSL REPORT SKIP] {site}: check failed ({type(exc).__name__})",
                  flush=True)
            continue
        if ssl_days is not None and 0 <= ssl_days <= 20:
            ssl_alerts.append(f"🔒 {site} — осталось {ssl_days}д.")
        elif ssl_days is None or ssl_days < 0:
            reason = ("ошибка проверки сертификата"
                      if chain_valid is False else "не удалось проверить сертификат")
            print(f"[SSL REPORT SKIP] {site}: {reason}; актуальный срок неизвестен.",
                  flush=True)

    sections = []
    if ssl_alerts:
        sections.append("🔔 Утренний отчет по SSL (20 дней и менее):\n\n"
                        + "\n".join(ssl_alerts))
    if sections:
        # Telegram ограничивает текст сообщения 4096 символами.
        message = "\n\n".join(sections)
        chunk = ""
        for line in message.splitlines(keepends=True):
            if len(chunk) + len(line) > 4000:
                if chunk:
                    send_tg_msg(chunk.rstrip(), category='ssl_report')
                chunk = ""
            # Защита также от одной необычно длинной строки.
            while len(line) > 4000:
                send_tg_msg(line[:4000], category='ssl_report')
                line = line[4000:]
            chunk += line
        if chunk:
            send_tg_msg(chunk.rstrip(), category='ssl_report')


def daily_report_worker():
    """Рассылка отчёта по SSL в 09:00 МСК (отключается флагом tg_ssl_report_enabled)"""
    while True:
        now = datetime.datetime.now(TZ_MOSCOW)
        if now.hour == 9 and now.minute == 0:
            try:
                _send_daily_ssl_report()
            except Exception as e:
                print(f"[SSL REPORT ERROR] {type(e).__name__}: {e}")
            # Не повторяем попытку в ту же минуту, в том числе после ошибки.
            time.sleep(61)
        time.sleep(30)


def _send_release_digest(now=None):
    """Сводка релизов за день; отправляется один раз, только если релизы были."""
    now = now or datetime.datetime.now(TZ_MOSCOW)
    day = now.date()
    key = f"release_digest_{day.isoformat()}"
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT value FROM app_meta WHERE key = %s", (key,))
        if cur.fetchone():
            return None
        text = release_digest.build_digest(release_digest.load_releases(), day)
        if text is None:
            print(f"[RELEASE DIGEST] {day}: релизов не было, сводка не отправляется", flush=True)
            state = "no_releases"
        else:
            sent = send_tg_msg(text, category='release_digest')
            state = "sent" if sent else None
            print(f"[RELEASE DIGEST] {day}: отправлено={bool(sent)}", flush=True)
        if state:
            cur.execute("INSERT INTO app_meta (key, value) VALUES (%s, %s) "
                        "ON CONFLICT (key) DO NOTHING", (key, state))
            conn.commit()
        return text
    finally:
        conn.close()


def release_digest_worker():
    """23:30 МСК — сводка изменений за день в Telegram (если были релизы)."""
    while True:
        now = datetime.datetime.now(TZ_MOSCOW)
        if release_digest.due(now):
            try:
                _send_release_digest(now)
            except Exception as e:
                print(f"[RELEASE DIGEST ERROR] {type(e).__name__}: {e}", flush=True)
            time.sleep(300)  # повтор при ошибке отправки — не чаще раза в 5 минут
        else:
            time.sleep(30)


# ============================================================================
# ROTATION WORKER (Этап 1)
# ============================================================================
def db_maintenance_worker():
    """Регулярное обслуживание checks_agg: ежедневно VACUUM (ANALYZE) в 03:20 МСК,
    по воскресеньям VACUUM FULL в 04:30 МСК (см. db_maintenance). После ошибки —
    повтор не раньше чем через 30 минут."""
    time.sleep(300)  # стартовое обслуживание выполняет поток cache-warmup
    retry_after = 0.0
    while True:
        if time.monotonic() >= retry_after:
            try:
                action = db_maintenance.run_if_due(get_db_connection, datetime.datetime.now(TZ_MOSCOW))
                if action:
                    retry_after = time.monotonic() + 1800
            except Exception as e:
                print(f"[DB MAINT ERROR] {type(e).__name__}: {e}", flush=True)
                retry_after = time.monotonic() + 1800
        time.sleep(60)


def rotation_worker():
    """Ежедневная ротация логов в 03:00 МСК + создание партиций"""
    while True:
        now = datetime.datetime.now(TZ_MOSCOW)
        if now.hour == 3 and now.minute == 0:
            try:
                ensure_partitions()
                rotate_logs(retention_days=30)
                print(f"Ротация логов выполнена: {now}")
                time.sleep(61)
            except Exception as e:
                print(f"Ошибка ротации: {e}")
        time.sleep(60)


# ============================================================================
# STARTUP
# ============================================================================
@app.on_event("startup")
async def startup_event():
    # Неблокирующий запуск тяжёлых операций в отдельных потоках
    print(f"[STARTUP] version={APP_VERSION} Starting init_db, backfill, workers...", flush=True)
    await asyncio.to_thread(init_db)
    # Cleanup self-monitoring — одноразовый (после миграции self-monitoring в отдельную группу)
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT value FROM app_meta WHERE key = 'sm_cleanup_v1'")
        if not cur.fetchone():
            cur.execute("DELETE FROM incidents WHERE site = ANY(%s)", (SELF_MONITORING_SITES,))
            cur.execute("DELETE FROM checks_agg WHERE site = ANY(%s)", (SELF_MONITORING_SITES,))
            cur.execute("DELETE FROM logs WHERE site = ANY(%s)", (SELF_MONITORING_SITES,))
            for s in SELF_MONITORING_SITES:
                cur.execute("""
                    INSERT INTO logs (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp)
                    VALUES (%s, 200, 0.5, -1, -1, NULL, NOW())
                """, (s,))
            cur.execute("INSERT INTO app_meta (key, value) VALUES ('sm_cleanup_v1', 'done') ON CONFLICT (key) DO NOTHING")
            conn.commit()
            print("[STARTUP] Self-monitoring cleanup done (one-time)")
        # Обновление content match паттерна при старте (v2: +spnego/auth words)
        try:
            new_pattern_v2 = 'sibur|сибур|логин|пароль|login|username|password|вход|войти|auth|authorization|транспорт|заказ|spnego|configured|browser|401|unauthorized|refresh'
            cur.execute("""
                UPDATE app_settings SET value = %s
                WHERE key = 'content_match_pattern' AND value NOT LIKE '%%spnego%%'
            """, (new_pattern_v2,))
            if cur.rowcount > 0:
                print(f"[STARTUP] Content match pattern updated to v2 ({cur.rowcount} rows)")
            conn.commit()
        except Exception as e:
            print(f"[STARTUP WARN] Pattern update: {e}")
        # Миграция: добавить portal-rd.rusproject.ru если отсутствует
        try:
            cur.execute("SELECT 1 FROM monitored_sites WHERE site = 'portal-rd.rusproject.ru'")
            if not cur.fetchone():
                cur.execute("""
                    INSERT INTO monitored_sites (site, site_group, alert_threshold, is_active)
                    VALUES ('portal-rd.rusproject.ru', 'external', 2, TRUE)
                    ON CONFLICT DO NOTHING
                """)
                conn.commit()
                print("[STARTUP] Added portal-rd.rusproject.ru to monitored_sites")
        except Exception as e:
            print(f"[STARTUP WARN] portal-rd migration: {e}")
        # Fix: set ssl_verify=FALSE for known SSL-problematic sites
        try:
            for s in ['lsdts.sibur.ru', 'extar.sibur.ru', 'portal-rd.rusproject.ru']:
                cur.execute("""
                    UPDATE monitored_sites 
                    SET ssl_verify = FALSE
                    WHERE site = %s AND (ssl_verify IS NULL OR ssl_verify = TRUE)
                """, (s,))
                if cur.rowcount > 0:
                    print(f"[STARTUP] Fixed ssl_verify=FALSE for '{s}'")
            conn.commit()
        except Exception as e:
            print(f"[STARTUP WARN] SSL/CM fix: {e}")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[STARTUP WARN] Self-monitoring cleanup: {e}")
    # Invalidate cache + backfill on startup
    _invalidate_dashboard_cache()
    print("[STARTUP] Dashboard cache invalidated")
    await asyncio.to_thread(backfill_checks_agg)
    await asyncio.to_thread(_backfill_incidents)
    # Cleanup: закрыть "висящие" unresolved инциденты + удалить stale latest_status
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        # 1. Закрыть инциденты для сайтов, которые сейчас Online
        cur.execute("""
            UPDATE incidents
            SET end_time = NOW(),
                duration_min = GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT),
                resolved = TRUE
            WHERE resolved = FALSE
              AND site IN (
                  SELECT site FROM latest_status WHERE status = 200 OR status = 401
              )
        """)
        if cur.rowcount > 0:
            print(f"[STARTUP] Closed {cur.rowcount} stale unresolved incidents for online sites")
        # Never close sharefile incidents by hostname alone. A fresh successful
        # direct/external result is required, just like for every other site.
        # 3. Закрыть инциденты для удалённых/неактивных сайтов
        cur.execute("""
            UPDATE incidents
            SET end_time = NOW(),
                duration_min = GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT),
                resolved = TRUE
            WHERE resolved = FALSE
              AND site NOT IN (SELECT site FROM monitored_sites WHERE is_active = TRUE)
        """)
        if cur.rowcount > 0:
            print(f"[STARTUP] Closed {cur.rowcount} incidents for deleted/inactive sites")
        # 4. Удалить stale записи из latest_status для неактивных/удалённых сайтов
        cur.execute("""
            DELETE FROM latest_status
            WHERE site NOT IN (SELECT site FROM monitored_sites WHERE is_active = TRUE)
              AND site <> ALL(%s)
        """, (SELF_MONITORING_SITES,))
        if cur.rowcount > 0:
            print(f"[STARTUP] Removed {cur.rowcount} stale records from latest_status")
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[STARTUP WARN] Stale incident cleanup: {e}")

    threading.Thread(target=check_worker, daemon=True).start()
    threading.Thread(target=ssl_whois_worker, daemon=True).start()
    threading.Thread(target=daily_report_worker, daemon=True).start()
    threading.Thread(target=rotation_worker, daemon=True).start()
    threading.Thread(target=db_maintenance_worker, name="db-maintenance", daemon=True).start()
    threading.Thread(target=release_digest_worker, daemon=True).start()
    threading.Thread(target=_warm_dashboard_caches, name="cache-warmup", daemon=True).start()
    global _loop_lag_task
    _loop_lag_task = asyncio.create_task(_loop_lag_watchdog())
    # Временный диагностический проход: отдельный поток, без записи рабочих результатов.
    if os.getenv("NETWORK_DIAGNOSTICS_ENABLED", "1") == "1":
        threading.Thread(target=run_diagnostics, name="network-diagnostics", daemon=True).start()
    # Telegram config check
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("[WARN] TELEGRAM_TOKEN or TELEGRAM_CHAT_ID not set — alerts disabled")
    else:
        print(f"[OK] Telegram configured: chat_id={TELEGRAM_CHAT_ID[:5]}... (len={len(TELEGRAM_CHAT_ID)}), token_len={len(TELEGRAM_TOKEN)}")

# ============================================================================
# ENDPOINTS
# ============================================================================
@app.get('/favicon.ico', include_in_schema=False)
def favicon():
    file_path = 'favicon.ico'
    if os.path.exists(file_path):
        return FileResponse(file_path)
    return Response(status_code=204)


def check_screenshot_rate(site: str) -> bool:
    """Rate limit: 1 скриншот на сайт раз в 30 секунд"""
    now = time.time()
    with _screenshot_rate_lock:
        last = _screenshot_rate_limit.get(site, 0)
        if now - last < 30:
            return False
        _screenshot_rate_limit[site] = now
        return True


@app.get("/test-screen/{site_name:path}")
async def test_screen(site_name: str, auth: bool = Depends(check_auth)):
    if site_name not in SITES and site_name not in SELF_MONITORING_SITES:
        return JSONResponse(
            {"status": "error", "msg": "Сайт не найден в списке"},
            status_code=404
        )

    if not check_screenshot_rate(site_name):
        return JSONResponse(
            {"status": "error", "msg": "Rate limit: повторите через 30 сек"},
            status_code=429
        )

    shot = await asyncio.to_thread(take_screenshot_fast, site_name)
    if shot:
        send_tg_msg(f"🧪 Тестовый скриншот: {site_name}", shot, category='manual')
        return {"status": "success", "msg": f"Скриншот {site_name} отправлен в ТГ"}

    return JSONResponse(
        {"status": "error", "msg": "Ошибка Playwright (таймаут или доступ)"},
        status_code=500
    )


@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request, admin_session: str = Cookie(None)):
    """Страница входа в админ-панель; при действующей сессии — сразу в админку"""
    if _admin_session_ok(request, admin_session):
        return RedirectResponse("/admin/page", status_code=303)
    return """<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Вход — Управление</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #f8fafc; padding: 20px; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-box { background: white; padding: 40px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); width: 320px; }
        h2 { color: #00717a; margin: 0 0 20px; }
        input { width: 100%; padding: 12px; margin: 8px 0; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 14px; box-sizing: border-box; }
        button { width: 100%; padding: 12px; background: #00717a; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; margin-top: 10px; }
        button:hover { background: #005f66; }
        .error { color: #dc2626; font-size: 13px; margin-top: 8px; display: none; }
    </style></head><body>
    <div class="login-box">
        <h2>🔐 Управление</h2>
        <input type="password" id="pwd" placeholder="Пароль" onkeypress="if(event.key==='Enter')doLogin()">
        <button onclick="doLogin()">Войти</button>
        <div id="err" class="error">Неверный пароль</div>
    </div>
    <script>
    async function doLogin() {
        const pwd = document.getElementById('pwd').value;
        const r = await fetch('/admin/auth', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({password: pwd})});
        if (r.ok) { location.href = '/admin/page'; }
        else { document.getElementById('err').style.display = 'block'; }
    }
    </script></body></html>"""


@app.post("/admin/auth")
def admin_login_handler(request: Request, response: Response, body=Depends(_json_body)):
    """Проверка пароля для админ-панели"""
    try:
        data = _json_data(body)
        pwd = data.get("password", "")
        if _admin_password_ok(pwd):
            session_auth.issue(request, "admin", ADMIN_PASSWORD_HASH)
            return {"status": "ok"}
        return JSONResponse({"status": "error", "msg": "Invalid password"}, status_code=401)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/admin/page", response_class=HTMLResponse)
def admin_page(request: Request, response: Response, admin_session: str = Cookie(None)):
    """Страница управления сайтами (требует admin-пароль) + Self Monitoring"""
    if not _admin_session_ok(request, admin_session):
        # HTML-редирект + удаление возможной stale cookie с secure=True
        return HTMLResponse("""<script>document.cookie='admin_session=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/;';location.href='/admin/login';</script>""")
    try:
        return _admin_page_inner(request, response)
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        print(f"[ADMIN PAGE FATAL] {e}\n{tb}")
        return HTMLResponse(f"""<html><body style="padding:20px;font-family:monospace"><h2 style="color:#dc2626">Ошибка: {e}</h2><pre style="background:#fee2e2;padding:15px;border-radius:8px;overflow:auto">{tb}</pre><p><a href="/">← Назад</a></p></body></html>""", status_code=500)

def _admin_page_inner(request, response):
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("SELECT site, site_group, is_active, alert_threshold, ssl_verify, content_match_enabled, http_timeout_seconds, email_alert_enabled, email_alert_to, email_alert_after_min, email_alert_on_down, email_alert_on_up, created_at FROM monitored_sites WHERE site_group != 'self' ORDER BY site_group, site")
        rows = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT id, label FROM site_categories ORDER BY sort_order")
        cat_rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
    except Exception as e:
        import traceback
        print(f"[ADMIN PAGE DB ERROR] {e}")
        traceback.print_exc()
        rows = []
        cat_rows = []

    H = []
    # Pass categories to JS for dynamic badge rendering
    cat_json = json.dumps({c['id']: c['label'] for c in cat_rows})
    H.append(f"""<html><head><meta charset="UTF-8"><title>Управление сайтами</title>
    <script>window._adminCategories = {cat_json};</script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>""")
    H.append("""        body { font-family: 'Segoe UI', sans-serif; background: #f8fafc; padding: 20px; color: #1e293b; }")
        .container { max-width: 1200px; margin: auto; background: white; padding: 25px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h1 { color: #00717a; margin: 0 0 20px; }
        .tabs { display: flex; gap: 8px; margin-bottom: 15px; border-bottom: 2px solid #e2e8f0; padding-bottom: 10px; }
        .tab-btn { padding: 10px 20px; border: none; background: #e2e8f0; border-radius: 6px; cursor: pointer; font-weight: bold; }
        .tab-btn.active { background: #00717a; color: white; }
        .tab-content { display: none; }
        .active-content { display: block; }
        .add-form { display: flex; gap: 10px; margin-bottom: 20px; padding: 15px; background: #f1f5f9; border-radius: 8px; flex-wrap: wrap; }
        input, select { padding: 10px; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 14px; }
        .btn { padding: 5px 10px; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; font-size: 12px; }
        .btn-primary { background: #00717a; color: white; }
        .btn-primary:hover { background: #005f66; }
        .btn-warn { background: #f59e0b; color: white; }
        .btn-warn:hover { background: #d97706; }
        .btn-danger { background: #ef4444; color: white; }
        .btn-danger:hover { background: #dc2626; }
        .btn-success { background: #10b981; color: white; }
        .btn-success:hover { background: #059669; }
        .btn-gray { background: #e2e8f0; color: #475569; }
        table { width: 100%; border-collapse: collapse; font-size: 14px; }
        th, td { padding: 10px 8px; text-align: left; border-bottom: 1px solid #f1f5f9; vertical-align: middle; }
        th { background: #e2e8f0; color: #475569; }
        .badge { padding: 3px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }
        .badge-key { background: #fef3c7; color: #92400e; }
        .badge-stdo { background: #dbeafe; color: #1e40af; }
        .badge-ext { background: #f3f4f6; color: #4b5563; }
        /* Dynamic category badges */
        .badge-cat { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; }
        .badge-cat[data-cat="key"] { background: #fef3c7; color: #92400e; }
        .badge-cat[data-cat="stdo"] { background: #dbeafe; color: #1e40af; }
        .badge-cat[data-cat="external"] { background: #f3f4f6; color: #4b5563; }
        .actions { display: flex; gap: 4px; flex-wrap: nowrap; }
        .actions .btn { white-space: nowrap; }
        .row-disabled td { opacity: 0.6; background: #f8fafc; }
        .edit-form { display: none; }
        .edit-form select, .edit-form input { padding: 6px; font-size: 13px; width: 100%; }
        .toast { position: fixed; bottom: 20px; right: 20px; background: #333; color: white; padding: 12px 24px; border-radius: 8px; display: none; z-index: 1000; }
        .kpi-card { background: #fff; padding: 10px; border-radius: 10px; border: 1px solid #e2e8f0; border-top: 4px solid #00717a; text-align: center; }
        .row-err { background-color: #fff1f2 !important; }
        .txt-err { color: #dc2626; font-weight: bold; }
        .txt-ok { color: #16a34a; font-weight: bold; }
        .txt-warn { color: #d97706; font-weight: bold; }
        .loading { text-align: center; padding: 40px; color: #999; }
        .tg-toggle-row { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid #f1f5f9; }
        .tg-toggle-row label { font-size: 13px; cursor: pointer; }
        .tg-toggle-row input[type=checkbox] { width: 18px; height: 18px; cursor: pointer; }
    </style></head><body>
    <div class="container">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:20px;">
            <h1>🔧 Управление</h1>
            <button class="btn btn-gray" onclick="location.href='/'">← Назад</button>
        </div>
        <div class="tabs">
            <button class="tab-btn active" onclick="adminTab(this, 'sites-tab')">Сайты</button>
            <button class="tab-btn" onclick="adminTab(this, 'incidents-tab')">Инциденты</button>
            <button class="tab-btn" onclick="adminTab(this, 'settings-tab')">Настройки</button>
            <button class="tab-btn" onclick="adminTab(this, 'self-tab')">Self Monitoring</button>
            <button class="tab-btn" onclick="adminTab(this, 'docs-tab')">Описание</button>
        </div>
        <div id="sites-tab" class="tab-content active-content">
        <div class="add-form">
            <input type="text" id="newSite" placeholder="site.ru" style="flex:1;min-width:200px;">
            <select id="newGroup" data-dynamic="categories">
                <option value="">Загрузка...</option>
            </select>
            <input type="number" id="newThreshold" value="5" min="1" max="60" style="width:80px;" title="Порог в минутах">
            <label style="display:flex;align-items:center;gap:6px;">Таймаут HTTP, с
                <input type="number" id="newTimeout" value="30" min="1" max="60" step="1"
                       required aria-label="Таймаут HTTP нового сайта, секунды" style="width:75px;">
            </label>
            <label style="display:flex;align-items:center;gap:4px;white-space:nowrap;cursor:pointer;">
                <input type="checkbox" id="newSslVerify" checked> SSL
            </label>
            <label style="display:flex;align-items:center;gap:4px;white-space:nowrap;cursor:pointer;">
                <input type="checkbox" id="newCmEnabled" checked> CM
            </label>
            <button class="btn btn-primary" onclick="addSite()">➕ Добавить</button>
        </div>
        <p style="font-size:12px;color:#64748b;">Таймаут HTTP: 1–60 секунд на весь запрос, включая перенаправления и чтение ответа. Применяется со следующего цикла без перезапуска. Большие значения могут удлинить цикл. Порог инцидента задаётся отдельно в минутах. E-mail оповещение: письмо уходит один раз, когда сайт недоступен дольше заданного числа минут, и ещё одно — при восстановлении. Включается щелчком по значку в колонке «E-mail оповещение», адреса и время — кнопкой «Изменить».</p>
        <div style="overflow-x:auto;"><table><thead><tr><th>Сайт</th><th>Группа</th><th>Статус</th><th>Порог мин</th><th>Таймаут HTTP, с</th><th>SSL</th><th>CM</th><th>E-mail оповещение</th><th style="width:300px;">Действия</th></tr></thead><tbody>""")

    cat_labels = {c['id']: c['label'] for c in cat_rows}
    for r in rows:
        badge = 'badge-cat'
        grp_name = cat_labels.get(r['site_group'], r['site_group'])
        disabled_cls = 'row-disabled' if not r['is_active'] else ''
        status = '🟢 Активен' if r['is_active'] else '🔴 Отключен'
        ssl_status = '🔒 SSL' if r['ssl_verify'] else '⚠️ Без SSL'
        cm_status = '✅ CM' if r.get('content_match_enabled', True) else '❌ CM'
        site_esc = r['site'].replace("'", "\\'")
        email_to = r.get('email_alert_to') or ''
        email_after = r.get('email_alert_after_min') or email_alerts.DEFAULT_AFTER_MIN
        email_up_allowed = email_alerts.recovery_allowed(r['site'])
        email_on_down = r.get('email_alert_on_down') is not False
        email_on_up = email_up_allowed and r.get('email_alert_on_up') is not False
        email_kinds = (["инцидент"] if email_on_down else []) + (["восстановление"] if email_on_up else [])
        email_kinds_txt = " + ".join(email_kinds) if email_kinds else "письма не выбраны"
        if email_up_allowed:
            email_up_option = (f'<label style="display:flex;align-items:center;gap:6px;white-space:nowrap;">'
                               f'<input type="checkbox" id="email-up-{site_esc}" {"checked" if email_on_up else ""}>'
                               f' Отправлять email-уведомление при восстановлении работоспособности</label>')
        else:
            email_up_option = ('<small style="color:#64748b;white-space:nowrap;">'
                               'Уведомление о восстановлении для этого сайта не отправляется</small>')
        if r.get('email_alert_enabled') and email_to:
            email_status = (f"📧 Вкл · &gt;{email_after} мин<br><small style='color:#64748b'>{email_kinds_txt}</small>"
                            f"<br><small style='color:#64748b'>{escape(email_to)}</small>")
        elif email_to:
            email_status = f"🔕 Выкл<br><small style='color:#94a3b8'>{escape(email_to)}</small>"
        else:
            email_status = "🔕 Выкл"
        toggle_btn = (
            '<button class="btn btn-gray" onclick="toggleSite(' + "'" + site_esc + "'" + ')">🛑 Отключить</button>'
            if r['is_active']
            else '<button class="btn btn-success" onclick="toggleSite(' + "'" + site_esc + "'" + ')">✅ Восстановить</button>'
        )
        H.append(f"""<tr class="{disabled_cls}" id="row-{site_esc}">
            <td><strong>{r['site']}</strong></td>
            <td><span class="badge badge-cat" data-cat="{r['site_group']}">{grp_name}</span></td>
            <td>{status}</td>
            <td>{r['alert_threshold']}</td>
            <td>{_effective_http_timeout(r.get('http_timeout_seconds'))}</td>
            <td><span onclick="toggleSsl('{site_esc}')" style="cursor:pointer" title="Нажмите для переключения">{ssl_status}</span></td>
            <td><span onclick="toggleCm('{site_esc}')" style="cursor:pointer" title="Нажмите для переключения Content Match">{cm_status}</span></td>
            <td><span onclick="toggleEmail('{site_esc}')" style="cursor:pointer" title="Нажмите, чтобы включить или выключить e-mail оповещение">{email_status}</span></td>
            <td>
                <div class="actions">
                    <button class="btn btn-warn" onclick="editRow('{site_esc}')">✏️ Изменить</button>
                    {toggle_btn}
                    <button class="btn btn-danger" onclick="deleteSite('{site_esc}')">🗑️ Удалить</button>
                </div>
                <div class="edit-form" id="edit-{site_esc}" style="display:none;margin-top:8px;gap:6px;flex-wrap:wrap;align-items:center;">
                    <select id="grp-{site_esc}" data-group="{r['site_group']}" data-dynamic="categories" style="width:120px;">
                        <option value="">Загрузка...</option>
                    </select>
                    <input type="number" id="thr-{site_esc}" value="{r['alert_threshold']}" min="1" max="60" style="width:70px;">
                    <label style="display:flex;align-items:center;gap:6px;">Таймаут, с
                        <input type="number" id="timeout-{site_esc}" value="{_effective_http_timeout(r.get('http_timeout_seconds'))}"
                               min="1" max="60" step="1" required aria-label="Таймаут HTTP, секунды" style="width:70px;">
                    </label>
                    <label style="display:flex;align-items:center;gap:6px;white-space:nowrap;">
                        <input type="checkbox" id="email-on-{site_esc}" {'checked' if r.get('email_alert_enabled') else ''}
                               onchange="emailEnableChanged('{site_esc}')"> 📧 Оповещать по e-mail
                    </label>
                    <label style="display:flex;align-items:center;gap:6px;white-space:nowrap;">
                        <input type="checkbox" id="email-down-{site_esc}" {'checked' if email_on_down else ''}> Отправлять email-уведомление при возникновении инцидента
                    </label>
                    {email_up_option}
                    <input type="text" id="email-to-{site_esc}" value="{escape(email_to)}" placeholder="адрес@sibur.ru; второй@sibur.ru"
                           aria-label="Адреса e-mail для оповещения" style="width:100%;min-width:200px;box-sizing:border-box;">
                    <label style="display:flex;align-items:center;gap:6px;">после, мин
                        <input type="number" id="email-after-{site_esc}" value="{email_after}" min="1" max="1440" step="1" required
                               aria-label="Время простоя до оповещения, минуты" style="width:70px;">
                    </label>
                    <button class="btn btn-primary" onclick="saveRow('{site_esc}')">💾 Сохранить</button>
                    <button class="btn btn-gray" onclick="cancelEdit('{site_esc}')">Отмена</button>
                </div>
            </td>
        </tr>""")

    H.append("""</tbody></table></div></div>
    <div id="incidents-tab" class="tab-content">
        <h3 style="color:#00717a;margin-top:0;">Управление инцидентами</h3>
        <div id="admin-incidents-loading">Загрузка...</div>
        <table id="admin-incidents-table" style="display:none;width:100%;font-size:13px;"><thead><tr>
            <th>Начало</th><th>Сайт</th><th>Длительность</th><th>Код</th><th>Описание</th><th>Статус</th><th>Действие</th>
        </tr></thead><tbody id="admin-incidents-tbody"></tbody></table>
        <h3 style="color:#00717a;margin-top:24px;">📧 Журнал e-mail оповещений</h3>
        <table style="width:100%;font-size:13px;"><thead><tr>
            <th>Время</th><th>Сайт</th><th>Тип</th><th>Получатели</th><th>Результат</th>
        </tr></thead><tbody id="email-log-tbody"><tr><td colspan="5">Загрузка...</td></tr></tbody></table>
    </div>
    <div id="settings-tab" class="tab-content">
        <h3 style="color:#00717a;margin-top:0;">Настройки приложения</h3>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:15px;max-width:1200px;">
            <div style="background:#f8fafc;padding:15px;border-radius:8px;border:1px solid #e2e8f0;">
                <h4 style="margin-top:0;color:#475569;">Content Match (regex)</h4>
                <p style="font-size:12px;color:#64748b;margin:0 0 8px;">Паттерн проверки контента для ключевых сайтов. Если контент не содержит совпадений, сайт считается DOWN (701).</p>
                <input type="text" id="setting-pattern" placeholder="sibur|сибур|логин" style="width:100%;padding:8px;border:1px solid #cbd5e1;border-radius:4px;font-size:13px;box-sizing:border-box;">
                <hr style="border:0;border-top:1px solid #e2e8f0;margin:12px 0;">
                <h5 style="margin:0 0 8px;color:#475569;">Тестер Content Match</h5>
                <div style="display:flex;gap:6px;margin-bottom:8px;">
                    <input type="text" id="test-cm-site" placeholder="tms.sibur.ru" style="flex:1;padding:6px;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;">
                    <button onclick="testContentMatch()" class="btn btn-primary" style="font-size:12px;padding:6px 12px;">Проверить</button>
                </div>
                <div id="test-cm-result" style="font-size:12px;display:none;"></div>
            </div>
            <div style="background:#f8fafc;padding:15px;border-radius:8px;border:1px solid #e2e8f0;">
                <h4 style="margin-top:0;color:#475569;">Telegram оповещения</h4>
                <p style="font-size:12px;color:#64748b;margin:0 0 8px;">Включают/выключают отправку сообщений ботом. Применяется сразу, без перезапуска.</p>
                <div class="tg-toggle-row">
                    <input type="checkbox" id="setting-tg-alerts" checked onchange="saveToggle('tg_alerts_enabled', this)">
                    <label for="setting-tg-alerts">🚨 Алерты при падении / восстановлении / задержке сайтов</label>
                </div>
                <div class="tg-toggle-row" style="border-bottom:none;">
                    <input type="checkbox" id="setting-tg-ssl" checked onchange="saveToggle('tg_ssl_report_enabled', this)">
                    <label for="setting-tg-ssl">🔔 Утренний отчёт по SSL-сертификатам (09:00 МСК)</label>
                </div>
                <div id="tg-toggle-msg" style="font-size:12px;margin-top:6px;"></div>
            </div>
            <div style="background:#f8fafc;padding:15px;border-radius:8px;border:1px solid #e2e8f0;">
                <h4 style="margin-top:0;color:#475569;">E-mail оповещения</h4>
                <p style="font-size:12px;color:#64748b;margin:0 0 8px;">Адреса, время простоя и переключатель задаются для каждого сайта на вкладке «Сайты». Здесь — общий выключатель и проверка доставки.</p>
                <div class="tg-toggle-row">
                    <input type="checkbox" id="setting-email-alerts" checked onchange="saveToggle('email_alerts_enabled', this)">
                    <label for="setting-email-alerts">📧 Отправлять письма об инцидентах и восстановлении</label>
                </div>
                <div id="email-toggle-msg" style="font-size:12px;margin-top:6px;"></div>
                <div id="email-smtp-status" style="font-size:12px;color:#475569;margin:8px 0;">Почтовый сервер: проверка...</div>
                <div style="display:flex;gap:6px;">
                    <input type="text" id="email-test-to" placeholder="sap_sm@sibur.ru" aria-label="Адрес для тестового письма"
                           style="flex:1;padding:6px;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;">
                    <button onclick="sendTestEmail()" class="btn btn-primary" style="font-size:12px;padding:6px 12px;">Тестовое письмо</button>
                </div>
                <div id="email-test-result" style="font-size:12px;margin-top:6px;"></div>
            </div>
            <div style="background:#f8fafc;padding:15px;border-radius:8px;border:1px solid #e2e8f0;">
                <h4 style="margin-top:0;color:#475569;">Категории сайтов</h4>
                <table style="font-size:12px;margin-bottom:10px;">
                    <thead><tr><th>ID</th><th>Название</th><th>Content Match</th><th>Порядок</th><th></th></tr></thead>
                    <tbody id="category-list"></tbody>
                </table>
                <div style="border-top:1px solid #e2e8f0;padding-top:10px;">
                    <h5 style="margin:0 0 8px;color:#475569;">Новая категория</h5>
                    <div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:6px;align-items:end;">
                        <div><label style="font-size:11px;color:#64748b;">ID (a-z_)</label><input type="text" id="new-cat-id" placeholder="partner" style="width:100%;padding:6px;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;box-sizing:border-box;"></div>
                        <div><label style="font-size:11px;color:#64748b;">Название</label><input type="text" id="new-cat-label" placeholder="Партнерские" style="width:100%;padding:6px;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;box-sizing:border-box;"></div>
                        <div><label style="font-size:11px;color:#64748b;"><input type="checkbox" id="new-cat-cm"> Content Match</label></div>
                        <div><button onclick="createCategory()" class="btn" style="font-size:12px;padding:6px 12px;">Добавить</button></div>
                    </div>
                </div>
            </div>
        </div>
        <div style="margin-top:15px;">
            <button class="btn btn-primary" onclick="saveSettings()">Сохранить настройки</button>
            <span id="settings-msg" style="font-size:13px;margin-left:10px;"></span>
        </div>
    </div>
    <div id="self-tab" class="tab-content">
        <div id="self-loading" class="loading">Загрузка данных self-monitoring...</div>
        <div id="self-content" style="display:none;">
            <h3 style="color:#00717a;margin-top:0;">Self Monitoring</h3>
            <table><thead><tr><th>Сайт</th><th>Статус</th><th>Uptime 30д</th><th>Простой 30д</th><th>Ответ</th><th>SSL</th><th>Цепочка SSL</th><th>Домен</th></tr></thead><tbody id="self-tbody"></tbody></table>
            <h4 style="color:#475569;margin-top:25px;">📈 График</h4>
            <div id="self-chart-container" style="max-width:600px;"><div style="text-align:center;padding:30px;color:#999;">Загрузка графика...</div></div>
            <h4 style="color:#475569;margin-top:25px;">📋 Инциденты</h4>
            <table><thead><tr><th>Начало</th><th>Сайт</th><th>Длительность</th><th>Код</th><th>Описание</th><th>Цепочка SSL</th></tr></thead><tbody id="self-incidents-tbody"></tbody></table>
        </div>
    </div>
    <div id="docs-tab" class="tab-content">
        <h3 style="color:#00717a;margin-top:0;">📖 Описание функционала</h3>
        <div id="docs-loading" style="padding:20px;color:#999;">Загрузка...</div>
        <pre id="docs-content" style="background:#f8fafc;padding:15px;border-radius:8px;border:1px solid #e2e8f0;white-space:pre-wrap;font-family:Consolas,'Courier New',monospace;font-size:12.5px;overflow-x:auto;line-height:1.6;max-height:70vh;overflow-y:auto;display:none;"></pre>
    </div>
    </div>
    <div id="toast" class="toast"></div>
    <script>
    // Скрипт в конце body — DOM уже готов, вызываем сразу
    // Загрузить категории при первой загрузке страницы
    setTimeout(function() { if (window.loadCategorySelects) loadCategorySelects(); }, 100);
    window.adminTab = function(btn, n) {
        console.log('adminTab clicked:', n);
        var i, x = document.getElementsByClassName('tab-content'),
            b = document.getElementsByClassName('tab-btn');
        for(i = 0; i < x.length; i++) x[i].classList.remove('active-content');
        for(i = 0; i < b.length; i++) b[i].classList.remove('active');
        var target = document.getElementById(n);
        if (!target) { console.error('Tab not found:', n); return; }
        target.classList.add('active-content');
        btn.classList.add('active');
        console.log('Tab activated:', n);
        if (n === 'sites-tab') loadCategorySelects();
        if (n === 'incidents-tab') { loadAdminIncidents(); loadEmailLog(); }
        if (n === 'settings-tab') loadSettings();
        if (n === 'self-tab') loadSelfMonitoring();
        if (n === 'docs-tab') loadDocs();
    }
    window.loadSettings = async function() {
        try {
            // Load content match pattern
            var r = await fetch('/api/settings', {credentials: 'include'});
            var d = await r.json();
            if (d.status === 'ok' && d.settings) {
                document.getElementById('setting-pattern').value = d.settings['content_match_pattern'] || '';
                document.getElementById('setting-tg-alerts').checked = (d.settings['tg_alerts_enabled'] || 'true') === 'true';
                document.getElementById('setting-tg-ssl').checked = (d.settings['tg_ssl_report_enabled'] || 'true') === 'true';
                document.getElementById('setting-email-alerts').checked = (d.settings['email_alerts_enabled'] || 'true') === 'true';
            }
            try {
                var er = await fetch('/api/email/status', {credentials: 'include'});
                var ed = await er.json();
                var st = document.getElementById('email-smtp-status');
                if (ed.smtp && ed.smtp.configured) {
                    st.textContent = 'Почтовый сервер: ' + ed.smtp.host + ':' + ed.smtp.port + ' (' + ed.smtp.security + '), отправитель ' + ed.smtp.from;
                } else {
                    st.textContent = '⚠️ Почтовый сервер не настроен: задайте SMTP_HOST, SMTP_FROM (и при необходимости SMTP_USER, SMTP_PASSWORD) в переменных окружения Amvera.';
                }
            } catch(e) {}
            // Load dynamic categories
            var cr = await fetch('/api/site-categories', {credentials: 'include'});
            var cd = await cr.json();
            if (cd.status === 'ok' && cd.categories) {
                window._categories = cd.categories;
                renderCategoryList(cd.categories);
            }
        } catch(e) { console.error('loadSettings error:', e); }
    }
    function renderCategoryList(cats) {
        var tbody = document.getElementById('category-list');
        if (!tbody) return;
        tbody.innerHTML = '';
        for (var i = 0; i < cats.length; i++) {
            var c = cats[i];
            tbody.innerHTML += '<tr>' +
                '<td>' + c.id + '</td>' +
                '<td><input type="text" id="cat-label-' + c.id + '" value="' + c.label + '" style="width:100%;padding:4px;border:1px solid #cbd5e1;border-radius:4px;"></td>' +
                '<td><input type="checkbox" id="cat-cm-' + c.id + '" ' + (c.content_match_enabled ? 'checked' : '') + '></td>' +
                '<td><input type="number" id="cat-sort-' + c.id + '" value="' + c.sort_order + '" style="width:60px;padding:4px;"></td>' +
                '<td><button onclick="saveCategory(\\'' + c.id + '\\')" class="btn" style="font-size:11px;padding:4px 8px;">Сохранить</button></td>' +
            '</tr>';
        }
    }
    window.saveCategory = async function(catId) {
        var label = document.getElementById('cat-label-' + catId).value.trim();
        var cm = document.getElementById('cat-cm-' + catId).checked;
        var sort = parseInt(document.getElementById('cat-sort-' + catId).value) || 0;
        if (!label) { alert('Название обязательно'); return; }
        try {
            var r = await fetch('/api/site-categories/' + catId, {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({label: label, content_match_enabled: cm, sort_order: sort})
            });
            var d = await r.json();
            alert(d.status === 'ok' ? 'Сохранено' : 'Ошибка: ' + d.msg);
        } catch(e) { alert('Ошибка сети'); }
    }
    window.createCategory = async function() {
        var id = document.getElementById('new-cat-id').value.trim().toLowerCase();
        var label = document.getElementById('new-cat-label').value.trim();
        var cm = document.getElementById('new-cat-cm').checked;
        if (!id || !label) { alert('ID и название обязательны'); return; }
        if (!/^[a-z0-9_]+$/.test(id)) { alert('ID: только a-z, 0-9, _'); return; }
        try {
            var r = await fetch('/api/site-categories', {credentials: 'include',
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({id: id, label: label, content_match_enabled: cm})
            });
            var d = await r.json();
            if (d.status === 'ok') {
                alert('Категория создана');
                document.getElementById('new-cat-id').value = '';
                document.getElementById('new-cat-label').value = '';
                loadSettings();
            } else {
                alert('Ошибка: ' + d.msg);
            }
        } catch(e) { alert('Ошибка сети'); }
    }
    window.testContentMatch = async function() {
        var site = document.getElementById('test-cm-site').value.trim();
        var resultDiv = document.getElementById('test-cm-result');
        if (!site) { resultDiv.style.display = 'block'; resultDiv.innerHTML = '<span style="color:#dc2626">Введите сайт</span>'; return; }
        resultDiv.style.display = 'block';
        resultDiv.innerHTML = 'Проверка...';
        try {
            var pattern = document.getElementById('setting-pattern').value.trim();
            var r = await fetch('/api/test-content-match', {
                method: 'POST', credentials: 'include', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({site: site, pattern: pattern})
            });
            var d = await r.json();
            if (d.status === 'ok') {
                var matchColor = d.match_found ? 'color:#16a34a' : 'color:#dc2626';
                var matchText = d.match_found ? '✅ Совпадение найдено' : '❌ Совпадений нет';
                if (d.content_check_skipped) {
                    matchColor = 'color:#16a34a';
                    matchText = 'HTTP 401: доступен, требуется авторизация; Content Match не нужен';
                }
                var authNote = d.auth_note ? '<div style="color:#d97706;margin-top:4px;">⚠️ ' + d.auth_note + '</div>' : '';
                var origStatus = d.original_status !== d.http_status ? ' (было ' + d.original_status + ')' : '';
                var matchesHtml = d.matches.length ? '<details style="margin-top:4px;"><summary>Найденные фрагменты (' + d.matches.length + ')</summary><pre style="background:#f1f5f9;padding:6px;border-radius:4px;overflow:auto;max-height:100px;">' + d.matches.map(function(m) { return '...' + m + '...'; }).join('<br>') + '</pre></details>' : '';
                resultDiv.innerHTML = '<div><strong>HTTP ' + d.http_status + '</strong>' + origStatus + ' | <span style="' + matchColor + '">' + matchText + '</span></div>' + authNote + '<div style="color:#64748b;margin-top:4px;">Паттерн: <code>' + d.pattern + '</code></div><details style="margin-top:4px;"><summary>HTML preview (800 chars)</summary><pre style="background:#f1f5f9;padding:6px;border-radius:4px;overflow:auto;max-height:120px;font-size:10px;">' + d.text_preview + '</pre></details>' + matchesHtml;
            } else {
                resultDiv.innerHTML = '<span style="color:#dc2626">Ошибка: ' + (d.msg || 'Неизвестная ошибка') + '</span>';
            }
        } catch(e) { resultDiv.innerHTML = '<span style="color:#dc2626">Ошибка сети</span>'; }
    }
    // Переключатели оповещений сохраняются сразу при клике (monitor.32).
    window.saveToggle = async function(key, el) {
        var msgId = key === 'email_alerts_enabled' ? 'email-toggle-msg' : 'tg-toggle-msg';
        var msg = document.getElementById(msgId);
        var wanted = el.checked;
        el.disabled = true;
        msg.style.color = '#475569';
        msg.textContent = 'Сохранение...';
        try {
            var r = await fetch('/api/settings/' + key, {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({value: wanted ? 'true' : 'false'})
            });
            var d = await r.json().catch(function(){ return {}; });
            if (!r.ok || d.status !== 'ok') throw new Error(d.msg || ('HTTP ' + r.status));
            // Проверяем, что значение действительно записано.
            var cr = await fetch('/api/settings', {credentials: 'include'});
            var cd = await cr.json();
            var saved = cd.settings && cd.settings[key] === (wanted ? 'true' : 'false');
            if (!saved) throw new Error('значение не подтвердилось');
            msg.style.color = '#15803d';
            msg.textContent = wanted ? 'Включено и сохранено' : 'Выключено и сохранено';
            setTimeout(function(){ msg.textContent = ''; }, 3000);
        } catch(e) {
            el.checked = !wanted;
            msg.style.color = '#dc2626';
            msg.textContent = 'Не сохранено: ' + e.message;
            console.error('saveToggle error:', key, e);
        } finally {
            el.disabled = false;
        }
    }
    window.saveSettings = async function() {
        var msg = document.getElementById('settings-msg');
        msg.textContent = 'Сохранение...';
        var pattern = document.getElementById('setting-pattern').value.trim();
        if (!pattern) { msg.textContent = 'Паттерн обязателен'; return; }
        try {
            var r = await fetch('/api/settings/content_match_pattern', {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({value: pattern})
            });
            var d = await r.json();
            if (d.status !== 'ok') { msg.textContent = 'Ошибка: ' + d.msg; return; }
            // Сохранение флагов Telegram
            var tgAlerts = document.getElementById('setting-tg-alerts').checked;
            var tgSsl = document.getElementById('setting-tg-ssl').checked;
            var r1 = await fetch('/api/settings/tg_alerts_enabled', {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({value: tgAlerts ? 'true' : 'false'})
            });
            var d1 = await r1.json();
            if (d1.status !== 'ok') { msg.textContent = 'Ошибка (алерты): ' + d1.msg; return; }
            var r2 = await fetch('/api/settings/tg_ssl_report_enabled', {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({value: tgSsl ? 'true' : 'false'})
            });
            var d2 = await r2.json();
            if (d2.status !== 'ok') { msg.textContent = 'Ошибка (SSL-отчёт): ' + d2.msg; return; }
            var emailOn = document.getElementById('setting-email-alerts').checked;
            var r3 = await fetch('/api/settings/email_alerts_enabled', {credentials: 'include',
                method: 'PUT', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({value: emailOn ? 'true' : 'false'})
            });
            var d3 = await r3.json();
            if (d3.status !== 'ok') { msg.textContent = 'Ошибка (e-mail): ' + d3.msg; return; }
            // Save category changes
            if (window._categories) {
                for (var i = 0; i < window._categories.length; i++) {
                    var c = window._categories[i];
                    var label = document.getElementById('cat-label-' + c.id).value.trim();
                    var cm = document.getElementById('cat-cm-' + c.id).checked;
                    var sort = parseInt(document.getElementById('cat-sort-' + c.id).value) || 0;
                    if (!label) continue;
                    var cr = await fetch('/api/site-categories/' + c.id, {credentials: 'include',
                        method: 'PUT', headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({label: label, content_match_enabled: cm, sort_order: sort})
                    });
                }
            }
            msg.textContent = 'Настройки сохранены';
            setTimeout(function(){ msg.textContent = ''; }, 3000);
        } catch(e) {
            msg.textContent = 'Ошибка сети';
            console.error('saveSettings error:', e);
        }
    }
    window.loadCategorySelects = async function() {
        try {
            var r = await fetch('/api/site-categories', {credentials: 'include'});
            var d = await r.json();
            if (d.status !== 'ok' || !d.categories) return;
            var cats = d.categories;
            // Заполняем все select[data-dynamic="categories"]
            var selects = document.querySelectorAll('select[data-dynamic="categories"]');
            selects.forEach(function(sel) {
                var currentVal = sel.value;
                var dataGroup = sel.getAttribute('data-group');
                sel.innerHTML = '';
                cats.forEach(function(c) {
                    var opt = document.createElement('option');
                    opt.value = c.id;
                    opt.textContent = c.label;
                    sel.appendChild(opt);
                });
                // Восстанавливаем выбранное
                if (currentVal) sel.value = currentVal;
                else if (dataGroup) sel.value = dataGroup;
            });
        } catch(e) { console.error('loadCategorySelects error:', e); }
    }
    window.loadSelfMonitoring = async function() {
        const loading = document.getElementById('self-loading');
        const content = document.getElementById('self-content');
        loading.style.display = 'block';
        content.style.display = 'none';
        try {
            const r = await fetch('/api/self-monitoring', {credentials: 'include'});
            const data = await r.json();
            if (data.status === 'ok') {
                renderSelfTable(data);
                renderSelfIncidents(data.incidents);
                renderSelfChart(data.charts);
                loading.style.display = 'none';
                content.style.display = 'block';
            } else {
                loading.innerText = 'Ошибка загрузки данных';
            }
        } catch (e) {
            loading.innerText = 'Ошибка связи с сервером';
        }
    }
    window.loadDocs = async function() {
        const loading = document.getElementById('docs-loading');
        const content = document.getElementById('docs-content');
        loading.style.display = 'block';
        content.style.display = 'none';
        try {
            const r = await fetch('/api/functional');
            const data = await r.json();
            if (data.status === 'ok') {
                content.innerText = data.content;
                loading.style.display = 'none';
                content.style.display = 'block';
            } else {
                loading.innerText = 'Ошибка загрузки описания';
            }
        } catch (e) {
            loading.innerText = 'Ошибка связи с сервером';
        }
    }
    window.loadAdminIncidents = async function() {
        const loading = document.getElementById('admin-incidents-loading');
        const table = document.getElementById('admin-incidents-table');
        const tbody = document.getElementById('admin-incidents-tbody');
        loading.style.display = 'block';
        table.style.display = 'none';
        try {
            const r = await fetch('/api/incidents', {credentials: 'include'});
            const data = await r.json();
            if (data.status === 'ok' && data.incidents) {
                let html = '';
                for (const inc of data.incidents) {
                    const resolved = inc.resolved;
                    const badge = resolved ? '<span style="font-size:12px;padding:3px 8px;border-radius:4px;background:#dcfce7;color:#166534">✅ Resolved</span>' : '<span style="font-size:12px;padding:3px 8px;border-radius:4px;background:#fee2e2;color:#991b1b">🔴 Active</span>';
                    const closeBtn = resolved ? '' : `<button class="btn btn-gray" style="font-size:11px;padding:3px 8px;" onclick="resolveIncident(${inc.id})">✅ Закрыть</button>`;
                    html += `<tr id="admin-inc-${inc.id}"><td>${inc.start_time}</td><td>${inc.site}</td><td>${inc.duration_min} мин</td><td>${inc.max_status}</td><td>${inc.description || '—'}</td><td>${badge}</td><td>${closeBtn}</td></tr>`;
                }
                tbody.innerHTML = html;
                loading.style.display = 'none';
                table.style.display = 'table';
            } else {
                loading.innerText = 'Ошибка загрузки инцидентов';
            }
        } catch (e) {
            loading.innerText = 'Ошибка связи с сервером';
        }
    }
    window.resolveIncident = async function(incidentId) {
        if (!confirm('Закрыть инцидент #' + incidentId + '? Сайт будет отмечен как доступный: уйдут оповещения о восстановлении (Telegram, e-mail). Если следующая проверка снова не пройдёт, инцидент откроется по обычным правилам.')) return;
        try {
            const r = await fetch('/api/incidents/' + incidentId + '/resolve', {method: 'POST', credentials: 'include'});
            const data = await r.json();
            if (data.status === 'ok') {
                loadAdminIncidents();
            } else {
                alert(data.msg || 'Ошибка');
            }
        } catch (e) {
            alert('Ошибка сети: ' + e);
        }
    }
    function renderSelfTable(data) {
        const tbody = document.getElementById('self-tbody');
        let html = '';
        for (const s of data.sites) {
            const isOnline = s.status === 200 || s.status === 401;
            html += `<tr class="${isOnline ? '' : 'row-err'}">
                <td><strong>${s.site}</strong></td>
                <td><span class="${isOnline ? 'txt-ok' : 'txt-err'}">${isOnline ? 'Online' : 'Offline'}</span></td>
                <td>${s.upt}%</td>
                <td>${(() => { const m = s.down_min || 0; if (m <= 0) return '—'; if (m < 60) return m + ' мин'; const h = Math.floor(m / 60), r = m % 60; return r === 0 ? h + ' ч' : h + ' ч ' + r + ' мин'; })()}</td>
                <td>${s.response_time}с</td>
                <td class="${(s.ssl_days >= 0 && s.ssl_days <= 20) ? 'txt-err' : ''}">${s.ssl_days}д</td>
                <td class="${s.ssl_chain_valid === false ? 'txt-err' : (s.ssl_chain_valid === true ? 'txt-ok' : '')}">${s.ssl_chain_valid === true ? '✅' : (s.ssl_chain_valid === false ? '❌' : '—')}</td>
                <td class="${(s.domain_days >= 0 && s.domain_days <= 30) ? 'txt-err' : ''}">${s.domain_days}д</td>
            </tr>`;
        }
        tbody.innerHTML = html;
    }
    function renderSelfIncidents(incidents) {
        const tbody = document.getElementById('self-incidents-tbody');
        if (!incidents || incidents.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#999;">Нет инцидентов за 30 дней</td></tr>';
            return;
        }
        let html = '';
        for (const inc of incidents) {
            html += `<tr>
                <td>${inc.start_time}</td>
                <td>${inc.site}</td>
                <td class="txt-err">${inc.dur} мин</td>
                <td>${inc.max_status}</td>
                <td>${inc.description}</td>
                <td class="${inc.ssl_chain_valid === false ? 'txt-err' : (inc.ssl_chain_valid === true ? 'txt-ok' : '')}">${inc.ssl_chain_valid === true ? '✅' : (inc.ssl_chain_valid === false ? '❌' : '—')}</td>
            </tr>`;
        }
        tbody.innerHTML = html;
    }
    function renderSelfChart(charts) {
        const container = document.getElementById('self-chart-container');
        container.innerHTML = '';
        if (!charts) {
            container.innerHTML = '<div style="text-align:center;padding:30px;color:#999;">Нет данных для графика</div>';
            return;
        }
        for (const site in charts) {
            const d = charts[site];
            if (!d || !d.l || d.l.length === 0) continue;
            const div = document.createElement('div');
            div.className = 'kpi-card';
            div.style.borderTop = '2px solid #eee';
            div.innerHTML = `<h5>${site}</h5><canvas id="admin-self-${site.replace(/\\./g, '_')}"></canvas>`;
            container.appendChild(div);
            new Chart(document.getElementById('admin-self-' + site.replace(/\\./g, '_')), {
                type: 'line',
                data: {
                    labels: d.l,
                    datasets: [
                        { label: 'Uptime %', data: d.u, borderColor: '#10b981', backgroundColor: '#10b981', yAxisID: 'y', tension: 0.3, pointRadius: 3 },
                        { label: 'Ответ сек', data: d.r, borderColor: '#3b82f6', backgroundColor: '#3b82f6', yAxisID: 'y1', tension: 0.3, pointRadius: 3 }
                    ]
                },
                options: {
                    scales: {
                        y: { suggestedMin: 95, suggestedMax: 100.5, title: { display: true, text: 'Uptime %' } },
                        y1: { position: 'right', grid: { display: false }, title: { display: true, text: 'Ответ, сек' } }
                    }
                }
            });
        }
    }
    window.addSite = async function() {
        const site = document.getElementById('newSite').value.trim();
        const group = document.getElementById('newGroup').value;
        const threshold = parseInt(document.getElementById('newThreshold').value) || 5;
        const timeoutInput = document.getElementById('newTimeout');
        if (!timeoutInput.reportValidity()) return;
        const http_timeout_seconds = Number(timeoutInput.value);
        const sslVerify = document.getElementById('newSslVerify').checked;
        const cmEnabled = document.getElementById('newCmEnabled').checked;
        if (!site) return showToast('Введите сайт');
        const r = await fetch('/api/sites', {method:'POST', credentials: 'include', headers:{'Content-Type':'application/json'}, body: JSON.stringify({site, group, threshold, http_timeout_seconds, ssl_verify: sslVerify, content_match_enabled: cmEnabled})});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.editRow = function(site) {
        const form = document.getElementById('edit-' + site);
        form.style.display = form.style.display === 'none' ? 'flex' : 'none';
    }
    function cancelEdit(site) {
        document.getElementById('edit-' + site).style.display = 'none';
    }
    window.saveRow = async function(site) {
        const group = document.getElementById('grp-' + site).value;
        const threshold = parseInt(document.getElementById('thr-' + site).value);
        const timeoutInput = document.getElementById('timeout-' + site);
        if (!timeoutInput.reportValidity()) return;
        const http_timeout_seconds = Number(timeoutInput.value);
        const emailAfterInput = document.getElementById('email-after-' + site);
        if (!emailAfterInput.reportValidity()) return;
        const email_alert_enabled = document.getElementById('email-on-' + site).checked;
        const email_alert_to = document.getElementById('email-to-' + site).value.trim();
        const email_alert_after_min = Number(emailAfterInput.value);
        const email_alert_on_down = document.getElementById('email-down-' + site).checked;
        const upBox = document.getElementById('email-up-' + site);  // нет у srm/tms
        const payload = {group, threshold, http_timeout_seconds,
                         email_alert_enabled, email_alert_to, email_alert_after_min,
                         email_alert_on_down};
        if (upBox) payload.email_alert_on_up = upBox.checked;
        const r = await fetch('/api/sites/' + encodeURIComponent(site), {
            method:'PUT', credentials: 'include', headers:{'Content-Type':'application/json'},
            body: JSON.stringify(payload)
        });
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.toggleSite = async function(site) {
        const r = await fetch('/api/sites/' + encodeURIComponent(site) + '/toggle', {method:'POST', credentials: 'include'});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.toggleSsl = async function(site) {
        const r = await fetch('/api/sites/' + encodeURIComponent(site) + '/toggle-ssl', {method:'POST', credentials: 'include'});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.emailEnableChanged = function(site) {
        // По умолчанию при включении оповещения отмечены оба письма.
        const on = document.getElementById('email-on-' + site).checked;
        const down = document.getElementById('email-down-' + site);
        const up = document.getElementById('email-up-' + site);  // нет у srm/tms
        if (on && !down.checked && !(up && up.checked)) { down.checked = true; if (up) up.checked = true; }
    }
    window.toggleEmail = async function(site) {
        const r = await fetch('/api/sites/' + encodeURIComponent(site) + '/toggle-email', {method:'POST', credentials: 'include'});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.sendTestEmail = async function() {
        var out = document.getElementById('email-test-result');
        var to = document.getElementById('email-test-to').value.trim();
        if (!to) { out.textContent = 'Укажите адрес'; return; }
        out.textContent = 'Отправка...';
        try {
            var r = await fetch('/api/email/test', {method:'POST', credentials:'include',
                headers:{'Content-Type':'application/json'}, body: JSON.stringify({to: to})});
            var d = await r.json();
            out.textContent = (d.status === 'ok' ? '✅ ' : '❌ ') + (d.msg || '');
        } catch(e) { out.textContent = '❌ ' + e; }
    }
    window.loadEmailLog = async function() {
        var tb = document.getElementById('email-log-tbody');
        if (!tb) return;
        try {
            var r = await fetch('/api/email/notifications', {credentials:'include'});
            var d = await r.json();
            var kinds = {down: '🚨 Инцидент', up: '✅ Восстановлен', test: '🧪 Тест'};
            var esc = function(v) { var x = document.createElement('div'); x.textContent = v == null ? '' : String(v); return x.innerHTML; };
            if (d.status !== 'ok' || !d.notifications.length) { tb.innerHTML = '<tr><td colspan="5" style="color:#64748b">Писем ещё не было</td></tr>'; return; }
            tb.innerHTML = d.notifications.map(function(n) {
                return '<tr><td>' + esc(n.sent_at) + '</td><td>' + esc(n.site) + '</td><td>' + (kinds[n.kind] || esc(n.kind)) +
                       '</td><td>' + esc(n.recipients) + '</td><td>' + (n.ok ? '✅ Отправлено' : '❌ ' + esc(n.error)) + '</td></tr>';
            }).join('');
        } catch(e) { tb.innerHTML = '<tr><td colspan="5">Ошибка загрузки</td></tr>'; }
    }
    window.toggleCm = async function(site) {
        const r = await fetch('/api/sites/' + encodeURIComponent(site) + '/toggle-cm', {method:'POST', credentials: 'include'});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    window.deleteSite = async function(site) {
        if (!confirm('Удалить ' + site + ' окончательно?')) return;
        const r = await fetch('/api/sites/' + encodeURIComponent(site), {method:'DELETE', credentials: 'include'});
        const data = await r.json();
        if (data.status === 'ok') { location.reload(); }
        else { showToast(data.msg || 'Ошибка'); }
    }
    function showToast(msg) {
        const t = document.getElementById('toast'); t.innerText = msg; t.style.display = 'block';
        setTimeout(() => { t.style.display = 'none'; }, 3000);
    }
    </script></body></html>""")
    return HTMLResponse("".join(H))



# ============================================================================
# API: Настройки приложения (content match, названия категорий, Telegram-флаги)
# ============================================================================
@app.get("/api/settings")
def get_settings(auth: bool = Depends(admin_auth)):
    """Получить все настройки приложения"""
    try:
        return {"status": "ok", "settings": load_settings()}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.put("/api/settings/{key}")
def update_setting(key: str, request: Request, body=Depends(_json_body), auth: bool = Depends(admin_auth)):
    """Обновить одну настройку (content_match_pattern, category_*_label, tg_*_enabled)"""
    try:
        data = _json_data(body)
        value = data.get("value", "").strip()
        allowed_keys = {
            'content_match_pattern',
            'category_key_label',
            'category_stdo_label',
            'category_external_label',
            'tg_alerts_enabled',
            'tg_ssl_report_enabled',
            'email_alerts_enabled'
        }
        if key not in allowed_keys:
            return JSONResponse({"status": "error", "msg": f"Unknown key. Allowed: {allowed_keys}"}, status_code=400)
        if not value:
            return JSONResponse({"status": "error", "msg": "value required"}, status_code=400)
        if key == 'content_match_pattern':
            try:
                re.compile(value, re.IGNORECASE)
            except re.error as e:
                return JSONResponse({"status": "error", "msg": f"Invalid regex: {e}"}, status_code=400)
        if key in ('tg_alerts_enabled', 'tg_ssl_report_enabled', 'email_alerts_enabled'):
            if value.lower() not in ('true', 'false'):
                return JSONResponse({"status": "error", "msg": "value must be 'true' or 'false'"}, status_code=400)
            value = value.lower()
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO app_settings (key, value, updated_at) VALUES (%s, %s, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        """, (key, value))
        conn.commit()
        cur.close()
        conn.close()
        return {"status": "ok", "msg": f"Setting '{key}' updated"}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/api/categories")
def get_categories(auth: bool = Depends(admin_auth)):
    """Получить сайты по категориям (динамические из БД)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("SELECT id, label, content_match_enabled, sort_order FROM site_categories ORDER BY sort_order")
        cat_rows = cur.fetchall()
        cur.execute("""
            SELECT site, site_group, is_active, alert_threshold
            FROM monitored_sites WHERE site_group != 'self' ORDER BY site_group, site
        """)
        site_rows = cur.fetchall()
        cur.close()
        conn.close()
        categories = {}
        for c in cat_rows:
            categories[c['id']] = {
                'label': c['label'],
                'content_match_enabled': c['content_match_enabled'],
                'sort_order': c['sort_order'],
                'sites': []
            }
        for r in site_rows:
            g = r['site_group']
            if g in categories:
                categories[g]['sites'].append(dict(r))
            else:
                categories.setdefault('external', {}).setdefault('sites', []).append(dict(r))
        return {"status": "ok", "categories": categories}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/api/site-categories")
def list_site_categories(auth: bool = Depends(admin_auth)):
    """Получить список категорий сайтов"""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("SELECT id, label, content_match_enabled, sort_order FROM site_categories ORDER BY sort_order")
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return {"status": "ok", "categories": [dict(r) for r in rows]}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/site-categories")
def create_site_category(request: Request, body=Depends(_json_body), auth: bool = Depends(admin_auth)):
    """Создать новую категорию сайтов"""
    try:
        data = _json_data(body)
        cat_id = data.get("id", "").strip().lower()
        label = data.get("label", "").strip()
        cm_enabled = data.get("content_match_enabled", False)
        sort_order = data.get("sort_order", 99)
        if not cat_id or not label:
            return JSONResponse({"status": "error", "msg": "id and label required"}, status_code=400)
        if not re.match(r'^[a-z0-9_]+$', cat_id):
            return JSONResponse({"status": "error", "msg": "id must be lowercase alphanumeric with underscores"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO site_categories (id, label, content_match_enabled, sort_order)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET label = EXCLUDED.label,
                content_match_enabled = EXCLUDED.content_match_enabled,
                sort_order = EXCLUDED.sort_order
        """, (cat_id, label, cm_enabled, sort_order))
        conn.commit()
        cur.close()
        conn.close()
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Category '{label}' created/updated"}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.put("/api/site-categories/{cat_id}")
def update_site_category(cat_id: str, request: Request, body=Depends(_json_body), auth: bool = Depends(admin_auth)):
    """Обновить категорию сайтов"""
    try:
        data = _json_data(body)
        label = data.get("label", "").strip()
        cm_enabled = data.get("content_match_enabled")
        sort_order = data.get("sort_order")
        if not label:
            return JSONResponse({"status": "error", "msg": "label required"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE site_categories SET label = %s,
                content_match_enabled = COALESCE(%s, content_match_enabled),
                sort_order = COALESCE(%s, sort_order)
            WHERE id = %s
        """, (label, cm_enabled, sort_order, cat_id))
        conn.commit()
        cur.close()
        conn.close()
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Category '{cat_id}' updated"}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.delete("/api/site-categories/{cat_id}")
def delete_site_category(cat_id: str, auth: bool = Depends(admin_auth)):
    """Удалить категорию (сайты перемещаются в 'external')"""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        # Move sites to external
        cur.execute("UPDATE monitored_sites SET site_group = 'external' WHERE site_group = %s", (cat_id,))
        # Delete category
        cur.execute("DELETE FROM site_categories WHERE id = %s", (cat_id,))
        conn.commit()
        cur.close()
        conn.close()
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Category '{cat_id}' deleted, sites moved to external"}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/health")
async def health():
    """Health-check: проверяет heartbeat worker'а. Запрос к БД — в отдельном потоке,
    чтобы зависшая база не блокировала остальные запросы приложения."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(_health_sync), DB_CONNECT_TIMEOUT + 5)
    except asyncio.TimeoutError:
        return JSONResponse({"status": "error", "reason": "database timeout", "version": APP_VERSION},
                            status_code=503)


def _health_sync():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT value, updated FROM health WHERE key = 'last_worker_tick'")
        row = cur.fetchone()
        cur.close()
        conn.close()
        if row:
            # PostgreSQL trims fractional trailing zeros and emits "+00".
            # Python 3.10 needs 3/6 fractional digits and a full UTC offset.
            stamp = re.sub(r"([+-]\d{2})$", r"\1:00", str(row[0]).replace("Z", "+00:00"))
            stamp = re.sub(
                r"\.(\d{1,6})(?=[+-]\d{2}:\d{2}$|$)",
                lambda match: "." + match.group(1).ljust(6, "0"),
                stamp,
            )
            last_tick = datetime.datetime.fromisoformat(stamp)
            if last_tick.tzinfo is None:
                last_tick = last_tick.replace(tzinfo=datetime.timezone.utc)
            if (datetime.datetime.now(datetime.timezone.utc) - last_tick).total_seconds() > 300:
                return JSONResponse(
                    {"status": "degraded", "reason": "worker stale", "version": APP_VERSION},
                    status_code=503
                )
            return {"status": "ok", "last_worker_tick": str(row[1]), "version": APP_VERSION}
        return JSONResponse(
            {"status": "starting", "reason": "no heartbeat yet", "version": APP_VERSION},
            status_code=503
        )
    except Exception as e:
        return JSONResponse(
            {"status": "error", "reason": str(e), "version": APP_VERSION},
            status_code=500
        )


@app.get("/api/sites")
def list_sites(auth: bool = Depends(admin_auth)):
    """Список всех сайтов в мониторинге (без self-monitoring)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("SELECT site, site_group, is_active, alert_threshold, ssl_verify, content_match_enabled, http_timeout_seconds, email_alert_enabled, email_alert_to, email_alert_after_min, email_alert_on_down, email_alert_on_up, created_at FROM monitored_sites WHERE site_group != 'self' ORDER BY site_group, site")
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return {"sites": rows, "total": len(rows)}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/sites")
def add_site(request: Request, body=Depends(_json_body), auth: bool = Depends(admin_auth)):
    """Добавить сайт в мониторинг"""
    try:
        data = _json_data(body)
        site = data.get("site", "").strip()
        group = data.get("group", "external")
        threshold = int(data.get("threshold", 5))
        timeout_seconds = _validated_http_timeout(data.get("http_timeout_seconds", DEFAULT_HTTP_TIMEOUT))
        ssl_verify = data.get("ssl_verify", True)
        content_match_enabled = data.get("content_match_enabled", True)
        if not site:
            return JSONResponse({"status": "error", "msg": "site required"}, status_code=400)
        if threshold < 1 or threshold > 60:
            return JSONResponse({"status": "error", "msg": "threshold must be 1-60"}, status_code=400)
        if site in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        # Validate group against DB categories
        cur.execute("SELECT id FROM site_categories")
        valid_groups = [r[0] for r in cur.fetchall()]
        if group not in valid_groups:
            cur.close()
            conn.close()
            return JSONResponse({"status": "error", "msg": f"group must be one of: {valid_groups}"}, status_code=400)
        cur.execute("""
            INSERT INTO monitored_sites (site, site_group, alert_threshold, is_active, ssl_verify, content_match_enabled, http_timeout_seconds)
            VALUES (%s, %s, %s, TRUE, %s, %s, %s)
            ON CONFLICT (site) DO UPDATE SET
                is_active = TRUE,
                site_group = EXCLUDED.site_group,
                alert_threshold = EXCLUDED.alert_threshold,
                ssl_verify = EXCLUDED.ssl_verify,
                content_match_enabled = EXCLUDED.content_match_enabled,
                http_timeout_seconds = EXCLUDED.http_timeout_seconds
        """, (site, group, threshold, ssl_verify, content_match_enabled, timeout_seconds))
# Принудительная начальная запись в logs и latest_status (теперь таблица)
        cur.execute("""
            INSERT INTO logs (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp)
            VALUES (%s, 200, 0, -1, -1, NULL, NOW())
        """, (site,))
        cur.execute("""
            INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp)
            VALUES (%s, 200, 0, -1, -1, NULL, NOW())
            ON CONFLICT (site) DO UPDATE SET
                status = EXCLUDED.status,
                response_time = EXCLUDED.response_time,
                ssl_days = EXCLUDED.ssl_days,
                domain_days = EXCLUDED.domain_days,
                ssl_chain_valid = EXCLUDED.ssl_chain_valid,
                timestamp = EXCLUDED.timestamp
        """, (site,))
        conn.commit()
        cur.close()
        conn.close()
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Site '{site}' added"}
    except (ValueError, TypeError) as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)

@app.put("/api/sites/{site_name:path}")
def update_site(site_name: str, request: Request, body=Depends(_json_body), auth: bool = Depends(admin_auth)):
    """Обновить группу, порог и таймаут; не трогать SSL/CM и рабочие результаты."""
    conn = None
    try:
        data = _json_data(body)
        group = data.get("group")
        threshold = data.get("threshold")
        fields, values = [], []
        if group:
            fields.append("site_group = %s")
            values.append(group)
        if threshold is not None:
            threshold = int(threshold)
            if not 1 <= threshold <= 60:
                raise ValueError("threshold must be 1-60")
            fields.append("alert_threshold = %s")
            values.append(threshold)
        if "http_timeout_seconds" in data:
            fields.append("http_timeout_seconds = %s")
            values.append(_validated_http_timeout(data["http_timeout_seconds"]))
        if "email_alert_to" in data:
            recipients = email_alerts.parse_recipients(data["email_alert_to"])
            fields.append("email_alert_to = %s")
            values.append(", ".join(recipients))
            if data.get("email_alert_enabled") and not recipients:
                raise ValueError("Для оповещения по e-mail укажите хотя бы один адрес")
        if "email_alert_after_min" in data:
            fields.append("email_alert_after_min = %s")
            values.append(email_alerts.validated_after_min(data["email_alert_after_min"]))
        if "email_alert_enabled" in data:
            if not isinstance(data["email_alert_enabled"], bool):
                raise ValueError("email_alert_enabled: true или false")
            fields.append("email_alert_enabled = %s")
            values.append(data["email_alert_enabled"])
        # Две независимые опции: можно включить одну, обе или ни одной.
        for key in ("email_alert_on_down", "email_alert_on_up"):
            if key in data:
                if not isinstance(data[key], bool):
                    raise ValueError(f"{key}: true или false")
                value = data[key]
                if key == "email_alert_on_up" and not email_alerts.recovery_allowed(site_name):
                    value = False  # для srm/tms письмо о восстановлении не отправляется
                fields.append(f"{key} = %s")
                values.append(value)
        if not fields:
            raise ValueError("Не указаны настройки для изменения")
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        with conn:
            with conn.cursor() as cur:
                # SQL identifiers are fixed above; all values remain parameters.
                cur.execute("UPDATE monitored_sites SET " + ", ".join(fields) + " WHERE site = %s",
                            (*values, site_name))
                affected = cur.rowcount
        if affected == 0:
            return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Site '{site_name}' updated"}
    except (ValueError, TypeError) as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)
    finally:
        if conn is not None:
            conn.close()


@app.post("/api/sites/{site_name:path}/toggle")
def toggle_site(site_name: str, auth: bool = Depends(admin_auth)):
    """Включить / отключить сайт (toggle is_active)"""
    try:
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE monitored_sites
            SET is_active = NOT is_active
            WHERE site = %s
            RETURNING is_active
        """, (site_name,))
        row = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()
        if row is None:
            return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
        _invalidate_dashboard_cache()
        new_status = "enabled" if row[0] else "disabled"
        print(f"[TOGGLE] Site '{site_name}' {new_status}, cache invalidated")
        return {"status": "ok", "msg": f"Site '{site_name}' {new_status}", "is_active": row[0]}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/sites/{site_name:path}/toggle-email")
def toggle_site_email(site_name: str, auth: bool = Depends(admin_auth)):
    """Включить / выключить e-mail оповещение для сайта. Включение — только при заданных адресах."""
    conn = None
    try:
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT email_alert_enabled, email_alert_to, email_alert_on_down, email_alert_on_up "
                            "FROM monitored_sites WHERE site = %s", (site_name,))
                row = cur.fetchone()
                if row is None:
                    return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
                new_value = not bool(row[0])
                if new_value and not email_alerts.parse_recipients(row[1]):
                    return JSONResponse({"status": "error",
                                         "msg": "Сначала укажите адреса e-mail (кнопка «Изменить»)"},
                                        status_code=400)
                cur.execute("UPDATE monitored_sites SET email_alert_enabled = %s WHERE site = %s",
                            (new_value, site_name))
                if new_value and row[2] is False and row[3] is not True:
                    # По умолчанию включаются оба письма (для srm/tms — только об инциденте).
                    cur.execute("UPDATE monitored_sites SET email_alert_on_down = TRUE, "
                                "email_alert_on_up = %s WHERE site = %s",
                                (email_alerts.recovery_allowed(site_name), site_name))
        return {"status": "ok", "email_alert_enabled": new_value,
                "msg": f"E-mail оповещение для '{site_name}' {'включено' if new_value else 'выключено'}"}
    except ValueError as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)
    finally:
        if conn is not None:
            conn.close()


@app.get("/api/email/status")
def email_status(auth: bool = Depends(admin_auth)):
    """Состояние почтового сервера (без пароля)."""
    return {"status": "ok", "smtp": email_alerts.smtp_public_status()}


@app.post("/api/email/test")
async def email_test(request: Request, auth: bool = Depends(admin_auth)):
    """Отправить тестовое письмо на указанные адреса."""
    try:
        data = await request.json()
        recipients = email_alerts.parse_recipients(data.get("to"))
        if not recipients:
            raise ValueError("Укажите адрес e-mail")
        cfg = email_alerts.smtp_config()
        msg = email_alerts.build_test_message(recipients, cfg["from"], TZ_MOSCOW,
                                              datetime.datetime.now(),
                                              os.getenv("PUBLIC_URL", email_alerts.DEFAULT_DASHBOARD_URL))
        ok, err = await asyncio.to_thread(email_alerts.send_message, msg, cfg)
        try:
            await asyncio.to_thread(_log_email_notification, "test", "—", recipients, msg["Subject"],
                                    ok, err, None, msg["Message-ID"])
        except Exception as e:
            print(f"[EMAIL LOG ERR] test: {e}")
        if ok:
            return {"status": "ok", "msg": f"Тестовое письмо отправлено: {', '.join(recipients)}"}
        return JSONResponse({"status": "error", "msg": err}, status_code=502)
    except ValueError as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/api/email/notifications")
async def email_notifications(auth: bool = Depends(admin_auth)):
    """Журнал e-mail оповещений (последние 50)."""
    def load():
        conn = get_db_connection()
        try:
            with conn.cursor(cursor_factory=DictCursor) as cur:
                cur.execute("""SELECT id, site, kind, recipients, subject, sent_at, ok, error
                               FROM email_notifications ORDER BY sent_at DESC LIMIT 50""")
                return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()
    try:
        rows = await asyncio.to_thread(load)
        for r in rows:
            if r.get("sent_at"):
                r["sent_at"] = r["sent_at"].astimezone(TZ_MOSCOW).strftime('%d.%m %H:%M')
        return {"status": "ok", "notifications": rows}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/sites/{site_name:path}/toggle-ssl")
def toggle_site_ssl(site_name: str, auth: bool = Depends(admin_auth)):
    """Переключить ssl_verify для сайта"""
    try:
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE monitored_sites
            SET ssl_verify = CASE WHEN COALESCE(ssl_verify, TRUE) = TRUE THEN FALSE ELSE TRUE END
            WHERE site = %s
            RETURNING ssl_verify
        """, (site_name,))
        row = cur.fetchone()

        # ===== МГНОВЕННЫЙ СБРОС ПРИ ОТКЛЮЧЕНИИ SSL =====
        if row and row[0] == False:
            cur.execute("""
                INSERT INTO latest_status (site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp)
                VALUES (%s, 200, 0.5, -1, -1, NULL, NOW())
                ON CONFLICT (site) DO UPDATE SET
                    ssl_days = EXCLUDED.ssl_days,
                    domain_days = EXCLUDED.domain_days,
                    ssl_chain_valid = EXCLUDED.ssl_chain_valid,
                    timestamp = EXCLUDED.timestamp
            """, (site_name,))
            print(f"[TOGGLE-SSL] Instant reset for '{site_name}' (ssl_verify=False)")
        # ================================================

        conn.commit()
        cur.close()
        conn.close()
        if row is None:
            return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
        _invalidate_dashboard_cache()
        ssl_status = "verified" if row[0] else "skipped"
        return {"status": "ok", "msg": f"SSL {ssl_status} for '{site_name}'", "ssl_verify": row[0]}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)




@app.post("/api/sites/{site_name:path}/toggle-cm")
def toggle_site_cm(site_name: str, auth: bool = Depends(admin_auth)):
    """Переключить content_match_enabled для сайта"""
    try:
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            UPDATE monitored_sites
            SET content_match_enabled = NOT COALESCE(content_match_enabled, TRUE)
            WHERE site = %s
            RETURNING content_match_enabled
        """, (site_name,))
        row = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()
        if row is None:
            return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
        _invalidate_dashboard_cache()
        cm_status = "enabled" if row[0] else "disabled"
        return {"status": "ok", "msg": f"Content Match {cm_status} for '{site_name}'", "content_match_enabled": row[0]}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/test-content-match")
async def test_content_match(request: Request, auth: bool = Depends(admin_auth)):
    """Проверить Content Match (regex) на конкретном сайте"""
    try:
        data = await request.json()
        site = data.get("site", "").strip()
        pattern = data.get("pattern", "")
        if not site:
            return JSONResponse({"status": "error", "msg": "site required"}, status_code=400)
        # Load current pattern from DB if not provided
        if not pattern:
            settings = await asyncio.to_thread(load_settings)
            pattern = settings.get('content_match_pattern', 'sibur|сибур')
        # Check SSL setting for this site
        def _site_row():
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT ssl_verify, http_timeout_seconds FROM monitored_sites WHERE site = %s", (site,))
            row = cur.fetchone()
            cur.close()
            conn.close()
            return row
        row = await asyncio.to_thread(_site_row)
        verify_ssl = row[0] if row and row[0] is not None else True
        timeout_seconds = _effective_http_timeout(row[1] if row else None)
        # Make HTTP request
        import aiohttp
        check_url = f"https://{site}"
        connector = aiohttp.TCPConnector(ssl=False) if not verify_ssl else None
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get(check_url, allow_redirects=True,
                                   ssl=tls_chain.context() if verify_ssl else False) as resp:
                status = resp.status
                original_status = status
                auth_note = ""
                # Преобразуем специальные статусы как в check_worker
                if status in (307, 308):
                    status = 200
                    auth_note = "307 Redirect → treated as OK"
                elif status == 401:
                    status = 200
                    auth_note = "401 Auth Required → treated as OK"
                try:
                    text = await resp.text()
                except Exception:
                    text = ""
                text_lower = text.lower()
                import re
                regex = re.compile(pattern, re.IGNORECASE)
                match_found = regex.search(text_lower)
                matches = []
                if match_found:
                    for m in regex.finditer(text_lower[:2000]):
                        start = max(0, m.start() - 30)
                        end = min(len(text_lower), m.end() + 30)
                        matches.append(text_lower[start:end])
                return {
                    "status": "ok",
                    "site": site,
                    "http_status": status,
                    "original_status": original_status,
                    "auth_note": auth_note,
                    "pattern": pattern,
                    "match_found": bool(match_found),
                    "availability_ok": original_status == 401 or (status == 200 and bool(match_found)),
                    "content_check_skipped": original_status == 401,
                    "matches": matches[:5],
                    "text_preview": text[:800] if text else "(empty response)"
                }
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.delete("/api/sites/{site_name:path}")
def delete_site(site_name: str, auth: bool = Depends(admin_auth)):
    """Деактивация сайта (is_active=FALSE) + закрытие активных инцидентов"""
    try:
        if site_name in SELF_MONITORING_SITES:
            return JSONResponse({"status": "error", "msg": "Cannot modify self-monitoring sites"}, status_code=400)
        conn = get_db_connection()
        cur = conn.cursor()
        # 1. Полное удаление инцидентов для этого сайта
        cur.execute("DELETE FROM incidents WHERE site = %s", (site_name,))
        deleted_incidents = cur.rowcount
        # 2. Удаление из latest_status
        cur.execute("DELETE FROM latest_status WHERE site = %s", (site_name,))
        # 3. Полное удаление сайта из БД
        cur.execute("DELETE FROM monitored_sites WHERE site = %s", (site_name,))
        affected = cur.rowcount
        conn.commit()
        cur.close()
        conn.close()
        if affected == 0:
            return JSONResponse({"status": "error", "msg": "Site not found"}, status_code=404)
        print(f"[DELETE SITE] '{site_name}' fully deleted, {deleted_incidents} incidents removed")
        _invalidate_dashboard_cache()
        return {"status": "ok", "msg": f"Site '{site_name}' fully deleted"}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.get("/api/incidents")
def get_incidents(auth: bool = Depends(admin_auth)):
    """Список всех инцидентов (последние 100)"""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("""
            SELECT id, site, start_time, duration_min, max_status, description, resolved
            FROM incidents
            ORDER BY start_time DESC
            LIMIT 100
        """)
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        # Format start_time
        for r in rows:
            if r.get('start_time'):
                r['start_time'] = r['start_time'].astimezone(TZ_MOSCOW).strftime('%d.%m %H:%M')
        return {"status": "ok", "incidents": rows}
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


@app.post("/api/incidents/{incident_id}/resolve")
def resolve_incident_endpoint(incident_id: int, request: Request, admin_session: str = Cookie(None)):
    """Ручное закрытие инцидента по ID (требует admin-пароль): сайт считается восстановленным"""
    if not _admin_session_ok(request, admin_session):
        return JSONResponse({"status": "error", "msg": "Требуется авторизация в админке"}, status_code=401)
    try:
        site = manual_resolve_incident(incident_id)
        if site:
            return {"status": "ok", "msg": f"Инцидент #{incident_id} закрыт, {site} отмечен как доступный"}
        return JSONResponse({"status": "error", "msg": "Инцидент не найден или уже закрыт"}, status_code=404)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


# ============================================================================
# API: Self Monitoring (для админ-панели)
# ============================================================================
@app.get("/api/self-monitoring")
def api_self_monitoring(auth: bool = Depends(check_auth)):
    """Данные self-monitoring для админ-панели"""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)

        # Latest status — нормализуем 401 → 200 для self-monitoring
        cur.execute("""
            SELECT site, status, response_time, ssl_days, domain_days, ssl_chain_valid, timestamp
            FROM latest_status WHERE site = ANY(%s)
        """, (SELF_MONITORING_SITES,))
        latest_rows = {r['site']: dict(r) for r in cur.fetchall()}
        for s in SELF_MONITORING_SITES:
            if s not in latest_rows:
                latest_rows[s] = {'status': 200, 'response_time': 0.5, 'ssl_days': -1, 'domain_days': -1, 'ssl_chain_valid': None}
            elif latest_rows[s].get('status') == 401:
                latest_rows[s]['status'] = 200

        # Stats 30 days — для self-monitoring 401 считаем как 200
        cur.execute("""
            SELECT site,
                ROUND(SUM(status_200_count) * 100.0
                      / NULLIF(SUM(checks_count), 0)::numeric, 2) as upt,
                COALESCE(SUM(down_sec), 0) as down_sec
            FROM checks_agg WHERE bucket > NOW() - INTERVAL '30 days'
              AND site = ANY(%s)
            GROUP BY site
        """, (SELF_MONITORING_SITES,))
        stats_rows = {r['site']: dict(r) for r in cur.fetchall()}
        if not stats_rows:
            cur.execute("""
                SELECT site,
                    ROUND((COUNT(*) FILTER (WHERE status = 200 OR status = 401) * 100.0
                           / NULLIF(COUNT(*), 0))::numeric, 2) as upt,
                    COUNT(*) FILTER (WHERE status != 200 AND status != 401) * 60 as down_sec
                FROM logs WHERE timestamp > NOW() - INTERVAL '30 days'
                  AND site = ANY(%s)
                GROUP BY site
            """, (SELF_MONITORING_SITES,))
            stats_rows = {r['site']: dict(r) for r in cur.fetchall()}

        # Incidents — исключаем 401, длительность пересчитываем динамически
        cur.execute("""
            SELECT site, start_time,
                CASE 
                    WHEN resolved = TRUE THEN GREATEST(1, CEIL(EXTRACT(EPOCH FROM (COALESCE(end_time, NOW()) - start_time))/60)::INT)
                    ELSE CEIL(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT
                END as dur,
                max_status,
                CASE WHEN max_status = 0 THEN 'Timeout'
                     WHEN max_status = 502 THEN 'Bad Gateway'
                     WHEN max_status = 503 THEN 'Service Unavailable'
                     WHEN max_status = 701 THEN 'Content Mismatch'
                     ELSE 'Server Error' END as description,
                ssl_chain_valid
            FROM incidents
            WHERE start_time > NOW() - INTERVAL '30 days'
              AND site = ANY(%s)
              AND max_status != 401
            ORDER BY start_time DESC LIMIT 20
        """, (SELF_MONITORING_SITES,))
        incidents = []
        for r in cur.fetchall():
            inc = dict(r)
            if inc.get('start_time'):
                inc['start_time'] = inc['start_time'].astimezone(TZ_MOSCOW).strftime('%d.%m %H:%M')
            incidents.append(inc)

        # Charts data — для self-monitoring 401 считаем как 200
        cur.execute("""
            SELECT site, bucket::date as d,
                   ROUND((SUM(avg_response_time * checks_count)
                         / NULLIF(SUM(checks_count), 0))::numeric, 2) as r,
                   ROUND(SUM(status_200_count) * 100.0 / NULLIF(SUM(checks_count), 0)::numeric, 2) as u
            FROM checks_agg
            WHERE bucket > NOW() - INTERVAL '30 days'
              AND site = ANY(%s)
            GROUP BY site, bucket::date
            ORDER BY bucket::date
        """, (SELF_MONITORING_SITES,))
        charts = {}
        for r in cur.fetchall():
            s = r['site']
            charts.setdefault(s, {'l': [], 'u': [], 'r': []})
            charts[s]['l'].append(r['d'].strftime("%d.%m"))
            charts[s]['u'].append(float(r['u']) if r['u'] is not None else 0)
            charts[s]['r'].append(float(r['r']) if r['r'] is not None else 0)

        if not charts:
            cur.execute("""
                SELECT site, DATE(timestamp) as d,
                       ROUND(AVG(response_time)::numeric, 2) as r,
                       ROUND(COUNT(*) FILTER (WHERE status=200 OR status=401) * 100.0 / COUNT(*)::numeric, 2) as u
                FROM logs
                WHERE timestamp > NOW() - INTERVAL '30 days'
                  AND site = ANY(%s)
                GROUP BY 1, 2
                ORDER BY 2
            """, (SELF_MONITORING_SITES,))
            for r in cur.fetchall():
                s = r['site']
                charts.setdefault(s, {'l': [], 'u': [], 'r': []})
                charts[s]['l'].append(r['d'].strftime("%d.%m"))
                charts[s]['u'].append(float(r['u']) if r['u'] is not None else 0)
                charts[s]['r'].append(float(r['r']) if r['r'] is not None else 0)

        cur.close()
        conn.close()

        sites_data = []
        for s in SELF_MONITORING_SITES:
            lr = latest_rows.get(s, {})
            sr = stats_rows.get(s, {})
            sites_data.append({
                'site': s,
                'status': lr.get('status', 0),
                'response_time': round(float(lr.get('response_time', 0) or 0), 2),
                'upt': float(sr.get('upt', 0) or 0),
                'down_min': round(int(sr.get('down_sec', 0) or 0) / 60),
                'ssl_days': lr.get('ssl_days', -1),
                'domain_days': lr.get('domain_days', -1),
                'ssl_chain_valid': lr.get('ssl_chain_valid')
            })

        return {
            "status": "ok",
            "sites": sites_data,
            "incidents": incidents,
            "charts": charts
        }
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


def _get_stats_from_agg(cur, interval: str):
    """Статистика из checks_agg; fallback на logs если агрегаты пустые.
    Uptime — взвешенный через SUM, response_time — взвешенное среднее.
    Self-monitoring сайты исключены."""
    cur.execute("""
        SELECT
            ROUND(SUM(status_200_count) * 100.0
                  / NULLIF(SUM(checks_count), 0)::numeric, 2) as up,
            ROUND((SUM(avg_response_time * checks_count)
                  / NULLIF(SUM(checks_count), 0))::numeric, 3) as resp
        FROM checks_agg WHERE bucket > NOW() - INTERVAL %s
          AND site <> ALL(%s)
    """, (interval, SELF_MONITORING_SITES))
    row = cur.fetchone()
    if row and row[0] is not None:
        return {'up': float(row[0]), 'resp': float(row[1]) if row[1] is not None else 0}
    # Fallback на logs
    cur.execute("""
        SELECT
            ROUND((COUNT(*) FILTER (WHERE status = 200) * 100.0
                   / NULLIF(COUNT(*), 0))::numeric, 2) as up,
            ROUND(AVG(response_time)::numeric, 3) as resp
        FROM logs WHERE timestamp > NOW() - INTERVAL %s
          AND site <> ALL(%s)
    """, (interval, SELF_MONITORING_SITES))
    row = cur.fetchone()
    return {'up': float(row[0]) if row[0] is not None else 0, 'resp': float(row[1]) if row[1] is not None else 0}


@app.get("/api/functional")
def api_functional(auth: bool = Depends(check_auth)):
    """Отдает содержимое FUNCTIONAL.md — документацию функционала"""
    try:
        md_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "FUNCTIONAL.md")
        if os.path.exists(md_path):
            with open(md_path, 'r', encoding='utf-8') as f:
                content = f.read()
            return {"status": "ok", "content": content}
        return JSONResponse({"status": "error", "msg": "FUNCTIONAL.md not found"}, status_code=404)
    except Exception as e:
        return JSONResponse({"status": "error", "msg": str(e)}, status_code=500)


# ============================================================================
# API для графиков — lazy load фоном после first paint
# ============================================================================
@app.get("/api/charts")
def api_charts(auth: bool = Depends(check_auth)):
    return JSONResponse(_charts_cache.get())


def _compute_charts():
    """Дневные графики аптайма и времени ответа за 30 дней (кэшируются, monitor.18)."""
    conn = get_db_connection()
    cur = conn.cursor(cursor_factory=DictCursor)

    allowed_sites = set(SITES) | set(SELF_MONITORING_SITES)  # include self-monitoring for charts

    cur.execute("""
        SELECT site, bucket::date as d,
               ROUND((SUM(avg_response_time * checks_count)
                     / NULLIF(SUM(checks_count), 0))::numeric, 2) as r,
               ROUND(SUM(status_200_count) * 100.0 / NULLIF(SUM(checks_count), 0)::numeric, 2) as u
        FROM checks_agg
        WHERE bucket > NOW() - INTERVAL '30 days'
          AND site = ANY(%s)
        GROUP BY site, bucket::date
        ORDER BY bucket::date
    """, (list(allowed_sites),))

    data = {}
    for r in cur.fetchall():
        s = r['site']
        data.setdefault(s, {'l': [], 'u': [], 'r': []})
        data[s]['l'].append(r['d'].strftime("%d.%m"))
        data[s]['u'].append(float(r['u']) if r['u'] is not None else 0)
        data[s]['r'].append(float(r['r']) if r['r'] is not None else 0)

    if not data:
        cur.execute("""
            SELECT site, DATE(timestamp) as d,
                   ROUND(AVG(response_time)::numeric, 2) as r,
                   ROUND(COUNT(*) FILTER (WHERE status=200 OR (site = ANY(%s) AND status=401)) * 100.0 / COUNT(*)::numeric, 2) as u
            FROM logs
            WHERE timestamp > NOW() - INTERVAL '30 days'
              AND site = ANY(%s)
            GROUP BY 1, 2
            ORDER BY 2
        """, (SELF_MONITORING_SITES, list(allowed_sites),))

        for r in cur.fetchall():
            s = r['site']
            data.setdefault(s, {'l': [], 'u': [], 'r': []})
            data[s]['l'].append(r['d'].strftime("%d.%m"))
            data[s]['u'].append(float(r['u']) if r['u'] is not None else 0)
            data[s]['r'].append(float(r['r']) if r['r'] is not None else 0)

    cur.close()
    conn.close()
    return data


_charts_cache = _StaleCache("charts-30d", _compute_charts, HEAVY_STATS_TTL)


# ============================================================================
# DASHBOARD — shell (KPI + таблица + инциденты + календарь)
# Графики подгружаются фоном через /api/charts
# ============================================================================
def _compute_heavy_stats():
    """Тяжёлые агрегаты главной страницы по checks_agg за 24 часа и 30 дней (monitor.18).
    Запросы те же, что раньше выполнялись при каждом открытии главной; на проде каждый
    занимал ~10 с, поэтому результат держится в памяти и обновляется в фоне."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(cursor_factory=DictCursor)
        s30 = _get_stats_from_agg(cur, '30 days')
        s24 = _get_stats_from_agg(cur, '24 hours')

        cur.execute("""
            SELECT site,
                ROUND(SUM(status_200_count) * 100.0
                      / NULLIF(SUM(checks_count), 0)::numeric, 2) as upt,
                COALESCE(SUM(down_sec), 0) as down_sec
            FROM checks_agg WHERE bucket > NOW() - INTERVAL '30 days'
              AND site <> ALL(%s)
            GROUP BY site
        """, (SELF_MONITORING_SITES,))
        stats_rows = cur.fetchall()
        if stats_rows and stats_rows[0][0] is not None:
            stats = {r['site']: r for r in stats_rows}
        else:
            cur.execute("""
                SELECT site,
                    ROUND((COUNT(*) FILTER (WHERE status = 200) * 100.0
                           / NULLIF(COUNT(*), 0))::numeric, 2) as upt,
                    COUNT(*) FILTER (WHERE status != 200) * 60 as down_sec
                FROM logs WHERE timestamp > NOW() - INTERVAL '30 days'
                  AND site <> ALL(%s)
                GROUP BY site
            """, (SELF_MONITORING_SITES,))
            stats = {r['site']: r for r in cur.fetchall()}

        # Сначала суммы по сайтам, затем один раз подставляем группу (раньше подзапрос
        # к site_categories выполнялся для каждой из ~400 тыс. строк: 54 с на проде, monitor.17)
        cur.execute("""
            WITH per_site AS (
                SELECT site,
                    SUM(status_200_count) AS ok_cnt,
                    SUM(checks_count) AS cnt,
                    SUM(avg_response_time * checks_count) AS rt_sum
                FROM checks_agg
                WHERE bucket > NOW() - INTERVAL '30 days'
                  AND site <> ALL(%s)
                GROUP BY site
            )
            SELECT
                COALESCE(sc.sort_order, 2) as grp,
                ROUND(SUM(p.ok_cnt) * 100.0
                      / NULLIF(SUM(p.cnt), 0)::numeric, 2) as upt,
                ROUND((SUM(p.rt_sum)
                      / NULLIF(SUM(p.cnt), 0))::numeric, 3) as resp
            FROM per_site p
            JOIN monitored_sites ms ON p.site = ms.site
            LEFT JOIN site_categories sc ON sc.id = ms.site_group
            GROUP BY 1
        """, (SELF_MONITORING_SITES,))
        group_agg_rows = cur.fetchall()
        if group_agg_rows and group_agg_rows[0][0] is not None:
            group_agg = {r['grp']: r for r in group_agg_rows}
        else:
            cur.execute("""
                SELECT 
                    COALESCE(sc.sort_order, 2) as grp,
                    ROUND(COUNT(*) FILTER (WHERE l.status = 200) * 100.0
                          / NULLIF(COUNT(*), 0)::numeric, 2) as upt,
                    ROUND(AVG(l.response_time)::numeric, 3) as resp
                FROM logs l
                JOIN monitored_sites ms ON l.site = ms.site
                LEFT JOIN site_categories sc ON sc.id = ms.site_group
                WHERE l.timestamp > NOW() - INTERVAL '30 days'
                  AND l.site <> ALL(%s)
                GROUP BY 1
            """, (SELF_MONITORING_SITES,))
            group_agg = {r['grp']: r for r in cur.fetchall()}

        cur.close()
    finally:
        conn.close()
    data = {
        "s30": s30, "s24": s24,
        "stats": {k: dict(v) for k, v in stats.items()},
        "group_agg": {k: dict(v) for k, v in group_agg.items()},
    }
    return data


_heavy_stats = _StaleCache("dashboard-30d", _compute_heavy_stats, HEAVY_STATS_TTL,
                           on_refresh=lambda: _invalidate_dashboard_cache())


def _get_heavy_stats():
    return _heavy_stats.get()


def _load_latency_events():
    """История задержек за 30 дней (не больше 100 записей) для панели."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(cursor_factory=DictCursor)
        cur.execute("""
            SELECT site, start_time, resolved, end_reason, max_response,
                CASE WHEN resolved THEN COALESCE(duration_min, 1)
                     ELSE GREATEST(1, FLOOR(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT)
                END AS dur
            FROM latency_events
            WHERE start_time > NOW() - INTERVAL '30 days' OR resolved = FALSE
            ORDER BY start_time DESC LIMIT 100
        """)
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return rows
    except Exception as e:
        print(f"[LATENCY DB ERR] history: {type(e).__name__}: {e}")
        return []


def _build_dashboard_data():
    """Все SQL-запросы главной страницы; результат кладётся в _dashboard_cache."""
    conn = get_db_connection()
    cur = conn.cursor(cursor_factory=DictCursor)

    heavy = _get_heavy_stats()
    s30, s24 = heavy["s30"], heavy["s24"]
    stats, group_agg = heavy["stats"], heavy["group_agg"]

    # Загружаем активные сайты из БД (не используем глобальный SITES)
    cur.execute("SELECT site FROM monitored_sites WHERE is_active = TRUE AND site_group != 'self'")
    db_active_sites = [r['site'] for r in cur.fetchall()]
    
    cur.execute("SELECT * FROM latest_status")
    latest_all = {r['site']: r for r in cur.fetchall()}
    latest = {s: latest_all[s] for s in db_active_sites if s in latest_all}
    self_latest = {s: latest_all[s] for s in SELF_MONITORING_SITES if s in latest_all}
    for s in SELF_MONITORING_SITES:
        if s not in self_latest:
            self_latest[s] = {'status': 200, 'response_time': 0.5, 'ssl_days': -1, 'domain_days': -1, 'ssl_chain_valid': None}
        elif self_latest[s].get('status') == 401:
            self_latest[s]['status'] = 200
    for s in latest:
        if latest[s].get('status') == 401:
            latest[s]['status'] = 200

    cur.execute("""
        SELECT site, start_time,
            CASE 
                WHEN resolved = TRUE THEN GREATEST(1, CEIL(EXTRACT(EPOCH FROM (COALESCE(end_time, NOW()) - start_time))/60)::INT)
                ELSE CEIL(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT
            END as dur,
            max_status, resolved,
            CASE WHEN max_status = 0 THEN 'Timeout'
                 WHEN max_status = 502 THEN 'Bad Gateway'
                 WHEN max_status = 503 THEN 'Service Unavailable'
                 WHEN max_status = 701 THEN 'Content Mismatch'
                 ELSE 'Server Error' END as description,
            ssl_chain_valid,
            id
        FROM incidents
        WHERE start_time > NOW() - INTERVAL '30 days'
          AND site <> ALL(%s)
        ORDER BY start_time DESC LIMIT 100
    """, (SELF_MONITORING_SITES,))
    incidents_list = [dict(r) for r in cur.fetchall()]

    if not incidents_list:
        cur.execute("""
            WITH status_changes AS (
                SELECT site, timestamp, status,
                    CASE WHEN status != 200 AND
                        (LAG(status) OVER (PARTITION BY site ORDER BY timestamp) = 200
                         OR LAG(status) OVER (PARTITION BY site ORDER BY timestamp) IS NULL)
                    THEN 1 ELSE 0 END as is_start
                FROM logs WHERE timestamp > NOW() - INTERVAL '30 days'
                  AND site <> ALL(%s)
            ),
            incident_groups AS (
                SELECT site, timestamp, status,
                    SUM(is_start) OVER (PARTITION BY site ORDER BY timestamp) as grp_id
                FROM status_changes WHERE status != 200
            )
            SELECT site, MIN(timestamp) as start_time, COUNT(*) * 1 as dur,
                MAX(status) as max_status,
                CASE WHEN MAX(status) = 0 THEN 'Timeout'
                     WHEN MAX(status) = 502 THEN 'Bad Gateway'
                     WHEN MAX(status) = 503 THEN 'Service Unavailable'
                     WHEN MAX(status) = 701 THEN 'Content Mismatch'
                     ELSE 'Server Error' END as description,
                NULL::boolean as ssl_chain_valid,
                0 as id
            FROM incident_groups
            GROUP BY site, grp_id ORDER BY start_time DESC LIMIT 100
        """, (SELF_MONITORING_SITES,))
        incidents_list = [dict(r) for r in cur.fetchall()]

    cur.execute("""
        SELECT site, start_time,
            COALESCE(duration_min, CEIL(EXTRACT(EPOCH FROM (NOW() - start_time))/60)::INT) as dur,
            max_status,
            CASE WHEN max_status = 0 THEN 'Timeout'
                 WHEN max_status = 502 THEN 'Bad Gateway'
                 WHEN max_status = 503 THEN 'Service Unavailable'
                 WHEN max_status = 701 THEN 'Content Mismatch'
                 ELSE 'Server Error' END as description,
            ssl_chain_valid,
            id
        FROM incidents
        WHERE start_time > NOW() - INTERVAL '30 days'
          AND site = ANY(%s)
          AND max_status != 401
        ORDER BY start_time DESC LIMIT 20
    """, (SELF_MONITORING_SITES,))
    self_incidents_list = [dict(r) for r in cur.fetchall()]

    if not self_incidents_list:
        cur.execute("""
            WITH status_changes AS (
                SELECT site, timestamp, status,
                    CASE WHEN status != 200 AND status != 401 AND
                        (LAG(status) OVER (PARTITION BY site ORDER BY timestamp) = 200
                         OR LAG(status) OVER (PARTITION BY site ORDER BY timestamp) IS NULL)
                    THEN 1 ELSE 0 END as is_start
                FROM logs WHERE timestamp > NOW() - INTERVAL '30 days'
                  AND site = ANY(%s)
            ),
            incident_groups AS (
                SELECT site, timestamp, status,
                    SUM(is_start) OVER (PARTITION BY site ORDER BY timestamp) as grp_id
                FROM status_changes WHERE status != 200 AND status != 401
            )
            SELECT site, MIN(timestamp) as start_time, COUNT(*) * 1 as dur,
                MAX(status) as max_status,
                CASE WHEN MAX(status) = 0 THEN 'Timeout'
                     WHEN MAX(status) = 502 THEN 'Bad Gateway'
                     WHEN MAX(status) = 503 THEN 'Service Unavailable'
                     WHEN MAX(status) = 701 THEN 'Content Mismatch'
                     ELSE 'Server Error' END as description,
                NULL::boolean as ssl_chain_valid
            FROM incident_groups
            GROUP BY site, grp_id ORDER BY start_time DESC LIMIT 20
        """, (SELF_MONITORING_SITES,))
        self_incidents_list = [dict(r) for r in cur.fetchall()]

    cur.close()
    conn.close()

    active_incidents = [r for r in incidents_list if not r.get('resolved', True)]
    latency_events = _load_latency_events()

    # Загружаем динамические категории + сайты по категориям
    conn2 = get_db_connection()
    cur2 = conn2.cursor(cursor_factory=DictCursor)
    cur2.execute("SELECT id, label, sort_order FROM site_categories ORDER BY sort_order")
    db_cats_list = [dict(r) for r in cur2.fetchall()]
    cur2.execute("SELECT site, site_group FROM monitored_sites WHERE site_group != 'self' AND is_active = TRUE ORDER BY site")
    monitored_rows = cur2.fetchall()
    cur2.close()
    conn2.close()

    # Собираем сайты по категориям (только из monitored_sites is_active=TRUE)
    sites_by_cat = {}
    for r in monitored_rows:
        sg = r['site_group'] or 'external'
        sites_by_cat.setdefault(sg, []).append(r['site'])

    categories_data = []
    for cat in db_cats_list:
        cat_id = cat['id']
        cat_sites = sites_by_cat.get(cat_id, [])
        categories_data.append({
            'id': cat_id,
            'label': cat['label'],
            'sort_order': cat['sort_order'],
            'sites': cat_sites
        })

    data = {
        "s30": s30, "s24": s24,
        "latest": latest, "stats": stats,
        "incidents": incidents_list,
        "active_incidents": active_incidents,
        "latency_events": latency_events,
        "group_agg": group_agg,
        "categories": categories_data,
        "sites_by_cat": sites_by_cat,
        "db_cats": db_cats_list,
        "now_msk": datetime.datetime.now(TZ_MOSCOW).strftime("%d.%m.%Y %H:%M:%S")
    }
    with _dashboard_cache["lock"]:
        _dashboard_cache["data"] = data
        _dashboard_cache["timestamp"] = time.time()

    # === CHUNK 3: BODY (когда SQL готов) ===
    return data


_dashboard_build_lock = threading.Lock()


def _index_stream():
    """Генератор: мгновенно yield-ит head с троббером, потом SQL, потом body.
    Расчёт данных выполняется одним запросом за раз: если страницу одновременно открыли
    несколько пользователей, остальные ждут готовый результат, а не запускают те же
    тяжёлые SQL параллельно (это перегружало БД, monitor.17)."""
    # === CHUNK 1: HEAD + INLINE SPINNER (мгновенно) ===
    yield _build_head()

    # === CHUNK 2: SQL (троббер уже крутится) ===
    requested_at = time.time()
    with _dashboard_build_lock:
        with _dashboard_cache["lock"]:
            ready = _dashboard_cache["data"]
            ready_at = _dashboard_cache["timestamp"]
        if ready and ready_at >= requested_at:
            data = ready          # собрано параллельным запросом, пока мы ждали
        else:
            data = _build_dashboard_data()

    # === CHUNK 3: BODY (когда SQL готов) ===
    yield _build_body(data)


@app.get("/")
def index(auth: bool = Depends(check_auth)):
    """StreamingResponse: троббер показывается мгновенно, данные приходят потом."""
    global _dashboard_cache
    now = time.time()
    with _dashboard_cache["lock"]:
        cached = _dashboard_cache["data"] and (now - _dashboard_cache["timestamp"] < CACHE_TTL)
        if cached:
            # Кэш хит — отправляем всё за один чанк (head + body)
            return HTMLResponse(_build_head() + _build_body(_dashboard_cache["data"]))

    # Кэш промах — стримим: head мгновенно, body после SQL
    return StreamingResponse(_index_stream(), media_type="text/html; charset=utf-8")



# ============================================================================
# ЭКРАН ЗАГРУЗКИ ДАШБОРДА (monitor.39): троббер «Мониторинг сайтов СИБУР», светлая тема.
# Без внешних зависимостей (CDN, шрифты): показывается мгновенно и в закрытом контуре.
# ============================================================================
_LOADER_CSS = """
#load-overlay{position:fixed;inset:0;z-index:99999;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:2rem 1.25rem;
 background-color:#F4F7F9;background-image:radial-gradient(circle at 50% 42%,#FFFFFF 0%,#EEF5F6 54%,#E3EDF0 100%);color:#1B3641;
 font-family:'Inter','Segoe UI',Roboto,-apple-system,BlinkMacSystemFont,sans-serif;overflow:hidden;transition:opacity .5s,visibility .5s}
#load-overlay.hidden{opacity:0;visibility:hidden;pointer-events:none}
#load-overlay .ld-grid{position:absolute;inset:0;pointer-events:none;background-size:48px 48px;
 background-image:linear-gradient(to right,rgba(0,78,89,.06) 1px,transparent 1px),linear-gradient(to bottom,rgba(0,78,89,.06) 1px,transparent 1px);
 mask-image:radial-gradient(circle at 50% 45%,black 18%,transparent 74%);-webkit-mask-image:radial-gradient(circle at 50% 45%,black 18%,transparent 74%)}
#load-overlay .ld-particles{position:absolute;inset:0;overflow:hidden;pointer-events:none}
#load-overlay .ld-particle{position:absolute;border-radius:50%;background:#00A59B;opacity:0;animation:ldFloat var(--dur,9s) ease-in-out infinite;animation-delay:var(--delay,0s)}
@keyframes ldFloat{0%,100%{transform:translateY(0) scale(.8);opacity:0}50%{transform:translateY(-24px) scale(1.15);opacity:var(--max-op,.22)}}
#load-overlay .ld-stage{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center}
#load-overlay .ld-radar{position:relative;width:240px;height:240px;display:flex;align-items:center;justify-content:center;margin-bottom:1.5rem}
@media (min-width:640px){#load-overlay .ld-radar{width:276px;height:276px}}
#load-overlay .ld-glow{position:absolute;width:190px;height:190px;border-radius:50%;background:radial-gradient(circle,rgba(0,165,155,.16) 0%,transparent 72%);
 filter:blur(20px);animation:ldGlow 3.6s ease-in-out infinite;pointer-events:none}
@keyframes ldGlow{0%,100%{transform:scale(.94);opacity:.65}50%{transform:scale(1.12);opacity:1}}
#load-overlay svg.ld-svg{width:100%;height:100%;position:relative;z-index:1;overflow:visible}
#load-overlay .ld-spin-slow{transform-origin:140px 140px;animation:ldCW 20s linear infinite}
#load-overlay .ld-spin-ccw{transform-origin:140px 140px;animation:ldCCW 10s linear infinite}
#load-overlay .ld-spin-fast{transform-origin:140px 140px;animation:ldCW 4.8s linear infinite}
#load-overlay .ld-sweep{transform-origin:140px 140px;animation:ldCW 3.6s linear infinite}
#load-overlay .ld-orbit-a{transform-origin:140px 140px;animation:ldCW 8s linear infinite}
#load-overlay .ld-orbit-b{transform-origin:140px 140px;animation:ldCCW 12s linear infinite}
@keyframes ldCW{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}
@keyframes ldCCW{from{transform:rotate(360deg)}to{transform:rotate(0deg)}}
#load-overlay .ld-hex{transform-origin:140px 140px;animation:ldBreath 3.4s ease-in-out infinite}
@keyframes ldBreath{0%,100%{transform:scale(1);opacity:.9}50%{transform:scale(1.035);opacity:1}}
#load-overlay .ld-ecg{stroke-dasharray:120;stroke-dashoffset:120;animation:ldEcg 2.2s cubic-bezier(.4,0,.2,1) infinite}
@keyframes ldEcg{0%{stroke-dashoffset:120;opacity:.25}45%{stroke-dashoffset:0;opacity:1}80%{stroke-dashoffset:-120;opacity:.85}100%{stroke-dashoffset:-120;opacity:0}}
#load-overlay .ld-ping{transform-box:fill-box;transform-origin:center;animation:ldPing 2.5s ease-out infinite}
#load-overlay .ld-ping-1{animation-delay:.85s}
#load-overlay .ld-ping-2{animation-delay:1.7s}
@keyframes ldPing{0%{transform:scale(1);opacity:.7}75%,100%{transform:scale(3.2);opacity:0}}
#load-overlay .ld-text{text-align:center;max-width:28rem;width:100%;padding:0 .5rem}
#load-overlay .ld-chip{display:inline-flex;align-items:center;gap:.5rem;padding:.25rem .75rem;border-radius:999px;font-size:11px;font-weight:600;
 letter-spacing:.1em;text-transform:uppercase;margin-bottom:.75rem;border:1px solid rgba(0,165,155,.25);color:#004E59;background:rgba(0,165,155,.07)}
#load-overlay .ld-chip-dot{width:6px;height:6px;border-radius:50%;background:#00A59B;animation:ldDot 2s cubic-bezier(.4,0,.6,1) infinite}
@keyframes ldDot{50%{opacity:.5}}
#load-overlay .ld-title{font-size:1.5rem;line-height:2rem;font-weight:700;letter-spacing:-.025em;margin:0 0 .5rem;
 background:linear-gradient(90deg,#1B3641 0%,#004E59 42%,#00A59B 72%,#1B3641 100%);background-size:220% auto;
 -webkit-background-clip:text;background-clip:text;color:transparent;animation:ldShimmer 6s linear infinite}
@media (min-width:640px){#load-overlay .ld-title{font-size:1.875rem;line-height:2.25rem}}
@keyframes ldShimmer{to{background-position:220% center}}
#load-overlay .ld-status{font-size:.875rem;color:#4D6A75;height:1.5rem;margin:0 0 1.25rem;transition:opacity .3s,transform .3s}
#load-overlay .ld-status.fade-out{opacity:0;transform:translateY(-4px)}
#load-overlay .ld-progress{width:100%;max-width:20rem;margin:0 auto}
#load-overlay .ld-track{position:relative;height:5px;border-radius:999px;background:rgba(0,78,89,.1);overflow:hidden}
#load-overlay .ld-fill{position:relative;height:100%;width:0%;border-radius:999px;background:linear-gradient(90deg,#004E59,#00A59B,#00C9B7);
 transition:width .35s cubic-bezier(.22,1,.36,1)}
#load-overlay .ld-fill::after{content:'';position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,.65),transparent);
 animation:ldBar 1.8s ease-in-out infinite}
@keyframes ldBar{0%{transform:translateX(-100%)}100%{transform:translateX(100%)}}
#load-overlay .ld-meta{display:flex;align-items:center;justify-content:space-between;margin-top:.5rem;font-size:.75rem;font-weight:500;color:#4D6A75}
#load-overlay .ld-pct{font-family:'JetBrains Mono',Consolas,monospace;font-weight:600;color:#004E59}
@media (prefers-reduced-motion:reduce){#load-overlay *{animation:none!important}}
"""

_LOADER_HTML = """<div id="load-overlay" role="status" aria-live="polite">
<div class="ld-grid"></div><div class="ld-particles" id="ld-particles"></div>
<div class="ld-stage">
<div class="ld-radar"><div class="ld-glow"></div>
<svg viewBox="0 0 280 280" class="ld-svg" role="img" aria-label="Загрузка: Мониторинг сайтов СИБУР">
<defs>
<linearGradient id="ldSiburGrad" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#004E59"/><stop offset="55%" stop-color="#00A59B"/><stop offset="100%" stop-color="#00C9B7"/></linearGradient>
<linearGradient id="ldSweepGrad" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#00B5A5" stop-opacity="0"/><stop offset="100%" stop-color="#00B5A5" stop-opacity="0.22"/></linearGradient>
<radialGradient id="ldCoreGrad" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.98"/><stop offset="100%" stop-color="#EBF6F5" stop-opacity="0.88"/></radialGradient>
</defs>
<g class="ld-spin-slow">
<circle cx="140" cy="140" r="122" fill="none" stroke="#004E59" stroke-opacity="0.14" stroke-width="1" stroke-dasharray="3 9"/>
<circle cx="140" cy="140" r="114" fill="none" stroke="#00A59B" stroke-opacity="0.35" stroke-width="1.5" stroke-dasharray="28 62 12 42" stroke-linecap="round"/>
</g>
<g class="ld-spin-ccw"><circle cx="140" cy="140" r="96" fill="none" stroke="url(#ldSiburGrad)" stroke-opacity="0.65" stroke-width="2" stroke-dasharray="88 120 40 90" stroke-linecap="round"/></g>
<g class="ld-sweep"><path d="M140,140 L140,48 A92,92 0 0,1 219,94 Z" fill="url(#ldSweepGrad)"/><line x1="140" y1="140" x2="140" y2="48" stroke="#00A59B" stroke-width="1.4" stroke-opacity="0.6"/></g>
<g class="ld-spin-fast"><circle cx="140" cy="140" r="76" fill="none" stroke="#00B5A5" stroke-opacity="0.45" stroke-width="1.25" stroke-dasharray="24 58" stroke-linecap="round"/></g>
<g class="ld-hex">
<polygon points="140,78 193.7,109 193.7,171 140,202 86.3,171 86.3,109" fill="none" stroke="url(#ldSiburGrad)" stroke-opacity="0.35" stroke-width="1.35"/>
<polygon points="140,94 179.8,117 179.8,163 140,186 100.2,163 100.2,117" fill="url(#ldCoreGrad)" stroke="url(#ldSiburGrad)" stroke-width="2"/>
<circle cx="140" cy="78" r="2.8" fill="#00A59B"/><circle cx="193.7" cy="109" r="2.8" fill="#004E59"/><circle cx="193.7" cy="171" r="2.8" fill="#00C9B7"/>
<circle cx="140" cy="202" r="2.8" fill="#004E59"/><circle cx="86.3" cy="171" r="2.8" fill="#00A59B"/><circle cx="86.3" cy="109" r="2.8" fill="#00C9B7"/>
</g>
<g class="ld-orbit-a">
<circle cx="140" cy="44" r="4" fill="#00C9B7" class="ld-ping"/><circle cx="140" cy="44" r="4" fill="#00A59B"/>
<circle cx="140" cy="236" r="3" fill="#00A59B" class="ld-ping ld-ping-1"/><circle cx="140" cy="236" r="3" fill="#004E59"/>
</g>
<g class="ld-orbit-b"><circle cx="24" cy="140" r="3.5" fill="#00C9B7" class="ld-ping ld-ping-2"/><circle cx="24" cy="140" r="3.5" fill="#00A59B"/></g>
<g>
<path d="M108,140 L124,140 L130,126 L138,156 L146,120 L153,146 L158,140 L172,140" fill="none" stroke="#00A59B" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" class="ld-ecg"/>
<path d="M108,140 L124,140 L130,126 L138,156 L146,120 L153,146 L158,140 L172,140" fill="none" stroke="#004E59" stroke-opacity="0.16" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
</g>
</svg></div>
<div class="ld-text">
<div class="ld-chip"><span class="ld-chip-dot"></span><span>Системная телеметрия</span></div>
<h1 class="ld-title">Мониторинг сайтов СИБУР</h1>
<p id="load-sub" class="ld-status">Инициализация модулей мониторинга...</p>
<div class="ld-progress"><div class="ld-track"><div id="load-fill" class="ld-fill"></div></div>
<div class="ld-meta"><span id="load-badge">Инициализация</span><span id="load-pct" class="ld-pct">0%</span></div></div>
</div></div></div>"""

_LOADER_JS = """(function(){
    document.write('<style>' + window.__LD_CSS + '</style>' + window.__LD_HTML);
    var box = document.getElementById('ld-particles');
    for (var i = 0; box && i < 20; i++) {
        var d = document.createElement('span'), s = (Math.random() * 2.4 + 1.4).toFixed(1);
        d.className = 'ld-particle';
        d.style.width = s + 'px'; d.style.height = s + 'px';
        d.style.left = (Math.random() * 100) + '%'; d.style.top = (Math.random() * 100) + '%';
        d.style.setProperty('--dur', (Math.random() * 6 + 6).toFixed(1) + 's');
        d.style.setProperty('--delay', (Math.random() * 5).toFixed(1) + 's');
        d.style.setProperty('--max-op', (Math.random() * 0.2 + 0.08).toFixed(2));
        box.appendChild(d);
    }
    var phases = [
        {t: 0,   s: 'Инициализация модулей мониторинга...', b: 'Инициализация'},
        {t: 14,  s: 'Проверка доступности контуров...',     b: 'Проверка'},
        {t: 38,  s: 'Синхронизация метрик Health Check...', b: 'Синхронизация'},
        {t: 65,  s: 'Подготовка дашборда...',               b: 'Подготовка'},
        {t: 100, s: 'Готово',                               b: 'Активно'}
    ];
    var fill = document.getElementById('load-fill'), pct = document.getElementById('load-pct'),
        sub = document.getElementById('load-sub'), badge = document.getElementById('load-badge');
    var progress = 0, target = 14, shown = -1;
    function setProg(p) {
        progress = Math.min(100, Math.max(0, p));
        if (fill) fill.style.width = progress + '%';
        if (pct) pct.textContent = Math.round(progress) + '%';
        for (var i = phases.length - 1; i >= 0; i--) {
            if (progress >= phases[i].t) {
                if (i !== shown && sub) {
                    shown = i;
                    var ph = phases[i];
                    sub.classList.add('fade-out');
                    setTimeout(function(){ sub.textContent = ph.s; if (badge) badge.textContent = ph.b; sub.classList.remove('fade-out'); }, 220);
                }
                break;
            }
        }
    }
    // Прогресс плавно идёт к 89%, пока сервер собирает данные; 100% — когда пришёл дашборд.
    var targets = [14, 38, 65, 89], ti = 0;
    function advance() { if (ti < targets.length) { target = targets[ti++]; setTimeout(advance, 1200 + Math.random() * 400); } }
    function tick() {
        if (progress < target) setProg(progress + Math.max(0.3, (target - progress) * 0.06));
        if (progress < 100) requestAnimationFrame(tick);
    }
    setProg(0); advance(); requestAnimationFrame(tick);
    window.__setLoadProg = setProg;
    /* Safety hide */
    setTimeout(function(){
        var o = document.getElementById('load-overlay');
        if (o && !o.classList.contains('hidden')) { setProg(100); o.classList.add('hidden'); setTimeout(function(){ o.remove(); }, 600); }
    }, 8000);
})();"""


def _loader_script() -> str:
    """<script>, который мгновенно рисует экран загрузки (до прихода данных дашборда)."""
    def js_str(s):
        return json.dumps(" ".join(s.split()), ensure_ascii=False).replace("</", "<\\/")
    return ("<script>\n    window.__LD_CSS = " + js_str(_LOADER_CSS) + "; window.__LD_HTML = "
            + js_str(_LOADER_HTML) + ";\n    "
            + _LOADER_JS + "\n    </script>")


# Логотип в заголовке панели (monitor.39): гексагональный радар, векторный (SVG), без внешних файлов.
_APP_LOGO_SVG = '<svg class="app-logo" style="flex-shrink:0; width:1.25em; height:1.25em" viewBox="0 0 100 100" width="40" height="40" role="img" aria-label="Мониторинг сайтов" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="lgSw" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6FD3E6" stop-opacity=".55"/><stop offset="1" stop-color="#9BDB82" stop-opacity=".35"/></linearGradient></defs><polygon points="50,50 50.0,20.0 76.0,35.0 76.0,65.0" fill="url(#lgSw)"/><g stroke="#A9DCE0" stroke-width="2"><line x1="50" y1="50" x2="50.0" y2="8.0"/><line x1="50" y1="50" x2="86.4" y2="29.0"/><line x1="50" y1="50" x2="86.4" y2="71.0"/><line x1="50" y1="50" x2="50.0" y2="92.0"/><line x1="50" y1="50" x2="13.6" y2="71.0"/><line x1="50" y1="50" x2="13.6" y2="29.0"/></g><polygon points="50.0,6.0 88.1,28.0 88.1,72.0 50.0,94.0 11.9,72.0 11.9,28.0" fill="none" stroke="#0E6B72" stroke-width="3.8" stroke-linejoin="round"/><polygon points="50.0,20.0 76.0,35.0 76.0,65.0 50.0,80.0 24.0,65.0 24.0,35.0" fill="none" stroke="#1F8C93" stroke-width="3" stroke-linejoin="round"/><polygon points="50.0,31.0 66.5,40.5 66.5,59.5 50.0,69.0 33.5,59.5 33.5,40.5" fill="none" stroke="#2A9BA0" stroke-width="2.6" stroke-linejoin="round"/><polygon points="50.0,41.0 57.8,45.5 57.8,54.5 50.0,59.0 42.2,54.5 42.2,45.5" fill="none" stroke="#2A9BA0" stroke-width="2.4" stroke-linejoin="round"/><g stroke="#0E6B72" stroke-width="2"><circle cx="50.0" cy="20.0" r="4.2" fill="#6FD3E6"/><circle cx="24.0" cy="35.0" r="4.2" fill="#9BDB82"/><circle cx="24.0" cy="65.0" r="4.2" fill="#6FD3E6"/><circle cx="50.0" cy="80.0" r="4.2" fill="#9BDB82"/><circle cx="76.0" cy="65.0" r="4.2" fill="#6FD3E6"/></g><circle cx="37.0" cy="27.5" r="2" fill="#9BDB82"/><circle cx="24.0" cy="50.0" r="2" fill="#4FC3D6"/><circle cx="76.0" cy="50.0" r="2" fill="#9BDB82"/><line x1="50" y1="50" x2="74.8" y2="22.5" stroke="#0E6B72" stroke-width="3.6" stroke-linecap="round"/><circle cx="50" cy="50" r="5" fill="#0E6B72"/></svg>'


def _build_head() -> str:
    """HTML <head> + inline spinner + CSS — отправляется мгновенно (streaming), без SQL.
    Разделено от body чтобы троббер показался ДО загрузки данных."""
    return (
        """<html><head><meta charset="UTF-8"><title>Мониторинг сайтов</title>"""
        """<!-- CRITICAL: instant loading screen (monitor.39) -->"""
        + _loader_script() +
        """<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #f8fafc;
                padding: 20px; color: #1e293b; }
        .container { max-width: 1400px; margin: auto; background: white;
                      padding: 25px; border-radius: 12px;
                      box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        .kpi-grid { display: grid; grid-template-columns: repeat(5, 1fr);
                     gap: 10px; margin-bottom: 20px; }
        .kpi-card { background: #fff; padding: 10px; border-radius: 10px;
                     border: 1px solid #e2e8f0; border-top: 4px solid #00717a;
                     text-align: center; }
        .danger-card { border-top-color: #ef4444 !important;
                        background: #fef2f2 !important; }
        .error-bar { background: #fff1f2; border: 1px solid #fee2e2;
                      color: #b91c1c; padding: 15px; border-radius: 8px;
                      margin-bottom: 20px; font-weight: bold; }
        .error-list { margin: 5px 0 0 20px; padding: 0; list-style-type: disc; }
        .tabs { display: flex; gap: 8px; margin-bottom: 15px;
                 border-bottom: 2px solid #e2e8f0; padding-bottom: 10px; }
        .tab-btn { padding: 10px 20px; border: none; background: #e2e8f0;
                    border-radius: 6px; cursor: pointer; font-weight: bold; }
        .tab-btn.active { background: #00717a; color: white; }
        .tab-content { display: none; }
        .active-content { display: block; }
        .tab-content { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td { padding: 10px 8px; text-align: left;
                  border-bottom: 1px solid #f1f5f9; white-space: nowrap; }
        td:first-child, th:first-child { white-space: nowrap; min-width: 220px; }
        .incidents-table th:first-child, .incidents-table td:first-child { min-width: auto; width: 11ch; }
        .table-wrap { overflow-x: auto; }
        .row-err { background-color: #fff1f2 !important; }
        .txt-err { color: #dc2626; font-weight: bold; }
        .txt-ok { color: #16a34a; font-weight: bold; }
        .txt-warn { color: #d97706; font-weight: bold; }
        .ssl-note { color: #8a8f98; cursor: help; font-size: 0.85em; }
        .self-signed-badge { display: inline-block; margin-left: 8px; padding: 1px 7px;
                             border-radius: 10px; background: #fef3c7; color: #92400e;
                             font-size: 11px; font-weight: 600; white-space: nowrap; }
        .check-error { display: block; margin-top: 4px; min-width: 220px; max-width: 340px;
                       white-space: normal; overflow-wrap: anywhere;
                       font-size: 12px; line-height: 1.4; }
        .refresh-btn { background: #00717a; color: white; border: none;
                        padding: 8px 15px; border-radius: 6px; cursor: pointer; }
        .btn-test { background: #00717a; color: white; border: none;
                     padding: 5px 10px; border-radius: 4px; cursor: pointer;
                     text-decoration: none; font-size: 11px;
                     display: inline-flex; align-items: center;
                     justify-content: center; min-width: 80px; }
        .loader { border: 2px solid #f3f3f3; border-top: 2px solid #00717a;
                   border-radius: 50%; width: 12px; height: 12px;
                   animation: spin 1s linear infinite; display: none; margin-right: 5px; }
        @keyframes spin { 0% { transform: rotate(0deg); }
                           100% { transform: rotate(360deg); } }
        .loading .loader { display: inline-block; }
        .loading span { display: none; }
        .toast { position: fixed; bottom: 20px; right: 20px;
                  background: #333; color: white; padding: 12px 24px;
                  border-radius: 8px; display: none; z-index: 1000;
                  box-shadow: 0 4px 10px rgba(0,0,0,0.3); }
        .group-header { background: #e2e8f0; font-weight: bold; color: #475569; padding: 8px 12px; }
        .group-sub { font-weight: normal; font-size: 12px; color: #64748b; margin-left: 12px; }
        .incident-hidden { display: none; }
        .btn-show-all { background: #e2e8f0; color: #475569; border: none; padding: 10px 20px; border-radius: 6px; cursor: pointer; font-weight: bold; margin-top: 10px; }
        .btn-show-all:hover { background: #cbd5e1; }
    </style></head><body>"""
    )


def _build_body(data: dict) -> str:
    """Сборка body + JS — часть которая зависит от SQL-данных.
    Отправляется ВТОРОЙ чанкой в streaming response (после head)."""
    s30 = data["s30"]
    s24 = data["s24"]
    latest = data["latest"]
    stats = data["stats"]
    incidents_list = data["incidents"]
    now_msk = data["now_msk"]
    active_incidents = data.get("active_incidents", [])
    group_agg = data.get("group_agg", {})
    # Фильтруем только активные сайты (из monitored_sites is_active=TRUE)
    active_sites_set = set()
    for cat_sites in data.get("sites_by_cat", {}).values():
        active_sites_set.update(cat_sites)
    # Fallback: если sites_by_cat пуст — используем SITES
    if not active_sites_set:
        active_sites_set = set(SITES)
    # Build body from active sites

    incidents = [s for s, v in latest.items()
                 if s in active_sites_set and v['status'] not in (200, CHECK_UNKNOWN)]
    unknown_sites = [s for s, v in latest.items()
                     if s in active_sites_set and v['status'] == CHECK_UNKNOWN]
    ssl_warn = [s for s, v in latest.items() if s in active_sites_set and 0 <= v['ssl_days'] <= 20]
    latency_events = data.get("latency_events", [])
    latency_active = {r['site']: r for r in latency_events if not r.get('resolved', True)}
    # Отметка «Задержка»: ответ дольше порога начала или подтверждённая задержка ещё идёт.
    latency_warn = [s for s, v in latest.items()
                    if s in active_sites_set
                    and v['status'] == 200
                    and (v['response_time'] > LATENCY_ALERT_THRESHOLD_SECONDS
                         or s in latency_active)]
    active_incidents = [r for r in data.get("active_incidents", []) if r['site'] in active_sites_set]

    # Сборка предупреждений: объединяем ❌ + ⚠️ в одну строку
    # Билдим lookup: site → incident info
    inc_lookup = {r['site']: f", Инцидент {r['dur']} мин, {r['description']}" for r in active_incidents}
    # Описания статусов
    status_desc = {
        0: "Недоступен из точки проверки",
        401: "Требуется авторизация",
        403: "Доступ запрещён",
        404: "Не найден",
        500: "Ошибка сервера",
        502: "Bad Gateway",
        503: "Сервис недоступен",
        504: "Gateway Timeout",
        701: "Контент не совпадает",
        702: "Доступность не подтверждена",
        703: "TLS: сертификат не подтверждён",
    }
    all_warn_list = []
    for s in incidents:
        st = latest[s]['status']
        desc = escape(_public_check_error(latest[s]) or status_desc.get(st, f"Код {st}"))
        line = f"❌ {escape(s)} ({desc}){inc_lookup.pop(s, '')}"
        all_warn_list.append(line)
    for s in unknown_sites:
        prefix_label = (external_checks.WAF_LABEL if external_checks.is_waf_value(
            latest[s]['status'], latest[s].get('check_details'), latest[s].get('check_error'))
            else "Не подтверждено")
        all_warn_list.append(f"{prefix_label}: {escape(s)} "
                             f"({escape(_public_check_error(latest[s]) or 'Нет данных')})")
    # Добавляем оставшиеся инциденты (не связанные с offline)
    for r in active_incidents:
        if r['site'] not in incidents:
            all_warn_list.append(f"⚠️ {r['site']} (Инцидент {r['dur']} мин, {r['description']})")
    all_warn_list += (
        [f"🔒 {s} (SSL {latest[s]['ssl_days']}д)" for s in ssl_warn]
        + [f"🐢 {s} (Задержка {round(latest[s]['response_time'], 2)}с"
           + (f", {latency_active[s]['dur']} мин" if s in latency_active else "") + ")"
           for s in latency_warn]
    )

    # Считаем по активным сайтам из динамических категорий (не глобальный SITES)
    all_active_sites = []
    for cat in data.get("categories", []):
        all_active_sites.extend(cat['sites'])
    total_sites = len(all_active_sites) if all_active_sites else len(SITES)
    online_count = sum(1 for s in latest.values() if s['status'] == 200)
    # Уникальные активные инциденты (1 на сайт)
    active_incidents_count = len({r['site'] for r in active_incidents})
    offline_count = len(incidents)

    # Динамические категории из данных (загружены в _index_stream)
    categories = data.get("categories", [])
    sites_by_cat = data.get("sites_by_cat", {})
    db_cats = data.get("db_cats", [])

    # Build cat index: cat_id -> sort_index
    cat_index = {c['id']: i for i, c in enumerate(db_cats)}
    group_names = {i: c['label'] for i, c in enumerate(db_cats)}

    # Site -> group index
    site_to_cat = {}
    for cat_id, sites_list in sites_by_cat.items():
        idx = cat_index.get(cat_id, 999)
        for s in sites_list:
            site_to_cat[s] = idx

    def get_site_group(site_name):
        return site_to_cat.get(site_name, 999)

    # Собираем все активные сайты из динамических категорий (не из глобального SITES)
    all_active_sites = []
    for cat in categories:
        all_active_sites.extend(cat['sites'])
    # Fallback: если категории пусты — используем SITES
    if not all_active_sites:
        all_active_sites = SITES
    sorted_sites = sorted(all_active_sites, key=lambda x: (get_site_group(x), 0 if x == 'sibur.ru' else 1, x))
    sorted_sites_json = json.dumps(sorted_sites)

    # Build categoriesData for JS: [{id, label, sites}]
    categories_data_js = []
    for cat in categories:
        categories_data_js.append({
            'id': cat['id'],
            'label': cat['label'],
            'sites': cat['sites']
        })
    categories_json = json.dumps(categories_data_js)

    group_stats = {}
    for c in db_cats:
        cat_id = c['id']
        cat_idx = cat_index[cat_id]
        group_sites = [s for s in sorted_sites if get_site_group(s) == cat_idx]
        group_valid = [latest[s] for s in group_sites if s in latest]
        g_row = group_agg.get(cat_idx)
        if g_row and g_row.get('upt') is not None:
            g_upt = float(g_row['upt'])
            g_resp = float(g_row['resp'] or 0)
        else:
            if group_valid:
                g_upt = round(sum(float((stats.get(site, {}) or {}).get('upt', 0) or 0) for site in group_sites) / max(len(group_sites), 1), 1)
                g_resp = round(sum(float(v['response_time']) for v in group_valid) / len(group_valid), 2)
            else:
                g_upt, g_resp = 0, 0
        g_online = sum(1 for v in group_valid if v['status'] == 200) if group_valid else 0
        group_stats[cat_idx] = {
            'online': g_online, 'total': len(group_sites),
            'upt': float(g_upt), 'resp': float(g_resp)
        }
    group_stats_json = json.dumps(group_stats)

    js_vars = {
        'categories_json': categories_json,
        'group_stats_json': group_stats_json,
    }

    H = []

    H.append(f"""<div id="toast" class="toast"></div>
    <div class="container">
        <div style="display:flex; justify-content:space-between;
                     align-items:center; gap:12px; margin-bottom:20px;">
            <div><h1 style="color:#00717a; margin:0; display:flex; align-items:center; gap:10px; font-size:clamp(1.2rem, 5.5vw, 2em);">{_APP_LOGO_SVG}<span>Мониторинг сайтов</span></h1>
                <small style="color:#64748b;">Версия {APP_VERSION}</small></div>
            <button class="refresh-btn" onclick="location.reload()">
                🔄 Обновить: {now_msk}
            </button>
        </div>
        <div class="kpi-grid">
            <div class="kpi-card {'danger-card' if online_count < total_sites else ''}">
                <span>Доступно</span><strong><br>{online_count} / {total_sites}</strong>
            </div>
            <div class="kpi-card">
                <span>Uptime (24ч / 30д)</span>
                <strong><br>{s24['up']}% / {s30['up']}%</strong>
            </div>
            <div class="kpi-card">
                <span>Ответ (24ч / 30д)</span>
                <strong><br>{s24['resp']}с / {s30['resp']}с</strong>
            </div>
            <div class="kpi-card {'danger-card' if active_incidents_count > 0 or offline_count > 0 else ''}">
                <span>Инциденты</span><strong><br>{active_incidents_count}</strong>
                {f'<br><span style="font-size:11px;color:#dc2626;">({active_incidents_count} active)</span>' if active_incidents_count > 0 else ''}
            </div>
            <div class="kpi-card {'danger-card' if ssl_warn else ''}">
                <span>SSL &lt;=20д</span><strong><br>{len(ssl_warn)}</strong>
            </div>
        </div>
        {f'<div class="error-bar">⚠️ Обратите внимание:<ul class="error-list"><li>'
         + '</li><li>'.join(all_warn_list) + '</li></ul></div>' if all_warn_list else ''}
        <div class="tabs">
            <button class="tab-btn active" onclick="tab(event, 't1')">Список</button>
            <button class="tab-btn" onclick="tab(event, 't2')">Аналитика</button>
            <button class="tab-btn" onclick="tab(event, 't3')">Инциденты</button>
            <button class="tab-btn" onclick="tab(event, 't4')">Календарь событий</button>
            <button class="tab-btn" onclick="location.href='/admin/page'">Управление</button>
        </div>
        <div id="t1" class="tab-content active-content">
            <div class="table-wrap"><table><thead><tr><th>Сайт</th><th>Статус</th><th>Uptime 30д</th><th>Простой 30д</th>
            <th>Ответ</th><th>SSL</th><th>Цепочка SSL</th><th>Домен</th><th>Тест</th></tr></thead><tbody>
    """)

    current_group = -1
    for s in sorted_sites:
        g = get_site_group(s)
        if g != current_group:
            st = group_stats.get(g, {'online': 0, 'total': 0, 'upt': 0, 'resp': 0})
            g_sub = f'<span class="group-sub">Online: {st["online"]}/{st["total"]} | Uptime: {st["upt"]}% | Avg Ответ: {st["resp"]}с</span>'
            H.append(f'<tr><td colspan="9" class="group-header">{group_names[g]}{g_sub}</td></tr>')
            current_group = g
        # Проверяем, есть ли сайт в latest (проверялся ли уже)
        is_new_site = s not in latest
        v = latest.get(s, {'status': 0, 'response_time': 0, 'ssl_days': -1, 'domain_days': -1, 'ssl_chain_valid': None})
        st30 = stats.get(s, {'upt': 0, 'down_sec': 0})
        is_err = (not is_new_site and v['status'] not in (200, CHECK_UNKNOWN)) or (0 <= v['ssl_days'] <= 20) or \
                 (0 <= v['domain_days'] <= 30) or v.get('ssl_chain_valid') == False
        g_idx = get_site_group(s)
        prefix = "⭐ " if g_idx == 0 else ("🛡️ " if g_idx == 1 else "")

        # Статус для отображения
        if is_new_site:
            status_label = '⏳ Ожидает проверки'
            status_class = 'txt-warn'
        elif v['status'] == 200:
            status_label = 'Online'
            status_class = 'txt-ok'
        elif v['status'] == CHECK_UNKNOWN and external_checks.is_waf_value(
                v['status'], v.get('check_details'), v.get('check_error')):
            # Защита сайта режет трафик монитора: не простой, отдельная метка (monitor.36).
            status_label = external_checks.WAF_LABEL
            status_class = 'txt-warn'
        elif v['status'] == CHECK_UNKNOWN:
            status_label = 'Не подтверждено'
            status_class = 'txt-warn'
        elif v['status'] == 703:
            status_label = 'TLS Error'
            status_class = 'txt-err'
        elif v['status'] == 701:
            status_label = 'Content Mismatch'
            status_class = 'txt-err'
        else:
            status_label = 'Offline'
            status_class = 'txt-err'

        reason = _public_check_error(v)
        reason_html = f'<span class="check-error">{escape(reason)}</span>' if reason else ''
        self_signed = tls_chain.is_self_signed(s.split('/')[0], default=bool(v.get('ssl_self_signed')))
        self_signed_html = ('<span class="self-signed-badge" title="Цепочка доверия не проверяется; '
                            'срок и имя сайта проверяются">🔓 самоподписанный сертификат</span>'
                            if self_signed else '')
        ssl_note_text = v.get('ssl_note')
        ssl_title = f' title="{escape(ssl_note_text)}"' if ssl_note_text else ''
        ssl_hint = ' <span class="ssl-note" aria-hidden="true">ⓘ</span>' if ssl_note_text else ''
        H.append(f"""<tr class="{'row-err' if is_err else ''}">
            <td>{prefix}<a href="https://{escape(s)}" target="_blank"
                style="text-decoration:none; color:inherit;"><strong>{escape(s)}</strong></a>{self_signed_html}</td>
            <td><span class="{status_class}">{status_label}</span>{reason_html}</td>
            <td>{st30['upt']}%</td><td>{_fmt_downtime(st30.get('down_sec', 0))}</td><td>{round(v['response_time'], 2)}с</td>
                        <td class="{'txt-err' if 0<=v['ssl_days']<=20 else ''}"{ssl_title}>{'—' if v['ssl_days'] < 0 else str(v['ssl_days'])+'д'}{ssl_hint}</td>
            <td class="{'txt-err' if v.get('ssl_chain_valid') == False else 'txt-warn' if self_signed else 'txt-ok' if v.get('ssl_chain_valid') == True else ''}"{' title="Самоподписанный сертификат"' if self_signed and v.get('ssl_chain_valid') != False else ''}>
                {'❌' if v.get('ssl_chain_valid') == False else '⚠️' if self_signed else '✅' if v.get('ssl_chain_valid') == True else '—'}</td>
            <td class="{'txt-err' if 0<=v['domain_days']<=30 else ''}">{'—' if v['domain_days'] < 0 else str(v['domain_days'])+'д'}</td>

            <td><button class="btn-test" onclick="runTest('{s}', this)">
                <div class="loader"></div><span>📸 Screen</span></button></td></tr>""")

    H.append("""</tbody></table></div></div>
    <div id="t2" class="tab-content">
    <div id="charts-container" style="display:grid; grid-template-columns:repeat(auto-fit,minmax(400px,1fr)); gap:20px;">
        <div style="text-align:center; padding:40px; color:#999;">Загрузка графиков...</div>
    </div></div>
    <div id="t3" class="tab-content">
    <div class="table-wrap"><table class="incidents-table"><thead><tr><th>Начало</th><th>Сайт</th><th>Длительность</th>
    <th>Код</th><th>Описание</th><th>Цепочка SSL</th><th>Статус</th></tr></thead><tbody>""")

    for idx, r in enumerate(incidents_list):
        hidden_class = 'incident-hidden' if idx >= 20 else ''
        resolved = r.get('resolved', True)
        resolved_badge = '✅ Resolved' if resolved else '🔴 Active'
        H.append(f"""<tr class="{hidden_class}"><td>{r['start_time'].astimezone(TZ_MOSCOW).strftime('%d.%m %H:%M')}</td>
            <td>{r['site']}</td><td class='txt-err'>{r['dur']} мин</td>
            <td>{r['max_status']}</td><td>{r['description']}</td>
            <td class="{'txt-err' if r.get('ssl_chain_valid') == False else 'txt-ok' if r.get('ssl_chain_valid') == True else ''}">
                {'✅' if r.get('ssl_chain_valid') == True else '❌' if r.get('ssl_chain_valid') == False else '—'}</td>
            <td><span style="font-size:12px;padding:3px 8px;border-radius:4px;background:{'#dcfce7;color:#166534' if resolved else '#fee2e2;color:#991b1b'}">{resolved_badge}</span></td></tr>""")

    total_incidents = len(incidents_list)
    if total_incidents > 20:
        H.append(f"""</tbody></table>
        <div style="text-align:center;">
            <button id="btn-show-incidents" class="btn-show-all" onclick="toggleIncidents()">
                Показать все ({total_incidents})
            </button>
        </div></div></div>""")
    else:
        H.append("""</tbody></table></div></div>""")

    # История задержек — в той же вкладке «Инциденты», отдельной таблицей.
    # Последний фрагмент закрывает вкладку t3 ("...</div></div>") — снимаем закрывающий </div>,
    # таблица задержек добавляется внутрь вкладки и закрывает её сама.
    if H[-1].endswith("</div></div>"):
        H[-1] = H[-1][:-len("</div>")]
    else:
        H.append("<div>")
    H.append("""<h3 style="margin:20px 0 8px;">🐢 Задержки (30 дней)</h3>
    <div class="table-wrap"><table class="incidents-table latency-table"><thead><tr><th>Начало</th><th>Сайт</th>
    <th>Длительность</th><th>Макс. отклик</th><th>Статус</th></tr></thead><tbody>""")
    if not latency_events:
        H.append('<tr><td colspan="5" style="text-align:center;color:#999;">Задержек не было</td></tr>')
    for r in latency_events:
        if r.get('resolved'):
            badge = ('🔴 Перешла в простой', '#fee2e2;color:#991b1b') if r.get('end_reason') == 'down' \
                else ('✅ Завершена', '#dcfce7;color:#166534')
        else:
            badge = ('🐢 Идёт', '#fef3c7;color:#92400e')
        start = r['start_time']
        start_txt = start.astimezone(TZ_MOSCOW).strftime('%d.%m %H:%M') if start else '—'
        max_txt = f"{round(r['max_response'], 2)}с" if r.get('max_response') is not None else '—'
        H.append(f"""<tr><td>{start_txt}</td><td>{escape(r['site'])}</td><td class='txt-warn'>{r['dur']} мин</td>
            <td>{max_txt}</td><td><span style="font-size:12px;padding:3px 8px;border-radius:4px;background:{badge[1]}">{badge[0]}</span></td></tr>""")
    H.append("""</tbody></table></div></div>""")

    H.append("""<div id="t4" class="tab-content">
    <div class="table-wrap"><table><thead><tr><th>Тип события</th><th>Сайт</th><th>Осталось дней</th>
    </tr></thead><tbody>""")

    cal_events = []
    for s in SITES:
        v = latest.get(s, {})
        if v.get('ssl_days', -1) >= 0:
            cal_events.append({'t': 'SSL сертификат', 's': s, 'd': v['ssl_days']})
        if v.get('domain_days', -1) >= 0:
            cal_events.append({'t': 'Оплата домена', 's': s, 'd': v['domain_days']})
    for ev in sorted(cal_events, key=lambda x: x['d']):
        H.append(f"""<tr><td>{ev['t']}</td><td>{ev['s']}</td>
            <td class="{'txt-err' if ev['d']<=30 else ''}">{ev['d']} дн.</td></tr>""")

    H.append("""</tbody></table></div>
    </div>""")

    dash_js_template = """
    <script>
    // ===== FINALIZE LOADING (троббер создан inline в <head>) =====
    (function(){
        const overlay = document.getElementById('load-overlay');
        const setProg = window.__setLoadProg || function(){};
        // Контент загружен — мгновенно скрываем троббер, не ждем window.load
        setProg(100);
        requestAnimationFrame(function(){
            if (overlay) overlay.classList.add('hidden');
            setTimeout(function(){ if (overlay) overlay.remove(); }, 500);
        });
    })();
    // =============================

    let chartsLoaded = false;
    let chartsLoading = false;
    let showingAll = false;

    const categoriesData = $categories_json;
    const groupStats = $group_stats_json;

    function tab(e, n){
        var i, x = document.getElementsByClassName('tab-content'),
            b = document.getElementsByClassName('tab-btn');
        for(i = 0; i < x.length; i++) x[i].className = 'tab-content';
        for(i = 0; i < b.length; i++) b[i].className = 'tab-btn';
        document.getElementById(n).className = 'tab-content active-content';
        e.currentTarget.className += ' active';
        if (n === 't2') loadCharts();
    }

    async function runTest(site, btn) {
        if (btn.classList.contains('loading')) return;
        btn.classList.add('loading');
        btn.disabled = true;
        try {
            const response = await fetch('/test-screen/' + site);
            const data = await response.json();
            showToast(data.msg);
        } catch (e) { showToast('Ошибка связи с сервером'); }
        finally { btn.classList.remove('loading'); btn.disabled = false; }
    }

    function showToast(msg) {
        const t = document.getElementById('toast');
        t.innerText = msg;
        t.style.display = 'block';
        setTimeout(() => { t.style.display = 'none'; }, 4000);
    }

    function renderChartSection(titleKey, titleIdx, sitesList, g_data, container) {
        const filtered = sitesList.filter(s => g_data[s]);
        if (filtered.length === 0) return;
        const st = groupStats[titleIdx] || {online:0, total:0, upt:0, resp:0};
        const h3 = document.createElement('h3');
        h3.style.gridColumn = '1 / -1';
        h3.style.marginTop = '20px';
        h3.style.color = '#475569';
        h3.innerHTML = titleKey + ' <span style="float:right;font-weight:normal;font-size:13px;">Online: ' + st.online + '/' + st.total + ' | Uptime: ' + st.upt + '% | Avg Ответ: ' + st.resp + 'с</span>';
        container.appendChild(h3);
        for (const s of filtered) {
            const d = g_data[s];
            const div = document.createElement('div');
            div.className = 'kpi-card';
            div.style.borderTop = '2px solid #eee';
            div.innerHTML = '<h5>' + s + '</h5><canvas id="c-' + s.replace(/\\./g, '_') + '"></canvas>';
            container.appendChild(div);
            new Chart(document.getElementById('c-' + s.replace(/\\./g, '_')), {
                type: 'line',
                data: {
                    labels: d.l,
                    datasets: [
                        { label: 'Uptime %', data: d.u, borderColor: '#10b981', backgroundColor: '#10b981', yAxisID: 'y', tension: 0.3, pointRadius: 3, pointHoverRadius: 5 },
                        { label: 'Ответ сек', data: d.r, borderColor: '#3b82f6', backgroundColor: '#3b82f6', yAxisID: 'y1', tension: 0.3, pointRadius: 3, pointHoverRadius: 5 }
                    ]
                },
                options: {
                    scales: {
                        y: { suggestedMin: 95, suggestedMax: 100.5, title: { display: true, text: 'Uptime %' } },
                        y1: { position: 'right', grid: { display: false }, title: { display: true, text: 'Ответ, сек' } }
                    }
                }
            });
        }
    }

    async function loadCharts() {
        if (chartsLoaded || chartsLoading) return;
        chartsLoading = true;
        try {
            const res = await fetch('/api/charts');
            const g_data = await res.json();
            const container = document.getElementById('charts-container');
            container.innerHTML = '';

            // Рендерим графики по динамическим категориям
            for (let i = 0; i < categoriesData.length; i++) {
                const cat = categoriesData[i];
                renderChartSection(cat.label, i, cat.sites, g_data, container);
            }

            chartsLoaded = true;
        } catch (e) {
            document.getElementById('charts-container').innerHTML =
                '<div style="text-align:center; padding:40px; color:#b91c1c;">Ошибка загрузки графиков</div>';
        } finally {
            chartsLoading = false;
        }
    }

    function toggleIncidents() {
        const hidden = document.querySelectorAll('#t3 .incident-hidden');
        const btn = document.getElementById('btn-show-incidents');
        for (const row of hidden) {
            row.classList.remove('incident-hidden');
        }
        if (btn) btn.style.display = 'none';
    }

    setInterval(() => { location.reload(); }, 600000);
    </script></body></html>"""

    dash_js = Template(dash_js_template).substitute(js_vars)
    H.append(dash_js)

    return "".join(H)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
