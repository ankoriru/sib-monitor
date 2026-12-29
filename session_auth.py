"""Подписанные сессии входа в панель и админку (monitor.37, закрывает SEC-1).

Значение cookie: ``v1.<контур>.<время выдачи>.<подпись>``. Подпись — HMAC-SHA256 от
контура, времени и отпечатка текущего bcrypt-хеша пароля, ключ — секрет сервера.

- Сессия действует SESSION_DAYS (30) дней с последнего визита: если пользователь
  заходил, срок автоматически продлевается ещё на 30 дней (не чаще раза в RENEW_AFTER).
- Смена пароля (bcrypt-хеша в окружении) завершает все прежние сессии этого контура.
- Подделать cookie без секрета сервера нельзя; прежние постоянные значения
  ``authenticated_sibur``/``authenticated_admin`` больше не принимаются.

Cookie выставляет ASGI-middleware ``SessionCookieMiddleware``: так она доходит до
браузера и у страниц, которые возвращают готовый HTMLResponse/StreamingResponse
(раньше главная панель теряла cookie, и вход держался только до закрытия браузера).
"""
import hashlib
import hmac
import os
import secrets
import threading
import time

from starlette.responses import Response

SESSION_DAYS = 30
SESSION_MAX_AGE = SESSION_DAYS * 24 * 3600
RENEW_AFTER = 3600          # продление срока не чаще раза в час
CLOCK_SKEW = 300            # допустимое опережение времени выдачи, с
SCOPE_KEY = "sibmon.set_cookies"
COOKIE_NAMES = {"panel": "session_auth", "admin": "admin_session"}

_secret_lock = threading.Lock()
_secret = None
_secret_loader = None       # функция без аргументов -> str | None (секрет из БД)


def set_secret_loader(loader):
    """Источник постоянного секрета (app_meta в PostgreSQL); вызывается лениво."""
    global _secret_loader, _secret
    with _secret_lock:
        _secret_loader = loader
        _secret = None


def _get_secret():
    global _secret
    with _secret_lock:
        if _secret:
            return _secret
        env = (os.getenv("SESSION_SECRET") or "").strip()
        if env:
            _secret = env.encode("utf-8")
            return _secret
        value = None
        if _secret_loader:
            try:
                value = _secret_loader()
            except Exception as e:  # БД недоступна — сессии живут до перезапуска
                print(f"[AUTH] секрет сессий из БД не получен: {type(e).__name__}: {e}", flush=True)
        if value:
            _secret = value.encode("utf-8")
        else:
            print("[AUTH] ВНИМАНИЕ: временный секрет сессий — после перезапуска потребуется вход",
                  flush=True)
            _secret = secrets.token_hex(32).encode("utf-8")
        return _secret


def _fingerprint(password_hash):
    return hashlib.sha256((password_hash or "").encode("utf-8")).hexdigest()[:16]


def _sign(kind, issued, password_hash):
    msg = f"v1.{kind}.{issued}.{_fingerprint(password_hash)}".encode("utf-8")
    return hmac.new(_get_secret(), msg, hashlib.sha256).hexdigest()


def make_token(kind, password_hash, now=None):
    issued = int(now if now is not None else time.time())
    return f"v1.{kind}.{issued}.{_sign(kind, issued, password_hash)}"


def token_issued(token, kind, password_hash, now=None):
    """Время выдачи действующей сессии или None (подделка, другой пароль, истёк срок)."""
    if not token or not password_hash or not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "v1" or parts[1] != kind or not parts[2].isdigit():
        return None
    issued = int(parts[2])
    now = int(now if now is not None else time.time())
    if issued > now + CLOCK_SKEW or now - issued > SESSION_MAX_AGE:
        return None
    if not hmac.compare_digest(parts[3], _sign(kind, issued, password_hash)):
        return None
    return issued


def needs_renewal(issued, now=None):
    now = int(now if now is not None else time.time())
    return now - issued >= RENEW_AFTER


def _is_https(request):
    try:
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if proto:
            return proto == "https"
        return request.url.scheme == "https"
    except Exception:
        return True


def cookie_header(kind, value, secure=True, max_age=SESSION_MAX_AGE):
    r = Response()
    r.set_cookie(key=COOKIE_NAMES[kind], value=value, max_age=max_age, path="/",
                 httponly=True, secure=secure, samesite="lax")
    return [v for k, v in r.raw_headers if k == b"set-cookie"][0]


def issue(request, kind, password_hash):
    """Ставит в очередь cookie новой (или продлённой) сессии для текущего ответа."""
    header = cookie_header(kind, make_token(kind, password_hash), secure=_is_https(request))
    try:
        pending = request.scope.setdefault(SCOPE_KEY, [])
        pending[:] = [h for h in pending if not h.startswith(COOKIE_NAMES[kind].encode() + b"=")]
        pending.append(header)
    except Exception:
        pass
    return header


def check(request, kind, password_hash, token):
    """True, если сессия действует; при необходимости продлевает её ещё на 30 дней."""
    issued = token_issued(token, kind, password_hash)
    if issued is None:
        return False
    if needs_renewal(issued):
        issue(request, kind, password_hash)
    return True


class SessionCookieMiddleware:
    """Добавляет к ответу Set-Cookie, подготовленные зависимостями авторизации."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        pending = scope.setdefault(SCOPE_KEY, [])

        async def _send(message):
            if message.get("type") == "http.response.start" and pending:
                existing = {v.split(b"=", 1)[0] for k, v in message.get("headers", [])
                            if k.lower() == b"set-cookie"}
                headers = list(message.get("headers", []))
                for h in pending:
                    if h.split(b"=", 1)[0] not in existing:
                        headers.append((b"set-cookie", h))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, _send)
