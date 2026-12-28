"""Третий источник проверки — check-host.net (monitor.36).

Запускается только для сайтов, чья доступность после прямой проверки и Globalping осталась
«Не подтверждено» или «Фильтр WAF». check-host.net — бесплатный сервис без ключа с узлами
в России и других странах; защита сайтов СИБУРа его узлы пропускает (проверено 28.12.2026:
srm.sibur.ru с ru1/ru4/ru5/de1 — HTTP 401 на странице входа).

Ограничения сервиса не опубликованы, на практике превышение — HTTP 200 с
{"error": "limit_exceeded"}. Поэтому: не чаще раза в 10 минут на сайт, не больше
CHECKHOST_HOURLY_BUDGET запусков в час, пауза между запросами к API, пауза 5 минут после
отказа сервиса. Результат может только подтвердить доступность (Online); ошибку или
простой check-host.net сам по себе не создаёт. Тело страницы сервис не возвращает,
поэтому для сайтов с Content Match HTTP 200 не подтверждает доступность.
"""
import asyncio
import copy
import datetime
import os
import re
import time
from collections import deque

import aiohttp

import external_checks as ec

API = "https://check-host.net"
ENABLED = os.getenv("CHECKHOST_ENABLED", "true").lower() == "true"
INTERVAL = 600          # не чаще раза в 10 минут на сайт
HOURLY_BUDGET = int(os.getenv("CHECKHOST_HOURLY_BUDGET", "40"))
MAX_PER_CYCLE = 3       # не больше трёх новых проверок за HTTP-цикл
MIN_GAP = 3.0           # секунд между любыми запросами к API
POLL_EVERY = 2.0
POLL_DEADLINE = 20.0
COOLDOWN = 300          # пауза после limit_exceeded, 429, 5xx, сетевой ошибки
NODES_TTL = 6 * 3600
MAX_NODES = 3
# Сначала российские узлы (сайты СИБУРа), затем ближние европейские.
PREFERRED_NODES = ("ru1", "ru4", "ru5", "ru2", "ru3", "de1", "nl1", "fi1", "pl1")
REDIRECTS = frozenset({301, 302, 303, 307, 308})
TIMEOUT = aiohttp.ClientTimeout(total=15)
HEADERS = {"Accept": "application/json", "User-Agent": "sib-monitor/1 (+availability check)"}


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def needs_checkhost(row):
    """Доступность не подтверждена ни монитором, ни Globalping."""
    return len(row) > 3 and row[1] == ec.UNKNOWN


def _code(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{3}", value):
        return int(value)
    return None


def interpret(results, content_match):
    """Ответ check-result -> dict(verdict, nodes, response_time). verdict:
    available — хотя бы один узел получил от сервера 2xx/3xx/401; pending — узлы ещё
    работают; unknown — ни один узел не подтвердил."""
    nodes, pending, good = [], False, None
    if not isinstance(results, dict):
        return dict(verdict="unknown", nodes=[], response_time=0)
    for node, value in sorted(results.items()):
        name = str(node).split(".")[0][:16]
        if value is None:
            pending = True
            continue
        entry = value[0] if isinstance(value, list) and value else None
        if not isinstance(entry, list) or not entry or entry[0] is None:
            nodes.append(dict(node=name, http=None, reason="нет ответа"))
            continue
        code = _code(entry[3]) if len(entry) > 3 else None
        elapsed = entry[1] if len(entry) > 1 and isinstance(entry[1], (int, float)) else 0
        message = str(entry[2])[:80] if len(entry) > 2 and entry[2] is not None else ""
        row = dict(node=name, http=code, response_time=round(elapsed, 3),
                   reason=f"HTTP {code}" if code else (message or "нет ответа"))
        ok = code is not None and (
            code == 401 or code in REDIRECTS or (200 <= code <= 299 and not content_match))
        if ok:
            row["ok"] = True
            if good is None:
                good = row
        nodes.append(row)
    if good:
        return dict(verdict="available", nodes=nodes, response_time=good["response_time"])
    return dict(verdict="pending" if pending else "unknown", nodes=nodes, response_time=0)


class CheckHostChecker:
    def __init__(self, clock=time.monotonic, sleep=asyncio.sleep):
        self.clock = clock
        self.sleep = sleep
        self.cache = {}
        self.calls = deque()
        self.cooldown = 0.0
        self.last_request = None
        self.nodes = None
        self.nodes_at = None

    def reserve(self):
        now = self.clock()
        while self.calls and now - self.calls[0] >= 3600:
            self.calls.popleft()
        if now < self.cooldown:
            raise RuntimeError("checkhost_cooldown")
        if len(self.calls) >= HOURLY_BUDGET:
            raise RuntimeError("checkhost_hourly_budget")
        self.calls.append(now)

    async def api(self, session, path, params=None):
        if self.last_request is not None:
            wait = MIN_GAP - (self.clock() - self.last_request)
            if wait > 0:
                await self.sleep(wait)
        self.last_request = self.clock()
        try:
            async with session.get(API + path, params=params, headers=HEADERS,
                                   timeout=TIMEOUT, allow_redirects=False) as resp:
                if resp.status == 429 or resp.status >= 500:
                    raise RuntimeError(f"checkhost_http_{resp.status}")
                if resp.status != 200:
                    raise RuntimeError(f"checkhost_http_{resp.status}")
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError, TimeoutError, OSError) as exc:
            self.cooldown = self.clock() + COOLDOWN
            raise RuntimeError("checkhost_network") from exc
        except RuntimeError:
            self.cooldown = self.clock() + COOLDOWN
            raise
        if isinstance(data, dict) and data.get("error"):
            self.cooldown = self.clock() + COOLDOWN
            code = str(data.get("error"))
            raise RuntimeError("checkhost_" + (code if re.fullmatch(r"[a-z_]{1,40}", code)
                                              else "error"))
        return data

    async def node_list(self, session):
        if self.nodes is not None and self.clock() - self.nodes_at < NODES_TTL:
            return self.nodes
        try:
            data = await self.api(session, "/nodes/hosts")
            live = {str(k).split(".")[0] for k in (data.get("nodes") or {})}
        except RuntimeError:
            live = set()
        chosen = [n for n in PREFERRED_NODES if n in live][:MAX_NODES]
        self.nodes, self.nodes_at = chosen, self.clock()
        return chosen

    async def fresh(self, session, site, content_match):
        nodes = await self.node_list(session)
        self.reserve()
        params = [("host", "https://" + site)]
        params += [("node", f"{n}.node.check-host.net") for n in nodes] or [("max_nodes", str(MAX_NODES))]
        started = await self.api(session, "/check-http", params)
        request_id = str(started.get("request_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9]{1,40}", request_id):
            raise RuntimeError("checkhost_bad_request_id")
        deadline = self.clock() + POLL_DEADLINE
        verdict = dict(verdict="unknown", nodes=[], response_time=0)
        while self.clock() < deadline:
            await self.sleep(POLL_EVERY)
            verdict = interpret(await self.api(session, f"/check-result/{request_id}"),
                                content_match)
            if verdict["verdict"] != "pending":
                break
        if verdict["verdict"] == "pending":
            verdict["verdict"] = "unknown"
        verdict.update(request_id=request_id, checked_at=utcnow(), cached=False)
        return verdict

    async def get(self, session, site, content_match):
        key = (site, content_match)
        saved = self.cache.get(key)
        if saved and self.clock() - saved[0] < INTERVAL:
            result = copy.deepcopy(saved[1])
            result["cached"] = True
            return result, False
        started = self.clock()
        try:
            result = await self.fresh(session, site, content_match)
        except Exception as exc:  # сервис недоступен или лимит: без URL и тела ответа
            code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            if not re.fullmatch(r"[A-Za-z0-9_]{1,60}", code):
                code = type(exc).__name__
            result = dict(verdict="unknown", nodes=[], response_time=0, request_id="",
                          checked_at=utcnow(), cached=False, api_error=code)
            if code in ("checkhost_cooldown", "checkhost_hourly_budget"):
                return result, False  # запуска не было — не кэшируем
        self.cache[key] = (started, copy.deepcopy(result))
        return result, True

    async def apply(self, session, results, cm_sites):
        if not ENABLED:
            return results
        launched, out = 0, []
        for row in results:
            site = row[0]
            if not needs_checkhost(row) or not ec.public_site(site):
                out.append(row)
                continue
            content_match = site in cm_sites
            saved = self.cache.get((site, content_match))
            if not (saved and self.clock() - saved[0] < INTERVAL) and launched >= MAX_PER_CYCLE:
                out.append(row)
                continue
            result, ran = await self.get(session, site, content_match)
            launched += int(ran)
            nodes = ",".join(f"{n['node']}:{n['http'] or '-'}" for n in result["nodes"]) or "-"
            print(f"[CHECKHOST] {site} verdict={result['verdict']} cached={result['cached']} "
                  f"nodes={nodes} request_id={result.get('request_id') or '-'} "
                  f"api_error={result.get('api_error', '-')}", flush=True)
            details = copy.deepcopy(row[4]) if len(row) > 4 and isinstance(row[4], dict) else {}
            details["checkhost"] = result
            if result["verdict"] == "available":
                details.setdefault("source", "globalping" if "external" in details else "checkhost")
                details["confirmed_by"] = "checkhost"
                good = next(n for n in result["nodes"] if n.get("ok"))
                note = (f"Доступен из внешней точки. {row[3]}. check-host.net: "
                        f"{good['reason']} ({good['node']})")
                out.append((site, 200, result["response_time"], note, details))
                continue
            reasons = sorted({n["reason"] for n in result["nodes"]}) or [
                result.get("api_error", "нет ответа")]
            note = f"{row[3]}. check-host.net: {', '.join(reasons)}"
            out.append((site, row[1], row[2], note, details))
        return out


checker = CheckHostChecker()
