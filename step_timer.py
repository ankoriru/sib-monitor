"""Длительность шагов Chromium для журнала скриншотов: строки [SCREEN STEPS].

Вынесено из browser_checks.py (monitor.35); браузерная проверка доступности удалена
в monitor.36, журнал шагов скриншота остался.
"""
import contextlib
import time

# Шаги работы Chromium (monitor.35): по журналу видно, где именно ушло время.
STEP_NAMES = {
    "lock": "ожидание Chromium",
    "driver": "запуск Playwright",
    "launch": "запуск Chromium",
    "context": "новый профиль браузера",
    "page": "новая вкладка",
    "goto": "открытие страницы",
    "close_context": "закрытие профиля",
    "screenshot": "снимок экрана",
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
