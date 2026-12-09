"""monitor.31: защита от лавины сообщений о задержке."""
import datetime
import unittest
from unittest.mock import patch

import app


class LatencyFloodTests(unittest.TestCase):
    def setUp(self):
        self.latency, self.last_status, self.fail_count, self.first_fail = {}, {}, {}, {}
        for d in (app._latency_streak, app._latency_started, app._latency_max):
            d.clear()
            self.addCleanup(d.clear)
        app._latency_reset_state()
        self.addCleanup(app._latency_reset_state)
        for name, kwargs in (
            ("send_tg_msg", {}), ("_db_incident_start", {}), ("_db_incident_resolve", {}),
            ("_send_screenshot_async", {}), ("_invalidate_dashboard_cache", {}),
            ("batch_buffer", {"new": []}), ("BATCH_SIZE", {"new": 100000}),
            ("_db_latency_start", {}), ("_db_latency_update", {}),
            ("_db_latency_end", {"return_value": None}),
        ):
            p = patch.object(app, name, **kwargs)
            v = p.start()
            self.addCleanup(p.stop)
            if name == "send_tg_msg":
                self.telegram = v
            if name == "_db_latency_end":
                self.db_end = v

    def sample(self, elapsed, site="a.example", status=200):
        app._process_site_result(site, status, elapsed, 90, 100, True, self.last_status,
                                 self.fail_count, self.latency, {site: 5}, self.first_fail)

    def messages(self):
        return [c.args[0] for c in self.telegram.call_args_list]

    def count(self, word):
        return sum(word in m for m in self.messages())

    def confirm(self, site="a.example"):
        for elapsed in (20, 12, 12, 12, 12):
            self.sample(elapsed, site)

    def test_single_fast_check_does_not_end_latency(self):
        self.confirm()
        self.sample(3)
        self.sample(3)
        self.assertEqual(self.count("СКОРОСТЬ ВОССТАНОВЛЕНА"), 0)
        self.assertTrue(self.latency["a.example"])
        self.sample(12)  # снова медленно — счётчик восстановления сброшен
        self.sample(3)
        self.sample(3)
        self.assertEqual(self.count("СКОРОСТЬ ВОССТАНОВЛЕНА"), 0)
        self.sample(3)
        self.assertEqual(self.count("СКОРОСТЬ ВОССТАНОВЛЕНА"), 1)
        self.assertEqual(self.count("ЗАДЕРЖКА"), 1)

    def test_two_hours_of_flapping_gives_one_pair_per_hour_at_most(self):
        # Сценарий инцидента: 5 медленных, 1 быстрая — 120 циклов (2 часа).
        pattern = [20, 12, 12, 12, 12, 3]
        start = datetime.datetime(2026, 12, 9, 12, 0)
        for i in range(120):
            now = start + datetime.timedelta(minutes=i)
            with patch.object(app.datetime, "datetime", wraps=datetime.datetime) as dt:
                dt.now.return_value = now
                self.sample(pattern[i % len(pattern)])
        # Одна быстрая проверка задержку не закрывает — задержка одна, сообщение одно.
        self.assertEqual(self.count("ЗАДЕРЖКА"), 1)
        self.assertEqual(self.count("СКОРОСТЬ ВОССТАНОВЛЕНА"), 0)

    def test_repeat_latency_within_cooldown_is_silent_including_recovery(self):
        self.confirm()
        for _ in range(3):
            self.sample(2)
        self.assertEqual(len(self.messages()), 2)
        self.confirm()  # повторная задержка в течение часа
        self.assertTrue(self.latency["a.example"])
        self.assertIn("a.example", app._latency_silent)
        for _ in range(3):
            self.sample(2)
        self.assertEqual(len(self.messages()), 2)
        self.assertEqual(self.db_end.call_count, 2)  # обе задержки в истории

    def test_cooldown_expires_after_an_hour(self):
        app._latency_last_alert["a.example"] = datetime.datetime.now() - datetime.timedelta(minutes=61)
        self.confirm()
        self.assertEqual(self.count("ЗАДЕРЖКА"), 1)

    def test_cooldown_restored_after_restart_blocks_alert(self):
        app._latency_last_alert["a.example"] = datetime.datetime.now() - datetime.timedelta(minutes=5)
        self.confirm()
        self.assertEqual(self.count("ЗАДЕРЖКА"), 0)

    def test_hourly_limit_with_single_pause_notice(self):
        for n in range(12):
            self.confirm(f"s{n}.example")
        self.assertEqual(self.count("🐢 ЗАДЕРЖКА"), app.LATENCY_ALERTS_PER_HOUR)
        self.assertEqual(self.count("приостановлены"), 1)
        self.assertEqual(len(self.messages()), app.LATENCY_ALERTS_PER_HOUR + 1)

    def test_mass_latency_sends_one_summary_and_suppresses_sites(self):
        sites = [f"s{n}.example" for n in range(20)]
        for elapsed in (20, 12, 12, 12, 12, 12):
            mass = app._latency_observe_cycle([(s, 200, elapsed) for s in sites])
            for s in sites:
                self.sample(elapsed, s)
        self.assertTrue(mass)
        self.assertEqual(self.count("МАССОВАЯ ЗАДЕРЖКА"), 1)
        self.assertEqual(self.count("🐢 ЗАДЕРЖКА!"), 0)
        for _ in range(app.LATENCY_RECOVERY_CHECKS):
            app._latency_observe_cycle([(s, 200, 1) for s in sites])
            for s in sites:
                self.sample(1, s)
        self.assertEqual(self.count("МАССОВАЯ ЗАДЕРЖКА ЗАВЕРШЕНА"), 1)
        self.assertEqual(self.count("СКОРОСТЬ ВОССТАНОВЛЕНА"), 0)
        self.assertEqual(len(self.messages()), 2)

    def test_few_slow_sites_are_not_mass(self):
        results = [(f"s{n}.example", 200, 1) for n in range(40)]
        results[:4] = [(f"s{n}.example", 200, 20) for n in range(4)]
        self.assertFalse(app._latency_observe_cycle(results))
        results[:10] = [(f"s{n}.example", 200, 20) for n in range(10)]
        self.assertTrue(app._latency_observe_cycle(results))  # 10 из 40 = 25 %

    def test_mass_flapping_is_announced_once_per_hour(self):
        slow = [(f"s{n}.example", 200, 20) for n in range(10)]
        fast = [(f"s{n}.example", 200, 1) for n in range(10)]
        for _ in range(3):
            for _ in range(5):
                app._latency_observe_cycle(slow)
            for _ in range(3):
                app._latency_observe_cycle(fast)
        self.assertEqual(self.count("🐢 МАССОВАЯ ЗАДЕРЖКА"), 1)
        self.assertEqual(self.count("ЗАВЕРШЕНА"), 1)

    def test_down_alerts_are_not_limited(self):
        for n in range(12):
            self.confirm(f"s{n}.example")
        app._process_site_result("down.example", 0, 0, 90, 100, True, self.last_status,
                                 self.fail_count, self.latency, {"down.example": 1}, self.first_fail)
        self.assertIn("DOWN", self.messages()[-1])


if __name__ == "__main__":
    unittest.main()
