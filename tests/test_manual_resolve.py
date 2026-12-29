"""monitor.37: ручное закрытие инцидента в админке = внеочередная проверка «сайт доступен»."""
import datetime
import unittest
from unittest.mock import patch

import app

HOST = "career.example"


class ManualResolveTests(unittest.TestCase):
    def setUp(self):
        patches = [("_db_incident_start", {}), ("_db_incident_update", {}),
                   ("_send_screenshot_async", {}), ("_invalidate_dashboard_cache", {}),
                   ("_db_mark_site_up", {}), ("batch_buffer", {"new": []}),
                   ("BATCH_SIZE", {"new": 1000}), ("_db_incident_resolve", {"return_value": None}),
                   ("_email_observe", {})]
        self.m = {}
        for name, kw in patches:
            p = patch.object(app, name, **kw)
            self.m[name] = p.start()
            self.addCleanup(p.stop)
        p = patch.object(app, "send_tg_msg", return_value=True)
        self.tg = p.start()
        self.addCleanup(p.stop)
        for d in app._WORKER_STATE.values():
            d.clear()
        self.st = app._WORKER_STATE

    def run_check(self, status):
        app._process_site_result(HOST, status, .1, 90, 100, True, self.st["last_status"],
                                 self.st["fail_count"], self.st["last_latency_map"], {HOST: 5},
                                 self.st["first_fail_time"])

    def msgs(self, marker):
        return [c.args[0] for c in self.tg.call_args_list if marker in c.args[0]]

    def test_manual_close_acts_as_up_check(self):
        for _ in range(5):
            self.run_check(502)
        self.assertEqual(len(self.msgs("DOWN:")), 1)
        with patch.object(app, "_db_incident_resolve_by_id", return_value=(HOST, 17)):
            self.assertEqual(app.manual_resolve_incident(42), HOST)
        up = self.msgs("UP:")
        self.assertEqual(len(up), 1)
        self.assertIn("Был недоступен: 17 мин.", up[0])
        self.assertIn("вручную", up[0])
        self.assertIn("ручном закрытии", self.m["_send_screenshot_async"].call_args.args[1])
        self.m["_db_mark_site_up"].assert_called_once_with(HOST)
        self.m["_invalidate_dashboard_cache"].assert_called()
        args = self.m["_email_observe"].call_args.args
        self.assertEqual((args[0], args[1]), (HOST, 200))   # письмо о восстановлении
        self.assertEqual(self.st["last_status"][HOST], 200)
        self.assertEqual(self.st["fail_count"][HOST], 0)
        self.assertNotIn(HOST, self.st["first_fail_time"])

    def test_next_success_sends_no_second_up(self):
        for _ in range(5):
            self.run_check(502)
        with patch.object(app, "_db_incident_resolve_by_id", return_value=(HOST, 5)):
            app.manual_resolve_incident(1)
        self.run_check(200)
        self.assertEqual(len(self.msgs("UP:")), 1)

    def test_still_down_reopens_by_normal_threshold(self):
        for _ in range(5):
            self.run_check(502)
        with patch.object(app, "_db_incident_resolve_by_id", return_value=(HOST, 5)):
            app.manual_resolve_incident(1)
        self.m["_db_incident_start"].reset_mock()
        for i in range(4):
            self.run_check(502)
        self.m["_db_incident_start"].assert_not_called()   # порог 5 ещё не достигнут
        self.assertEqual(len(self.msgs("DOWN:")), 1)
        self.run_check(502)
        self.m["_db_incident_start"].assert_called_once()
        self.assertEqual(len(self.msgs("DOWN:")), 2)

    def test_after_restart_state_still_sends_up(self):
        # После перезапуска воркер не знает о простое, но инцидент в БД открыт.
        with patch.object(app, "_db_incident_resolve_by_id", return_value=(HOST, 40)):
            app.manual_resolve_incident(7)
        self.assertIn("Был недоступен: 40 мин.", self.msgs("UP:")[0])

    def test_already_closed_does_nothing(self):
        with patch.object(app, "_db_incident_resolve_by_id", return_value=None):
            self.assertIsNone(app.manual_resolve_incident(9))
        self.tg.assert_not_called()
        self.m["_email_observe"].assert_not_called()

    def test_self_monitoring_prefix_and_no_email(self):
        site = app.SELF_MONITORING_SITES[0]
        with patch.object(app, "_db_incident_resolve_by_id", return_value=(site, 12)):
            app.manual_resolve_incident(3)
        self.assertIn("[SELF-MONITORING] UP:", self.msgs("UP:")[0])
        self.m["_email_observe"].assert_not_called()


if __name__ == "__main__":
    unittest.main()
