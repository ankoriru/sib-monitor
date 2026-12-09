"""monitor.32: переключатели оповещений в админке сохраняются сразу при клике."""
import pathlib
import re
import unittest
from unittest.mock import MagicMock, patch

import app

SRC = pathlib.Path(app.__file__).read_text(encoding="utf-8")


class SettingsToggleTests(unittest.TestCase):
    def test_each_toggle_saves_on_change(self):
        for el_id, key in (("setting-tg-alerts", "tg_alerts_enabled"),
                           ("setting-tg-ssl", "tg_ssl_report_enabled"),
                           ("setting-email-alerts", "email_alerts_enabled")):
            with self.subTest(key=key):
                self.assertRegex(SRC, rf'id="{el_id}"[^>]*onchange="saveToggle\(\'{key}\', this\)"')

    def test_save_toggle_reverts_on_error_and_verifies(self):
        body = SRC[SRC.index("window.saveToggle"):SRC.index("window.saveSettings")]
        self.assertIn("el.checked = !wanted", body)
        self.assertIn("fetch('/api/settings'", body)
        self.assertIn("method: 'PUT'", body)

    def _put(self, key, value):
        conn = MagicMock()
        with patch.object(app, "get_db_connection", return_value=conn):
            res = app.update_setting(key, MagicMock(), body={"value": value}, auth=True)
        return res, conn

    def test_api_persists_false_and_true(self):
        for value in ("false", "true"):
            res, conn = self._put("tg_alerts_enabled", value)
            self.assertEqual(res["status"], "ok")
            args = conn.cursor.return_value.execute.call_args.args
            self.assertEqual(args[1], ("tg_alerts_enabled", value))
            conn.commit.assert_called_once()

    def test_api_rejects_bad_value(self):
        res, _ = self._put("tg_ssl_report_enabled", "maybe")
        self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
