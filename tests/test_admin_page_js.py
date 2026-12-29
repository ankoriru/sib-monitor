"""Скрипты страницы админки синтаксически корректны (регрессия monitor.37: перенос строки
в строке JS ломал все вкладки и кнопки админки)."""
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import app


class _Cur:
    def execute(self, *a, **k): pass
    def fetchall(self): return []
    def fetchone(self): return None
    def close(self): pass
    def __enter__(self): return self
    def __exit__(self, *a): pass


class _Conn:
    def cursor(self, *a, **k): return _Cur()
    def commit(self): pass
    def close(self): pass


@unittest.skipUnless(shutil.which("node"), "нужен node для проверки синтаксиса JS")
class AdminPageJsTests(unittest.TestCase):
    def test_admin_scripts_parse(self):
        with mock.patch.object(app, "get_db_connection", return_value=_Conn()):
            r = app._admin_page_inner(mock.Mock(), mock.Mock())
        html = r.body.decode() if hasattr(r, "body") else r
        scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
        self.assertTrue(scripts)
        for i, js in enumerate(scripts):
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
                f.write(js)
            res = subprocess.run(["node", "--check", f.name], capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, f"script {i}: {res.stderr[:500]}")


if __name__ == "__main__":
    unittest.main()
