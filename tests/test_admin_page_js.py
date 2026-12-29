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


@unittest.skipUnless(shutil.which("node"), "нужен node для проверки синтаксиса JS")
class LoaderJsTests(unittest.TestCase):
    """monitor.39: экран загрузки дашборда — корректный JS, без внешних зависимостей."""

    def test_loader_script_parses_and_keeps_contract(self):
        head = app._build_head()
        start = head.index("<script>") + len("<script>")
        js = head[start:head.index("</script>", start)]
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
            f.write(js)
        res = subprocess.run(["node", "--check", f.name], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr[:500])
        for marker in ("load-overlay", "load-fill", "load-pct", "__setLoadProg", "Мониторинг сайтов СИБУР"):
            self.assertIn(marker, js)
        self.assertNotIn("tailwindcss", js)
        self.assertNotIn("fonts.googleapis", js)


class HeaderLogoTests(unittest.TestCase):
    """monitor.39: в заголовке панели — векторный логотип вместо эмодзи 📊."""

    def test_header_uses_svg_logo(self):
        import sys, os
        sys.path.insert(0, os.path.dirname(__file__))
        from test_check_diagnostics import dashboard_fixture
        html = app._build_body(dashboard_fixture())
        self.assertIn('class="app-logo"', html)
        self.assertIn("<span>Мониторинг сайтов</span>", html)
        self.assertNotIn("📊 Мониторинг сайтов", html)
