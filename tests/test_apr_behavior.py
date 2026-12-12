"""HTTP behavior checks on disposable copies of the three owned demo apps."""
from __future__ import annotations

import importlib.util
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from analyzer.repair import repair_project


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOKEN_RE = re.compile(r'name="_apr_csrf_token"\s+value="([^"]+)"')


def load_app(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path / "app.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    module.app.config.update(TESTING=True)
    module.init_db()
    return module


class AprBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def pair(self, project: str):
        before_path = self.root / f"{project}_before"
        after_path = self.root / f"{project}_after"
        ignore = shutil.ignore_patterns("*.db", "*.zip", "__pycache__")
        shutil.copytree(PROJECT_ROOT / project, before_path, ignore=ignore)
        shutil.copytree(PROJECT_ROOT / project, after_path, ignore=ignore)
        stats = repair_project(after_path)
        self.assertGreater(stats.transformations, 0)
        self.assertEqual(repair_project(after_path).transformations, 0)
        before = load_app(before_path, f"{project}_before")
        after = load_app(after_path, f"{project}_after")
        return before, after, after_path

    def token(self, client, route: str) -> str:
        page = client.get(route)
        self.assertEqual(page.status_code, 200)
        match = TOKEN_RE.search(page.get_data(as_text=True))
        self.assertIsNotNone(match, f"No CSRF token on {route}")
        return match.group(1)

    def check_form(self, before, after, route: str, log_name: str, values: dict[str, str]):
        old_client = before.app.test_client()
        new_client = after.app.test_client()
        self.assertEqual(old_client.post(route, data=values).status_code, 200)
        self.assertEqual(len(getattr(before, log_name)), 1)
        self.assertEqual(new_client.post(route, data=values).status_code, 400)
        self.assertEqual(len(getattr(after, log_name)), 0)
        token = self.token(new_client, route)
        allowed = {**values, "_apr_csrf_token": token}
        self.assertEqual(new_client.post(route, data=allowed).status_code, 200)
        self.assertEqual(len(getattr(after, log_name)), 1)

    def check_command(self, before, after, route: str):
        host = "127.0.0.1 & whoami"
        for module, expected_shell in ((before, True), (after, False)):
            with mock.patch.object(module.subprocess, "run") as run:
                run.return_value.stdout = "sample output"
                run.return_value.stderr = ""
                response = module.app.test_client().get(route, query_string={"host": host})
                self.assertEqual(response.status_code, 200)
                if expected_shell:
                    self.assertTrue(run.call_args.kwargs.get("shell"))
                else:
                    self.assertFalse(run.call_args.kwargs.get("shell", False))
                    self.assertIsInstance(run.call_args.args[0], list)
                    self.assertIn(host, run.call_args.args[0])

    def test_firsttest_login_xss_csrf_and_command(self):
        before, after, path = self.pair("FirstTEST")
        old_client = before.app.test_client()
        new_client = after.app.test_client()
        valid = {"username": "admin", "password": "admin123"}
        self.assertIn("Вход выполнен", old_client.post("/login", data=valid).get_data(as_text=True))
        token = self.token(new_client, "/login")
        self.assertIn("Вход выполнен", new_client.post(
            "/login", data={**valid, "_apr_csrf_token": token}).get_data(as_text=True))
        attack = {"username": "' OR '1'='1' --", "password": "anything"}
        self.assertIn("Вход выполнен", old_client.post("/login", data=attack).get_data(as_text=True))
        self.assertNotIn("Вход выполнен", new_client.post(
            "/login", data={**attack, "_apr_csrf_token": token}).get_data(as_text=True))
        payload = "<script>alert(1)</script>"
        for route, key in (("/xss", "comment"), ("/note", "text")):
            self.assertIn(payload, old_client.get(route, query_string={key: payload}).get_data(as_text=True))
            self.assertNotIn(payload, new_client.get(route, query_string={key: payload}).get_data(as_text=True))
        self.check_form(before, after, "/transfer", "transfer_log", {"target": "bob", "amount": "5"})
        self.check_command(before, after, "/ping")

    def test_secondtest_signin_xss_csrf_and_command(self):
        before, after, _ = self.pair("SECONDtest")
        old_client = before.app.test_client()
        new_client = after.app.test_client()
        valid = {"username": "manager", "password": "manage123"}
        self.assertIn("обслуживание клиентов", old_client.post("/signin", data=valid).get_data(as_text=True))
        token = self.token(new_client, "/signin")
        self.assertIn("обслуживание клиентов", new_client.post(
            "/signin", data={**valid, "_apr_csrf_token": token}).get_data(as_text=True))
        attack = {"username": "' OR '1'='1' --", "password": "anything"}
        self.assertIn("обслуживание клиентов", old_client.post("/signin", data=attack).get_data(as_text=True))
        self.assertNotIn("обслуживание клиентов", new_client.post(
            "/signin", data={**attack, "_apr_csrf_token": token}).get_data(as_text=True))
        payload = "<script>alert(1)</script>"
        for route, key in (("/feedback", "message"), ("/bulletin", "body")):
            self.assertIn(payload, old_client.get(route, query_string={key: payload}).get_data(as_text=True))
            self.assertNotIn(payload, new_client.get(route, query_string={key: payload}).get_data(as_text=True))
        self.check_form(before, after, "/payments", "payment_log", {
            "recipient": "bob", "amount": "5", "purpose": "demo"})
        self.check_command(before, after, "/diagnostics")

    def test_vulnerable_app_search_xss_csrf_and_command(self):
        before, after, _ = self.pair("vulnerable_app")
        old_client = before.app.test_client()
        new_client = after.app.test_client()
        self.assertIn("alice:", old_client.get("/search?q=alice").get_data(as_text=True))
        self.assertIn("alice:", new_client.get("/search?q=alice").get_data(as_text=True))
        attack = "' OR 1=1 --"
        self.assertIn("alice:", old_client.get("/search", query_string={"q": attack}).get_data(as_text=True))
        self.assertNotIn("alice:", new_client.get("/search", query_string={"q": attack}).get_data(as_text=True))
        payload = "<script>alert(1)</script>"
        for route, key in (("/hello", "name"), ("/preview", "name"), ("/markup", "html")):
            self.assertIn(payload, old_client.get(route, query_string={key: payload}).get_data(as_text=True))
            self.assertNotIn(payload, new_client.get(route, query_string={key: payload}).get_data(as_text=True))
        self.assertIn("<strong>", old_client.get("/profile/3").get_data(as_text=True))
        self.assertNotIn("<strong>", new_client.get("/profile/3").get_data(as_text=True))
        self.check_form(before, after, "/transfer", "transfer_log", {"target": "bob", "amount": "5"})
        self.check_command(before, after, "/ping")


if __name__ == "__main__":
    unittest.main()
