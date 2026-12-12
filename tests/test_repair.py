from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import sqlite3
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from analyzer.repair import _candidate, repair_source, repair_template_source, run_fix


SQL = '''import sqlite3
from flask import request

def search(db: sqlite3.Connection):
    # Keep this comment and spacing.
    name = request.args.get("name")
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")
'''


class RepairTests(unittest.TestCase):
    def test_jinja_xss_repairs_are_targeted_and_idempotent(self):
        source = '''<section>
  {{ comment | safe }}
  {% autoescape false %}
    <div>{{ text }}</div>
  {% endautoescape %}
</section>
'''
        changed, count = repair_template_source(source)
        self.assertEqual(count, 2)
        self.assertIn("{{ comment }}", changed)
        self.assertIn("{% autoescape true %}", changed)
        self.assertIn("    <div>{{ text }}</div>", changed)
        self.assertEqual(repair_template_source(changed), (changed, 0))

    def test_jinja_repair_leaves_safe_text_and_filter_names_unchanged(self):
        source = '<p>safe | safe</p>\n{{ value | safely }}\n{{ value | escape }}\n'
        self.assertEqual(repair_template_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_command_repair_uses_argv_and_removes_shell(self):
        source = '''import subprocess
from flask import request
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run(f"ping -n 1 {host}", shell=True, capture_output=True)
'''
        changed, count = repair_source(source)
        self.assertEqual(count, 1)
        self.assertIn("subprocess.run(['ping', '-n', '1', host], capture_output=True)", changed)
        self.assertNotIn("shell=True", changed)
        self.assertEqual(repair_source(changed), (changed, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_command_repair_declines_shell_syntax_and_partial_values(self):
        base = '''import subprocess
from flask import request
def command():
    host = request.args.get("host")
    return subprocess.run(f"ping {host}", shell=True)
'''
        for source in (
            base.replace("ping {host}", "ping {host} | findstr ttl"),
            base.replace("ping {host}", "ping prefix-{host}"),
            base.replace('request.args.get("host")', '"127.0.0.1"'),
        ):
            self.assertEqual(repair_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_csrf_repair_protects_route_and_adds_form_token(self):
        source = '''from flask import Flask, render_template_string, request
app = Flask(__name__)
app.secret_key = "test-secret"
saved = []
@app.route("/save", methods=["GET", "POST"])
def save():
    if request.method == "POST":
        saved.append(request.form.get("value"))
    return render_template_string(TEMPLATE)
@app.post("/api")
def api():
    return "ok"
'''
        template = '<form method="post"><button>Save</button></form>'
        changed_python, python_count = repair_source(source)
        changed_template, template_count = repair_template_source(template + "{{ value }}", enable_csrf=True)
        self.assertEqual((python_count, template_count), (1, 1))
        self.assertIn("def _apr_verify_csrf", changed_python)
        self.assertIn('name="_apr_csrf_token"', changed_template)
        self.assertEqual(repair_source(changed_python), (changed_python, 0))
        self.assertEqual(repair_template_source(changed_template, enable_csrf=True), (changed_template, 0))

        namespace = {"TEMPLATE": changed_template, "__name__": "csrf_fixture"}
        exec(compile(changed_python, "csrf_fixture.py", "exec"), namespace)
        client = namespace["app"].test_client()
        page = client.get("/save").get_data(as_text=True)
        token = page.split('name="_apr_csrf_token" value="')[1].split('"')[0]
        self.assertEqual(client.post("/save", data={"value": "forged"}).status_code, 400)
        self.assertEqual(client.post("/save", data={"_apr_csrf_token": token}).status_code, 200)
        self.assertEqual(client.post("/api", json={"value": "ok"}).status_code, 200)

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_read_only_login_does_not_get_global_csrf_patch(self):
        source = '''from flask import Flask, request, render_template
app = Flask(__name__)
app.secret_key = "test-secret"
@app.route("/login", methods=["GET", "POST"])
def login():
    name = request.form.get("name", "")
    user = get_db().execute("SELECT name FROM users WHERE name = ?", (name,)).fetchone()
    return render_template("login.html", user=user)
'''
        self.assertEqual(repair_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_short_post_route_gets_server_csrf_guard(self):
        source = '''# CSRFProtect( in a comment must not disable the repair.
from flask import Flask, request
app = Flask(__name__)
app.secret_key = "test-secret"
saved = []
@app.post("/save")
def save():
    saved.append(request.form.get("value"))
    return "ok"
'''
        changed, count = repair_source(source)
        self.assertEqual(count, 1)
        self.assertIn("def _apr_verify_csrf", changed)
        self.assertEqual(repair_source(changed), (changed, 0))
        namespace = {"__name__": "short_post_fixture"}
        exec(compile(changed, "short_post_fixture.py", "exec"), namespace)
        client = namespace["app"].test_client()
        self.assertEqual(client.post("/save", data={"value": "one"}).status_code, 400)
        self.assertEqual(namespace["saved"], [])
        with client.session_transaction() as session:
            session["_apr_csrf_token"] = "known-token"
        self.assertEqual(client.post("/save", data={"value": "one", "_apr_csrf_token": "known-token"}).status_code, 200)
        self.assertEqual(namespace["saved"], ["one"])

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_csrf_repair_requires_secret_key_and_jinja_template(self):
        source = '''from flask import Flask
app = Flask(__name__)
@app.post("/save")
def save(): return "ok"
'''
        self.assertEqual(repair_source(source), (source, 0))
        plain_html = '<form method="post"><button>External form</button></form>'
        self.assertEqual(repair_template_source(plain_html), (plain_html, 0))
        protected_html, protected_count = repair_template_source(plain_html, enable_csrf=True)
        self.assertEqual(protected_count, 1)
        self.assertIn("_apr_csrf_token", protected_html)
        jinja_without_server = plain_html + "{{ value }}"
        self.assertEqual(repair_template_source(jinja_without_server), (jinja_without_server, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_dynamic_template_and_markup_repairs_block_xss(self):
        source = '''from flask import Flask, request, render_template_string
from markupsafe import Markup
app = Flask(__name__)
@app.get("/preview")
def preview():
    name = request.args.get("name", "guest")
    template = "<p>Hello " + name + "</p>"
    return render_template_string(template)
@app.get("/markup")
def markup():
    html = request.args.get("html", "demo")
    return Markup(html)
'''
        changed, count = repair_source(source)
        self.assertEqual(count, 2)
        self.assertIn("render_template_string('<p>Hello {{ name }}</p>', name = name)", changed)
        self.assertIn("return _apr_escape(html)", changed)
        self.assertEqual(repair_source(changed), (changed, 0))
        namespace = {"__name__": "xss_context_fixture"}
        exec(compile(changed, "xss_context_fixture.py", "exec"), namespace)
        client = namespace["app"].test_client()
        payload = '<img src=x onerror=alert(1)>'
        for path, parameter in (("/preview", "name"), ("/markup", "html")):
            body = client.get(path, query_string={parameter: payload}).get_data(as_text=True)
            self.assertNotIn("<img", body)
            self.assertIn("&lt;img", body)

    def test_jinja_script_value_is_serialized_with_tojson(self):
        source = '<script>window.name = "{{ user["username"] }}";</script>'
        changed, count = repair_template_source(source)
        self.assertEqual(count, 1)
        self.assertEqual(changed, '<script>window.name = {{ user["username"] | tojson }};</script>')
        self.assertEqual(repair_template_source(changed), (changed, 0))

    def test_candidate_only_for_supported_request_values(self):
        tree = ast.parse(SQL)
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef))
        call = next(n for n in ast.walk(function) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute")
        self.assertEqual(_candidate(call, function), ("SELECT * FROM users WHERE name = ?", ["name"]))

    def test_multiple_values_and_like_context(self):
        source = '''import sqlite3
def login(db: sqlite3.Connection):
    user = request.form.get("user")
    password = request.form.get("password")
    return db.execute(f"SELECT * FROM users WHERE user = '{user}' AND password = '{password}'")
'''
        function = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef))
        call = next(n for n in ast.walk(function) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute")
        self.assertEqual(_candidate(call, function), ("SELECT * FROM users WHERE user = ? AND password = ?", ["user", "password"]))
        unsafe = source.replace("= '{user}'", "LIKE '%{user}%'")
        other = next(n for n in ast.parse(unsafe).body if isinstance(n, ast.FunctionDef))
        other_call = next(n for n in ast.walk(other) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute")
        self.assertEqual(_candidate(other_call, other), ("SELECT * FROM users WHERE user LIKE ? AND password = ?", ["user", "password"]))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_cst_changes_only_sql_call_and_is_idempotent(self):
        changed, count = repair_source(SQL)
        self.assertEqual(count, 1)
        self.assertIn("# Keep this comment and spacing.", changed)
        self.assertIn("db.execute('SELECT * FROM users WHERE name = ?', (name,))", changed)
        self.assertEqual(repair_source(changed), (changed, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_repaired_query_preserves_values_and_blocks_injection(self):
        from flask import Flask

        changed, count = repair_source(SQL)
        self.assertEqual(count, 1)
        namespace = {}
        exec(compile(changed, "repaired_fixture.py", "exec"), namespace)
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE users (name TEXT)")
        db.executemany("INSERT INTO users VALUES (?)", [("Alice",), ("O'Reilly",)])
        app = Flask(__name__)
        for value, expected in [("Alice", "Alice"), ("O'Reilly", "O'Reilly"), ("x' OR 1=1 --", None)]:
            with app.test_request_context("/search", query_string={"name": value}):
                row = namespace["search"](db).fetchone()
                self.assertEqual(None if row is None else row[0], expected)
        db.close()

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_named_queries_preserve_login_and_like_search(self):
        from flask import Flask

        source = '''import sqlite3
from flask import request
def login(db: sqlite3.Connection):
    if request.method == "POST":
        user = request.form.get("user")
        password = request.form.get("password")
        query = f"SELECT user FROM accounts WHERE user = '{user}' AND password = '{password}'"
        return db.execute(query).fetchone()
def search(db: sqlite3.Connection):
    term = request.args.get("term", "")
    query = f"SELECT user FROM accounts WHERE user LIKE '%{term}%'"
    return db.execute(query).fetchall()
'''
        changed, count = repair_source(source)
        self.assertEqual(count, 2)
        self.assertEqual(repair_source(changed), (changed, 0))
        namespace = {}
        exec(compile(changed, "named_fixture.py", "exec"), namespace)
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE accounts (user TEXT, password TEXT)")
        db.executemany("INSERT INTO accounts VALUES (?, ?)", [("Alice", "secret"), ("O'Reilly", "quote")])
        app = Flask(__name__)
        for user, password, expected in [("Alice", "secret", "Alice"), ("O'Reilly", "quote", "O'Reilly"), ("' OR 1=1 --", "x", None)]:
            with app.test_request_context("/login", method="POST", data={"user": user, "password": password}):
                row = namespace["login"](db)
                self.assertEqual(None if row is None else row[0], expected)
        with app.test_request_context("/search", query_string={"term": "Reil"}):
            self.assertEqual(namespace["search"](db), [("O'Reilly",)])
        with app.test_request_context("/search", query_string={"term": "' OR 1=1 --"}):
            self.assertEqual(namespace["search"](db), [])
        db.close()

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_flask_html_text_repair_preserves_text(self):
        source = '''from __future__ import annotations
from flask import Flask, request
app = Flask(__name__, root_path=".")
@app.get("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<h1>Hello, {name}</h1>"
'''
        changed, count = repair_source(source)
        self.assertEqual(count, 1)
        self.assertIn("from markupsafe import escape as _apr_escape", changed)
        self.assertIn("{_apr_escape(name)}", changed)
        self.assertEqual(repair_source(changed), (changed, 0))
        namespace = {}
        exec(compile(changed, "xss_fixture.py", "exec"), namespace)

        class Tags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags = []
                self.text = []

            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)

            def handle_data(self, data):
                self.text.append(data)

        client = namespace["app"].test_client()
        for value in ("Alice", "O'Reilly", '<img src=x onerror=alert(1)>'):
            response = client.get("/hello", query_string={"name": value})
            self.assertEqual(response.status_code, 200)
            parsed = Tags()
            parsed.feed(response.get_data(as_text=True))
            self.assertEqual(parsed.tags, ["h1"])
            self.assertEqual("".join(parsed.text), "Hello, " + value)

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_xss_repair_declines_attributes_and_non_routes(self):
        source = '''from flask import request
def helper():
    value = request.args.get("v")
    return f"<p>{value}</p>"
@app.get("/link")
def link():
    value = request.args.get("v")
    return f'<a href="{value}">link</a>'
'''
        self.assertEqual(repair_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_xss_repair_declines_ambiguous_name_and_context(self):
        base = '''from flask import request
@app.get("/hello")
def hello():
    value = request.args.get("v")
    return f"<p>{value}</p>"
'''
        fixed, count = repair_source(base)
        self.assertEqual(count, 1)
        self.assertIn("_apr_escape(value)", fixed)
        for source in (
            "from other_module import helper as _apr_escape\n" + base,
            base.replace("<p>{value}</p>", '<script>{value}</script>'),
            base.replace('f"<p>{value}</p>"', "f'<p title=\"{value}\">ok</p>'"),
        ):
            self.assertEqual(repair_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_sql_repair_only_for_known_sqlite_value_context(self):
        fixed, count = repair_source(SQL)
        self.assertEqual(count, 1)
        self.assertIn("WHERE name = ?", fixed)
        variants = (
            SQL.replace("db: sqlite3.Connection", "db"),
            SQL.replace("WHERE name = '{name}'", "ORDER BY {name}"),
            SQL.replace("f\"SELECT * FROM users WHERE name = '{name}'\"", "'SELECT * FROM users WHERE name = ?'").replace("db.execute('SELECT * FROM users WHERE name = ?')", "db.execute('SELECT * FROM users WHERE name = ?', (name,))"),
        )
        for source in variants:
            self.assertEqual(repair_source(source), (source, 0))

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_request_subscript_is_supported_without_changing_missing_key_behavior(self):
        from flask import Flask

        source = SQL.replace('request.args.get("name")', 'request.args["name"]')
        changed, count = repair_source(source)
        self.assertEqual(count, 1)
        namespace = {}
        exec(compile(changed, "subscript_fixture.py", "exec"), namespace)
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE users (name TEXT)")
        db.execute("INSERT INTO users VALUES (?)", ("O'Reilly",))
        app = Flask(__name__)
        with app.test_request_context("/", query_string={"name": "O'Reilly"}):
            self.assertEqual(namespace["search"](db).fetchone()[0], "O'Reilly")
        with app.test_request_context("/"):
            with self.assertRaises(Exception) as missing:
                namespace["search"](db)
            self.assertEqual(getattr(missing.exception, "code", None), 400)
        db.close()

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_cli_preview_does_not_write_and_apply_is_idempotent(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "app.py"
            path.write_text(SQL, encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(run_fix([path]), 0)
            self.assertEqual(path.read_text(encoding="utf-8"), SQL)
            self.assertIn("SELECT * FROM users WHERE name = ?", output.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(run_fix([path], apply=True), 0)
            self.assertIn("(name,)", path.read_text(encoding="utf-8"))
            with contextlib.redirect_stdout(output := io.StringIO()):
                self.assertEqual(run_fix([path], apply=True), 0)
            self.assertIn("Файлов с применимыми исправлениями: 0", output.getvalue())

    @unittest.skipUnless(importlib.util.find_spec("libcst"), "LibCST is not installed")
    def test_declines_ambiguous_sql_and_safe_query(self):
        unknown = SQL.replace("WHERE name = '{name}'", "ORDER BY {name}")
        self.assertEqual(repair_source(unknown), (unknown, 0))
        safe = SQL.replace("f\"SELECT * FROM users WHERE name = '{name}'\"", "'SELECT * FROM users WHERE name = ?'").replace("db.execute('SELECT * FROM users WHERE name = ?')", "db.execute('SELECT * FROM users WHERE name = ?', (name,))")
        self.assertEqual(repair_source(safe), (safe, 0))


if __name__ == "__main__":
    unittest.main()
