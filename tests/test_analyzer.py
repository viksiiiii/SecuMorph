from __future__ import annotations

import unittest
import tempfile
from pathlib import Path

from analyzer.models import SourceFile
from analyzer.rules.python_flask import PythonFlaskRule
from analyzer.rules.templates import TemplateRule
from analyzer.scanner import SecurityScanner


class SecurityScannerTests(unittest.TestCase):
    def scan_text(self, file_name: str, text: str):
        path = Path.cwd() / file_name
        source = SourceFile(path=path, text=text)
        if path.suffix.lower() == ".py":
            return PythonFlaskRule().check(source)
        return TemplateRule().check(source)

    def test_detects_sql_injection_from_request_data(self):
        findings = self.scan_text(
            "app.py",
            """
from flask import request
db = None

def handler():
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return db.execute(query)
""",
        )

        self.assertTrue(any(f.rule_id == "SQLI-002" for f in findings))

    def test_detects_xss_returned_html(self):
        findings = self.scan_text(
            "app.py",
            """
from flask import request

def handler():
    name = request.args.get("name")
    return f"<h1>{name}</h1>"
""",
        )

        self.assertTrue(any(f.rule_id == "XSS-001" for f in findings))

    def test_detects_mutating_route_without_csrf(self):
        findings = self.scan_text(
            "app.py",
            """
from flask import Flask
app = Flask(__name__)

@app.route("/save", methods=["POST"])
def save():
    audit_log.append("saved")
    return "ok"
""",
        )

        self.assertTrue(any(f.rule_id == "FLASK-CSRF-001" for f in findings))

    def test_read_only_password_check_and_its_form_are_not_csrf(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "templates").mkdir()
            (root / "app.py").write_text('''from flask import request, render_template
@app.route("/login", methods=["GET", "POST"])
def login():
    name = request.form.get("name", "")
    user = get_db().execute("SELECT name FROM users WHERE name = ?", (name,)).fetchone()
    return render_template("login.html", user=user)
''', encoding="utf-8")
            (root / "templates" / "login.html").write_text(
                '<form method="post"><input name="name"></form>', encoding="utf-8")
            findings = SecurityScanner().scan_path(root)
            self.assertFalse(any(f.rule_id in {"FLASK-CSRF-001", "CSRF-TPL-001"} for f in findings))

    def test_session_login_and_its_form_still_need_csrf(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "templates").mkdir()
            (root / "app.py").write_text('''from flask import request, render_template, session
@app.route("/login", methods=["GET", "POST"])
def login():
    name = request.form.get("name", "")
    session["user"] = name
    return render_template("login.html", user=name)
''', encoding="utf-8")
            (root / "templates" / "login.html").write_text(
                '<form method="post"><input name="name"></form>', encoding="utf-8")
            findings = SecurityScanner().scan_path(root)
            self.assertEqual({f.rule_id for f in findings}, {"FLASK-CSRF-001", "CSRF-TPL-001"})

    def test_form_with_explicit_action_is_not_suppressed_by_read_only_renderer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "templates").mkdir()
            (root / "app.py").write_text('''from flask import request, render_template
@app.route("/login", methods=["GET", "POST"])
def login():
    return render_template("login.html", user=request.form.get("name"))
''', encoding="utf-8")
            (root / "templates" / "login.html").write_text(
                '<form method="post"\n action="/change-password"><input name="name"></form>',
                encoding="utf-8")
            findings = SecurityScanner().scan_path(root)
            self.assertTrue(any(f.rule_id == "CSRF-TPL-001" for f in findings))

    def test_select_then_update_query_does_not_prove_read_only(self):
        findings = self.scan_text("app.py", '''from flask import request
@app.route("/save", methods=["POST"])
def save():
    query = "SELECT id FROM users"
    query = "UPDATE users SET name = 'x'"
    db.execute(query)
    return "ok"
''')
        self.assertTrue(any(f.rule_id == "FLASK-CSRF-001" for f in findings))

    def test_short_flask_mutating_decorators_need_csrf(self):
        findings = self.scan_text("app.py", '''from flask import request, session
@app.post("/change")
def change():
    session["value"] = request.form.get("value")
@bp.patch("/edit")
def edit():
    changes.append(request.form.get("value"))
@app.get("/read")
def read():
    return "ok"
''')
        self.assertEqual(sum(f.rule_id == "FLASK-CSRF-001" for f in findings), 2)

    def test_csrf_words_in_comments_or_unrelated_calls_do_not_hide_finding(self):
        findings = self.scan_text("app.py", '''# CSRFProtect(
@app.post("/change")
def change():
    print("csrf")
    changes.append(1)
''')
        self.assertTrue(any(f.rule_id == "FLASK-CSRF-001" for f in findings))

    def test_only_a_rejecting_csrf_check_suppresses_route_warning(self):
        irrelevant = self.scan_text("app.py", '''@app.post("/change")
def change():
    if "csrf" == "csrf":
        pass
    changes.append(1)
''')
        self.assertTrue(any(f.rule_id == "FLASK-CSRF-001" for f in irrelevant))
        guarded = self.scan_text("app.py", '''from flask import abort, request, session
@app.post("/change")
def change():
    if request.form.get("csrf_token") != session.get("csrf_token"):
        abort(400)
    changes.append(1)
''')
        self.assertFalse(any(f.rule_id == "FLASK-CSRF-001" for f in guarded))

    def test_import_aliases_for_command_deserialization_and_request(self):
        findings = self.scan_text("app.py", '''from subprocess import run as invoke
import subprocess as sp
from os import system as os_command
from pickle import loads as decode
import yaml as y
from flask import request as req
def handler():
    host = req.args.get("host")
    invoke(f"ping {host}", shell=True)
    sp.run(f"ping {host}", shell=True)
    os_command("echo test")
    decode(b"data")
    y.load("data")
    db.execute(f"SELECT * FROM users WHERE name = '{host}'")
''')
        rules = [f.rule_id for f in findings]
        self.assertEqual(rules.count("CMD-EXEC-001"), 3)
        self.assertIn("DESERIALIZATION-001", rules)
        self.assertIn("DESERIALIZATION-002", rules)
        self.assertIn("SQLI-002", rules)

    def test_template_checks_each_script_expression_and_default_jinja_escape(self):
        findings = self.scan_text("templates/example.jinja", '''<script>var a={{ good | tojson }}; var b={{ unsafe }};</script>
<div>{{ text }}</div>
{{ value
 | safe }}
{% autoescape true %}<p>{{ protected }}</p>{% endautoescape %}
''')
        rules = [f.rule_id for f in findings]
        self.assertEqual(rules.count("XSS-TPL-003"), 1)
        self.assertEqual(rules.count("XSS-TPL-004"), 1)
        self.assertEqual(rules.count("XSS-TPL-001"), 1)

    def test_csrf_word_in_html_comment_is_not_a_form_token(self):
        findings = self.scan_text("templates/form.html", '''<form method="post">
<!-- csrf -->
<input name="value">
</form>
<form method="post">{{ form.csrf_token }}</form>
<form action="http://127.0.0.1:5100/transfer" method="post"><input name="value"></form>
''')
        self.assertEqual(sum(f.rule_id == "CSRF-TPL-001" for f in findings), 1)

    def test_detects_template_safe_filter(self):
        findings = self.scan_text(
            "templates/profile.html",
            "<section>{{ user.bio | safe }}</section>",
        )

        self.assertTrue(any(f.rule_id == "XSS-TPL-001" for f in findings))

    def test_parameterized_query_is_not_reported_as_sql_injection(self):
        findings = self.scan_text(
            "app.py",
            """
from flask import request
db = None

def handler():
    name = request.args.get("name")
    return db.execute("SELECT * FROM users WHERE name = ?", (name,))
""",
        )

        self.assertFalse(any(f.rule_id in {"SQLI-002", "SQLI-003"} for f in findings))

    def test_subprocess_replace_option_is_not_sql(self):
        findings = self.scan_text("app.py", '''
import subprocess
def handler(host):
    completed = subprocess.run(f"ping {host}", errors="replace", shell=True)
    return completed.stdout
''')
        self.assertFalse(any(f.rule_id.startswith("SQLI-") for f in findings))
        self.assertTrue(any(f.rule_id == "CMD-EXEC-001" for f in findings))

    def test_subprocess_argv_without_shell_is_not_command_injection(self):
        findings = self.scan_text("app.py", '''
import subprocess
from flask import request
def handler():
    host = request.args.get("host")
    return subprocess.run(["ping", "-n", "1", host], capture_output=True)
''')
        self.assertFalse(any(f.rule_id == "CMD-EXEC-001" for f in findings))

    def test_markupsafe_escape_is_recognized_as_xss_sanitizer(self):
        findings = self.scan_text("app.py", '''
from flask import request
from markupsafe import escape as _apr_escape
@app.get("/hello")
def hello():
    name = request.args.get("name")
    return f"<h1>{_apr_escape(name)}</h1>"
''')
        self.assertFalse(any(f.rule_id.startswith("XSS-") for f in findings))

    def test_constant_template_string_with_context_is_not_xss(self):
        findings = self.scan_text("app.py", '''
from flask import request, render_template_string
@app.get("/hello")
def hello():
    name = request.args.get("name")
    return render_template_string("<p>{{ name }}</p>", name=name)
''')
        self.assertFalse(any(f.rule_id.startswith("XSS-") for f in findings))

    def test_os_popen_and_check_output_shell_are_detected(self):
        findings = self.scan_text("app.py", '''
import os, subprocess
from flask import request
def ping():
    host = request.args.get("host")
    os.popen(f"ping {host}")
    subprocess.check_output(f"ping {host}", shell=True)
''')
        self.assertEqual(sum(f.rule_id == "CMD-EXEC-001" for f in findings), 2)

    def test_json_route_without_session_is_not_reported_as_csrf(self):
        findings = self.scan_text("app.py", '''
from flask import request, jsonify
@app.route("/api/calculate", methods=["POST"])
def calculate():
    value = request.json.get("value")
    return jsonify(value=value)
''')
        self.assertFalse(any(f.rule_id == "FLASK-CSRF-001" for f in findings))

    def test_sql_concatenation_from_request_is_detected(self):
        findings = self.scan_text("app.py", '''
from flask import request
def login(db):
    name = request.form.get("name")
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return db.execute(query).fetchone()
''')
        sql_findings = [f for f in findings if f.rule_id.startswith("SQLI-")]
        self.assertEqual(len(sql_findings), 1)
        self.assertEqual(sql_findings[0].rule_id, "SQLI-002")
        self.assertEqual(sql_findings[0].line, 5)
        self.assertEqual(sql_findings[0].related_lines, (6,))

    def test_unconditional_safe_reassignment_clears_input_taint(self):
        findings = self.scan_text("app.py", '''from flask import request
def handler(db):
    name = request.args.get("name")
    name = "fixed"
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return db.execute(query)
''')
        self.assertFalse(any(f.rule_id.startswith("SQLI-") for f in findings))

    def test_conditional_reassignment_does_not_clear_input_taint(self):
        findings = self.scan_text("app.py", '''from flask import request
def handler(db, allowed):
    name = request.args.get("name")
    if allowed:
        name = "fixed"
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return db.execute(query)
''')
        self.assertEqual(sum(f.rule_id == "SQLI-002" for f in findings), 1)

    def test_sql_helper_tracks_used_argument_and_merges_source_with_sink(self):
        findings = self.scan_text("app.py", '''from flask import request
def make_query(name, unused):
    return f"SELECT * FROM users WHERE name = '{name}'"
def handler(db):
    name = request.args.get("name")
    query = make_query(name, "constant")
    return db.execute(query)
''')
        sql_findings = [f for f in findings if f.rule_id.startswith("SQLI-")]
        self.assertEqual(len(sql_findings), 1)
        self.assertEqual(sql_findings[0].rule_id, "SQLI-002")
        self.assertEqual((sql_findings[0].line, sql_findings[0].related_lines), (6, (7,)))
        self.assertFalse(any(f.rule_id == "XSS-001" for f in findings))

    def test_two_separate_sql_queries_remain_separate_findings(self):
        findings = self.scan_text("app.py", '''from flask import request
def handler(db):
    first = request.args.get("first")
    second = request.args.get("second")
    query_a = f"SELECT * FROM a WHERE id = '{first}'"
    query_b = f"SELECT * FROM b WHERE id = '{second}'"
    db.execute(query_a)
    db.execute(query_b)
''')
        sql_findings = [f for f in findings if f.rule_id.startswith("SQLI-")]
        self.assertEqual(len(sql_findings), 2)
        self.assertEqual({f.line for f in sql_findings}, {5, 6})
        self.assertEqual({f.related_lines for f in sql_findings}, {(7,), (8,)})

    def test_sql_alias_and_repeated_execution_keep_one_finding(self):
        findings = self.scan_text("app.py", '''from flask import request
def handler(db):
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    alias = query
    db.execute(alias)
    db.execute(query)
''')
        sql_findings = [f for f in findings if f.rule_id.startswith("SQLI-")]
        self.assertEqual(len(sql_findings), 1)
        self.assertEqual(sql_findings[0].related_lines, (6, 7))

    def test_sql_query_reassignment_removes_old_sink_origin(self):
        findings = self.scan_text("app.py", '''from flask import request
def handler(db):
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    query = "SELECT * FROM users"
    db.execute(query)
''')
        sql_findings = [f for f in findings if f.rule_id.startswith("SQLI-")]
        self.assertEqual([(f.rule_id, f.related_lines) for f in sql_findings], [("SQLI-001", ())])

    def test_render_template_string_return_is_one_xss_finding(self):
        findings = self.scan_text("app.py", '''from flask import request, render_template_string
def handler():
    name = request.args.get("name")
    return render_template_string("<h1>" + name + "</h1>")
''')
        self.assertEqual([f.rule_id for f in findings if f.rule_id.startswith("XSS-")], ["XSS-002"])


if __name__ == "__main__":
    unittest.main()
