from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from analyzer.benchmark import evaluate_manifest


class BenchmarkTests(unittest.TestCase):
    def test_sql_label_at_execute_matches_merged_finding(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "project"
            target.mkdir()
            (target / "app.py").write_text('''from flask import request
def handler(db):
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return db.execute(query)
''', encoding="utf-8")
            manifest = {
                "matching": {"line_tolerance": 0, "scope": ["CWE-89"]},
                "sources": [{"id": "fixture", "commit": "test"}],
                "cases": [{"id": "sql", "kind": "vulnerable", "target": "project", "labels": [
                    {"cwe": "CWE-89", "file": "app.py", "line": 5, "name": "SQL injection"}
                ]}],
            }
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            report = evaluate_manifest(manifest_path, root / "report")
            self.assertEqual((report["summary"]["tp"], report["summary"]["fp"], report["summary"]["fn"]),
                             (1, 0, 0))
            self.assertEqual(report["cases"][0]["detections"][0]["related_lines"], [5])

    def test_manifest_metrics_and_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            vulnerable = root / "vulnerable"
            safe = root / "safe"
            vulnerable.mkdir()
            safe.mkdir()
            (vulnerable / "app.py").write_text('''from flask import request
@app.get("/hello")
def hello():
    name = request.args.get("name")
    return f"<h1>{name}</h1>"
app.run(debug=True)
''', encoding="utf-8")
            (safe / "app.py").write_text('''from flask import render_template
@app.get("/hello")
def hello():
    return render_template("hello.html", name="Alice")
''', encoding="utf-8")
            manifest = {
                "matching": {"line_tolerance": 2, "scope": ["CWE-79"]},
                "sources": [{"id": "fixture", "commit": "test"}],
                "cases": [
                    {"id": "v", "kind": "vulnerable", "target": "vulnerable", "labels": [
                        {"cwe": "CWE-79", "file": "app.py", "line": 5, "name": "XSS"}
                    ]},
                    {"id": "s", "kind": "safe-control", "target": "safe", "labels": []},
                ],
            }
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            output = root / "report"

            report = evaluate_manifest(manifest_path, output)

            self.assertEqual(report["summary"]["tp"], 1)
            self.assertEqual(report["summary"]["fp"], 0)
            self.assertEqual(report["summary"]["fn"], 0)
            self.assertEqual(report["summary"]["f1_percent"], 100.0)
            self.assertEqual(report["cases"][0]["ignored_out_of_scope_findings"], 1)
            self.assertTrue((output / "benchmark.json").is_file())
            self.assertTrue((output / "benchmark.csv").is_file())


if __name__ == "__main__":
    unittest.main()
