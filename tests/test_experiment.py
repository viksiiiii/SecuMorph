from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from analyzer.experiment import run_experiment


class ExperimentTests(unittest.TestCase):
    def test_experiment_uses_copy_and_writes_json_and_csv(self):
        source = '''import sqlite3
from flask import request
def search(db: sqlite3.Connection):
    # Existing comment must survive APR.
    name = request.args.get("name")
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")
'''
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            project = root / "fixture"
            project.mkdir()
            app_path = project / "app.py"
            app_path.write_text(source, encoding="utf-8")
            output = root / "report"

            report = run_experiment([project], output)

            self.assertEqual(app_path.read_text(encoding="utf-8"), source)
            result = report["projects"][0]
            self.assertGreater(result["findings_before"], 0)
            self.assertEqual(result["findings_after"], 0)
            self.assertTrue(result["syntax_valid_after"])
            self.assertTrue(result["comments_preserved"])
            self.assertEqual(result["tests_before"]["status"], "not_run")
            self.assertTrue((output / "experiment.json").is_file())
            self.assertTrue((output / "experiment.csv").is_file())
            loaded = json.loads((output / "experiment.json").read_text(encoding="utf-8"))
            self.assertEqual(loaded["summary"]["findings_after"], 0)
            with (output / "experiment.csv").open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["project"], "fixture")


if __name__ == "__main__":
    unittest.main()
