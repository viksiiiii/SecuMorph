from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from .models import SecurityFinding
from .scanner import SecurityScanner


RULE_TO_CWE = {
    "SQLI-": "CWE-89",
    "CMD-EXEC-": "CWE-78",
    "XSS-": "CWE-79",
    "FLASK-CSRF-": "CWE-352",
    "CSRF-TPL-": "CWE-352",
    "PY-DANGEROUS-": "CWE-94",
    "DESERIALIZATION-": "CWE-502",
    "FLASK-CONFIG-": "CWE-489",
}


def evaluate_manifest(manifest_path: Path, output_dir: Path) -> dict[str, object]:
    manifest_path = manifest_path.resolve()
    raw_manifest = manifest_path.read_bytes()
    manifest = json.loads(raw_manifest.decode("utf-8"))
    corpus_root = manifest_path.parent
    tolerance = int(manifest["matching"]["line_tolerance"])
    scope = set(manifest["matching"].get("scope", RULE_TO_CWE.values()))
    cases: list[dict[str, object]] = []
    total_tp = total_fp = total_fn = 0

    for case in manifest["cases"]:
        target = (corpus_root / case["target"]).resolve()
        findings = SecurityScanner().scan_path(target)
        expected = [dict(label) for label in case["labels"]]
        matched_labels: set[int] = set()
        detections: list[dict[str, object]] = []
        ignored = 0
        tp = fp = 0

        for finding in findings:
            cwe = _finding_cwe(finding)
            if cwe is None or cwe not in scope:
                ignored += 1
                continue
            try:
                relative_file = finding.file_path.relative_to(target).as_posix()
            except ValueError:
                relative_file = finding.file_path.name
            candidates = [
                (index, min(abs(int(label["line"]) - line) for line in (finding.line, *finding.related_lines)))
                for index, label in enumerate(expected)
                if index not in matched_labels
                and label["cwe"] == cwe
                and str(label["file"]).replace("\\", "/") == relative_file
                and min(abs(int(label["line"]) - line) for line in (finding.line, *finding.related_lines)) <= tolerance
            ]
            matched_index = min(candidates, key=lambda item: item[1])[0] if candidates else None
            if matched_index is not None:
                matched_labels.add(matched_index)
                status = "TP"
                tp += 1
            else:
                status = "FP"
                fp += 1
            detections.append({
                "status": status,
                "rule_id": finding.rule_id,
                "cwe": cwe,
                "file": relative_file,
                "line": finding.line,
                "related_lines": list(finding.related_lines),
                "evidence": finding.evidence,
            })

        missed = [label for index, label in enumerate(expected) if index not in matched_labels]
        fn = len(missed)
        total_tp += tp
        total_fp += fp
        total_fn += fn
        cases.append({
            "id": case["id"],
            "kind": case["kind"],
            "target": case["target"],
            "expected": len(expected),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "ignored_out_of_scope_findings": ignored,
            "detections": detections,
            "missed_labels": missed,
        })

    precision = total_tp / (total_tp + total_fp) if total_tp + total_fp else 0.0
    recall = total_tp / (total_tp + total_fn) if total_tp + total_fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    report: dict[str, object] = {
        "schema_version": 1,
        "manifest": str(manifest_path),
        "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
        "source_commits": {source["id"]: source["commit"] for source in manifest["sources"]},
        "methodology": {
            "matching": manifest["matching"],
            "rule_to_cwe": RULE_TO_CWE,
            "note": "Metrics cover only the declared CWE scope and use independently documented labels.",
        },
        "summary": {
            "cases": len(cases),
            "expected_instances": total_tp + total_fn,
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision_percent": round(precision * 100, 2),
            "recall_percent": round(recall * 100, 2),
            "f1_percent": round(f1 * 100, 2),
        },
        "cases": cases,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "benchmark.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    _write_csv(output_dir / "benchmark.csv", cases)
    return report


def _finding_cwe(finding: SecurityFinding) -> str | None:
    return next((cwe for prefix, cwe in RULE_TO_CWE.items() if finding.rule_id.startswith(prefix)), None)


def _write_csv(path: Path, cases: list[dict[str, object]]) -> None:
    columns = ["id", "kind", "target", "expected", "tp", "fp", "fn", "ignored_out_of_scope_findings"]
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(cases)
