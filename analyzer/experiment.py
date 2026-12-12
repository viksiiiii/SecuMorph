from __future__ import annotations

import ast
import csv
import io
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
import tokenize
import tracemalloc
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .models import SecurityFinding
from .repair import TEMPLATE_SUFFIXES, _libcst, repair_project
from .scanner import IGNORED_DIRS, SecurityScanner


SOURCE_SUFFIXES = {".py"} | TEMPLATE_SUFFIXES


def run_experiment(
    targets: list[Path],
    output_dir: Path,
    test_command: str | None = None,
    test_timeout: int = 120,
) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    _libcst()  # Exclude one-time dependency import from per-project measurements.
    projects: list[dict[str, object]] = []
    for target in targets:
        projects.append(_evaluate_target(target.resolve(), test_command, test_timeout))

    total_before = sum(int(project["findings_before"]) for project in projects)
    total_after = sum(int(project["findings_after"]) for project in projects)
    total_resolved = sum(int(project["resolved_findings"]) for project in projects)
    total_introduced = sum(int(project["introduced_findings"]) for project in projects)
    report: dict[str, object] = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "methodology_note": (
            "Resolved and introduced findings are measured by rule ID, relative file path, and normalized evidence. "
            "Precision and recall require an independently labeled corpus and are not inferred here."
        ),
        "summary": {
            "projects": len(projects),
            "findings_before": total_before,
            "findings_after": total_after,
            "resolved_findings": total_resolved,
            "introduced_findings": total_introduced,
            "repair_rate_percent": round(100 * total_resolved / total_before, 2) if total_before else 0.0,
            "all_syntax_valid": all(bool(project["syntax_valid_after"]) for project in projects),
            "all_comments_preserved": all(bool(project["comments_preserved"]) for project in projects),
        },
        "projects": projects,
    }
    (output_dir / "experiment.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    _write_csv(output_dir / "experiment.csv", projects)
    return report


def _evaluate_target(target: Path, test_command: str | None, test_timeout: int) -> dict[str, object]:
    if not target.exists():
        raise FileNotFoundError(target)
    with tempfile.TemporaryDirectory(prefix="apr-experiment-") as temporary:
        work_root = Path(temporary) / target.name
        if target.is_dir():
            shutil.copytree(target, work_root, ignore=shutil.ignore_patterns(*IGNORED_DIRS))
        else:
            work_root.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, work_root)

        originals = {
            path.relative_to(work_root): path.read_text(encoding="utf-8")
            for path in _source_files(work_root)
            if _is_utf8(path)
        }
        tracemalloc.start()
        total_started = time.perf_counter()

        scan_started = time.perf_counter()
        before = SecurityScanner().scan_path(work_root)
        scan_before_ms = _milliseconds(scan_started)
        tests_before = _run_tests(test_command, work_root, test_timeout)

        repair_started = time.perf_counter()
        repair_stats = repair_project(work_root)
        repair_ms = _milliseconds(repair_started)

        scan_started = time.perf_counter()
        after = SecurityScanner().scan_path(work_root)
        scan_after_ms = _milliseconds(scan_started)
        tests_after = _run_tests(test_command, work_root, test_timeout)

        total_ms = _milliseconds(total_started)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        before_counter = _finding_counter(before, work_root)
        after_counter = _finding_counter(after, work_root)
        resolved = before_counter - after_counter
        introduced = after_counter - before_counter
        syntax_valid, syntax_errors = _syntax_status(work_root)
        comments_before, comments_preserved = _comment_status(originals, work_root)
        before_count = len(before)
        resolved_count = sum(resolved.values())

        return {
            "project": target.name,
            "source_path": str(target),
            "scanned_files": len(list(_source_files(work_root))),
            "findings_before": before_count,
            "findings_after": len(after),
            "resolved_findings": resolved_count,
            "introduced_findings": sum(introduced.values()),
            "repair_rate_percent": round(100 * resolved_count / before_count, 2) if before_count else 0.0,
            "changed_files": repair_stats.changed_files,
            "transformations": repair_stats.transformations,
            "changed_lines": repair_stats.changed_lines,
            "syntax_valid_after": syntax_valid,
            "syntax_errors": syntax_errors,
            "comments_before": comments_before,
            "comments_preserved": comments_preserved,
            "tests_before": tests_before,
            "tests_after": tests_after,
            "scan_before_ms": scan_before_ms,
            "repair_ms": repair_ms,
            "scan_after_ms": scan_after_ms,
            "total_ms": total_ms,
            "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
            "rules_before": dict(sorted(Counter(finding.rule_id for finding in before).items())),
            "rules_after": dict(sorted(Counter(finding.rule_id for finding in after).items())),
            "resolved_by_rule": _rules_from_counter(resolved),
            "introduced_by_rule": _rules_from_counter(introduced),
        }


def _source_files(root: Path):
    if root.is_file():
        if root.suffix.lower() in SOURCE_SUFFIXES:
            yield root
        return
    for current_root, dirs, files in os.walk(root):
        dirs[:] = [directory for directory in dirs if directory not in IGNORED_DIRS]
        for name in files:
            path = Path(current_root) / name
            if path.suffix.lower() in SOURCE_SUFFIXES and not path.is_symlink():
                yield path


def _is_utf8(path: Path) -> bool:
    try:
        path.read_text(encoding="utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _finding_counter(findings: list[SecurityFinding], root: Path) -> Counter[tuple[str, str, str]]:
    result: Counter[tuple[str, str, str]] = Counter()
    for finding in findings:
        try:
            name = finding.file_path.relative_to(root).as_posix()
        except ValueError:
            name = finding.file_path.name
        evidence = " ".join(finding.evidence.split())
        result[(finding.rule_id, name, evidence)] += 1
    return result


def _rules_from_counter(counter: Counter[tuple[str, str, str]]) -> dict[str, int]:
    rules: Counter[str] = Counter()
    for (rule_id, _file_name, _evidence), count in counter.items():
        rules[rule_id] += count
    return dict(sorted(rules.items()))


def _syntax_status(root: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    for path in _source_files(root):
        if path.suffix.lower() != ".py":
            continue
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError) as exc:
            errors.append(f"{path.relative_to(root)}: {exc}")
    return not errors, errors


def _comment_status(originals: dict[Path, str], root: Path) -> tuple[int, bool]:
    total = 0
    preserved = True
    for relative, source in originals.items():
        if relative.suffix.lower() != ".py":
            continue
        before = _python_comments(source)
        total += sum(before.values())
        current_path = root / relative
        after = _python_comments(current_path.read_text(encoding="utf-8")) if current_path.exists() else Counter()
        if before - after:
            preserved = False
    return total, preserved


def _python_comments(source: str) -> Counter[str]:
    try:
        return Counter(
            token.string
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type == tokenize.COMMENT
        )
    except (tokenize.TokenError, IndentationError):
        return Counter()


def _run_tests(command: str | None, cwd: Path, timeout: int) -> dict[str, object]:
    if not command:
        return {"status": "not_run"}
    try:
        arguments = shlex.split(command, posix=os.name != "nt")
        completed = subprocess.run(
            arguments,
            cwd=cwd if cwd.is_dir() else cwd.parent,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        return {
            "status": "passed" if completed.returncode == 0 else "failed",
            "return_code": completed.returncode,
            "output_tail": (completed.stdout + completed.stderr)[-2000:],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "message": str(exc)}


def _milliseconds(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def _write_csv(path: Path, projects: list[dict[str, object]]) -> None:
    columns = [
        "project", "findings_before", "findings_after", "resolved_findings",
        "introduced_findings", "repair_rate_percent", "changed_files",
        "transformations", "changed_lines", "syntax_valid_after",
        "comments_preserved", "scan_before_ms", "repair_ms", "scan_after_ms",
        "total_ms", "peak_memory_mb",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(projects)
