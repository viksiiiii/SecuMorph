from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from .models import SecurityFinding, SourceFile
from .rules.python_flask import MUTATING_METHODS, PythonFlaskRule, is_read_only_form_route
from .rules.templates import TemplateRule


PYTHON_SUFFIXES = {".py"}
TEMPLATE_SUFFIXES = {".html", ".htm", ".jinja", ".jinja2"}
IGNORED_DIRS = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".test_tmp",
    "__pycache__",
    "venv",
    ".venv",
    "env",
    "node_modules",
    "dist",
    "build",
}


class SecurityScanner:
    def __init__(self) -> None:
        self.python_rule = PythonFlaskRule()
        self.template_rule = TemplateRule()

    def scan_paths(self, paths: list[Path]) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for path in paths:
            findings.extend(self.scan_path(path))
        return findings

    def scan_path(self, path: Path) -> list[SecurityFinding]:
        resolved = path.resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Target does not exist: {path}")

        findings: list[SecurityFinding] = []
        if resolved.is_file():
            findings.extend(self._scan_file(resolved))
            return findings

        for root, dirs, files in os.walk(resolved, onerror=lambda _error: None):
            dirs[:] = [directory for directory in dirs if directory not in IGNORED_DIRS]
            for file_name in files:
                child = Path(root) / file_name
                findings.extend(self._scan_file(child))
        return self._suppress_read_only_forms(resolved, findings)

    def _suppress_read_only_forms(self, root: Path, findings: list[SecurityFinding]) -> list[SecurityFinding]:
        candidate_forms: list[SecurityFinding] = []
        for finding in findings:
            if finding.rule_id != "CSRF-TPL-001":
                continue
            try:
                source = finding.file_path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for match in re.finditer(r"<form\b[^>]*>", source, re.I):
                if source.count("\n", 0, match.start()) + 1 == finding.line:
                    if not re.search(r"\baction\s*=", match.group(0), re.I):
                        candidate_forms.append(finding)
                    break
        if not candidate_forms:
            return findings
        template_names = {
            "/".join(finding.file_path.parts[finding.file_path.parts.index("templates") + 1:]).replace("\\", "/")
            for finding in candidate_forms if "templates" in finding.file_path.parts
        }
        renderers: dict[str, list[bool]] = {name: [] for name in template_names}
        for path in root.rglob("*.py"):
            if self._is_ignored(path.relative_to(root)):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError, OSError):
                continue
            for function in (part for part in ast.walk(tree) if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))):
                for part in ast.walk(function):
                    if not (isinstance(part, ast.Call) and isinstance(part.func, ast.Name)
                            and part.func.id == "render_template" and part.args
                            and isinstance(part.args[0], ast.Constant)
                            and isinstance(part.args[0].value, str)):
                        continue
                    name = part.args[0].value.replace("\\", "/")
                    if name in renderers:
                        route_post = any(
                            isinstance(decorator, ast.Call)
                            and isinstance(decorator.func, ast.Attribute)
                            and decorator.func.attr == "route"
                            and any(keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple))
                                    and any(isinstance(method, ast.Constant)
                                            and isinstance(method.value, str)
                                            and method.value.upper() in MUTATING_METHODS
                                            for method in keyword.value.elts)
                                    for keyword in decorator.keywords)
                            for decorator in function.decorator_list
                        )
                        renderers[name].append(route_post and is_read_only_form_route(function))
        safe_templates = {name for name, states in renderers.items() if states and all(states)}
        return [finding for finding in findings if not (
            finding in candidate_forms and "templates" in finding.file_path.parts
            and "/".join(finding.file_path.parts[finding.file_path.parts.index("templates") + 1:]).replace("\\", "/")
            in safe_templates
        )]

    def _scan_file(self, path: Path) -> list[SecurityFinding]:
        if path.suffix.lower() not in PYTHON_SUFFIXES | TEMPLATE_SUFFIXES:
            return []
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = path.read_text(encoding="utf-8", errors="replace")

        source = SourceFile(path=path, text=text)
        if path.suffix.lower() in PYTHON_SUFFIXES:
            return self.python_rule.check(source)
        return self.template_rule.check(source)

    def _is_ignored(self, path: Path) -> bool:
        return any(part in IGNORED_DIRS for part in path.parts)
