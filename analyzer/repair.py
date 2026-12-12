"""Conservative, local LibCST repairs for narrow Flask SQLi and HTML XSS cases."""
from __future__ import annotations

import ast
import difflib
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .scanner import IGNORED_DIRS
from .rules.python_flask import is_read_only_form_route


class RepairUnavailable(Exception):
    pass


@dataclass(frozen=True)
class ProjectRepairStats:
    changed_files: int
    transformations: int
    changed_lines: int


TEMPLATE_SUFFIXES = {".html", ".htm", ".jinja", ".jinja2"}
JINJA_SAFE_FILTER_RE = re.compile(r"(?P<space>\s*)\|\s*safe\b", re.IGNORECASE)
JINJA_EXPRESSION_RE = re.compile(r"{{.*?}}", re.DOTALL)
JINJA_AUTOESCAPE_FALSE_RE = re.compile(
    r"({%\s*autoescape\s+)false(\s*%})",
    re.IGNORECASE,
)
POST_FORM_OPEN_RE = re.compile(
    r"<form\b(?=[^>]*\bmethod\s*=\s*['\"]?post['\"]?)[^>]*>",
    re.IGNORECASE,
)
SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL)
QUOTED_JINJA_VALUE_RE = re.compile(
    r"(?P<quote>['\"])\s*{{\s*(?P<expression>.*?)\s*}}\s*(?P=quote)",
    re.DOTALL,
)


def _libcst():
    try:
        import libcst as cst
        from libcst.metadata import MetadataWrapper, PositionProvider
    except ImportError as exc:
        raise RepairUnavailable("Для исправлений установите зависимости: python -m pip install -r requirements.txt") from exc
    return cst, MetadataWrapper, PositionProvider


def _request_value(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        base = node.value
        return (
            isinstance(base, ast.Attribute)
            and isinstance(base.value, ast.Name)
            and base.value.id == "request"
            and base.attr in {"args", "form", "values"}
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        )
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    base = node.func.value
    return (
        node.func.attr == "get"
        and isinstance(base, ast.Attribute)
        and isinstance(base.value, ast.Name)
        and base.value.id == "request"
        and base.attr in {"args", "form", "values"}
    )


def _sql_parts(query: ast.AST) -> tuple[str, list[str], list[str]] | None:
    if not isinstance(query, ast.JoinedStr):
        return None
    chunks: list[str] = []
    names: list[str] = []
    for part in query.values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            chunks.append(part.value)
        elif isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name) and part.conversion == -1 and part.format_spec is None:
            names.append(part.value.id)
        else:
            return None
    if len(chunks) != len(names) + 1 or not names or not re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b", chunks[0], re.I):
        return None
    parts = chunks[:]
    params: list[str] = []
    for index, name in enumerate(names):
        left = parts[index]
        right = parts[index + 1]
        if left.endswith("'%") and right.startswith("%'") and re.search(r"(?:NOT\s+)?LIKE\s+'%$", left, re.I):
            parts[index] = left[:-2]
            parts[index + 1] = right[2:]
            params.append(f'f"%{{{name}}}%"')
        elif left.endswith("'") and right.startswith("'"):
            parts[index] = left[:-1]
            parts[index + 1] = right[1:]
            params.append(name)
        else:
            return None
    sql = "?".join(parts)
    return sql, names, params


def _span(node: ast.AST) -> tuple[int, int, int, int]:
    return node.lineno, node.col_offset, node.end_lineno, node.end_col_offset


def _is_sqlite_connection(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "Connection" and isinstance(node.value, ast.Name) and node.value.id == "sqlite3"


def _sqlite_receiver(node: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef, module: ast.Module) -> bool:
    if not isinstance(node.func, ast.Attribute):
        return False
    receiver = node.func.value
    if isinstance(receiver, ast.Name):
        return any(isinstance(arg, ast.arg) and arg.arg == receiver.id and _is_sqlite_connection(arg.annotation) for arg in function.args.args)
    if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) and not receiver.args and not receiver.keywords:
        return any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == receiver.func.id and _is_sqlite_connection(item.returns) for item in module.body)
    return False


def _candidate(node: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, list[str]] | None:
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "execute" or len(node.args) != 1 or node.keywords:
        return None
    result = _sql_parts(node.args[0])
    if result is None:
        return None
    sql, names, _params = result

    assignments: dict[str, list[ast.AST]] = {name: [] for name in names}
    direct_assignments: set[ast.AST] = set()
    for statement in function.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            direct_assignments.add(statement)
    for sub in ast.walk(function):
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and sub is not function:
            continue
        if isinstance(sub, ast.Assign):
            for target in sub.targets:
                for name in assignments:
                    if any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(target)):
                        assignments[name].append(sub.value)
        elif isinstance(sub, (ast.AnnAssign, ast.AugAssign)):
            for name in assignments:
                if any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(sub.target)):
                    assignments[name].append(sub.value)
    if any(len(assignments[name]) != 1 or not _request_value(assignments[name][0]) for name in names):
        return None
    for name in names:
        matching = [statement for statement in direct_assignments if statement.targets[0].id == name and statement.value is assignments[name][0]]
        if len(matching) != 1 or matching[0].lineno >= node.lineno:
            return None
    return sql, names


def _command_candidate(node: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str] | None:
    if not (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "subprocess"
        and node.func.attr in {"run", "call", "Popen"}
        and node.args
        and isinstance(node.args[0], ast.JoinedStr)
    ):
        return None
    shell_keywords = [keyword for keyword in node.keywords if keyword.arg == "shell"]
    if len(shell_keywords) != 1 or not isinstance(shell_keywords[0].value, ast.Constant) or shell_keywords[0].value.value is not True:
        return None

    command = ""
    names: list[str] = []
    for part in node.args[0].values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            command += part.value
        elif isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name) and part.conversion == -1 and part.format_spec is None:
            marker = f"__APR_{part.value.id}__"
            command += marker
            names.append(part.value.id)
        else:
            return None
    if not names or re.search(r"[;&|><`$\n\r]", command):
        return None
    tokens = command.split()
    markers = {f"__APR_{name}__": name for name in names}
    if not tokens or tokens[0] in markers or any("__APR_" in token and token not in markers for token in tokens):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.:/\\-]+", tokens[0]):
        return None

    assignments: dict[str, list[ast.AST]] = {name: [] for name in names}
    for statement in ast.walk(function):
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name) and target.id in assignments:
                    assignments[target.id].append(statement.value)
    if any(len(assignments[name]) != 1 or not _request_value(assignments[name][0]) for name in names):
        return None
    return [markers.get(token, repr(token)) for token in tokens]


def _html_text_names(node: ast.Return, block: list[ast.stmt], index: int) -> list[str] | None:
    value = node.value
    if not isinstance(value, ast.JoinedStr):
        return None
    pieces: list[str] = []
    names: list[str] = []
    for part in value.values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            pieces.append(part.value)
        elif isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name) and part.conversion == -1 and part.format_spec is None:
            pieces.append("APR_VALUE")
            names.append(part.value.id)
        else:
            return None
    rendered = "".join(pieces)
    match = re.fullmatch(r"<(h1|h2|h3|p|div|span)>([^<>]*)</\1>", rendered, re.I | re.S)
    if not match or not names or "APR_VALUE" not in match.group(2):
        return None
    for name in names:
        values = [prior.value for prior in block[:index]
                  if isinstance(prior, ast.Assign) and len(prior.targets) == 1
                  and isinstance(prior.targets[0], ast.Name) and prior.targets[0].id == name]
        if len(values) != 1 or not _request_value(values[0]):
            return None
    return names


def _concat_string_parts(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [repr(node.value)]
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _concat_string_parts(node.left)
        right = _concat_string_parts(node.right)
        return left + right if left is not None and right is not None else None
    return None


def csrf_app_candidate(source: str) -> str | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    if any(
        isinstance(part, ast.Call) and isinstance(part.func, ast.Name)
        and part.func.id in {"CSRFProtect", "SeaSurf"}
        or isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))
        and part.name == "_apr_verify_csrf"
        for part in ast.walk(tree)
    ):
        return "existing"
    app_names = {
        target.id
        for statement in tree.body
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
        and isinstance(statement.value.func, ast.Name) and statement.value.func.id == "Flask"
        for target in statement.targets if isinstance(target, ast.Name)
    }
    if len(app_names) != 1 or not re.search(r"(?:config\s*\[\s*['\"]SECRET_KEY['\"]\s*\]|secret_key)\s*=", source):
        return None
    mutating_routes = any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not is_read_only_form_route(node)
        and any(
            isinstance(part, ast.Attribute) and isinstance(part.value, ast.Name)
            and part.value.id == "request" and part.attr == "form"
            for part in ast.walk(node)
        )
        and any(
            isinstance(decorator, ast.Call)
            and (
                isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr in {"post", "put", "patch", "delete"}
                or any(
                    keyword.arg == "methods"
                    and any(isinstance(value, ast.Constant) and str(value.value).upper() in {"POST", "PUT", "PATCH", "DELETE"}
                            for value in getattr(keyword.value, "elts", []))
                    for keyword in decorator.keywords
                )
            )
            for decorator in node.decorator_list
        )
        for node in tree.body
    )
    return next(iter(app_names)) if mutating_routes else None


def referenced_template_names(source: str) -> set[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    return {
        node.args[0].value.replace("\\", "/")
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "render_template" and node.args
        and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
    }


def repair_source(source: str) -> tuple[str, int]:
    cst, MetadataWrapper, PositionProvider = _libcst()
    tree = ast.parse(source)
    has_sqlite = any(isinstance(n, ast.Import) and any(a.name == "sqlite3" for a in n.names) for n in tree.body)
    candidates: dict[tuple[int, int, int, int], tuple[str, list[str]]] = {}
    assignments_to_replace: dict[tuple[int, int, int, int], str] = {}
    direct_candidates: set[tuple[int, int, int, int]] = set()
    command_candidates: dict[tuple[int, int, int, int], list[str]] = {}
    xss_returns: dict[tuple[int, int], list[str]] = {}
    markup_candidates: set[tuple[int, int, int, int]] = set()
    template_string_candidates: dict[tuple[int, int, int, int], tuple[str, list[str]]] = {}
    escape_imported = any(isinstance(n, ast.ImportFrom) and n.module == "markupsafe"
                          and any(alias.name == "escape" and alias.asname == "_apr_escape" for alias in n.names)
                          for n in tree.body)
    escape_conflict = any(isinstance(n, ast.Name) and n.id == "_apr_escape" for n in ast.walk(tree)) and not escape_imported
    escape_conflict |= any(isinstance(n, ast.alias) and n.asname == "_apr_escape" for n in ast.walk(tree)) and not escape_imported
    csrf_app = csrf_app_candidate(source)
    csrf_already_enabled = csrf_app == "existing"
    add_csrf_protection = bool(csrf_app and csrf_app != "existing" and not csrf_already_enabled)
    for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        is_flask_route = any(isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                             and decorator.func.attr in {"route", "get", "post"}
                             for decorator in function.decorator_list)
        request_assignments: dict[str, list[ast.AST]] = {}
        named_assignments: dict[str, list[ast.Assign]] = {}
        for assignment in (n for n in ast.walk(function) if isinstance(n, ast.Assign)):
            if len(assignment.targets) == 1 and isinstance(assignment.targets[0], ast.Name):
                name = assignment.targets[0].id
                named_assignments.setdefault(name, []).append(assignment)
                if _request_value(assignment.value):
                    request_assignments.setdefault(name, []).append(assignment.value)

        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                if (isinstance(node.func, ast.Name) and node.func.id == "Markup"
                        and len(node.args) == 1 and not node.keywords
                        and isinstance(node.args[0], ast.Name)
                        and len(request_assignments.get(node.args[0].id, [])) == 1
                        and not escape_conflict):
                    markup_candidates.add(_span(node))
                if (isinstance(node.func, ast.Name) and node.func.id == "render_template_string"
                        and len(node.args) == 1 and not node.keywords
                        and isinstance(node.args[0], ast.Name)):
                    assignments = named_assignments.get(node.args[0].id, [])
                    if len(assignments) == 1 and assignments[0].lineno < node.lineno:
                        parts = _concat_string_parts(assignments[0].value)
                        if parts:
                            dynamic_names = [part for part in parts if not (part.startswith("'") or part.startswith('"'))]
                            literals = [ast.literal_eval(part) for part in parts if part.startswith(("'", '"'))]
                            if (dynamic_names and all(len(request_assignments.get(name, [])) == 1 for name in dynamic_names)
                                    and any("<" in literal and ">" in literal for literal in literals)
                                    and not any("{{" in literal or "{%" in literal for literal in literals)):
                                template = "".join(
                                    ast.literal_eval(part) if part.startswith(("'", '"')) else "{{ " + part + " }}"
                                    for part in parts
                                )
                                template_string_candidates[_span(node)] = (template, dynamic_names)
                command = _command_candidate(node, function)
                if command:
                    command_candidates[_span(node)] = command
                candidate = _candidate(node, function)
                if has_sqlite and candidate and _sqlite_receiver(node, function, tree):
                    parts = _sql_parts(node.args[0])
                    if parts:
                        key = _span(node)
                        candidates[key] = (parts[0], parts[2])
                        direct_candidates.add(key)

        def process_block(block: list[ast.stmt]) -> None:
            for index, statement in enumerate(block):
                if isinstance(statement, ast.Return) and is_flask_route and not escape_conflict:
                    names = _html_text_names(statement, block, index)
                    if names:
                        xss_returns[(statement.lineno, statement.col_offset)] = names
                if index and isinstance(statement, (ast.Assign, ast.Expr, ast.Return)):
                    previous = block[index - 1]
                    if (isinstance(previous, ast.Assign) and len(previous.targets) == 1
                            and isinstance(previous.targets[0], ast.Name)):
                        sql_name = previous.targets[0].id
                        parts = _sql_parts(previous.value)
                        if parts:
                            sql, names, params = parts
                            sources: dict[str, list[ast.AST]] = {name: [] for name in names}
                            for prior in block[:index - 1]:
                                if isinstance(prior, ast.Assign) and len(prior.targets) == 1 and isinstance(prior.targets[0], ast.Name):
                                    if prior.targets[0].id in sources:
                                        sources[prior.targets[0].id].append(prior.value)
                            if all(len(sources[name]) == 1 and _request_value(sources[name][0]) for name in names):
                                for call in ast.walk(statement):
                                    if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                                            and call.func.attr == "execute" and len(call.args) == 1
                                            and not call.keywords and isinstance(call.args[0], ast.Name)
                                            and call.args[0].id == sql_name
                                            and has_sqlite and _sqlite_receiver(call, function, tree)):
                                        candidates[_span(call)] = (sql, params)
                                        assignments_to_replace[_span(previous)] = sql
                if isinstance(statement, (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith)):
                    process_block(statement.body)
                    process_block(statement.orelse if hasattr(statement, "orelse") else [])
                    if isinstance(statement, ast.Try):
                        process_block(statement.finalbody)
                        for handler in statement.handlers:
                            process_block(handler.body)

        process_block(function.body)
    if (not candidates and not xss_returns and not command_candidates and not markup_candidates
            and not template_string_candidates and not add_csrf_protection):
        return source, 0

    class Transformer(cst.CSTTransformer):
        METADATA_DEPENDENCIES = (PositionProvider,)

        def __init__(self) -> None:
            self.count = 0

        def leave_Assign(self, original_node, updated_node):
            position = self.get_metadata(PositionProvider, original_node)
            key = (position.start.line, position.start.column, position.end.line, position.end.column)
            sql = assignments_to_replace.get(key)
            return updated_node.with_changes(value=cst.SimpleString(repr(sql))) if sql is not None else updated_node

        def leave_Call(self, original_node, updated_node):
            position = self.get_metadata(PositionProvider, original_node)
            key = (position.start.line, position.start.column, position.end.line, position.end.column)
            if key in markup_candidates:
                self.count += 1
                return cst.Call(func=cst.Name("_apr_escape"), args=updated_node.args)
            template_candidate = template_string_candidates.get(key)
            if template_candidate:
                template, names = template_candidate
                arguments = [cst.Arg(cst.SimpleString(repr(template)))]
                arguments.extend(cst.Arg(cst.Name(name), keyword=cst.Name(name)) for name in names)
                self.count += 1
                return updated_node.with_changes(args=tuple(arguments))
            command = command_candidates.get(key)
            if command:
                arguments = [cst.Element(cst.parse_expression(value)) for value in command]
                first = updated_node.args[0].with_changes(value=cst.List(arguments))
                remaining = tuple(arg for arg in updated_node.args[1:] if arg.keyword is None or arg.keyword.value != "shell")
                self.count += 1
                return updated_node.with_changes(args=(first,) + remaining)
            candidate = candidates.get(key)
            if not candidate:
                return updated_node
            sql, params_values = candidate
            if not updated_node.args:
                return updated_node
            first = updated_node.args[0]
            if key in direct_candidates:
                first = first.with_changes(value=cst.SimpleString(repr(sql)))
            params = cst.Arg(cst.parse_expression("(" + ", ".join(params_values) + ",)"))
            self.count += 1
            return updated_node.with_changes(args=(first, params))

        def leave_Return(self, original_node, updated_node):
            position = self.get_metadata(PositionProvider, original_node)
            key = (position.start.line, position.start.column)
            names = xss_returns.get(key)
            if not names or not isinstance(updated_node.value, cst.FormattedString):
                return updated_node
            parts = []
            number = 0
            for part in updated_node.value.parts:
                if isinstance(part, cst.FormattedStringExpression):
                    part = part.with_changes(expression=cst.Call(func=cst.Name("_apr_escape"), args=[cst.Arg(part.expression)]))
                    number += 1
                parts.append(part)
            if number != len(names):
                return updated_node
            self.count += 1
            return updated_node.with_changes(value=updated_node.value.with_changes(parts=tuple(parts)))

    transformer = Transformer()
    changed_module = MetadataWrapper(cst.parse_module(source)).visit(transformer)
    if add_csrf_protection and csrf_app:
        secret_index = next((
            index for index, statement in enumerate(tree.body)
            if isinstance(statement, (ast.Assign, ast.AnnAssign))
            and (
                "SECRET_KEY" in ast.unparse(statement)
                or ".secret_key" in ast.unparse(statement)
            )
        ), None)
        if secret_index is None:
            raise RepairUnavailable("Не удалось определить место настройки SECRET_KEY; файл не изменён")
        csrf_code = f'''\
import secrets as _apr_secrets
from flask import abort as _apr_abort, request as _apr_request, session as _apr_session

@{csrf_app}.before_request
def _apr_verify_csrf():
    if (_apr_request.method in {{"POST", "PUT", "PATCH", "DELETE"}}
            and (_apr_request.form or _apr_request.files)):
        expected = _apr_session.get("_apr_csrf_token")
        supplied = _apr_request.form.get("_apr_csrf_token") or _apr_request.headers.get("X-CSRF-Token")
        if not expected or not supplied or not _apr_secrets.compare_digest(expected, supplied):
            _apr_abort(400)

@{csrf_app}.context_processor
def _apr_csrf_context():
    token = _apr_session.get("_apr_csrf_token")
    if not token:
        token = _apr_secrets.token_urlsafe(32)
        _apr_session["_apr_csrf_token"] = token
    return {{"_apr_csrf_token": token}}
'''
        body = list(changed_module.body)
        csrf_statements = list(cst.parse_module(csrf_code).body)
        body[secret_index + 1:secret_index + 1] = csrf_statements
        changed_module = changed_module.with_changes(body=tuple(body))
        transformer.count += 1
    if (xss_returns or markup_candidates) and not escape_imported:
        insert_at = 0
        for statement in tree.body:
            if isinstance(statement, ast.ImportFrom) and statement.module == "__future__":
                insert_at += 1
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str) and insert_at == 0:
                insert_at += 1
            else:
                break
        body = list(changed_module.body)
        body.insert(insert_at, cst.parse_statement("from markupsafe import escape as _apr_escape\n"))
        changed_module = changed_module.with_changes(body=tuple(body))
    changed = changed_module.code
    ast.parse(changed)
    if transformer.count != (len(candidates) + len(xss_returns) + len(command_candidates)
                              + len(markup_candidates) + len(template_string_candidates)
                              + int(add_csrf_protection)):
        raise RepairUnavailable("Не удалось однозначно сопоставить AST и CST; файл не изменён")
    return changed, transformer.count


def repair_template_source(
    source: str, *, enable_csrf: bool = False, jinja_extension: bool = False
) -> tuple[str, int]:
    """Repair narrow Jinja XSS patterns without reformatting the template."""
    count = 0
    protect_all_jinja_outputs = jinja_extension and bool(JINJA_AUTOESCAPE_FALSE_RE.search(source))

    def repair_expression(match: re.Match[str]) -> str:
        nonlocal count
        expression = match.group(0)
        changed, replacements = JINJA_SAFE_FILTER_RE.subn("", expression)
        count += replacements
        return changed

    changed = JINJA_EXPRESSION_RE.sub(repair_expression, source)

    def enable_autoescape(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}true{match.group(2)}"

    changed = JINJA_AUTOESCAPE_FALSE_RE.sub(enable_autoescape, changed)

    def repair_script(block_match: re.Match[str]) -> str:
        nonlocal count
        block = block_match.group(0)

        def serialize_value(value_match: re.Match[str]) -> str:
            nonlocal count
            expression = value_match.group("expression").strip()
            if re.search(r"\|\s*tojson\b", expression):
                return value_match.group(0)
            count += 1
            return "{{ " + expression + " | tojson }}"

        return QUOTED_JINJA_VALUE_RE.sub(serialize_value, block)

    changed = SCRIPT_BLOCK_RE.sub(repair_script, changed)
    if protect_all_jinja_outputs:
        # Jinja does not enable autoescape by default for .jinja/.jinja2 files.
        # Fixing only the explicit false block leaves other outputs in this
        # template unsafe, including values inside HTML attributes.
        def escape_expression(match: re.Match[str]) -> str:
            nonlocal count
            expression = match.group(0)
            if re.search(r"\|\s*(?:e|escape|tojson)\b", expression, re.I):
                return expression
            count += 1
            return expression[:-2].rstrip() + " | e }}"

        changed = JINJA_EXPRESSION_RE.sub(escape_expression, changed)
    if enable_csrf:
        def add_csrf_field(match: re.Match[str]) -> str:
            nonlocal count
            form_start = match.start()
            form_end_match = re.search(r"</form\s*>", changed[form_start:], re.IGNORECASE)
            form_end = form_start + form_end_match.end() if form_end_match else min(len(changed), form_start + 1200)
            if re.search(r"csrf|_apr_csrf_token", changed[form_start:form_end], re.IGNORECASE):
                return match.group(0)
            line_start = changed.rfind("\n", 0, match.start()) + 1
            indent = re.match(r"[ \t]*", changed[line_start:match.start()]).group(0)
            count += 1
            return match.group(0) + f'\n{indent}  <input type="hidden" name="_apr_csrf_token" value="{{{{ _apr_csrf_token }}}}">'

        changed = POST_FORM_OPEN_RE.sub(add_csrf_field, changed)
    return changed, count


def _files(targets: list[Path]):
    seen: set[Path] = set()
    for target in targets:
        resolved = target.resolve()
        if not resolved.exists():
            raise FileNotFoundError(target)
        if resolved.is_file():
            paths = [resolved]
        else:
            def walk():
                for root, dirs, files in os.walk(resolved):
                    dirs[:] = [directory for directory in dirs if directory not in IGNORED_DIRS]
                    for name in files:
                        yield Path(root) / name
            paths = walk()
        for path in paths:
            if path.suffix.lower() in ({".py"} | TEMPLATE_SUFFIXES) and path not in seen and not path.is_symlink():
                seen.add(path)
                yield path


def repair_project(target: Path) -> ProjectRepairStats:
    """Apply all supported repairs to a project copy and return measurable change counts."""
    _libcst()
    paths = list(_files([target]))
    enable_template_csrf = False
    template_names: set[str] = set()
    for python_path in (path for path in paths if path.suffix.lower() == ".py"):
        try:
            python_source = python_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        template_names.update(referenced_template_names(python_source))
        if csrf_app_candidate(python_source):
            enable_template_csrf = True

    changed_files = 0
    transformations = 0
    changed_lines = 0
    for path in paths:
        try:
            source = path.read_text(encoding="utf-8")
            changed, count = (
                repair_source(source)
                if path.suffix.lower() == ".py"
                else repair_template_source(
                    source,
                    jinja_extension=path.suffix.lower() in {".jinja", ".jinja2"},
                    enable_csrf=enable_template_csrf and (
                        "templates" in path.parts or path.name in template_names
                    ),
                )
            )
        except (UnicodeDecodeError, SyntaxError):
            continue
        if not count:
            continue
        matcher = difflib.SequenceMatcher(None, source.splitlines(), changed.splitlines())
        changed_lines += sum(
            (old_end - old_start) + (new_end - new_start)
            for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes()
            if tag != "equal"
        )
        encoded = changed.encode("utf-8")
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".apr-", suffix=".tmp", delete=False) as temp:
            temp.write(encoded)
            temp_path = Path(temp.name)
        try:
            os.chmod(temp_path, path.stat().st_mode)
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)
        changed_files += 1
        transformations += count
    return ProjectRepairStats(changed_files, transformations, changed_lines)


def run_fix(targets: list[Path], apply: bool = False) -> int:
    try:
        _libcst()
        changed_files = 0
        paths = list(_files(targets))
        enable_template_csrf = False
        template_names: set[str] = set()
        for python_path in (path for path in paths if path.suffix.lower() == ".py"):
            try:
                python_source = python_path.read_text(encoding="utf-8")
                template_names.update(referenced_template_names(python_source))
                if csrf_app_candidate(python_source):
                    enable_template_csrf = True
            except (UnicodeDecodeError, OSError):
                continue
        for path in paths:
            raw = path.read_bytes()
            try:
                source = raw.decode("utf-8")
                changed, count = (
                    repair_source(source)
                    if path.suffix.lower() == ".py"
                    else repair_template_source(
                        source,
                        jinja_extension=path.suffix.lower() in {".jinja", ".jinja2"},
                        enable_csrf=enable_template_csrf and (
                            "templates" in path.parts or path.name in template_names
                        ),
                    )
                )
            except (UnicodeDecodeError, SyntaxError) as exc:
                print(f"Пропущен {path}: {exc}", file=sys.stderr)
                continue
            if not count:
                continue
            diff = difflib.unified_diff(source.splitlines(keepends=True), changed.splitlines(keepends=True), fromfile=str(path), tofile=str(path) + " (исправлено)")
            print("".join(diff), end="")
            changed_files += 1
            if apply:
                encoded = changed.encode("utf-8")
                with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".apr-", suffix=".tmp", delete=False) as temp:
                    temp.write(encoded)
                    temp_path = Path(temp.name)
                try:
                    os.chmod(temp_path, path.stat().st_mode)
                    os.replace(temp_path, path)
                finally:
                    temp_path.unlink(missing_ok=True)
        print(f"Файлов с применимыми исправлениями: {changed_files}. " + ("Изменения записаны." if apply else "Показан предварительный diff; используйте --apply для записи."))
        return 0
    except (RepairUnavailable, OSError) as exc:
        print(f"Ошибка исправления: {exc}", file=sys.stderr)
        return 2
