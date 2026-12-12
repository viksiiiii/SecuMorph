from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace

from analyzer.models import SecurityFinding, SourceFile
from analyzer.rules.base import Rule


SQL_KEYWORDS = ("select", "insert", "update", "delete", "replace", "drop", "alter")
HTML_MARKERS = ("<html", "<div", "<span", "<script", "<form", "<p", "<h1", "<body")
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class SqlHelperSummary:
    parameters: tuple[str, ...]
    used_parameters: frozenset[str]


def _starts_with_sql(node: ast.AST) -> bool:
    while isinstance(node, ast.BinOp):
        node = node.left
    if isinstance(node, ast.JoinedStr) and node.values:
        node = node.values[0]
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)
            and bool(re.match(r"\s*(?:select|insert|update|delete|replace|drop|alter)\b", node.value, re.I)))


def _sql_helpers(tree: ast.Module) -> dict[str, SqlHelperSummary]:
    summaries: dict[str, SqlHelperSummary] = {}
    for function in tree.body:
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Only summarize straight-line helpers. Branches or nested functions need
        # control-flow analysis before their result can be trusted here.
        if any(not isinstance(part, (ast.Return, ast.Expr)) for part in function.body):
            continue
        returns = [part for part in function.body if isinstance(part, ast.Return) and part.value is not None]
        if len(returns) != 1 or not _starts_with_sql(returns[0].value):
            continue
        parameters = tuple(arg.arg for arg in function.args.posonlyargs + function.args.args + function.args.kwonlyargs)
        used = frozenset(part.id for part in ast.walk(returns[0].value)
                         if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Load)
                         and part.id in parameters)
        summaries[function.name] = SqlHelperSummary(parameters, used)
    return summaries
READ_ONLY_CALLS = {
    "render_template", "render_template_string", "jsonify", "check_password_hash",
    "get_db", "get_connection", "fetchone", "fetchall", "request.form.get",
    "request.args.get", "request.values.get", "request.cookies.get",
}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def is_read_only_form_route(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Prove a small, explicit class of POST handlers has no visible state change.

    Unknown calls remain suspicious. This is intentionally narrower than a general
    side-effect analysis: an unrecognized helper may write through a database.
    """
    parts = [part for statement in node.body for part in ast.walk(statement)]
    for part in parts:
        if isinstance(part, ast.Global):
            return False
        if isinstance(part, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            targets = part.targets if isinstance(part, ast.Assign) else [part.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    return False
        if isinstance(part, (ast.Delete, ast.Yield, ast.YieldFrom)):
            return False
    for part in parts:
        if not isinstance(part, ast.Call):
            continue
        name = _call_name(part.func)
        if name in READ_ONLY_CALLS or name.endswith((".fetchone", ".fetchall")):
            continue
        if name == "execute" or name.endswith(".execute"):
            # The analyzer may also report an unsafe SELECT. It is still read-only.
            if part.args and _select_expression(part.args[0], node):
                continue
        return False
    return True


def _select_expression(expr: ast.AST, function: ast.AST) -> bool:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return bool(re.match(r"\s*select\b", expr.value, re.I))
    if isinstance(expr, ast.JoinedStr):
        return bool(expr.values and isinstance(expr.values[0], ast.Constant)
                    and isinstance(expr.values[0].value, str)
                    and re.match(r"\s*select\b", expr.values[0].value, re.I))
    if isinstance(expr, ast.Name):
        assignments = [part.value
            for part in ast.walk(function)
            if isinstance(part, (ast.Assign, ast.AnnAssign)) and part.value is not None
            and any(isinstance(target, ast.Name) and target.id == expr.id
                    for target in (part.targets if isinstance(part, ast.Assign) else [part.target]))]
        assignments = [value for value in assignments
                       if not (isinstance(value, ast.Constant) and value.value == "")]
        return bool(assignments) and all(_select_literal(value) for value in assignments)
    if isinstance(expr, ast.BinOp):
        return _select_expression(expr.left, function)
    return False


def _select_literal(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return bool(re.match(r"\s*select\b", expr.value, re.I))
    if isinstance(expr, ast.JoinedStr):
        return bool(expr.values and isinstance(expr.values[0], ast.Constant)
                    and isinstance(expr.values[0].value, str)
                    and re.match(r"\s*select\b", expr.values[0].value, re.I))
    if isinstance(expr, ast.BinOp):
        return _select_literal(expr.left)
    return False


@dataclass
class FunctionContext:
    name: str
    mutating_route: bool = False
    route_methods: set[str] = field(default_factory=set)
    has_csrf_check: bool = False


class PythonFlaskRule(Rule):
    def check(self, source: SourceFile) -> list[SecurityFinding]:
        try:
            tree = ast.parse(source.text, filename=str(source.path))
        except SyntaxError as exc:
            return [
                SecurityFinding(
                    rule_id="PY-SYNTAX",
                    title="Не удалось разобрать Python-файл",
                    severity="info",
                    confidence="high",
                    file_path=source.path,
                    line=exc.lineno or 1,
                    column=exc.offset or 0,
                    message="Анализатор пропустил AST-правила, потому что файл содержит синтаксическую ошибку.",
                    evidence=exc.msg,
                    recommendation="Исправьте синтаксическую ошибку и запустите анализатор повторно.",
                )
            ]

        visitor = PythonFlaskVisitor(source, tree)
        visitor.visit(tree)
        visitor.finalize()
        return visitor.findings


class PythonFlaskVisitor(ast.NodeVisitor):
    def __init__(self, source: SourceFile, tree: ast.Module) -> None:
        self.source = source
        self.findings: list[SecurityFinding] = []
        self.sql_helpers = _sql_helpers(tree)
        self.parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        self.sql_origins_stack: list[dict[str, int]] = [{}]
        self.import_aliases: dict[str, str] = {}
        for statement in tree.body:
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    if alias.name in {"subprocess", "os", "pickle", "yaml"}:
                        self.import_aliases[alias.asname or alias.name] = alias.name
            elif isinstance(statement, ast.ImportFrom) and statement.module in {"subprocess", "os", "pickle", "yaml", "flask"}:
                for alias in statement.names:
                    if statement.module == "flask":
                        if alias.name == "request":
                            self.import_aliases[alias.asname or alias.name] = "request"
                    else:
                        self.import_aliases[alias.asname or alias.name] = f"{statement.module}.{alias.name}"
        self.tainted_vars_stack: list[set[str]] = [set()]
        self.dynamic_vars_stack: list[set[str]] = [set()]
        self.constant_vars_stack: list[set[str]] = [set()]
        self.sql_vars_stack: list[set[str]] = [set()]
        self.function_stack: list[FunctionContext] = []
        self.global_csrf_enabled = any(
            isinstance(part, ast.Call) and self._call_name(part.func) in {"CSRFProtect", "SeaSurf"}
            or isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))
            and part.name == "_apr_verify_csrf"
            and any(isinstance(decorator, ast.Attribute) and decorator.attr == "before_request"
                    for decorator in part.decorator_list)
            for part in ast.walk(tree)
        )

    @property
    def tainted_vars(self) -> set[str]:
        return self.tainted_vars_stack[-1]

    @property
    def dynamic_vars(self) -> set[str]:
        return self.dynamic_vars_stack[-1]

    @property
    def constant_vars(self) -> set[str]:
        return self.constant_vars_stack[-1]

    @property
    def sql_vars(self) -> set[str]:
        return self.sql_vars_stack[-1]

    @property
    def sql_origins(self) -> dict[str, int]:
        return self.sql_origins_stack[-1]

    def _can_kill(self, node: ast.AST) -> bool:
        current = self.parents.get(node)
        while current is not None and not isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            if isinstance(current, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                                    ast.With, ast.AsyncWith, ast.Match, ast.IfExp)):
                return False
            current = self.parents.get(current)
        return True

    def _helper_arguments(self, node: ast.Call) -> list[ast.AST] | None:
        if not isinstance(node.func, ast.Name) or node.func.id not in self.sql_helpers:
            return None
        summary = self.sql_helpers[node.func.id]
        arguments = dict(zip(summary.parameters, node.args))
        arguments.update({keyword.arg: keyword.value for keyword in node.keywords if keyword.arg})
        return [arguments[name] for name in summary.parameters if name in summary.used_parameters and name in arguments]

    def finalize(self) -> None:
        return None

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        context = FunctionContext(name=node.name)
        context.route_methods = self._route_methods(node)
        context.mutating_route = bool(context.route_methods & MUTATING_METHODS)
        json_only = any(
            isinstance(part, ast.Attribute) and self._call_name(part) == "request.json"
            or isinstance(part, ast.Call) and self._call_name(part.func) == "request.get_json"
            for part in ast.walk(node)
        ) and not any(
            isinstance(part, ast.Attribute) and self._call_name(part) in {"request.form", "request.files"}
            or isinstance(part, ast.Name) and part.id == "session"
            for part in ast.walk(node)
        )

        self.function_stack.append(context)
        self.tainted_vars_stack.append(set())
        self.dynamic_vars_stack.append({arg.arg for arg in (
            node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        )})
        self.constant_vars_stack.append(set())
        self.sql_vars_stack.append(set())
        self.sql_origins_stack.append({})
        self.generic_visit(node)

        finished = self.function_stack.pop()
        self.tainted_vars_stack.pop()
        self.dynamic_vars_stack.pop()
        self.constant_vars_stack.pop()
        self.sql_vars_stack.pop()
        self.sql_origins_stack.pop()

        if (finished.mutating_route and not json_only and not is_read_only_form_route(node)
                and not self.global_csrf_enabled and not finished.has_csrf_check):
            self._add(
                node,
                "FLASK-CSRF-001",
                "Маршрут изменения состояния без видимой CSRF-защиты",
                "high",
                "medium",
                "Flask-маршрут принимает HTTP-методы, изменяющие состояние, но в функции или настройке приложения не обнаружена CSRF-проверка.",
                self._line(node),
                "Включите Flask-WTF CSRFProtect или проверяйте CSRF-токен для каждого запроса перед изменением состояния сервера.",
            )

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Assign(self, node: ast.Assign) -> None:
        value_is_tainted = self._is_tainted(node.value)
        value_is_dynamic = self._is_dynamic(node.value)
        value_is_sql = self._looks_like_sql(node.value)
        origin = self.sql_origins.get(node.value.id) if isinstance(node.value, ast.Name) else None
        names = [name for target in node.targets for name in self._target_names(target)]

        for name in names:
            if self._can_kill(node):
                if isinstance(node.value, ast.Constant):
                    self.constant_vars.add(name)
                else:
                    self.constant_vars.discard(name)
            for flag, values in ((value_is_tainted, self.tainted_vars),
                                 (value_is_dynamic, self.dynamic_vars),
                                 (value_is_sql, self.sql_vars)):
                if flag:
                    values.add(name)
                elif self._can_kill(node):
                    values.discard(name)
            if origin is not None:
                self.sql_origins[name] = origin
            elif self._can_kill(node):
                self.sql_origins.pop(name, None)

        if value_is_sql and value_is_tainted and not isinstance(node.value, ast.Name):
            index = len(self.findings)
            self._add(
                node,
                "SQLI-001",
                "Динамическое формирование SQL-запроса",
                "medium",
                "medium",
                "Похоже, что SQL-запрос динамически собирается перед выполнением.",
                self._line(node),
                "Используйте параметризованные запросы и передавайте значения пользователя как параметры запроса.",
            )
            for name in names:
                self.sql_origins[name] = index

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            value_is_tainted = self._is_tainted(node.value)
            value_is_dynamic = self._is_dynamic(node.value)
            value_is_sql = self._looks_like_sql(node.value)
            for name in self._target_names(node.target):
                if self._can_kill(node):
                    if isinstance(node.value, ast.Constant):
                        self.constant_vars.add(name)
                    else:
                        self.constant_vars.discard(name)
                for flag, values in ((value_is_tainted, self.tainted_vars),
                                     (value_is_dynamic, self.dynamic_vars),
                                     (value_is_sql, self.sql_vars)):
                    if flag:
                        values.add(name)
                    elif self._can_kill(node):
                        values.discard(name)
                if self._can_kill(node):
                    self.sql_origins.pop(name, None)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self._call_name(node.func)

        if name in {"execute", "executemany"} or name.endswith(".execute") or name.endswith(".executemany"):
            self._check_sql_execute(node)

        if name in {"render_template_string", "Markup"}:
            self._check_xss_sink(node, name)

        if name in {"eval", "exec"}:
            self._add(
                node,
                "PY-DANGEROUS-001",
                f"Опасный вызов {name}",
                "critical",
                "high",
                f"Функция {name} может выполнить произвольный код, если до нее доходит пользовательский ввод.",
                self._line(node),
                "Замените динамическое выполнение кода явным разбором или безопасным списком разрешенных операций.",
            )

        if name in {"system", "popen", "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output"}:
            self._check_command_execution(node, name)

        if name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                "DESERIALIZATION-001",
                "Небезопасная десериализация pickle",
                "high",
                "medium",
                "Pickle может выполнять код во время десериализации и не должен обрабатывать недоверенные данные.",
                self._line(node),
                "Для недоверенных данных используйте безопасный формат, например JSON.",
            )

        if name == "yaml.load" and not self._has_safe_yaml_loader(node):
            self._add(
                node,
                "DESERIALIZATION-002",
                "Использование yaml.load без SafeLoader",
                "high",
                "medium",
                "yaml.load может создавать небезопасные Python-объекты, если не указан безопасный загрузчик.",
                self._line(node),
                "Используйте yaml.safe_load или передавайте Loader=yaml.SafeLoader.",
            )

        if name.endswith(".run") and not name.startswith("subprocess."):
            self._check_debug_run(node)

        self._mark_csrf_usage(node)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        already_checked_at_sink = (
            isinstance(node.value, ast.Call)
            and self._call_name(node.value.func) in {"render_template_string", "Markup"}
        )
        if node.value and not already_checked_at_sink and self._returns_tainted_html(node.value):
            self._add(
                node,
                "XSS-001",
                "Недоверенные данные возвращаются как HTML",
                "high",
                "medium",
                "Данные запроса, вероятно, вставляются в HTML-ответ без экранирования.",
                self._line(node),
                "Рендерите через Jinja с автоэкранированием или экранируйте значения, управляемые пользователем, перед возвратом HTML.",
            )
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        csrf_identifier = any(
            isinstance(part, ast.Name) and "csrf" in part.id.lower()
            or isinstance(part, ast.Attribute) and "csrf" in part.attr.lower()
            for part in ast.walk(node.test)
        )
        csrf_lookup = [
            self._call_name(part.func)
            for part in ast.walk(node.test)
            if isinstance(part, ast.Call) and part.args
            and isinstance(part.args[0], ast.Constant)
            and isinstance(part.args[0].value, str)
            and "csrf" in part.args[0].value.lower()
        ]
        csrf_pair = any(name in {"request.form.get", "request.headers.get"} for name in csrf_lookup) and "session.get" in csrf_lookup
        rejects_request = any(
            isinstance(part, ast.Raise)
            or isinstance(part, ast.Call) and self._call_name(part.func) in {"abort", "_apr_abort"}
            for statement in node.body for part in ast.walk(statement)
        )
        if (csrf_identifier or csrf_pair) and rejects_request:
            self._current_context_set_csrf()
        self.generic_visit(node)

    def _check_sql_execute(self, node: ast.Call) -> None:
        if not node.args:
            return

        query = node.args[0]
        if not self._looks_like_sql(query):
            return

        dynamic = self._is_dynamic(query)
        tainted = self._is_tainted(query)
        has_parameters = len(node.args) > 1 or any(keyword.arg == "parameters" for keyword in node.keywords)

        if tainted:
            if isinstance(query, ast.Name) and query.id in self.sql_origins:
                index = self.sql_origins[query.id]
                original = self.findings[index]
                sink_lines = tuple(dict.fromkeys((*original.related_lines, node.lineno)))
                self.findings[index] = replace(
                    original, rule_id="SQLI-002", title="Пользовательский ввод доходит до выполнения SQL",
                    severity="critical", confidence="high", related_lines=sink_lines,
                    message="Динамически собранный SQL-запрос с пользовательским вводом выполняется в указанных строках.",
                    recommendation="Используйте параметризованные запросы и передавайте значения отдельно от строки SQL.",
                )
                return
            self._add(
                node,
                "SQLI-002",
                "Пользовательский ввод доходит до выполнения SQL",
                "critical",
                "high",
                "Данные запроса, вероятно, попадают в SQL-запрос, передаваемый в execute.",
                self._line(node),
                "Используйте параметризованные запросы и никогда не конкатенируйте значения из запроса со строкой SQL.",
            )
        elif dynamic and not has_parameters:
            self._add(
                node,
                "SQLI-003",
                "Динамический SQL выполняется без параметров",
                "high",
                "medium",
                "Динамически собранный SQL-запрос выполняется без отдельного списка параметров.",
                self._line(node),
                "Используйте плейсхолдеры в строке SQL и передавайте значения отдельно.",
            )

    def _check_xss_sink(self, node: ast.Call, sink: str) -> None:
        if not node.args:
            return
        first_arg = node.args[0]
        if self._is_tainted(first_arg) or self._is_dynamic(first_arg):
            self._add(
                node,
                "XSS-002",
                f"Динамическое содержимое передается в {sink}",
                "high",
                "medium",
                f"{sink} обрабатывает строку как доверенное HTML- или шаблонное содержимое.",
                self._line(node),
                "Используйте render_template с автоэкранированием или экранируйте все значения, управляемые пользователем.",
            )

    def _check_command_execution(self, node: ast.Call, name: str) -> None:
        shell_true = any(
            keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
            for keyword in node.keywords
        )
        list_argv = bool(node.args and isinstance(node.args[0], (ast.List, ast.Tuple)))
        tainted_arg = bool(node.args and self._is_tainted(node.args[0]) and not list_argv)
        if shell_true or tainted_arg or name in {"system", "popen", "os.system", "os.popen"}:
            self._add(
                node,
                "CMD-EXEC-001",
                "Возможное внедрение команд",
                "critical" if tainted_arg else "high",
                "medium",
                "API выполнения команд используется с shell-режимом или потенциально динамическим вводом.",
                self._line(node),
                "Избегайте shell=True, передавайте аргументы команды списком и проверяйте ввод по списку допустимых значений.",
            )

    def _check_debug_run(self, node: ast.Call) -> None:
        for keyword in node.keywords:
            if keyword.arg == "debug" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                self._add(
                    node,
                    "FLASK-CONFIG-001",
                    "Включен режим отладки Flask",
                    "medium",
                    "high",
                    "Запуск Flask с debug=True может открыть интерактивный отладчик в небезопасной среде.",
                    self._line(node),
                    "Отключайте режим отладки вне локальной разработки и настраивайте его через параметры окружения.",
                )

    def _route_methods(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        methods: set[str] = set()
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            name = self._call_name(decorator.func)
            short_name = name.rsplit(".", 1)[-1].upper()
            if short_name in MUTATING_METHODS:
                methods.add(short_name)
                continue
            if not name.endswith("route"):
                continue
            for keyword in decorator.keywords:
                if keyword.arg != "methods":
                    continue
                for value in self._literal_strings(keyword.value):
                    methods.add(value.upper())
        return methods

    def _mark_csrf_usage(self, node: ast.Call) -> None:
        if self._call_name(node.func) in {"validate_csrf", "csrf.protect", "csrf.validate", "csrf_protect"}:
            self._current_context_set_csrf()

    def _current_context_set_csrf(self) -> None:
        if self.function_stack:
            self.function_stack[-1].has_csrf_check = True

    def _has_safe_yaml_loader(self, node: ast.Call) -> bool:
        for keyword in node.keywords:
            if keyword.arg == "Loader" and "SafeLoader" in self._node_text(keyword.value):
                return True
        return False

    def _is_tainted(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.tainted_vars
        if isinstance(node, ast.Attribute):
            return self._call_name(node).startswith("request.")
        if isinstance(node, ast.Subscript):
            return self._is_tainted(node.value) or self._is_tainted(node.slice)
        if isinstance(node, ast.Call):
            name = self._call_name(node.func)
            if name in {"escape", "markupsafe.escape", "_apr_escape"}:
                return False
            if name == "input" or name.startswith("request.") or ".get_json" in name:
                return True
            helper_arguments = self._helper_arguments(node)
            if helper_arguments is not None:
                return any(self._is_tainted(arg) for arg in helper_arguments)
            return any(self._is_tainted(arg) for arg in node.args) or any(
                self._is_tainted(keyword.value) for keyword in node.keywords
            )
        if isinstance(node, ast.JoinedStr):
            return any(self._is_tainted(value) for value in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._is_tainted(node.value)
        if isinstance(node, ast.BinOp):
            return self._is_tainted(node.left) or self._is_tainted(node.right)
        if isinstance(node, ast.UnaryOp):
            return self._is_tainted(node.operand)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._is_tainted(element) for element in node.elts)
        if isinstance(node, ast.Dict):
            return any(
                (key is not None and self._is_tainted(key)) or self._is_tainted(value)
                for key, value in zip(node.keys, node.values)
            )
        return False

    def _is_dynamic(self, node: ast.AST) -> bool:
        if self._is_tainted(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.dynamic_vars
        if isinstance(node, ast.JoinedStr):
            return any(self._is_dynamic(value.value) or isinstance(value.value, ast.Name)
                       and value.value.id not in self.constant_vars
                       for value in node.values if isinstance(value, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return (self._is_dynamic(node.left) or self._is_dynamic(node.right)
                    or any(isinstance(part, ast.Name) and part.id not in self.constant_vars
                           for part in ast.walk(node)))
        if isinstance(node, ast.Call):
            name = self._call_name(node.func)
            helper_arguments = self._helper_arguments(node)
            if helper_arguments is not None:
                return any(self._is_dynamic(arg) for arg in helper_arguments)
            if name.endswith(".format") or name == "format":
                return any(self._is_dynamic(arg) for arg in node.args) or any(
                    self._is_dynamic(keyword.value) for keyword in node.keywords
                )
            return any(self._is_dynamic(arg) for arg in node.args) or any(
                self._is_dynamic(keyword.value) for keyword in node.keywords
            )
        return False

    def _looks_like_sql(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in self.sql_vars:
            return True
        if isinstance(node, ast.Call) and self._helper_arguments(node) is not None:
            return True
        # Follow the expression's left edge. ast.walk visits a BinOp's right side
        # before the innermost left literal and can miss concatenated SQL.
        first = node
        while isinstance(first, ast.BinOp):
            first = first.left
        if isinstance(first, ast.JoinedStr) and first.values:
            first = first.values[0]
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            return False
        return bool(re.match(r"\s*(?:select|insert|update|delete|replace|drop|alter)\b", first.value, re.I))

    def _returns_tainted_html(self, node: ast.AST) -> bool:
        if (isinstance(node, ast.Call) and self._call_name(node.func) == "render_template_string"
                and node.args and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and "|safe" not in node.args[0].value
                and "autoescape false" not in node.args[0].value.lower()):
            return False
        if isinstance(node, ast.JoinedStr):
            interpolations = [value.value for value in node.values if isinstance(value, ast.FormattedValue)]
            if interpolations and all(self._is_html_sanitizer_call(value) for value in interpolations):
                return False
        if not (self._is_tainted(node) or self._is_dynamic(node)):
            return False
        text = self._node_text(node).lower()
        return any(marker in text for marker in HTML_MARKERS)

    def _is_html_sanitizer_call(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and self._call_name(node.func) in {"escape", "markupsafe.escape", "_apr_escape"}
        )

    def _target_names(self, target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names: list[str] = []
            for element in target.elts:
                names.extend(self._target_names(element))
            return names
        return []

    def _literal_strings(self, node: ast.AST) -> list[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            values: list[str] = []
            for element in node.elts:
                values.extend(self._literal_strings(element))
            return values
        return []

    def _call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.import_aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _node_text(self, node: ast.AST) -> str:
        try:
            return ast.unparse(node)
        except Exception:
            return self._line(node)

    def _line(self, node: ast.AST) -> str:
        lineno = getattr(node, "lineno", 1)
        if 1 <= lineno <= len(self.source.lines):
            return self.source.lines[lineno - 1].strip()
        return self._node_text(node)

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: str,
        confidence: str,
        message: str,
        evidence: str,
        recommendation: str,
    ) -> None:
        self.findings.append(
            SecurityFinding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=confidence,
                file_path=self.source.path,
                line=getattr(node, "lineno", 1),
                column=getattr(node, "col_offset", 0) + 1,
                message=message,
                evidence=evidence,
                recommendation=recommendation,
            )
        )
