from __future__ import annotations

import re

from analyzer.models import SecurityFinding, SourceFile
from analyzer.rules.base import Rule


JINJA_OUTPUT_RE = re.compile(r"{{.*?}}", re.DOTALL)
SAFE_FILTER_RE = re.compile(r"\|\s*safe\b", re.IGNORECASE)
AUTOESCAPE_FALSE_RE = re.compile(r"{%\s*autoescape\s+false\s*%}", re.IGNORECASE)
POST_FORM_RE = re.compile(r"<form\b[^>]*method\s*=\s*['\"]?post['\"]?[^>]*>", re.IGNORECASE)
ABSOLUTE_FORM_ACTION_RE = re.compile(r"\baction\s*=\s*['\"]?https?://", re.IGNORECASE)
CSRF_FIELD_RE = re.compile(r"<input\b[^>]*\bname\s*=\s*['\"]?(?:csrf_token|_csrf|_apr_csrf_token)\b[^>]*>", re.IGNORECASE)
CSRF_JINJA_RE = re.compile(r"{{[^}]*\bcsrf_token\b[^}]*}}", re.IGNORECASE | re.DOTALL)
SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL)
AUTOESCAPE_TAG_RE = re.compile(r"{%\s*(?:autoescape\s+(true|false)|endautoescape)\s*%}", re.IGNORECASE)


class TemplateRule(Rule):
    def check(self, source: SourceFile) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        lines = source.lines
        text = source.text
        # Preserve offsets while ignoring examples in HTML and Jinja comments.
        masked = re.sub(r"<!--.*?-->|{#.*?#}", lambda match: " " * len(match.group(0)), text, flags=re.DOTALL)

        outputs = list(JINJA_OUTPUT_RE.finditer(masked))
        for expression in outputs:
            if SAFE_FILTER_RE.search(expression.group(0)):
                line_number = text.count("\n", 0, expression.start()) + 1
                findings.append(
                    self._finding(
                        source,
                        line_number,
                        "XSS-TPL-001",
                        "Использован фильтр Jinja safe",
                        "medium",
                        "medium",
                        "Фильтр safe отключает экранирование для шаблонного выражения.",
                        expression.group(0).strip(),
                        "Избегайте |safe для значений, управляемых пользователем; если нужен форматированный текст, очищайте HTML по строгому списку допустимых элементов.",
                    )
                )

        for match in AUTOESCAPE_FALSE_RE.finditer(masked):
            line_number = text.count("\n", 0, match.start()) + 1
            findings.append(
                self._finding(
                    source,
                    line_number,
                    "XSS-TPL-002",
                    "В шаблоне отключено автоматическое экранирование",
                    "high",
                    "high",
                    "В этом блоке шаблона Jinja автоматическое экранирование явно отключено.",
                    match.group(0),
                    "Оставляйте автоматическое экранирование включенным и отключайте его только для узко проверенных доверенных значений.",
                )
            )

        script_spans: list[tuple[int, int]] = []
        for block in SCRIPT_BLOCK_RE.finditer(masked):
            script_spans.append((block.start(), block.end()))
            for expression in JINJA_OUTPUT_RE.finditer(block.group(0)):
                if re.search(r"\|\s*tojson\b", expression.group(0), re.IGNORECASE):
                    continue
                position = block.start() + expression.start()
                line_number = text.count("\n", 0, position) + 1
                findings.append(
                    self._finding(
                        source, line_number, "XSS-TPL-003",
                        "Переменная шаблона внутри блока script", "medium", "medium",
                        "Переменная шаблона вставляется в JavaScript-контекст, где обычного HTML-экранирования может быть недостаточно.",
                        expression.group(0).strip(),
                        "Сериализуйте значения через tojson или передавайте данные через безопасные data-атрибуты.",
                    )
                )

        if source.path.suffix.lower() in {".jinja", ".jinja2"}:
            for expression in outputs:
                if any(start <= expression.start() < end for start, end in script_spans):
                    continue
                if re.search(r"\|\s*(?:e|escape|safe|tojson)\b", expression.group(0), re.IGNORECASE):
                    continue
                state: list[bool] = []
                for tag in AUTOESCAPE_TAG_RE.finditer(masked, 0, expression.start()):
                    if tag.group(1) is None:
                        if state:
                            state.pop()
                    else:
                        state.append(tag.group(1).lower() == "true")
                if state:
                    continue  # Explicit false is reported above; true is protected.
                line_number = text.count("\n", 0, expression.start()) + 1
                findings.append(self._finding(
                    source, line_number, "XSS-TPL-004",
                    "Вывод без явного экранирования в шаблоне Jinja",
                    "medium", "medium",
                    "Для этого расширения автоэкранирование может быть отключено настройкой шаблонизатора.",
                    expression.group(0).strip(),
                    "Включите autoescape для расширения или явно экранируйте значение в HTML-контексте.",
                ))
                break

        for match in POST_FORM_RE.finditer(masked):
            if ABSOLUTE_FORM_ACTION_RE.search(match.group(0)):
                continue  # The form targets a URL outside the scanned application source.
            form_start = match.start()
            form_end_match = re.search(r"</form\s*>", masked[form_start:], re.IGNORECASE)
            form_end = form_start + form_end_match.end() if form_end_match else min(len(masked), form_start + 1200)
            form_body = masked[form_start:form_end]
            if not (CSRF_FIELD_RE.search(form_body) or CSRF_JINJA_RE.search(form_body)):
                line_number = text.count("\n", 0, form_start) + 1
                findings.append(
                    self._finding(
                        source,
                        line_number,
                        "CSRF-TPL-001",
                        "POST-форма без CSRF-токена",
                        "medium",
                        "medium",
                        "POST-форма не содержит видимого поля с CSRF-токеном.",
                        self._line_at(lines, line_number),
                        "Добавьте скрытое поле с CSRF-токеном и проверяйте его на сервере.",
                    )
                )

        return findings

    def _finding(
        self,
        source: SourceFile,
        line: int,
        rule_id: str,
        title: str,
        severity: str,
        confidence: str,
        message: str,
        evidence: str,
        recommendation: str,
    ) -> SecurityFinding:
        return SecurityFinding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            confidence=confidence,
            file_path=source.path,
            line=line,
            column=1,
            message=message,
            evidence=evidence,
            recommendation=recommendation,
        )

    def _line_at(self, lines: list[str], line_number: int) -> str:
        if 1 <= line_number <= len(lines):
            return lines[line_number - 1].strip()
        return ""
