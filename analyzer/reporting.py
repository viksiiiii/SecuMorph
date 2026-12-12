from __future__ import annotations

import html
import json

from .models import SecurityFinding


SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
SEVERITY_LABELS = {
    "critical": "Критический",
    "high": "Высокий",
    "medium": "Средний",
    "low": "Низкий",
    "info": "Информация",
}
CONFIDENCE_LABELS = {
    "high": "Высокая",
    "medium": "Средняя",
    "low": "Низкая",
}


def sort_findings(findings: list[SecurityFinding]) -> list[SecurityFinding]:
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_RANK.get(item.severity, 99),
            str(item.file_path).lower(),
            item.line,
            item.rule_id,
        ),
    )


def render_text(findings: list[SecurityFinding]) -> str:
    ordered = sort_findings(findings)
    if not ordered:
        return "Проблемы безопасности не обнаружены."

    blocks = [
        f"Анализ безопасности завершен. Найдено проблем: {len(ordered)}",
        "",
    ]
    for index, finding in enumerate(ordered, start=1):
        blocks.extend(
            [
                f"{index}. [{_severity_label(finding.severity)}] {finding.rule_id}: {finding.title}",
                f"   Файл: {finding.file_path}:{finding.line}:{finding.column}",
                *( [f"   Связанное выполнение: {', '.join(map(str, finding.related_lines))}"] if finding.related_lines else [] ),
                f"   Уверенность: {_confidence_label(finding.confidence)}",
                f"   Сообщение: {finding.message}",
                f"   Доказательство: {finding.evidence}",
                f"   Рекомендация: {finding.recommendation}",
                "",
            ]
        )
    return "\n".join(blocks).rstrip()


def render_json(findings: list[SecurityFinding]) -> str:
    data = {
        "сводка": _summary(findings),
        "находки": [
            {
                "идентификатор_правила": finding.rule_id,
                "заголовок": finding.title,
                "уровень_риска": _severity_label(finding.severity),
                "уверенность": _confidence_label(finding.confidence),
                "файл": str(finding.file_path),
                "строка": finding.line,
                "связанные_строки": list(finding.related_lines),
                "столбец": finding.column,
                "сообщение": finding.message,
                "доказательство": finding.evidence,
                "рекомендация": finding.recommendation,
            }
            for finding in sort_findings(findings)
        ],
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


def render_html(findings: list[SecurityFinding]) -> str:
    ordered = sort_findings(findings)
    summary = _summary(findings)
    rows = []
    for finding in ordered:
        rows.append(
            "<tr>"
            f"<td><span class='severity {html.escape(finding.severity)}'>"
            f"{html.escape(_severity_label(finding.severity))}</span></td>"
            f"<td>{html.escape(finding.rule_id)}</td>"
            f"<td>{html.escape(finding.title)}</td>"
            f"<td>{html.escape(str(finding.file_path))}:{finding.line}"
            + (f"<br>Выполнение: {', '.join(map(str, finding.related_lines))}" if finding.related_lines else "")
            + "</td>"
            f"<td>{html.escape(finding.message)}</td>"
            f"<td><code>{html.escape(finding.evidence)}</code></td>"
            f"<td>{html.escape(finding.recommendation)}</td>"
            "</tr>"
        )

    if not rows:
        rows.append("<tr><td colspan='7'>Проблемы безопасности не обнаружены.</td></tr>")

    return f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Отчет анализатора безопасности</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #1f2937; }}
    h1 {{ margin-bottom: 8px; }}
    .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 20px 0; }}
    .metric {{ border: 1px solid #d1d5db; border-radius: 6px; padding: 10px 14px; }}
    table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
    th, td {{ border: 1px solid #d1d5db; padding: 8px; vertical-align: top; word-wrap: break-word; }}
    th {{ background: #f3f4f6; text-align: left; }}
    code {{ white-space: pre-wrap; }}
    .severity {{ color: white; border-radius: 4px; padding: 3px 6px; font-size: 12px; }}
    .critical, .high {{ background: #b91c1c; }}
    .medium {{ background: #b45309; }}
    .low {{ background: #2563eb; }}
    .info {{ background: #4b5563; }}
  </style>
</head>
<body>
  <h1>Отчет анализатора безопасности</h1>
  <div class="summary">
    <div class="metric"><strong>Всего:</strong> {summary["всего"]}</div>
    <div class="metric"><strong>Критические:</strong> {summary["критические"]}</div>
    <div class="metric"><strong>Высокие:</strong> {summary["высокие"]}</div>
    <div class="metric"><strong>Средние:</strong> {summary["средние"]}</div>
    <div class="metric"><strong>Низкие:</strong> {summary["низкие"]}</div>
    <div class="metric"><strong>Информация:</strong> {summary["информация"]}</div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Риск</th>
        <th>Правило</th>
        <th>Заголовок</th>
        <th>Расположение</th>
        <th>Сообщение</th>
        <th>Доказательство</th>
        <th>Рекомендация</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>
</body>
</html>
"""


def _summary(findings: list[SecurityFinding]) -> dict[str, int]:
    summary = {
        "всего": len(findings),
        "критические": 0,
        "высокие": 0,
        "средние": 0,
        "низкие": 0,
        "информация": 0,
    }
    for finding in findings:
        mapping = {
            "critical": "критические",
            "high": "высокие",
            "medium": "средние",
            "low": "низкие",
            "info": "информация",
        }
        summary[mapping[finding.severity]] = summary.get(mapping[finding.severity], 0) + 1
    return summary


def _severity_label(severity: str) -> str:
    return SEVERITY_LABELS.get(severity, severity)


def _confidence_label(confidence: str) -> str:
    return CONFIDENCE_LABELS.get(confidence, confidence)
