from __future__ import annotations

import argparse
from pathlib import Path

from .reporting import render_html, render_json, render_text
from .scanner import SecurityScanner


SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m analyzer",
        description="AST/regex статический анализатор безопасности для проектов на Python/Flask.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Файлы или каталоги для анализа.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Формат отчета. По умолчанию: text.",
    )
    parser.add_argument(
        "--output",
        help="Записать отчет в этот файл вместо вывода в stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        help="Вернуть код выхода 1, если найдена хотя бы одна проблема с таким уровнем риска или выше.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    import sys
    arguments = sys.argv[1:] if argv is None else argv
    if arguments and arguments[0] == "fix":
        fix_parser = argparse.ArgumentParser(prog="python -m analyzer fix", description="Локальные CST-исправления SQL-инъекций в ограниченных SQLite-запросах.")
        fix_parser.add_argument("targets", nargs="+", help="Файлы или каталоги")
        fix_parser.add_argument("--apply", action="store_true", help="Записать показанные исправления")
        fix_args = fix_parser.parse_args(arguments[1:])
        from .repair import run_fix
        return run_fix([Path(target) for target in fix_args.targets], apply=fix_args.apply)
    if arguments and arguments[0] == "experiment":
        experiment_parser = argparse.ArgumentParser(
            prog="python -m analyzer experiment",
            description="Экспериментальная оценка APR на временных копиях проектов.",
        )
        experiment_parser.add_argument("targets", nargs="+", help="Файлы или каталоги проектов")
        experiment_parser.add_argument(
            "--output-dir", default="reports/apr_experiment",
            help="Каталог для experiment.json и experiment.csv",
        )
        experiment_parser.add_argument(
            "--test-command",
            help="Необязательная команда функциональных тестов, запускаемая до и после APR без shell.",
        )
        experiment_parser.add_argument("--test-timeout", type=int, default=120)
        experiment_args = experiment_parser.parse_args(arguments[1:])
        from .experiment import run_experiment
        report = run_experiment(
            [Path(target) for target in experiment_args.targets],
            Path(experiment_args.output_dir),
            test_command=experiment_args.test_command,
            test_timeout=experiment_args.test_timeout,
        )
        summary = report["summary"]
        print(
            f"Эксперимент завершён: проектов {summary['projects']}, "
            f"находок {summary['findings_before']} -> {summary['findings_after']}, "
            f"исправлено {summary['resolved_findings']} "
            f"({summary['repair_rate_percent']}%)."
        )
        print(f"Отчёты: {Path(experiment_args.output_dir) / 'experiment.json'} и experiment.csv")
        return 0
    if arguments and arguments[0] == "benchmark":
        benchmark_parser = argparse.ArgumentParser(
            prog="python -m analyzer benchmark",
            description="Оценка precision/recall/F1 на независимо размеченном корпусе.",
        )
        benchmark_parser.add_argument(
            "--manifest", default="benchmark/manifest.json", help="Путь к манифесту корпуса"
        )
        benchmark_parser.add_argument(
            "--output-dir", default="reports/heldout_benchmark", help="Каталог отчёта"
        )
        benchmark_args = benchmark_parser.parse_args(arguments[1:])
        from .benchmark import evaluate_manifest
        report = evaluate_manifest(Path(benchmark_args.manifest), Path(benchmark_args.output_dir))
        summary = report["summary"]
        print(
            f"Независимая оценка: TP={summary['tp']}, FP={summary['fp']}, FN={summary['fn']}; "
            f"precision={summary['precision_percent']}%, recall={summary['recall_percent']}%, "
            f"F1={summary['f1_percent']}%."
        )
        print(f"Отчёты: {Path(benchmark_args.output_dir) / 'benchmark.json'} и benchmark.csv")
        return 0
    parser = build_parser()
    args = parser.parse_args(arguments)

    scanner = SecurityScanner()
    findings = scanner.scan_paths([Path(target) for target in args.targets])

    if args.format == "json":
        report = render_json(findings)
    elif args.format == "html":
        report = render_html(findings)
    else:
        report = render_text(findings)

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report, encoding="utf-8")
    else:
        print(report)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[finding.severity] >= threshold for finding in findings):
            return 1
    return 0
