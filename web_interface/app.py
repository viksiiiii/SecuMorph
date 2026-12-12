from __future__ import annotations

import difflib
import os
import re
import secrets
import shutil
import uuid
import zipfile
from dataclasses import replace
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from analyzer.models import SecurityFinding
from analyzer.reporting import sort_findings
from analyzer.repair import RepairUnavailable, TEMPLATE_SUFFIXES, csrf_app_candidate, referenced_template_names, repair_source, repair_template_source
from analyzer.scanner import SecurityScanner


BASE_DIR = Path(__file__).resolve().parent.parent
UPLOAD_ROOT = BASE_DIR / "web_uploads"
EXPORT_ROOT = BASE_DIR / "web_exports"
ALLOWED_SOURCE_EXTENSIONS = {".py", ".html", ".htm", ".jinja", ".jinja2"}
ALLOWED_ARCHIVE_EXTENSIONS = {".zip"}
MAX_ARCHIVE_MEMBERS = 2000
MAX_EXTRACTED_BYTES = 25 * 1024 * 1024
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


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SCANNER_UI_SECRET", "local-scanner-ui")
app.config["MAX_CONTENT_LENGTH"] = 30 * 1024 * 1024


@app.context_processor
def inject_csrf_token():
    return {
        "csrf_token": _csrf_token(),
        "severity_labels": SEVERITY_LABELS,
        "confidence_labels": CONFIDENCE_LABELS,
    }


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", findings=None, summary=None, scanned_files=0)


@app.route("/scan", methods=["POST"])
def scan_upload():
    _validate_csrf()
    files = [file for file in request.files.getlist("files") if file and file.filename]
    if not files:
        flash("Выберите ZIP-архив или исходные файлы для анализа.", "error")
        return redirect(url_for("index"))

    upload_dir = UPLOAD_ROOT / uuid.uuid4().hex
    upload_dir.mkdir(parents=True, exist_ok=True)

    try:
        saved_files = _save_uploads(files, upload_dir)
        if saved_files == 0:
            flash("Поддерживаемые файлы не найдены. Используйте ZIP, Python, HTML или Jinja.", "error")
            return redirect(url_for("index"))

        findings = SecurityScanner().scan_path(upload_dir)
        display_findings = _relative_findings(findings, upload_dir)
        summary = _summary(display_findings)
        scanned_files = _count_supported_files(upload_dir)
        repair_previews, repair_error = _repair_previews(upload_dir)
        finding_rows = _finding_rows(sort_findings(display_findings), repair_previews)
        repair_result = None
        if repair_previews and not repair_error:
            changed_files, applied_changes = _apply_project_repairs(upload_dir)
            after_findings = SecurityScanner().scan_path(upload_dir)
            export_id = _create_fixed_archive(upload_dir)
            allowed_exports = session.setdefault("repair_exports", [])
            while len(allowed_exports) >= 10:
                stale_id = allowed_exports.pop(0)
                (EXPORT_ROOT / f"{stale_id}.zip").unlink(missing_ok=True)
            allowed_exports.append(export_id)
            session["repair_exports"] = allowed_exports[-10:]
            repair_result = {
                "before": len(display_findings),
                "after": len(after_findings),
                "resolved": max(0, len(display_findings) - len(after_findings)),
                "changed_files": changed_files,
                "applied_changes": applied_changes,
                "download_url": url_for("download_fixed_project", export_id=export_id),
            }
        return render_template(
            "index.html",
            findings=display_findings,
            finding_rows=finding_rows,
            summary=summary,
            scanned_files=scanned_files,
            repair_previews=repair_previews,
            repair_error=repair_error,
            repair_result=repair_result,
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))
    finally:
        shutil.rmtree(upload_dir, ignore_errors=True)


@app.route("/download/<export_id>", methods=["GET"])
def download_fixed_project(export_id: str):
    if export_id not in session.get("repair_exports", []):
        abort(404)
    archive = EXPORT_ROOT / f"{export_id}.zip"
    if not archive.is_file():
        abort(404)
    return send_file(archive, as_attachment=True, download_name="project-fixed.zip")


def _save_uploads(files: list[FileStorage], upload_dir: Path) -> int:
    saved = 0
    for file in files:
        original_name = file.filename or "upload"
        suffix = Path(original_name).suffix.lower()
        if suffix in ALLOWED_ARCHIVE_EXTENSIONS:
            saved += _extract_zip(file, upload_dir)
            continue

        if suffix not in ALLOWED_SOURCE_EXTENSIONS:
            continue

        file_name = secure_filename(Path(original_name).name)
        if not file_name:
            continue
        file.save(upload_dir / file_name)
        saved += 1
    return saved


def _extract_zip(file: FileStorage, upload_dir: Path) -> int:
    archive_path = upload_dir / f"{uuid.uuid4().hex}.zip"
    file.save(archive_path)
    extracted = 0
    total_size = 0

    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Архив содержит слишком много файлов для локального анализа.")

            for member in members:
                if member.is_dir():
                    continue
                member_path = Path(member.filename)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise ValueError("Архив содержит небезопасный путь к файлу.")
                total_size += member.file_size
                if total_size > MAX_EXTRACTED_BYTES:
                    raise ValueError("Размер распакованных исходных файлов превышает локальный лимит.")

                target_path = upload_dir / member_path
                target_path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target_path.open("wb") as target:
                    shutil.copyfileobj(source, target)
                if member_path.suffix.lower() in ALLOWED_SOURCE_EXTENSIONS:
                    extracted += 1
    except zipfile.BadZipFile as exc:
        raise ValueError("Загруженный ZIP-архив поврежден или имеет неверный формат.") from exc
    finally:
        archive_path.unlink(missing_ok=True)

    return extracted


def _relative_findings(findings: list[SecurityFinding], root: Path) -> list[SecurityFinding]:
    relative: list[SecurityFinding] = []
    for finding in findings:
        try:
            file_path = finding.file_path.relative_to(root)
        except ValueError:
            file_path = finding.file_path
        relative.append(replace(finding, file_path=file_path))
    return relative


def _summary(findings: list[SecurityFinding]) -> dict[str, int]:
    summary = {
        "total": len(findings),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    for finding in findings:
        summary[finding.severity] = summary.get(finding.severity, 0) + 1
    return summary


def _count_supported_files(root: Path) -> int:
    total = 0
    for path in root.rglob("*"):
        if path.is_file() and path.suffix.lower() in ALLOWED_SOURCE_EXTENSIONS:
            total += 1
    return total


def _csrf_available(root: Path) -> bool:
    for path in root.rglob("*.py"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            if csrf_app_candidate(path.read_text(encoding="utf-8")):
                return True
        except UnicodeDecodeError:
            continue
    return False


def _referenced_templates(root: Path) -> set[str]:
    names: set[str] = set()
    for path in root.rglob("*.py"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            names.update(referenced_template_names(path.read_text(encoding="utf-8")))
        except UnicodeDecodeError:
            continue
    return names


def _apply_project_repairs(root: Path) -> tuple[int, int]:
    enable_template_csrf = _csrf_available(root)
    template_names = _referenced_templates(root)
    changed_files = 0
    applied_changes = 0
    for path in sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in ({".py"} | TEMPLATE_SUFFIXES)):
        if path.is_symlink():
            continue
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
        if count:
            path.write_text(changed, encoding="utf-8", newline="")
            changed_files += 1
            applied_changes += count
    return changed_files, applied_changes


def _create_fixed_archive(root: Path) -> str:
    EXPORT_ROOT.mkdir(parents=True, exist_ok=True)
    export_id = uuid.uuid4().hex
    archive_path = EXPORT_ROOT / f"{export_id}.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
            archive.write(path, path.relative_to(root).as_posix())
    return export_id


def _repair_previews(root: Path) -> tuple[list[dict[str, object]], str | None]:
    previews: list[dict[str, object]] = []
    try:
        enable_template_csrf = _csrf_available(root)
        template_names = _referenced_templates(root)
        for path in sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in ({".py"} | TEMPLATE_SUFFIXES)):
            if path.is_symlink():
                continue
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
            name = path.relative_to(root).as_posix()
            source_lines = source.splitlines()
            changed_lines = changed.splitlines()
            matcher = difflib.SequenceMatcher(None, source_lines, changed_lines)
            for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes():
                if tag == "equal":
                    continue
                affected_lines: set[int] = set()
                if old_start < old_end:
                    affected_lines.update(range(old_start + 1, old_end + 1))
                else:
                    affected_lines.add(max(1, old_start))
                removed = source_lines[old_start:old_end]
                added = changed_lines[new_start:new_end]
                diff = "\n".join([
                    f"--- {name}",
                    f"+++ {name} (предложено)",
                    f"@@ -{old_start + 1},{old_end - old_start} +{new_start + 1},{new_end - new_start} @@",
                    *[f"-{line}" for line in removed],
                    *[f"+{line}" for line in added],
                ])
                title, explanation = _repair_description(removed, added)
                previews.append({
                    "file": name,
                    "count": 1,
                    "diff": diff,
                    "affected_lines": affected_lines,
                    "removed": "\n".join(removed),
                    "added": "\n".join(added),
                    "title": title,
                    "explanation": explanation,
                })
    except RepairUnavailable as exc:
        return [], str(exc)
    return previews, None


def _repair_description(removed: list[str], added: list[str]) -> tuple[str, str]:
    if any("def _apr_verify_csrf" in line for line in added):
        return "Добавление серверной CSRF-защиты", (
            "Flask создаёт случайный токен в защищённой сессии и проверяет его для POST, PUT, PATCH и DELETE. "
            "Запрос без правильного токена отклоняется с кодом 400. Токен также передаётся Jinja-шаблонам."
        )
    if any("_apr_csrf_token" in line and "<input" in line for line in added):
        return "Добавление CSRF-токена в форму", (
            "В POST-форму добавляется скрытое поле с токеном текущей сессии. При отправке формы сервер "
            "сравнивает это значение с сохранённым токеном и отклоняет запросы с посторонних сайтов."
        )
    if any("render_template_string" in line for line in added) and any("{{" in line for line in added):
        return "Отделение данных от динамического шаблона", (
            "Пользовательское значение больше не формирует текст Jinja-шаблона. Оно передаётся отдельно "
            "как переменная, поэтому Flask применяет к нему HTML-экранирование."
        )
    if any("_apr_escape(" in line for line in added) and any("Markup(" in line for line in removed):
        return "Экранирование перед созданием HTML", (
            "Опасный вызов Markup для пользовательского ввода заменяется на escape. HTML-теги будут "
            "показаны как текст и не смогут выполниться в браузере."
        )
    if any("_apr_escape(" in line for line in added):
        return "Экранирование пользовательского HTML", (
            "Пользовательские значения оборачиваются в escape перед вставкой в HTML. Опасные символы "
            "преобразуются в HTML-сущности и отображаются как текст."
        )
    if any("| tojson" in line for line in added):
        return "Безопасная сериализация значения для JavaScript", (
            "Значение передаётся через фильтр tojson без дополнительных кавычек. Jinja создаёт корректный "
            "JavaScript-литерал и экранирует символы, способные завершить строку или вставить код."
        )
    if any("execute(" in line for line in added) and any("?" in line for line in added):
        return "Параметризация SQL-запроса", (
            "Значения пользователя убираются из текста SQL. Вместо них ставятся знаки ?, "
            "а сами значения передаются SQLite отдельным кортежем. Поэтому введённый текст "
            "обрабатывается как данные и не может стать частью SQL-команды."
        )
    if any("shell=True" in line.replace(" ", "") for line in removed):
        return "Безопасный запуск команды без shell", (
            "Командная строка разбивается на отдельные аргументы, а shell=True удаляется. "
            "Значение пользователя передаётся программе ping как один аргумент, поэтому символы "
            "оболочки вроде & или ; не смогут запустить дополнительную команду."
        )
    if any("autoescape false" in line.lower() for line in removed):
        return "Включение автоматического экранирования Jinja", (
            "Значение autoescape меняется с false на true. Jinja будет преобразовывать опасные "
            "символы пользовательского текста в безопасные HTML-сущности, поэтому они не станут тегами или скриптом."
        )
    if any(re.search(r"\|\s*safe\b", line, re.IGNORECASE) for line in removed):
        return "Удаление опасного фильтра safe", (
            "Фильтр |safe удаляется из выражения. После этого Jinja снова применяет стандартное "
            "HTML-экранирование к значению и не выполняет введённую пользователем разметку."
        )
    return "Безопасное синтаксическое преобразование", (
        "APR заменяет только уязвимый синтаксический узел, сохраняя остальную структуру файла."
    )


def _finding_rows(findings: list[SecurityFinding], previews: list[dict[str, object]]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for finding in findings:
        finding_file = Path(finding.file_path).as_posix()
        repair = next((preview for preview in previews if (
            preview["file"] == finding_file
            and (
                any(line in preview["affected_lines"] for line in (finding.line, *finding.related_lines))
                or (
                    finding.rule_id == "CMD-EXEC-001"
                    and any(finding.line <= line <= finding.line + 12 for line in preview["affected_lines"])
                )
                or (
                    finding.rule_id == "FLASK-CSRF-001"
                    and preview["title"] == "Добавление серверной CSRF-защиты"
                )
                or (
                    finding.rule_id == "XSS-TPL-003"
                    and preview["title"] == "Безопасная сериализация значения для JavaScript"
                    and any(abs(finding.line - line) <= 2 for line in preview["affected_lines"])
                )
            )
        )), None)
        rows.append({"finding": finding, "repair": repair})
    return rows


def _csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf() -> None:
    token = session.get("csrf_token")
    submitted = request.form.get("csrf_token")
    if not token or not submitted or not secrets.compare_digest(token, submitted):
        abort(400)


if __name__ == "__main__":
    port = int(os.environ.get("SCANNER_UI_PORT", "8000"))
    app.run(host="127.0.0.1", port=port, debug=False)
