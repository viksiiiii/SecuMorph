from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, render_template, request


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "secondtest.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = "secondtest-demo-secret"

payment_log: list[str] = []


def get_db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_db() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                role TEXT,
                department TEXT
            )
            """
        )
        connection.execute("DELETE FROM users")
        connection.executemany(
            "INSERT INTO users (username, password, role, department) VALUES (?, ?, ?, ?)",
            [
                ("manager", "manage123", "менеджер", "обслуживание клиентов"),
                ("analyst", "report123", "аналитик", "внутренний контроль"),
                ("client", "welcome123", "клиент", "личный кабинет"),
            ],
        )


@app.route("/")
def index():
    metrics = {
        "active_requests": 18,
        "pending_reviews": 6,
        "daily_transfers": len(payment_log),
        "open_channels": 4,
    }
    return render_template("index.html", metrics=metrics, payment_log=payment_log[-5:])


@app.route("/signin", methods=["GET", "POST"])
def signin():
    error = ""
    user = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = (
            f"SELECT username, role, department FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        user = get_db().execute(query).fetchone()
        if not user:
            error = "Не удалось выполнить вход. Проверьте данные учетной записи."
    return render_template("signin.html", user=user, error=error)


@app.route("/feedback")
def feedback():
    topic = request.args.get("topic", "")
    message = request.args.get("message", "")
    preview_message = message
    return render_template(
        "feedback.html",
        topic=topic,
        message=message,
        preview_message=preview_message,
    )


@app.route("/bulletin")
def bulletin():
    headline = request.args.get("headline", "Плановое уведомление")
    body = request.args.get("body", "")
    return render_template("bulletin.jinja", headline=headline, body=body)


@app.route("/payments", methods=["GET", "POST"])
def payments():
    status_message = ""
    if request.method == "POST":
        recipient = request.form.get("recipient", "")
        amount = request.form.get("amount", "")
        purpose = request.form.get("purpose", "")
        status_message = f"Заявка на перевод {amount} руб. для {recipient} принята в обработку."
        payment_log.append(f"{recipient} | {amount} руб. | {purpose}")
    return render_template("payments.html", status_message=status_message, payment_log=payment_log[-8:])


@app.route("/diagnostics")
def diagnostics():
    host = request.args.get("host", "")
    output = ""
    if host:
        command_encoding = "cp866" if os.name == "nt" else "utf-8"
        completed = subprocess.run(
            f"ping -n 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            encoding=command_encoding,
            errors="ignore",
            timeout=10,
        )
        output = completed.stdout or completed.stderr
    return render_template("diagnostics.html", host=host, output=output)


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("SECONDTEST_PORT", "5200"))
    app.run(host="127.0.0.1", port=port, debug=False)
