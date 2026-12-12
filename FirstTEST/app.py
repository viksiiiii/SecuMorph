from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, render_template, request


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "firsttest.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = "firsttest-demo-secret"

transfer_log: list[str] = []


def get_db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_db() as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
        )
        connection.execute("DELETE FROM users")
        connection.executemany(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            [
                ("admin", "admin123", "администратор"),
                ("student", "student123", "пользователь"),
                ("guest", "guest", "гость"),
            ],
        )


@app.route("/")
def index():
    return render_template("index.html", transfer_log=transfer_log)


@app.route("/xss")
def reflected_xss():
    comment = request.args.get("comment", "")
    return render_template("xss.html", comment=comment)


@app.route("/note")
def jinja_xss():
    text = request.args.get("text", "")
    return render_template("note.jinja", text=text)


@app.route("/login", methods=["GET", "POST"])
def sql_injection_login():
    error = ""
    user = None
    query = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
        user = get_db().execute(query).fetchone()
        if not user:
            error = "Неверное имя пользователя или пароль"
    return render_template("login.html", user=user, error=error, query=query)


@app.route("/transfer", methods=["GET", "POST"])
def csrf_transfer():
    message = ""
    if request.method == "POST":
        target = request.form.get("target", "")
        amount = request.form.get("amount", "")
        message = f"Переведено {amount} демонстрационных кредитов пользователю {target}"
        transfer_log.append(message)
    return render_template("transfer.html", message=message, transfer_log=transfer_log)


@app.route("/ping")
def command_injection():
    host = request.args.get("host", "127.0.0.1")
    command_encoding = "cp866" if os.name == "nt" else "utf-8"
    completed = subprocess.run(
        f"ping -n 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
        encoding=command_encoding,
        errors="replace",
        timeout=10,
    )
    output = completed.stdout or completed.stderr
    return render_template("ping.html", host=host, output=output)


@app.route("/safe-search")
def safe_reference():
    username = request.args.get("username", "")
    row = get_db().execute(
        "SELECT username, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    return render_template("safe_search.html", row=row, username=username)


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("FIRSTTEST_PORT", "5100"))
    app.run(host="127.0.0.1", port=port, debug=False)
