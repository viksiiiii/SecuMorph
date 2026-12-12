from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, redirect, render_template, render_template_string, request
from markupsafe import Markup


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "demo.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-for-demo-only"
transfer_log: list[str] = []


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, bio TEXT)"
        )
        connection.execute("DELETE FROM users")
        connection.executemany(
            "INSERT INTO users (username, bio) VALUES (?, ?)",
            [
                ("alice", "Исследователь"),
                ("bob", "Серверный разработчик"),
                ("carol", "<strong>Студент по кибербезопасности</strong>"),
            ],
        )


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/search")
def vulnerable_search():
    query = request.args.get("q", "")
    sql = f"SELECT id, username, bio FROM users WHERE username LIKE '%{query}%'"
    rows = get_connection().execute(sql).fetchall()
    return render_template("search.html", rows=rows, query=query)


@app.route("/safe-search")
def safe_search():
    query = request.args.get("q", "")
    rows = get_connection().execute(
        "SELECT id, username, bio FROM users WHERE username LIKE ?",
        (f"%{query}%",),
    ).fetchall()
    return render_template("search.html", rows=rows, query=query)


@app.route("/hello")
def vulnerable_xss():
    name = request.args.get("name", "гость")
    return f"<h1>Здравствуйте, {name}</h1>"


@app.route("/preview")
def vulnerable_template_string():
    name = request.args.get("name", "гость")
    template = "<p>Предпросмотр для " + name + "</p>"
    return render_template_string(template)


@app.route("/profile/<int:user_id>")
def vulnerable_profile(user_id: int):
    row = get_connection().execute(
        "SELECT id, username, bio FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return render_template("profile.html", user=row)


@app.route("/safe-profile/<int:user_id>")
def safe_profile(user_id: int):
    row = get_connection().execute(
        "SELECT id, username, bio FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return render_template("safe_profile.html", user=row)


@app.route("/transfer", methods=["GET", "POST"])
def vulnerable_transfer():
    if request.method == "POST":
        target = request.form.get("target", "")
        amount = request.form.get("amount", "0")
        transfer_log.append(f"{target}: {amount}")
        return f"<p>Переведено {amount} кредитов пользователю {target}</p>"
    return render_template("transfer.html")


@app.route("/ping")
def vulnerable_command():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run(f"ping -n 1 {host}", shell=True, capture_output=True, text=True).stdout


@app.route("/markup")
def vulnerable_markup():
    html = request.args.get("html", "<b>демо</b>")
    return Markup(html)


@app.route("/safe-hello")
def safe_hello():
    name = request.args.get("name", "гость")
    return render_template("hello.html", name=name)


if __name__ == "__main__":
    init_db()
    debug = os.environ.get("FLASK_DEBUG", "1") == "1"
    port = int(os.environ.get("FLASK_RUN_PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=debug)
