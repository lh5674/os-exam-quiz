import json
import os
import secrets
import sqlite3
import unicodedata
from contextlib import closing
from datetime import timedelta
from hmac import compare_digest
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("QUIZ_DB_PATH", str(ROOT / "instance" / "quiz.sqlite3")))
DATABASE.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=8192,
    SESSION_COOKIE_NAME="os_quiz_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("QUIZ_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)


def connect():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


with closing(connect()) as db, db:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            username_key TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS progress (
            user_id INTEGER PRIMARY KEY REFERENCES users(id),
            generation INTEGER NOT NULL DEFAULT 0,
            results TEXT NOT NULL DEFAULT '{}',
            bookmarks TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS settings (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    """)
    db.execute(
        "INSERT OR IGNORE INTO settings VALUES ('session_secret', ?)",
        (secrets.token_hex(32),),
    )
    app.secret_key = db.execute(
        "SELECT value FROM settings WHERE name = 'session_secret'"
    ).fetchone()["value"]

DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe())
QUIZ_HTML = (ROOT / "quiz.html").read_text(encoding="utf-8")
QUESTION_IDS = set()
for kind, count in (("TF", 53), ("FB", 42), ("MC", 89), ("SA", 8), ("APP", 4)):
    QUESTION_IDS.update(f"{kind}-{number}" for number in range(1, count + 1))


def read_progress(db, user_id):
    row = db.execute(
        "SELECT generation, results, bookmarks FROM progress WHERE user_id = ?", (user_id,)
    ).fetchone()
    if row is None:
        return {"generation": 0, "results": {}, "bookmarks": {}}
    return {
        "generation": row["generation"],
        "results": json.loads(row["results"]),
        "bookmarks": json.loads(row["bookmarks"]),
    }


def valid_answer(value):
    if value is None or type(value) is bool:
        return True
    if type(value) is int:
        return 0 <= value <= 3
    if isinstance(value, str):
        return len(value) <= 4096
    return isinstance(value, list) and len(value) <= 12 and all(
        isinstance(answer, str) and len(answer) <= 4096 for answer in value
    )


@app.route("/api/progress", methods=["GET", "POST"])
def progress():
    user_id = session.get("user_id")
    with closing(connect()) as db, db:
        if db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone() is None:
            abort(401)
        if request.method == "GET":
            return jsonify(read_progress(db, user_id))

        request.max_content_length = 256 * 1024
        change = request.get_json()
        if not isinstance(change, dict):
            abort(400)
        action = change.get("action")
        generation = change.get("generation")
        results = change.get("results", {})
        bookmarks = change.get("bookmarks", {})
        if action not in ("merge", "reset", "import") or type(generation) is not int:
            abort(400)
        if not isinstance(results, dict) or not isinstance(bookmarks, dict):
            abort(400)
        if (results.keys() | bookmarks.keys()) - QUESTION_IDS:
            abort(400)
        if any(
            not isinstance(result, dict) or type(result.get("correct")) is not bool
            or not valid_answer(result.get("userAns")) or result.keys() - {"correct", "userAns"}
            for result in results.values()
        ) or any(type(mark) is not bool for mark in bookmarks.values()):
            abort(400)

        db.execute("BEGIN IMMEDIATE")
        current = read_progress(db, user_id)
        if generation != current["generation"]:
            return jsonify(current), 409
        if action == "reset":
            current = {"generation": generation + 1, "results": {}, "bookmarks": {}}
        elif action == "import":
            if generation == 0:
                current["results"] = {**results, **current["results"]}
                current["bookmarks"] = {**bookmarks, **current["bookmarks"]}
        else:
            current["results"].update(results)
            # Keep explicit removals so an older browser cannot import them again.
            current["bookmarks"].update(bookmarks)
        db.execute(
            """INSERT INTO progress (user_id, generation, results, bookmarks)
               VALUES (?, ?, ?, ?) ON CONFLICT (user_id) DO UPDATE SET
               generation = excluded.generation, results = excluded.results,
               bookmarks = excluded.bookmarks""",
            (user_id, current["generation"], json.dumps(current["results"]),
             json.dumps(current["bookmarks"])),
        )
    return jsonify(current)



@app.before_request
def validate_form():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method == "POST":
        if request.endpoint == "progress":
            if "user_id" not in session:
                abort(401)
            submitted = request.headers.get("X-CSRF-Token", "")
        else:
            submitted = request.form.get("csrf", "")
        if not compare_digest(submitted.encode(), session["csrf"].encode()):
            abort(400)


@app.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def quiz():
    user_id = session.get("user_id")
    if user_id is None:
        return redirect(url_for("login"))
    with closing(connect()) as db:
        user = db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        saved = read_progress(db, user_id)
    if user is None:
        session.clear()
        return redirect(url_for("login"))

    logout_form = render_template("logout.html", csrf=session["csrf"])
    config = escape(json.dumps({"csrf": session["csrf"], "saved": saved}))
    metadata = f'<div id="account-progress" data-config="{config}" hidden></div>'
    html = QUIZ_HTML.replace('    <!-- Top Header -->', logout_form + metadata, 1)
    return html.replace("os_exam_prep_v1", f"os_exam_prep_v1_user_{user_id}", 1)


def start_session(user_id):
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    return redirect(url_for("quiz"), code=303)


@app.route("/register", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id") is not None:
        return redirect(url_for("quiz"))

    registering = request.path == "/register"
    username, error = "", None
    if request.method == "POST":
        username = unicodedata.normalize("NFKC", request.form.get("username", "")).strip()
        key = username.casefold()
        password = request.form.get("password", "")
        valid_username = 3 <= len(username) <= 32 and all(
            char.isalnum() or char in "_-" for char in username
        )
        if registering:
            if not valid_username or not 8 <= len(password) <= 128:
                error = "用户名须为 3–32 个字母、汉字、数字、下划线或连字符，密码须为 8–128 个字符。"
            else:
                password_hash = generate_password_hash(password)
                with closing(connect()) as db:
                    try:
                        with db:
                            cursor = db.execute(
                                "INSERT INTO users (username, username_key, password_hash) VALUES (?, ?, ?)",
                                (username, key, password_hash),
                            )
                    except sqlite3.IntegrityError:
                        error = "这个用户名已被使用，请换一个。"
                    else:
                        return start_session(cursor.lastrowid)
        else:
            with closing(connect()) as db:
                user = db.execute(
                    "SELECT id, password_hash FROM users WHERE username_key = ?", (key,)
                ).fetchone()
            if len(password) <= 128 and check_password_hash(
                user["password_hash"] if user else DUMMY_PASSWORD_HASH, password
            ) and user:
                return start_session(user["id"])
            error = "用户名或密码不正确。"

    return render_template(
        "auth.html", registering=registering, username=username[:32],
        error=error, csrf=session["csrf"]
    ), 400 if error else 200


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"), code=303)
