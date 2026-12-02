import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import timedelta
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask, abort, g, jsonify, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# ---------- configuration ----------
SECRET_KEY = os.environ.get("SECRET_KEY", "")
if len(SECRET_KEY) < 32 or SECRET_KEY.startswith("<"):
    raise RuntimeError(
        "SECRET_KEY is missing or too weak. Put a random value in .env, e.g.\n"
        '  python -c "import secrets; print(secrets.token_hex(32))"'
    )

DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"
# Cookies marked Secure are only sent over HTTPS. Turn this off only for local http dev.
SECURE_COOKIES = os.environ.get("SECURE_COOKIES", "1") == "1"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,          # JS can't read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",         # basic cross-site request protection
    SESSION_COOKIE_SECURE=SECURE_COOKIES,  # only over HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,          # reject oversized request bodies
)
DB = BASE_DIR / "taskboard.db"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
PASSWORD_MIN, PASSWORD_MAX = 12, 128
TITLE_MAX = 200

# Used so a login for a non-existent user takes as long as a real one
# (prevents discovering valid usernames by timing).
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


# ---------- database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL COLLATE NOCASE,
        password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        done INTEGER NOT NULL DEFAULT 0
    );
    """)
    db.commit()
    db.close()


init_db()


# ---------- brute-force protection (in-memory; use Redis/Flask-Limiter for multi-process) ----------
MAX_ATTEMPTS, WINDOW_SECONDS = 5, 15 * 60
_failed_logins = defaultdict(list)


def _attempt_key(username):
    return f"{request.remote_addr}|{username.lower()}"


def too_many_attempts(username):
    key = _attempt_key(username)
    cutoff = time.time() - WINDOW_SECONDS
    _failed_logins[key] = [t for t in _failed_logins[key] if t > cutoff]
    return len(_failed_logins[key]) >= MAX_ATTEMPTS


def record_failure(username):
    _failed_logins[_attempt_key(username)].append(time.time())


# ---------- CSRF protection ----------
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(sent, expected):
        abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


# ---------- security headers ----------
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if SECURE_COOKIES:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if "user_id" in session:
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- error handlers ----------
@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def handle_error(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": err.description}), err.code
    return render_template("auth.html", mode="login", error=err.description), err.code


@app.errorhandler(500)
def handle_500(err):
    # Never leak stack traces to the client.
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return "Internal server error", 500


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Not logged in"}), 401
        return f(*args, **kwargs)
    return wrapper


def start_session(user):
    session.clear()  # prevents session fixation
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    csrf_token()


# ---------- pages ----------
@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("index.html", username=session["username"])


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not USERNAME_RE.fullmatch(username):
            error = "Username must be 3–32 characters: letters, numbers, _ . -"
        elif not (PASSWORD_MIN <= len(password) <= PASSWORD_MAX):
            error = f"Password must be {PASSWORD_MIN}–{PASSWORD_MAX} characters."
        elif password.lower() == username.lower():
            error = "Password must not match your username."
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "Username already taken."
    return render_template("auth.html", mode="register", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:32]
        password = request.form.get("password", "")[:PASSWORD_MAX]
        if too_many_attempts(username):
            error = "Too many failed attempts. Try again in 15 minutes."
            return render_template("auth.html", mode="login", error=error), 429
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        stored = user["password_hash"] if user else DUMMY_HASH
        if check_password_hash(stored, password) and user:
            _failed_logins.pop(_attempt_key(username), None)
            start_session(user)
            return redirect(url_for("index"))
        record_failure(username)
        error = "Wrong username or password."
    return render_template("auth.html", mode="login", error=error)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- API ----------
@app.get("/api/tasks")
@login_required
def list_tasks():
    rows = get_db().execute(
        "SELECT id, title, done FROM tasks WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/tasks")
@login_required
def create_task():
    data = request.get_json(silent=True) or {}
    title = data.get("title", "")
    if not isinstance(title, str) or not title.strip():
        return jsonify({"error": "Title is required"}), 400
    title = title.strip()
    if len(title) > TITLE_MAX:
        return jsonify({"error": f"Title must be at most {TITLE_MAX} characters"}), 400
    db = get_db()
    cur = db.execute(
        "INSERT INTO tasks (user_id, title) VALUES (?, ?)",
        (session["user_id"], title),
    )
    db.commit()
    return jsonify({"id": cur.lastrowid, "title": title, "done": 0}), 201


@app.patch("/api/tasks/<int:task_id>")
@login_required
def toggle_task(task_id):
    db = get_db()
    cur = db.execute(
        "UPDATE tasks SET done = 1 - done WHERE id = ? AND user_id = ?",
        (task_id, session["user_id"]),
    )
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True})


@app.delete("/api/tasks/<int:task_id>")
@login_required
def delete_task(task_id):
    db = get_db()
    cur = db.execute(
        "DELETE FROM tasks WHERE id = ? AND user_id = ?",
        (task_id, session["user_id"]),
    )
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "Not found"}), 404
    return "", 204


if __name__ == "__main__":
    app.run(debug=DEBUG)
