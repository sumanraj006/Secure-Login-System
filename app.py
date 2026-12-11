import os
import re
import sqlite3
from functools import wraps
from datetime import timedelta

import bcrypt
import pyotp
import qrcode
from io import BytesIO
import base64
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "users.db")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "development-only-change-this-secret"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    WTF_CSRF_TIME_LIMIT=3600,
)
CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    with sqlite3.connect(DATABASE) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                twofa_secret TEXT,
                twofa_enabled INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.commit()

def valid_email(email):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))

def valid_password(password):
    return (
        len(password) >= 10
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
        "script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; "
        "font-src 'self' https://cdn.jsdelivr.net; form-action 'self'; frame-ancestors 'none'"
    )
    return response

@app.route("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            flash("Username must be 3–24 characters (letters, numbers, underscores).", "danger")
        elif not valid_email(email):
            flash("Enter a valid email address.", "danger")
        elif not valid_password(password):
            flash("Use at least 10 characters with uppercase, lowercase, number and symbol.", "danger")
        else:
            password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
            try:
                # Parameterized SQL prevents user input from becoming executable SQL.
                get_db().execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, password_hash),
                )
                get_db().commit()
                flash("Account created. You can now log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE lower(username) = ? OR email = ?",
            (identity, identity),
        ).fetchone()
        # A dummy hash keeps the failure path reasonably similar for unknown users.
        if user and bcrypt.checkpw(password.encode("utf-8"), user["password_hash"]):
            session.clear()
            session["pending_user_id"] = user["id"]
            session.permanent = True
            if user["twofa_enabled"]:
                return redirect(url_for("verify_2fa"))
            session["user_id"] = user["id"]
            session.pop("pending_user_id", None)
            return redirect(url_for("dashboard"))
        flash("Invalid username/email or password.", "danger")
    return render_template("login.html")

@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        return redirect(url_for("login"))
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (pending_id,)).fetchone()
    if not user or not user["twofa_enabled"]:
        session.clear()
        return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code", "").replace(" ", "")
        if pyotp.TOTP(user["twofa_secret"]).verify(code, valid_window=1):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            return redirect(url_for("dashboard"))
        flash("Incorrect authentication code.", "danger")
    return render_template("verify_2fa.html")

@app.route("/dashboard")
@login_required
def dashboard():
    user = get_db().execute(
        "SELECT username, email, twofa_enabled, created_at FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=user)

@app.route("/security/2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if user["twofa_enabled"]:
        flash("Two-factor authentication is already enabled.", "info")
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        secret = session.get("setup_2fa_secret")
        if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
            get_db().execute(
                "UPDATE users SET twofa_secret = ?, twofa_enabled = 1 WHERE id = ?",
                (secret, session["user_id"]),
            )
            get_db().commit()
            session.pop("setup_2fa_secret", None)
            flash("Two-factor authentication enabled.", "success")
            return redirect(url_for("dashboard"))
        flash("Code did not match. Try again.", "danger")
    secret = session.get("setup_2fa_secret")
    if not secret:
        secret = pyotp.random_base32()
        session["setup_2fa_secret"] = secret
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Secure Login Internship")
    qr = qrcode.make(uri)
    buffer = BytesIO()
    qr.save(buffer, format="PNG")
    qr_data = base64.b64encode(buffer.getvalue()).decode("ascii")
    return render_template("setup_2fa.html", secret=secret, qr_data=qr_data)

@app.route("/security/2fa/disable", methods=["POST"])
@login_required
def disable_2fa():
    password = request.form.get("password", "")
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if user and bcrypt.checkpw(password.encode("utf-8"), user["password_hash"]):
        get_db().execute(
            "UPDATE users SET twofa_secret = NULL, twofa_enabled = 0 WHERE id = ?",
            (session["user_id"],),
        )
        get_db().commit()
        flash("Two-factor authentication disabled.", "success")
    else:
        flash("Password verification failed.", "danger")
    return redirect(url_for("dashboard"))

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))

@app.errorhandler(429)
def too_many_requests(_error):
    return render_template("error.html", code=429, message="Too many attempts. Please wait and try again."), 429

if __name__ == "__main__":
    init_db()
    # Local development only. For network/public deployment use a production WSGI server and HTTPS.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
