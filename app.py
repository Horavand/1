import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("DATABASE_PATH", ROOT / "data" / "solstice.sqlite3"))
SESSION_COOKIE = "solstice_admin"
SESSION_SECONDS = 4 * 60 * 60
MAX_BODY_BYTES = 8_192
PASSWORD_ROUNDS = 600_000


def configured_password():
    password = os.environ.get("ADMIN_PASSWORD", "")
    if len(password) < 16:
        raise RuntimeError("Set ADMIN_PASSWORD to a unique password of at least 16 characters.")
    return password


ADMIN_PASSWORD = configured_password()


@contextmanager
def database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def initialize_database():
    with database() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("""CREATE TABLE IF NOT EXISTS submissions (
            id TEXT PRIMARY KEY,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            cooperation_type TEXT NOT NULL,
            message TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )""")
        connection.execute("CREATE INDEX IF NOT EXISTS submissions_created_at ON submissions(created_at DESC)")
        connection.execute("""CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL
        )""")
        connection.execute("""CREATE TABLE IF NOT EXISTS rate_limits (
            bucket TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            attempts INTEGER NOT NULL,
            PRIMARY KEY(bucket, window_start)
        )""")


initialize_database()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") or request.url.path == "/admin.html" else "public, max-age=3600"
    if request.url.scheme == "https" or os.environ.get("SECURE_COOKIES", "").lower() == "true":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def json_error(message: str, status: int):
    return JSONResponse({"error": message}, status_code=status)


def verify_password(password: str):
    supplied_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), b"solstice-admin-v1", PASSWORD_ROUNDS)
    expected_hash = hashlib.pbkdf2_hmac("sha256", ADMIN_PASSWORD.encode(), b"solstice-admin-v1", PASSWORD_ROUNDS)
    return hmac.compare_digest(supplied_hash, expected_hash)


async def read_json(request: Request):
    if int(request.headers.get("content-length", "0") or 0) > MAX_BODY_BYTES:
        return None
    try:
        chunks = bytearray()
        async for chunk in request.stream():
            chunks.extend(chunk)
            if len(chunks) > MAX_BODY_BYTES:
                return None
        data = json.loads(chunks)
        return data if isinstance(data, dict) else None
    except (ValueError, json.JSONDecodeError):
        return None


def clean_text(value, limit):
    if not isinstance(value, str):
        return ""
    return " ".join(value.strip().split())[:limit]


def same_origin(request: Request):
    origin = request.headers.get("origin")
    return bool(origin) and origin.rstrip("/") == str(request.base_url).rstrip("/")


def allow_request(request: Request, bucket: str, maximum: int, seconds: int):
    ip = request.client.host if request.client else "unknown"
    now = int(time.time())
    window = now // seconds * seconds
    key = f"{bucket}:{ip}"[:100]
    with database() as connection:
        connection.execute("DELETE FROM rate_limits WHERE window_start < ?", (now - seconds * 2,))
        connection.execute("INSERT INTO rate_limits(bucket, window_start, attempts) VALUES (?, ?, 1) ON CONFLICT(bucket, window_start) DO UPDATE SET attempts=attempts+1", (key, window))
        row = connection.execute("SELECT attempts FROM rate_limits WHERE bucket=? AND window_start=?", (key, window)).fetchone()
        return row["attempts"] <= maximum


def session_token(request: Request):
    token = request.cookies.get(SESSION_COOKIE, "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,100}", token):
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with database() as connection:
        row = connection.execute("SELECT expires_at FROM admin_sessions WHERE token_hash=?", (token_hash,)).fetchone()
        if row and row["expires_at"] > int(time.time()):
            return token_hash
        connection.execute("DELETE FROM admin_sessions WHERE token_hash=?", (token_hash,))
    return None


@app.get("/api/health")
async def health():
    return {"ok": True}


@app.post("/api/submit")
async def submit(request: Request):
    if not same_origin(request):
        return json_error("درخواست نامعتبر است", 403)
    if not allow_request(request, "submit", 8, 600):
        return json_error("تعداد درخواست‌ها زیاد است. کمی بعد دوباره تلاش کنید.", 429)
    data = await read_json(request)
    if data is None:
        return json_error("اطلاعات ارسالی نامعتبر است", 400)
    values = {
        "first_name": clean_text(data.get("firstName"), 50),
        "last_name": clean_text(data.get("lastName"), 50),
        "phone": clean_text(data.get("phone"), 24),
        "email": clean_text(data.get("email"), 100),
        "cooperation_type": clean_text(data.get("type"), 50),
        "message": clean_text(data.get("message"), 1000),
    }
    if not values["first_name"] or not values["last_name"] or not values["phone"] or not values["cooperation_type"]:
        return json_error("فیلدهای ضروری را کامل کنید", 400)
    if not re.fullmatch(r"[+()\-\s\d۰-۹٠-٩]{7,24}", values["phone"]):
        return json_error("شماره تماس معتبر نیست", 400)
    if values["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", values["email"]):
        return json_error("ایمیل معتبر نیست", 400)
    with database() as connection:
        connection.execute("INSERT INTO submissions VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            secrets.token_urlsafe(18), values["first_name"], values["last_name"], values["phone"], values["email"],
            values["cooperation_type"], values["message"], datetime.now(timezone.utc).isoformat(),
        ))
    return {"ok": True}


@app.post("/api/login")
async def login(request: Request):
    if not same_origin(request):
        return json_error("درخواست نامعتبر است", 403)
    if not allow_request(request, "login", 10, 60):
        return json_error("تلاش‌های ورود زیاد است. یک دقیقه دیگر دوباره تلاش کنید.", 429)
    data = await read_json(request)
    password = data.get("password") if data else None
    if not isinstance(password, str) or len(password) > 256:
        return json_error("رمز عبور اشتباه است", 401)
    if not await run_in_threadpool(verify_password, password):
        return json_error("رمز عبور اشتباه است", 401)
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = int(time.time()) + SESSION_SECONDS
    with database() as connection:
        connection.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (int(time.time()),))
        connection.execute("INSERT INTO admin_sessions VALUES (?, ?)", (token_hash, expires))
    response = JSONResponse({"ok": True})
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True, secure=(request.url.scheme == "https" or os.environ.get("SECURE_COOKIES", "").lower() == "true"), samesite="strict", path="/")
    return response


@app.get("/api/cooperations")
async def cooperations(request: Request):
    if not session_token(request):
        return json_error("دسترسی غیرمجاز است", 401)
    with database() as connection:
        rows = connection.execute("SELECT id, first_name, last_name, phone, email, cooperation_type, message, created_at FROM submissions ORDER BY created_at DESC").fetchall()
    return [{"id": row["id"], "firstName": row["first_name"], "lastName": row["last_name"], "phone": row["phone"], "email": row["email"], "type": row["cooperation_type"], "message": row["message"], "createdAt": row["created_at"]} for row in rows]


@app.delete("/api/cooperations")
async def clear_cooperations(request: Request):
    if not same_origin(request):
        return json_error("درخواست نامعتبر است", 403)
    token_hash = session_token(request)
    if not token_hash:
        return json_error("دسترسی غیرمجاز است", 401)
    with database() as connection:
        connection.execute("DELETE FROM submissions")
    return {"ok": True}


@app.post("/api/logout")
async def logout(request: Request):
    if not same_origin(request):
        return json_error("درخواست نامعتبر است", 403)
    token_hash = session_token(request)
    if token_hash:
        with database() as connection:
            connection.execute("DELETE FROM admin_sessions WHERE token_hash=?", (token_hash,))
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=(request.url.scheme == "https" or os.environ.get("SECURE_COOKIES", "").lower() == "true"), samesite="strict")
    return response


@app.get("/")
async def home():
    return FileResponse(ROOT / "index.html")


@app.get("/admin.html")
async def admin_page():
    return FileResponse(ROOT / "admin.html")


@app.get("/assets/{path:path}")
async def assets(path: str):
    file_path = (ROOT / "assets" / path).resolve()
    if not file_path.is_relative_to(ROOT / "assets") or not file_path.is_file():
        return Response(status_code=404)
    return FileResponse(file_path)
