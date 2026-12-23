"""RidePulse Backend API with SQLite/PostgreSQL support, 10-digit phone auth, and /admin UI."""

from contextlib import asynccontextmanager
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = os.environ.get("RIDEPULSE_DB", os.path.join(os.path.dirname(__file__), "ridepulse.db"))
SECRET_KEY = os.environ.get("RIDEPULSE_SECRET", "change-this-secret-in-production")
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "changeme-admin-key")
RAZORPAY_WEBHOOK_SECRET = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "")
TOKEN_TTL_SECONDS = 60 * 60 * 24 * 30  # 30 days
INDIAN_PHONE_RE = re.compile(r"^[6-9]\d{9}$")
USE_PG = DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://")

if USE_PG:
    import psycopg
    from psycopg.rows import dict_row

DEFAULT_PREFERENCES = {
    "rapidoCategories": [],
    "areaNames": [],
    "autoSkipUnmatched": False,
    "pickupDistanceFilterEnabled": False,
    "maxPickupDistanceKm": 5.0,
    "tripDistanceFilterEnabled": False,
    "minTripDistanceKm": 0.0,
    "maxTripDistanceKm": 50.0,
}


def get_conn():
    if USE_PG:
        return psycopg.connect(DATABASE_URL, row_factory=dict_row)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def q(sql: str) -> str:
    """Convert ? placeholders to %s when running on PostgreSQL."""
    return sql.replace("?", "%s") if USE_PG else sql


def init_db() -> None:
    with get_conn() as conn:
        if USE_PG:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    device_id TEXT,
                    session_version INTEGER NOT NULL DEFAULT 1,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    plan_expires_at BIGINT,
                    full_name TEXT DEFAULT '',
                    location TEXT DEFAULT '',
                    preferences_json TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    created_at BIGINT NOT NULL
                )
                """
            )
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT ''")
            conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS location TEXT DEFAULT ''")
        else:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    device_id TEXT,
                    session_version INTEGER NOT NULL DEFAULT 1,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    plan_expires_at INTEGER,
                    full_name TEXT DEFAULT '',
                    location TEXT DEFAULT '',
                    preferences_json TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                )
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "session_version" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
            if "plan_expires_at" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN plan_expires_at INTEGER")
            if "full_name" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''")
            if "location" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN location TEXT DEFAULT ''")
        conn.commit()


def validate_indian_phone(phone: str) -> str:
    cleaned = phone.strip()
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0].strip()
    if cleaned.startswith("+91"):
        cleaned = cleaned[3:].strip()
    elif len(cleaned) == 12 and cleaned.startswith("91"):
        cleaned = cleaned[2:]
    if not INDIAN_PHONE_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Username must be a valid 10-digit Indian mobile number (starting with 6-9)",
        )
    return cleaned


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_dk = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), hex_dk)


def create_token(user_id: int, username: str, device_id: str, session_version: int) -> str:
    payload = {
        "sub": user_id,
        "username": username,
        "device_id": device_id,
        "sv": session_version,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def decode_token(token: str) -> dict[str, Any]:
    try:
        raw, sig = token.split(".", 1)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid token format")
    expected = hmac.new(SECRET_KEY.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="Invalid token signature")
    payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
    if payload.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=401, detail="Token expired")
    return payload


def require_admin(x_admin_key: Optional[str] = Header(default=None)) -> None:
    if not x_admin_key or not hmac.compare_digest(x_admin_key, ADMIN_API_KEY):
        raise HTTPException(status_code=403, detail="Invalid admin key")


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization[len("Bearer "):].strip()
    payload = decode_token(token)
    with get_conn() as conn:
        user = conn.execute(q("SELECT * FROM users WHERE id = ?"), (payload["sub"],)).fetchone()
    if not user or not user["is_active"]:
        raise HTTPException(status_code=401, detail="User inactive or not found")
    if user["session_version"] != payload.get("sv") or user["device_id"] != payload.get("device_id"):
        raise HTTPException(status_code=401, detail="Logged in on another device")
    if user["plan_expires_at"] is not None and user["plan_expires_at"] < int(time.time()):
        raise HTTPException(status_code=402, detail="Subscription expired. Please renew.")
    return dict(user)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="RidePulse Backend API", version="1.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class LoginRequest(BaseModel):
    username: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    password: str
    deviceId: Optional[str] = None
    device_id: Optional[str] = None


class RegisterRequest(BaseModel):
    username: Optional[str] = None
    phone: Optional[str] = None
    password: str
    deviceId: Optional[str] = None


class PlanActivateRequest(BaseModel):
    planId: str = "monthly_200"
    utr: Optional[str] = None


class CreateUserRequest(BaseModel):
    username: str
    password: str
    plan_days: int = 30


class ActivatePlanRequest(BaseModel):
    days: int = 30


class StatusUpdateRequest(BaseModel):
    is_active: bool


class AckRequest(BaseModel):
    revision: int


class ProfileUpdateRequest(BaseModel):
    fullName: Optional[str] = None
    location: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    oldPassword: str
    newPassword: str


class ChangePhoneRequest(BaseModel):
    newPhone: str
    password: str


@app.get("/api/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "db": "postgres" if USE_PG else "sqlite"}


@app.post("/api/auth/register")
def register(body: RegisterRequest) -> dict[str, Any]:
    raw_user = (body.username or body.phone or "").strip()
    phone = validate_indian_phone(raw_user)
    if len(body.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")
    dev_id = (body.deviceId or "default-device").strip()
    now = int(time.time())
    with get_conn() as conn:
        existing = conn.execute(q("SELECT id FROM users WHERE username = ?"), (phone,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Phone number already registered. Please Sign In.")
        conn.execute(
            q(
                """
                INSERT INTO users (username, password_hash, device_id, session_version, is_active, plan_expires_at, preferences_json, revision, created_at)
                VALUES (?, ?, ?, 1, 1, 0, ?, 1, ?)
                """
            ),
            (phone, hash_password(body.password), dev_id, json.dumps(DEFAULT_PREFERENCES), now),
        )
        conn.commit()
        user = conn.execute(q("SELECT * FROM users WHERE username = ?"), (phone,)).fetchone()

    token = create_token(user["id"], phone, dev_id, 1)
    return {
        "token": token,
        "requiresPayment": True,
        "user": {
            "id": user["id"],
            "username": phone,
            "deviceId": dev_id,
            "isActive": True,
            "planExpiresAt": 0,
        },
    }


@app.get("/api/plans")
def list_plans() -> dict[str, Any]:
    return {
        "plans": [
            {
                "id": "monthly_200",
                "name": "Savaari 1 Month Pass",
                "amountInr": 200,
                "durationDays": 30,
                "description": "Unlimited auto-accept & area/fare filters for 30 days",
            }
        ]
    }


@app.post("/api/payments/activate")
def activate_self_plan(body: PlanActivateRequest, authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    payload = decode_token(authorization[len("Bearer "):].strip())
    now = int(time.time())
    with get_conn() as conn:
        user = conn.execute(q("SELECT * FROM users WHERE id = ?"), (payload["sub"],)).fetchone()
        if not user or not user["is_active"]:
            raise HTTPException(status_code=401, detail="User inactive or not found")
        if user["session_version"] != payload.get("sv") or user["device_id"] != payload.get("device_id"):
            raise HTTPException(status_code=401, detail="Logged in on another device")
        base = max(now, user["plan_expires_at"] or now)
        new_exp = base + (30 * 86400)
        conn.execute(q("UPDATE users SET plan_expires_at = ? WHERE id = ?"), (new_exp, user["id"]))
        conn.commit()
    return {"ok": True, "planExpiresAt": new_exp}


@app.post("/api/auth/login")
@app.post("/api/auth/bind-device")
def login(body: LoginRequest) -> dict[str, Any]:
    raw_user = (body.username or body.email or body.phone or "").strip()
    phone = validate_indian_phone(raw_user)
    dev_id = (body.deviceId or body.device_id or "default-device").strip()

    with get_conn() as conn:
        user = conn.execute(q("SELECT * FROM users WHERE username = ?"), (phone,)).fetchone()
        if not user or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid phone number or password")
        if not user["is_active"]:
            raise HTTPException(status_code=403, detail="Account is disabled")
        if user["plan_expires_at"] is not None and user["plan_expires_at"] < int(time.time()):
            raise HTTPException(status_code=402, detail="Subscription expired. Please renew.")

        new_sv = int(user["session_version"]) + 1
        conn.execute(
            q("UPDATE users SET device_id = ?, session_version = ? WHERE id = ?"),
            (dev_id, new_sv, user["id"]),
        )
        conn.commit()

    token = create_token(user["id"], phone, dev_id, new_sv)
    return {
        "token": token,
        "user": {
            "id": user["id"],
            "username": phone,
            "deviceId": dev_id,
            "isActive": bool(user["is_active"]),
            "planExpiresAt": user["plan_expires_at"],
        },
    }


@app.get("/api/users/me/dashboard")
def my_dashboard(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "user": {
            "id": user["id"],
            "username": user["username"],
            "fullName": user.get("full_name") or "",
            "location": user.get("location") or "",
            "deviceId": user["device_id"],
            "isActive": bool(user["is_active"]),
            "planExpiresAt": user["plan_expires_at"],
        },
        "preferences": json.loads(user["preferences_json"]),
        "revision": user["revision"],
    }


@app.put("/api/users/me/profile")
def update_profile(body: ProfileUpdateRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    name = (body.fullName if body.fullName is not None else user.get("full_name") or "").strip()
    loc = (body.location if body.location is not None else user.get("location") or "").strip()
    with get_conn() as conn:
        conn.execute(q("UPDATE users SET full_name = ?, location = ? WHERE id = ?"), (name, loc, user["id"]))
        conn.commit()
    return {"ok": True, "fullName": name, "location": loc}


@app.post("/api/auth/change-password")
def change_password(body: ChangePasswordRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not verify_password(body.oldPassword, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if len(body.newPassword) < 4:
        raise HTTPException(status_code=400, detail="New password must be at least 4 characters")
    with get_conn() as conn:
        conn.execute(q("UPDATE users SET password_hash = ? WHERE id = ?"), (hash_password(body.newPassword), user["id"]))
        conn.commit()
    return {"ok": True}


@app.post("/api/auth/change-phone")
def change_phone(body: ChangePhoneRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Password is incorrect")
    new_phone = validate_indian_phone(body.newPhone)
    with get_conn() as conn:
        exists = conn.execute(q("SELECT id FROM users WHERE username = ?"), (new_phone,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="Phone number already in use")
        conn.execute(q("UPDATE users SET username = ? WHERE id = ?"), (new_phone, user["id"]))
        conn.commit()
    new_token = create_token(user["id"], new_phone, user["device_id"], user["session_version"])
    return {"ok": True, "username": new_phone, "token": new_token}


@app.post("/api/payments/razorpay/webhook")
async def razorpay_webhook(request: Request, x_razorpay_signature: Optional[str] = Header(default=None)) -> dict[str, Any]:
    raw_body = await request.body()
    if RAZORPAY_WEBHOOK_SECRET:
        expected = hmac.new(RAZORPAY_WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not x_razorpay_signature or not hmac.compare_digest(x_razorpay_signature, expected):
            raise HTTPException(status_code=403, detail="Invalid Razorpay signature")
    data = json.loads(raw_body.decode("utf-8"))
    entity = data.get("payload", {}).get("payment", {}).get("entity", {})
    contact = entity.get("contact") or entity.get("notes", {}).get("phone") or ""
    if contact:
        try:
            phone = validate_indian_phone(contact)
            now = int(time.time())
            with get_conn() as conn:
                u = conn.execute(q("SELECT id, plan_expires_at FROM users WHERE username = ?"), (phone,)).fetchone()
                if u:
                    base = max(now, u["plan_expires_at"] or now)
                    conn.execute(q("UPDATE users SET plan_expires_at = ?, is_active = 1 WHERE id = ?"), (base + 30 * 86400, u["id"]))
                    conn.commit()
        except HTTPException:
            pass
    return {"ok": True}


@app.get("/api/users/me/auto-accept-preferences")
def get_preferences(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    prefs = json.loads(user["preferences_json"])
    prefs["revision"] = user["revision"]
    return prefs


@app.put("/api/users/me/auto-accept-preferences")
def update_preferences(body: dict[str, Any], user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    merged = json.loads(user["preferences_json"])
    merged.update({k: v for k, v in body.items() if k != "revision"})
    new_rev = user["revision"] + 1
    with get_conn() as conn:
        conn.execute(
            q("UPDATE users SET preferences_json = ?, revision = ? WHERE id = ?"),
            (json.dumps(merged), new_rev, user["id"]),
        )
        conn.commit()
    merged["revision"] = new_rev
    return merged


@app.post("/api/users/me/auto-accept-preferences/ack")
def ack_preferences(body: AckRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"ok": True, "revision": body.revision, "currentRevision": user["revision"]}


@app.post("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_create_user(body: CreateUserRequest) -> dict[str, Any]:
    phone = validate_indian_phone(body.username)
    if len(body.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")
    now = int(time.time())
    expires_at = now + (max(1, body.plan_days) * 86400) if body.plan_days > 0 else None
    with get_conn() as conn:
        existing = conn.execute(q("SELECT id FROM users WHERE username = ?"), (phone,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Phone number already exists")
        conn.execute(
            q(
                """
                INSERT INTO users (username, password_hash, device_id, session_version, is_active, plan_expires_at, preferences_json, revision, created_at)
                VALUES (?, ?, NULL, 1, 1, ?, ?, 1, ?)
                """
            ),
            (phone, hash_password(body.password), expires_at, json.dumps(DEFAULT_PREFERENCES), now),
        )
        conn.commit()
    return {"ok": True, "username": phone, "plan_expires_at": expires_at}


@app.get("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_list_users() -> dict[str, Any]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username, device_id, session_version, is_active, plan_expires_at, revision, created_at FROM users ORDER BY id DESC"
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@app.post("/api/admin/users/{username}/activate-plan", dependencies=[Depends(require_admin)])
def admin_activate_plan(username: str, body: ActivatePlanRequest) -> dict[str, Any]:
    phone = validate_indian_phone(username)
    now = int(time.time())
    with get_conn() as conn:
        user = conn.execute(q("SELECT plan_expires_at FROM users WHERE username = ?"), (phone,)).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        base = max(now, user["plan_expires_at"] or now)
        new_exp = base + (max(1, body.days) * 86400)
        conn.execute(
            q("UPDATE users SET plan_expires_at = ?, is_active = 1 WHERE username = ?"),
            (new_exp, phone),
        )
        conn.commit()
    return {"ok": True, "username": phone, "plan_expires_at": new_exp}


@app.post("/api/admin/users/{username}/reset-device", dependencies=[Depends(require_admin)])
def admin_reset_device(username: str) -> dict[str, Any]:
    phone = validate_indian_phone(username)
    with get_conn() as conn:
        cur = conn.execute(
            q("UPDATE users SET device_id = NULL, session_version = session_version + 1 WHERE username = ?"),
            (phone,),
        )
        conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found")
    return {"ok": True, "username": phone, "device_id": None}


@app.patch("/api/admin/users/{username}/status", dependencies=[Depends(require_admin)])
def admin_set_status(username: str, body: StatusUpdateRequest) -> dict[str, Any]:
    phone = validate_indian_phone(username)
    with get_conn() as conn:
        cur = conn.execute(q("UPDATE users SET is_active = ? WHERE username = ?"), (int(body.is_active), phone))
        conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found")
    return {"ok": True, "username": phone, "is_active": body.is_active}


ADMIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>RidePulse Admin Panel</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f1f5f9; margin: 0; padding: 24px; }
    .wrap { max-width: 960px; margin: 0 auto; }
    h1 { color: #2dd4bf; margin: 0 0 8px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 18px; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    input { background: #0f172a; color: #fff; border: 1px solid #475569; border-radius: 8px; padding: 10px 12px; font-size: 14px; }
    button { background: #0f766e; color: #fff; border: none; border-radius: 8px; padding: 10px 14px; font-weight: 600; cursor: pointer; }
    button.amber { background: #d97706; }
    button.red { background: #dc2626; }
    button.gray { background: #475569; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; }
    .msg { margin-top: 10px; font-size: 14px; color: #fbbf24; }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .ok { background: #064e3b; color: #6ee7b7; }
    .off { background: #7f1d1d; color: #fca5a5; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>RidePulse Admin Panel</h1>
  <p style="color:#94a3b8;margin-top:0">Manage 10-digit Indian driver accounts, single-device sessions, and 30-day plans.</p>

  <div class="card">
    <div class="row">
      <label>Admin Key:</label>
      <input id="adminKey" type="password" placeholder="changeme-admin-key" style="min-width:240px" />
      <button onclick="saveKey()">Load Drivers</button>
    </div>
    <div id="msg" class="msg"></div>
  </div>

  <div class="card">
    <h3 style="margin-top:0">Add New Driver</h3>
    <div class="row">
      <input id="phone" placeholder="10-digit phone (e.g. 9876543210)" maxlength="10" />
      <input id="pass" type="password" placeholder="Password (min 4 chars)" />
      <input id="days" type="number" value="30" style="width:90px" title="Plan days" />
      <button onclick="createUser()">Create Driver</button>
    </div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between">
      <h3 style="margin:0">Drivers</h3>
      <button class="gray" onclick="loadUsers()">Refresh</button>
    </div>
    <table>
      <thead><tr><th>Phone</th><th>Device ID</th><th>Plan Expiry</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>
</div>
<script>
const keyEl = document.getElementById('adminKey');
const msgEl = document.getElementById('msg');
keyEl.value = localStorage.getItem('rp_admin_key') || 'changeme-admin-key';

function saveKey() {
  localStorage.setItem('rp_admin_key', keyEl.value);
  loadUsers();
}
async function api(path, method='GET', body=null) {
  const opts = { method, headers: { 'X-Admin-Key': keyEl.value, 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || 'Request failed');
  return data;
}
function fmtDate(ts) {
  if (!ts) return 'Unlimited';
  const d = new Date(ts * 1000);
  const expired = ts * 1000 < Date.now();
  return d.toLocaleDateString() + (expired ? ' (Expired)' : '');
}
async function loadUsers() {
  try {
    const data = await api('/api/admin/users');
    msgEl.textContent = `Loaded ${data.users.length} driver(s).`;
    const tb = document.getElementById('tbody');
    tb.innerHTML = data.users.map(u => `
      <tr>
        <td><b>${u.username}</b></td>
        <td>${u.device_id || '<span style="color:#64748b">Not logged in yet</span>'}</td>
        <td>${fmtDate(u.plan_expires_at)}</td>
        <td><span class="badge ${u.is_active ? 'ok' : 'off'}">${u.is_active ? 'Active' : 'Disabled'}</span></td>
        <td class="row">
          <button class="amber" onclick="addDays('${u.username}')">+30 Days</button>
          <button class="gray" onclick="resetDev('${u.username}')">Logout / Reset Device</button>
          <button class="${u.is_active ? 'red' : ''}" onclick="toggle('${u.username}', ${!u.is_active})">${u.is_active ? 'Disable' : 'Enable'}</button>
        </td>
      </tr>
    `).join('');
  } catch (e) { msgEl.textContent = e.message; }
}
async function createUser() {
  try {
    await api('/api/admin/users', 'POST', {
      username: document.getElementById('phone').value,
      password: document.getElementById('pass').value,
      plan_days: Number(document.getElementById('days').value || 30)
    });
    document.getElementById('phone').value = '';
    document.getElementById('pass').value = '';
    msgEl.textContent = 'Driver created!';
    loadUsers();
  } catch (e) { msgEl.textContent = e.message; }
}
async function addDays(u) { await api(`/api/admin/users/${u}/activate-plan`, 'POST', { days: 30 }); loadUsers(); }
async function resetDev(u) { await api(`/api/admin/users/${u}/reset-device`, 'POST'); loadUsers(); }
async function toggle(u, s) { await api(`/api/admin/users/${u}/status`, 'PATCH', { is_active: s }); loadUsers(); }
loadUsers();
</script>
</body>
</html>"""


@app.get("/admin", response_class=HTMLResponse)
def admin_panel() -> str:
    return ADMIN_HTML
