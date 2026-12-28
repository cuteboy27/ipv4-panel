#!/usr/bin/env python3
"""HERO CLOUD - Public IPv4 Panel (single file, Python 3.9+, standard library only).

Start:
  ADMIN_USER=admin ADMIN_PASS='change-me-123' python3 ipv4_panel.py --host 0.0.0.0 --port 8080 --db ipv4.db

Flow:
  1. Admin adds a location with an IPv4 pool (e.g. 103.10.4.0/24) and a price per month.
  2. User picks a location and clicks Create IPv4. An address is allocated automatically,
     the first month is charged from the wallet, and it renews every 30 days.
  3. User opens the IPv4, clicks Create token and copies the token.
  4. User runs ipv4_agent.py on the VPS with that token. The IPv4 shows ONLINE while the
     VPS keeps sending heartbeats. If the VPS goes down, the IPv4 shows OFFLINE.
"""
import argparse
import functools
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BILL_PERIOD = 30 * 24 * 3600   # seconds between renewals
HEARTBEAT_TTL = 90             # no heartbeat for this long => OFFLINE
SESSION_TTL = 7 * 24 * 3600
PBKDF2_ITER = 200_000
COOKIE = "h4s"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  balance INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS locations (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT NOT NULL,
  cidr TEXT NOT NULL,
  price INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS ips (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  location_id INTEGER NOT NULL REFERENCES locations(id),
  address TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  token_hash TEXT,
  token_prefix TEXT,
  last_seen INTEGER NOT NULL DEFAULT 0,
  agent_info TEXT NOT NULL DEFAULT '',
  next_bill INTEGER NOT NULL,
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ips_loc ON ips(location_id, status);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount INTEGER NOT NULL,
  note TEXT NOT NULL,
  created INTEGER NOT NULL
);
"""


def now():
    return int(time.time())


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def hash_password(pw):
    salt = secrets.token_bytes(16)
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITER)
    return f"pbkdf2${salt.hex()}${d.hex()}"


def check_password(pw, stored):
    try:
        _, salt, digest = stored.split("$")
    except ValueError:
        return False
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), PBKDF2_ITER)
    return hmac.compare_digest(d.hex(), digest)


class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def as_int(v, name, lo=None, hi=None):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ApiError(400, f"{name} must be a whole number")
    if (lo is not None and n < lo) or (hi is not None and n > hi):
        raise ApiError(400, f"{name} is out of range")
    return n


def locked(fn):
    @functools.wraps(fn)
    def wrapper(self, *a, **k):
        with self.lock:
            return fn(self, *a, **k)
    return wrapper


class Panel:
    _IP_SQL = """SELECT i.*, l.name AS location_name, l.country AS country, l.price AS price,
                        u.username AS owner
                 FROM ips i
                 JOIN locations l ON l.id = i.location_id
                 JOIN users u ON u.id = i.user_id"""

    def __init__(self, db_path, admin_user, admin_pass):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        if not self.db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            pw = admin_pass or secrets.token_urlsafe(12)
            self._insert_user(admin_user or "admin", pw, "admin", 0)
            if not admin_pass:
                print(f"[setup] ADMIN_PASS not set, generated admin password: {pw}", flush=True)

    # ---------- helpers ----------
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _insert_user(self, username, pw, role, balance):
        self.db.execute(
            "INSERT INTO users(username, pass_hash, role, balance, created) VALUES(?,?,?,?,?)",
            (username, hash_password(pw), role, balance, now()),
        )

    def _ledger(self, user_id, amount, note):
        self.db.execute(
            "INSERT INTO ledger(user_id, amount, note, created) VALUES(?,?,?,?)",
            (user_id, amount, note, now()),
        )

    def _view(self, r):
        t = now()
        if r["status"] == "released":
            st = "released"
        elif r["status"] == "suspended":
            st = "suspended"
        elif not r["token_hash"]:
            st = "waiting_token"
        elif r["last_seen"] and t - r["last_seen"] <= HEARTBEAT_TTL:
            st = "online"
        else:
            st = "offline"
        return {
            "id": r["id"],
            "address": r["address"],
            "label": r["label"],
            "status": st,
            "location_id": r["location_id"],
            "location_name": r["location_name"],
            "country": r["country"],
            "price": r["price"],
            "token_prefix": r["token_prefix"],
            "last_seen": r["last_seen"],
            "agent_info": r["agent_info"],
            "next_bill": r["next_bill"],
            "created": r["created"],
            "owner": r["owner"],
        }

    def _get_ip(self, user, ip_id):
        row = self.db.execute(self._IP_SQL + " WHERE i.id=?", (ip_id,)).fetchone()
        if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
            raise ApiError(404, "IPv4 not found")
        return self._view(row)

    # ---------- auth ----------
    @locked
    def login(self, username, password):
        row = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row or not check_password(password, row["pass_hash"]):
            raise ApiError(401, "Invalid username or password")
        raw = secrets.token_urlsafe(32)
        self.db.execute("DELETE FROM sessions WHERE expires<?", (now(),))
        self.db.execute(
            "INSERT INTO sessions(token_hash, user_id, expires) VALUES(?,?,?)",
            (sha(raw), row["id"], now() + SESSION_TTL),
        )
        return raw

    @locked
    def logout(self, raw):
        if raw:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?", (sha(raw),))
        return {"ok": True}

    @locked
    def user_from_session(self, raw):
        if not raw:
            return None
        return self.db.execute(
            """SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash=? AND s.expires>?""",
            (sha(raw), now()),
        ).fetchone()

    @locked
    def me(self, user):
        row = self.db.execute(
            "SELECT id, username, role, balance FROM users WHERE id=?", (user["id"],)
        ).fetchone()
        return dict(row)

    # ---------- locations ----------
    @locked
    def public_locations(self):
        rows = self.db.execute(
            "SELECT id, name, country, price FROM locations WHERE enabled=1 ORDER BY country, name"
        ).fetchall()
        return [dict(r) for r in rows]

    @locked
    def admin_locations(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM locations ORDER BY id").fetchall()]

    @locked
    def add_location(self, body):
        name = str(body.get("name", "")).strip()[:60]
        country = str(body.get("country", "")).strip().upper()
        if not name:
            raise ApiError(400, "Name is required")
        if not re.fullmatch(r"[A-Z]{2}", country):
            raise ApiError(400, "Country must be a 2-letter code, e.g. IN")
        try:
            net = ipaddress.ip_network(str(body.get("cidr", "")).strip(), strict=True)
        except ValueError:
            raise ApiError(400, "Invalid pool. Use a network address such as 103.10.4.0/24")
        if net.version != 4 or not (16 <= net.prefixlen <= 30):
            raise ApiError(400, "Pool must be an IPv4 network between /16 and /30")
        price = as_int(body.get("price"), "Price", 1, 10_000_000)
        self.db.execute(
            "INSERT INTO locations(name, country, cidr, price, enabled) VALUES(?,?,?,?,1)",
            (name, country, str(net), price),
        )
        return {"ok": True}

    @locked
    def toggle_location(self, loc_id):
        cur = self.db.execute("UPDATE locations SET enabled = 1 - enabled WHERE id=?", (loc_id,))
        if cur.rowcount == 0:
            raise ApiError(404, "Location not found")
        return {"ok": True}

    # ---------- IPv4 ----------
    @locked
    def create_ip(self, user, body):
        loc_id = as_int(body.get("location_id"), "location_id", 1)
        label = str(body.get("label", "")).strip()[:40]
        with self.tx():
            loc = self.db.execute(
                "SELECT * FROM locations WHERE id=? AND enabled=1", (loc_id,)
            ).fetchone()
            if not loc:
                raise ApiError(404, "Location not available")
            bal = self.db.execute(
                "SELECT balance FROM users WHERE id=?", (user["id"],)
            ).fetchone()["balance"]
            if bal < loc["price"]:
                raise ApiError(402, f"Insufficient balance: need ₹{loc['price']}, you have ₹{bal}")
            used = {
                r["address"]
                for r in self.db.execute(
                    "SELECT address FROM ips WHERE location_id=? AND status!='released'", (loc_id,)
                )
            }
            addr = None
            for host in ipaddress.ip_network(loc["cidr"]).hosts():
                if str(host) not in used:
                    addr = str(host)
                    break
            if not addr:
                raise ApiError(409, "No free IPv4 left in this location")
            cur = self.db.execute(
                """INSERT INTO ips(user_id, location_id, address, label, status, next_bill, created)
                   VALUES(?,?,?,?,'active',?,?)""",
                (user["id"], loc_id, addr, label, now() + BILL_PERIOD, now()),
            )
            new_id = cur.lastrowid
            self.db.execute("UPDATE users SET balance=balance-? WHERE id=?", (loc["price"], user["id"]))
            self._ledger(user["id"], -loc["price"], f"IPv4 {addr} ({loc['name']}) first month")
        return self._get_ip(user, new_id)

    @locked
    def list_ips(self, user):
        rows = self.db.execute(
            self._IP_SQL + " WHERE i.user_id=? AND i.status!='released' ORDER BY i.id DESC",
            (user["id"],),
        ).fetchall()
        return [self._view(r) for r in rows]

    @locked
    def get_ip(self, user, ip_id):
        return self._get_ip(user, ip_id)

    @locked
    def rotate_token(self, user, ip_id):
        ip = self._get_ip(user, ip_id)
        if ip["status"] == "released":
            raise ApiError(409, "This IPv4 is released")
        raw = "ip4_" + secrets.token_urlsafe(32)
        self.db.execute(
            "UPDATE ips SET token_hash=?, token_prefix=?, last_seen=0 WHERE id=?",
            (sha(raw), raw[:9], ip_id),
        )
        return {"token": raw, "ip": self._get_ip(user, ip_id)}

    @locked
    def release_ip(self, user, ip_id):
        self._get_ip(user, ip_id)  # ownership check
        self.db.execute(
            "UPDATE ips SET status='released', token_hash=NULL WHERE id=?", (ip_id,)
        )
        return self._get_ip(user, ip_id)

    @locked
    def admin_ips(self):
        rows = self.db.execute(self._IP_SQL + " WHERE i.status!='released' ORDER BY i.id DESC").fetchall()
        return [self._view(r) for r in rows]

    # ---------- agent ----------
    @locked
    def heartbeat(self, raw_token, info):
        row = self.db.execute(self._IP_SQL + " WHERE i.token_hash=?", (sha(raw_token),)).fetchone()
        if not row or row["status"] == "released":
            raise ApiError(401, "Unknown or revoked token")
        if row["status"] == "suspended":
            return {"ok": True, "action": "remove", "reason": "suspended", "address": row["address"]}
        self.db.execute(
            "UPDATE ips SET last_seen=?, agent_info=? WHERE id=?",
            (now(), json.dumps(info)[:300], row["id"]),
        )
        return {"ok": True, "action": "keep", "address": row["address"], "prefix": 32}

    # ---------- users & wallet ----------
    @locked
    def admin_users(self):
        return [dict(r) for r in self.db.execute(
            "SELECT id, username, role, balance, created FROM users ORDER BY id").fetchall()]

    @locked
    def admin_create_user(self, body):
        username = str(body.get("username", "")).strip()
        pw = str(body.get("password", ""))
        role = body.get("role", "user")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            raise ApiError(400, "Username must be 3-32 characters: letters, digits, . _ -")
        if len(pw) < 8:
            raise ApiError(400, "Password must be at least 8 characters")
        if role not in ("user", "admin"):
            raise ApiError(400, "Role must be user or admin")
        balance = as_int(body.get("balance", 0), "Balance", 0, 1_000_000_000)
        try:
            with self.tx():
                self._insert_user(username, pw, role, balance)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Username already exists")
        return {"ok": True}

    @locked
    def admin_credit(self, user_id, body):
        amount = as_int(body.get("amount"), "Amount", 1, 1_000_000_000)
        with self.tx():
            if not self.db.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone():
                raise ApiError(404, "User not found")
            self.db.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, user_id))
            self._ledger(user_id, amount, "Admin credit")
            self._bill_due()  # reactivates suspended IPv4s the balance now covers
        return {"ok": True}

    @locked
    def bill_due(self):
        with self.tx():
            self._bill_due()
        return {"ok": True}

    def _bill_due(self):
        t = now()
        rows = self.db.execute(
            """SELECT i.id, i.user_id, i.status, i.address, l.price, l.name
               FROM ips i JOIN locations l ON l.id = i.location_id
               WHERE i.status IN ('active','suspended') AND i.next_bill <= ?""",
            (t,),
        ).fetchall()
        for r in rows:
            bal = self.db.execute(
                "SELECT balance FROM users WHERE id=?", (r["user_id"],)
            ).fetchone()["balance"]
            if bal >= r["price"]:
                self.db.execute(
                    "UPDATE users SET balance=balance-? WHERE id=?", (r["price"], r["user_id"])
                )
                self._ledger(r["user_id"], -r["price"], f"IPv4 {r['address']} renewal ({r['name']})")
                self.db.execute(
                    "UPDATE ips SET status='active', next_bill=? WHERE id=?", (t + BILL_PERIOD, r["id"])
                )
            elif r["status"] == "active":
                self.db.execute("UPDATE ips SET status='suspended' WHERE id=?", (r["id"],))


def billing_loop(panel):
    while True:
        try:
            panel.bill_due()
        except Exception as e:  # keep the loop alive no matter what
            print("billing error:", repr(e), flush=True)
        time.sleep(60)


# ---------- routing ----------
ROUTES = []


def route(method, pattern, level):
    """level: 0 = public, 1 = logged-in user, 2 = admin."""
    def deco(fn):
        ROUTES.append((method, re.compile(pattern + "$"), level, fn))
        return fn
    return deco


@route("GET", r"/api/me", 1)
def _me(p, u, b):
    return p.me(u)


@route("GET", r"/api/locations", 1)
def _locs(p, u, b):
    return p.public_locations()


@route("GET", r"/api/ips", 1)
def _ips(p, u, b):
    return p.list_ips(u)


@route("POST", r"/api/ips", 1)
def _create(p, u, b):
    return p.create_ip(u, b)


@route("GET", r"/api/ips/(\d+)", 1)
def _get(p, u, b, i):
    return p.get_ip(u, int(i))


@route("POST", r"/api/ips/(\d+)/token", 1)
def _token(p, u, b, i):
    return p.rotate_token(u, int(i))


@route("POST", r"/api/ips/(\d+)/release", 1)
def _release(p, u, b, i):
    return p.release_ip(u, int(i))


@route("POST", r"/api/agent/heartbeat", 0)
def _hb(p, u, b):
    info = {"hostname": str(b.get("hostname", ""))[:64], "version": str(b.get("version", ""))[:16]}
    return p.heartbeat(str(b.get("token", "")), info)


@route("GET", r"/api/admin/users", 2)
def _ausers(p, u, b):
    return p.admin_users()


@route("POST", r"/api/admin/users", 2)
def _acreate(p, u, b):
    return p.admin_create_user(b)


@route("POST", r"/api/admin/users/(\d+)/credit", 2)
def _acredit(p, u, b, i):
    return p.admin_credit(int(i), b)


@route("GET", r"/api/admin/locations", 2)
def _alocs(p, u, b):
    return p.admin_locations()


@route("POST", r"/api/admin/locations", 2)
def _aloc_add(p, u, b):
    return p.add_location(b)


@route("POST", r"/api/admin/locations/(\d+)/toggle", 2)
def _aloc_tog(p, u, b, i):
    return p.toggle_location(int(i))


@route("GET", r"/api/admin/ips", 2)
def _aips(p, u, b):
    return p.admin_ips()


class Handler(BaseHTTPRequestHandler):
    server_version = "HeroIPv4"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, ctype, payload, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, code, data, extra=None):
        self._send(code, "application/json", json.dumps(data).encode(), extra)

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Bad Content-Length")
        if n > 65536:
            raise ApiError(413, "Body too large")
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise ApiError(400, "Invalid JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object expected")
        return data

    def _session(self):
        try:
            morsel = cookies.SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        except cookies.CookieError:
            return None
        return morsel.value if morsel else None

    def _dispatch(self, method):
        p = self.server.panel
        path = urlparse(self.path).path
        if method == "GET" and path in ("/", "/index.html"):
            return self._send(200, "text/html; charset=utf-8", PAGE.encode())
        if method == "GET" and path == "/healthz":
            return self._json(200, {"ok": True})
        if not path.startswith("/api/"):
            raise ApiError(404, "Not found")
        if method == "POST" and "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ApiError(415, "Content-Type must be application/json")
        body = self._read_body() if method == "POST" else {}
        secure = "; Secure" if self.server.secure_cookie else ""

        if method == "POST" and path == "/api/login":
            raw = p.login(str(body.get("username", "")), str(body.get("password", "")))
            return self._json(200, {"ok": True}, [(
                "Set-Cookie",
                f"{COOKIE}={raw}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}{secure}")])
        if method == "POST" and path == "/api/logout":
            p.logout(self._session())
            return self._json(200, {"ok": True}, [(
                "Set-Cookie", f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure}")])

        for m, rx, level, fn in ROUTES:
            if m != method:
                continue
            mt = rx.match(path)
            if not mt:
                continue
            user = None
            if level >= 1:
                user = p.user_from_session(self._session())
                if not user:
                    raise ApiError(401, "Login required")
                if level == 2 and user["role"] != "admin":
                    raise ApiError(403, "Admin only")
            return self._json(200, fn(p, user, body, *mt.groups()))
        raise ApiError(404, "Not found")

    def _handle(self, method):
        try:
            self._dispatch(method)
        except ApiError as e:
            self._json(e.code, {"error": e.msg})
        except Exception as e:
            print("internal error:", repr(e), flush=True)
            self._json(500, {"error": "Internal error"})

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HERO CLOUD · IPv4</title>
<style>
:root{--bg:#0b0d12;--card:#141823;--line:#222a3a;--txt:#e7ebf3;--muted:#8b95a7;--acc:#4f8cff;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:16px;padding:14px 22px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.brand{font-weight:800;letter-spacing:.5px}.brand span{color:var(--acc)}
nav button{background:none;color:var(--muted);padding:6px 10px;border-radius:8px}
nav button.on{color:var(--txt);background:var(--card)}
.sp{flex:1}.muted{color:var(--muted)}
main{max-width:1000px;margin:24px auto;padding:0 18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:18px}
h3{margin:0 0 12px;font-size:16px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,select{background:#0e1220;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;min-width:0}
button{background:var(--acc);color:#fff;border:0;border-radius:9px;padding:9px 14px;cursor:pointer;font-weight:600}
button:disabled{opacity:.5;cursor:default}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}
button.danger{background:var(--bad)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}
tr.click{cursor:pointer}tr.click:hover{background:#0e1220}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#253049;color:var(--muted)}
.badge.online{background:rgba(34,197,94,.15);color:var(--ok)}
.badge.offline,.badge.waiting_token{background:rgba(245,158,11,.15);color:var(--warn)}
.badge.suspended,.badge.released{background:rgba(239,68,68,.15);color:var(--bad)}
.big{font-size:24px;font-weight:800;font-family:ui-monospace,Menlo,Consolas,monospace}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:14px 0}
pre{background:#0a0d14;border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.tok{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--ok)}
.warn{color:var(--warn)}
#login{max-width:340px;margin:12vh auto}
.hide{display:none!important}
@media(max-width:640px){.grid{grid-template-columns:1fr}}
</style></head>
<body>
<div id="login" class="card hide">
 <div class="brand" style="font-size:20px;margin-bottom:14px">HERO CLOUD <span>IPv4</span></div>
 <div class="row" style="flex-direction:column;align-items:stretch">
  <input id="lu" placeholder="Username" autocomplete="username">
  <input id="lp" type="password" placeholder="Password" autocomplete="current-password">
  <button id="lbtn">Sign in</button>
  <div id="lerr" class="warn"></div>
 </div>
</div>
<div id="app" class="hide">
<header>
 <div class="brand">HERO CLOUD <span>IPv4</span></div>
 <nav><button data-tab="ips" class="on">IPv4</button><button data-tab="admin" id="tabAdmin" class="hide">Admin</button></nav>
 <div class="sp"></div>
 <div class="muted">Balance: <b id="bal">₹0</b></div>
 <div class="muted" id="uname"></div>
 <button class="ghost" id="logout">Logout</button>
</header>
<main id="main"></main>
</div>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=t=>t?new Date(t*1000).toLocaleString():'—';
let me=null, cur={tab:'ips',view:'list'}, tokens={};
async function api(method,url,body){
  const opt={method,credentials:'same-origin',headers:{}};
  if(method!=='GET'){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body||{});}
  const r=await fetch(url,opt);
  let d={}; try{d=await r.json()}catch(e){}
  if(!r.ok) throw new Error(d.error||('Error '+r.status));
  return d;
}
const act=fn=>async()=>{try{await fn()}catch(e){alert(e.message)}};
function showLogin(){ $('#app').classList.add('hide'); $('#login').classList.remove('hide'); }
async function refreshMe(){ me=await api('GET','/api/me'); $('#bal').textContent='₹'+me.balance; $('#uname').textContent=me.username; $('#tabAdmin').classList.toggle('hide', me.role!=='admin'); }
async function boot(){
  try{ await refreshMe(); } catch(e){ showLogin(); return; }
  $('#login').classList.add('hide'); $('#app').classList.remove('hide');
  go('ips');
}
$('#lbtn').onclick=async()=>{
  $('#lerr').textContent='';
  try{ await api('POST','/api/login',{username:$('#lu').value.trim(),password:$('#lp').value}); $('#lp').value=''; await boot(); }
  catch(e){ $('#lerr').textContent=e.message; }
};
$('#lp').onkeydown=e=>{ if(e.key==='Enter') $('#lbtn').click(); };
$('#logout').onclick=act(async()=>{ await api('POST','/api/logout',{}); tokens={}; showLogin(); });
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>go(b.dataset.tab));
function go(tab){
  cur={tab,view:'list'};
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===tab));
  (tab==='admin'?renderAdmin():renderList()).catch(e=>alert(e.message));
}

async function renderList(){
  cur={tab:'ips',view:'list'};
  const locs=await api('GET','/api/locations');
  $('#main').innerHTML=`
   <div class="card"><h3>Create IPv4</h3>
    <div class="row">
     <select id="loc" style="min-width:260px">${locs.map(l=>`<option value="${l.id}">${esc(l.country)} · ${esc(l.name)} — ₹${l.price}/mo</option>`).join('')}</select>
     <input id="label" placeholder="Label (optional)" maxlength="40">
     <button id="createBtn" ${locs.length?'':'disabled'}>Create IPv4</button>
    </div>
    <p class="muted">${locs.length?'The address is picked automatically from the chosen location. The first month is charged now, then every 30 days.':'No location is available yet. Ask the admin to add one.'}</p>
   </div>
   <div class="card"><h3>My IPv4</h3><div id="tbl"></div></div>`;
  $('#createBtn').onclick=act(async()=>{
    const ip=await api('POST','/api/ips',{location_id:+$('#loc').value,label:$('#label').value});
    await refreshMe(); openDetail(ip.id);
  });
  await refreshTable();
}
async function refreshTable(){
  const ips=await api('GET','/api/ips');
  const el=$('#tbl'); if(!el) return;
  el.innerHTML = ips.length ? `<table><thead><tr><th>IPv4</th><th>Location</th><th>Status</th><th>Next renewal</th></tr></thead><tbody>${ips.map(i=>`<tr class="click" data-id="${i.id}"><td class="tok">${esc(i.address)}</td><td>${esc(i.country)} · ${esc(i.location_name)}${i.label?'<br><span class="muted">'+esc(i.label)+'</span>':''}</td><td><span class="badge ${i.status}">${esc(i.status.replace('_',' '))}</span></td><td>${fmt(i.next_bill)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No IPv4 yet.</p>';
  el.querySelectorAll('tr[data-id]').forEach(tr=>tr.onclick=()=>openDetail(+tr.dataset.id));
}
function openDetail(id){ cur={tab:'ips',view:'detail',id}; renderDetail().catch(e=>alert(e.message)); }
async function renderDetail(){
  const ip=await api('GET','/api/ips/'+cur.id);
  const tok=tokens[ip.id];
  const cmd=`sudo python3 ipv4_agent.py --panel ${location.origin} --token ${tok||'PASTE_TOKEN_HERE'} --iface eth0 --apply`;
  $('#main').innerHTML=`
   <button class="ghost" id="back">← Back to IPv4 list</button>
   <div class="card" style="margin-top:14px">
     <div class="big">${esc(ip.address)} <span class="badge ${ip.status}">${esc(ip.status.replace('_',' '))}</span></div>
     <p class="muted">${esc(ip.country)} · ${esc(ip.location_name)}${ip.label?' · '+esc(ip.label):''}</p>
     <div class="grid">
       <div><b>Billing</b><br>₹${ip.price}/month · next renewal ${fmt(ip.next_bill)}</div>
       <div><b>VPS last heartbeat</b><br>${ip.last_seen?fmt(ip.last_seen):'never'}${ip.agent_info?'<br><span class="muted">'+esc(ip.agent_info)+'</span>':''}</div>
     </div>
     ${ip.status==='suspended'?'<p class="warn">Suspended because the balance is too low. It returns automatically once the balance covers the renewal.</p>':''}
   </div>
   ${ip.status==='released'?'<div class="card"><p class="muted">This IPv4 was released.</p></div>':`
   <div class="card">
     <h3>Connect to your VPS</h3>
     <p class="muted">Create a token, then run the agent on the VPS with it. The IPv4 stays ONLINE while the VPS keeps sending heartbeats (every 20 seconds).</p>
     <div class="row"><button id="tok">${ip.token_prefix?'Rotate token':'Create token'}</button>${ip.token_prefix?`<span class="muted">Current token starts with ${esc(ip.token_prefix)}… (full token is shown only once)</span>`:''}</div>
     ${tok?`<p class="tok" style="margin-top:14px">Your token (copy it now):</p><pre>${esc(tok)}</pre><div class="row"><button class="ghost" id="copyTok">Copy token</button><button class="ghost" id="copyCmd">Copy VPS command</button></div><pre>${esc(cmd)}</pre>`:''}
   </div>
   <div class="card"><h3>Danger zone</h3><button class="danger" id="rel">Release IPv4</button> <span class="muted">Removes the address. No refund for the current period.</span></div>`}`;
  $('#back').onclick=()=>go('ips');
  const on=(id,f)=>{const e=$('#'+id); if(e) e.onclick=act(f);};
  on('tok', async()=>{
    if(ip.token_prefix && !confirm('Rotating disconnects the old token. Continue?')) return;
    const r=await api('POST',`/api/ips/${ip.id}/token`,{}); tokens[ip.id]=r.token; renderDetail();
  });
  on('copyTok', ()=>navigator.clipboard.writeText(tok));
  on('copyCmd', ()=>navigator.clipboard.writeText(cmd));
  on('rel', async()=>{
    if(!confirm('Release '+ip.address+'? It will be removed from the VPS.')) return;
    await api('POST',`/api/ips/${ip.id}/release`,{}); delete tokens[ip.id]; await refreshMe(); go('ips');
  });
}

async function renderAdmin(){
  cur={tab:'admin',view:'list'};
  const [users,locs,ips]=await Promise.all([api('GET','/api/admin/users'),api('GET','/api/admin/locations'),api('GET','/api/admin/ips')]);
  $('#main').innerHTML=`
   <div class="card"><h3>Add location (IPv4 pool)</h3>
    <div class="row">
     <input id="ln" placeholder="Name e.g. Mumbai-1">
     <input id="lc" placeholder="IN" maxlength="2" style="width:80px">
     <input id="lcidr" placeholder="Pool e.g. 103.10.4.0/24" style="min-width:220px">
     <input id="lp" type="number" placeholder="₹ per month" min="1" style="width:150px">
     <button id="addLoc">Add location</button>
    </div>
    <p class="muted">The pool must be routed by your upstream provider to the VPS network. The panel only hands out addresses from pools you add here.</p>
   </div>
   <div class="card"><h3>Create user</h3>
    <div class="row">
     <input id="nu" placeholder="Username">
     <input id="np" type="password" placeholder="Password (8+ chars)">
     <select id="nr"><option value="user">user</option><option value="admin">admin</option></select>
     <input id="nb" type="number" placeholder="Starting balance ₹" min="0" style="width:170px">
     <button id="addUser">Create user</button>
    </div>
   </div>
   <div class="card"><h3>Locations</h3><table><thead><tr><th>Name</th><th>Country</th><th>Pool</th><th>₹/mo</th><th>State</th><th></th></tr></thead><tbody>
    ${locs.map(l=>`<tr><td>${esc(l.name)}</td><td>${esc(l.country)}</td><td class="tok">${esc(l.cidr)}</td><td>${l.price}</td><td>${l.enabled?'<span class="badge online">enabled</span>':'<span class="badge released">disabled</span>'}</td><td><button class="ghost" data-tog="${l.id}">${l.enabled?'Disable':'Enable'}</button></td></tr>`).join('')||'<tr><td colspan="6" class="muted">None yet</td></tr>'}
   </tbody></table></div>
   <div class="card"><h3>Users & balances</h3><table><thead><tr><th>User</th><th>Role</th><th>Balance</th><th></th></tr></thead><tbody>
    ${users.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td>₹${u.balance}</td><td><button class="ghost" data-credit="${u.id}" data-name="${esc(u.username)}">Add balance</button></td></tr>`).join('')}
   </tbody></table></div>
   <div class="card"><h3>All IPv4</h3><table><thead><tr><th>IPv4</th><th>Owner</th><th>Location</th><th>Status</th><th>Next renewal</th></tr></thead><tbody>
    ${ips.map(i=>`<tr><td class="tok">${esc(i.address)}</td><td>${esc(i.owner)}</td><td>${esc(i.country)} · ${esc(i.location_name)}</td><td><span class="badge ${i.status}">${esc(i.status.replace('_',' '))}</span></td><td>${fmt(i.next_bill)}</td></tr>`).join('')||'<tr><td colspan="5" class="muted">None yet</td></tr>'}
   </tbody></table></div>`;
  $('#addLoc').onclick=act(async()=>{
    await api('POST','/api/admin/locations',{name:$('#ln').value,country:$('#lc').value,cidr:$('#lcidr').value,price:+$('#lp').value});
    renderAdmin();
  });
  $('#addUser').onclick=act(async()=>{
    await api('POST','/api/admin/users',{username:$('#nu').value,password:$('#np').value,role:$('#nr').value,balance:+($('#nb').value||0)});
    renderAdmin();
  });
  document.querySelectorAll('[data-tog]').forEach(b=>b.onclick=act(async()=>{
    await api('POST',`/api/admin/locations/${b.dataset.tog}/toggle`,{}); renderAdmin();
  }));
  document.querySelectorAll('[data-credit]').forEach(b=>b.onclick=act(async()=>{
    const a=+prompt('Amount to add for '+b.dataset.name+' (₹)','');
    if(!a) return;
    await api('POST',`/api/admin/users/${b.dataset.credit}/credit`,{amount:a}); renderAdmin();
  }));
}

setInterval(async()=>{
  if($('#app').classList.contains('hide')) return;
  try{
    if(cur.view==='detail') await renderDetail();
    else if(cur.tab==='ips') await refreshTable();
    await refreshMe();
  }catch(e){ if(/Login required/.test(e.message)) showLogin(); }
},5000);

boot();
</script></body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="HERO CLOUD IPv4 panel")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--db", default="ipv4_panel.db")
    ap.add_argument("--secure-cookie", action="store_true", help="set when served over HTTPS")
    a = ap.parse_args()

    panel = Panel(a.db, os.environ.get("ADMIN_USER"), os.environ.get("ADMIN_PASS"))
    threading.Thread(target=billing_loop, args=(panel,), daemon=True).start()

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.panel = panel
    srv.secure_cookie = a.secure_cookie
    print(f"HERO CLOUD IPv4 panel on http://{a.host}:{a.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
