#!/usr/bin/env python3
"""HERO CLOUD - IPv4 Panel (single file, Python 3.9+, standard library only).

Start:
  ADMIN_USER=admin ADMIN_PASS='change-me-123' python3 ipv4_panel.py --host 0.0.0.0 --port 4000 --db ipv4.db

Flow:
  1. Admin adds a node (location) with an IPv4 pool, e.g. 103.10.4.0/24, and a price per day.
  2. User registers / logs in, opens Create IPv4, enters a name, picks a node and days.
     Clicking Generate IPv4 allocates an address automatically and takes the price from the wallet.
  3. The IPv4 page shows an install command. Run it on the VPS (one line).
  4. The VPS agent enrolls with the one-time token, the address is added to the VPS, and the
     IPv4 turns ONLINE while heartbeats keep arriving. Traffic counters are recorded.
  5. When the days end, the IPv4 expires and the agent removes the address.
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
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DAY_CHOICES = [1, 3, 7, 14, 30, 60, 90, 180, 365]
SESSION_TTL = 7 * 86400
INSTALL_TOKEN_TTL = 7 * 86400   # install command validity (also capped by the IPv4 expiry)
HEARTBEAT_TTL = 90              # no heartbeat for this long => offline
SAMPLE_KEEP = 2 * 86400         # traffic samples kept for 48 h
PBKDF2_ITER = 200_000
COOKIE = "h4s"
LOGIN_WINDOW = 600
LOGIN_MAX_FAILS = 5

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  email TEXT NOT NULL DEFAULT '',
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
CREATE TABLE IF NOT EXISTS nodes (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT NOT NULL,
  cidr TEXT NOT NULL,
  price_per_day INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ips (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  node_id INTEGER NOT NULL REFERENCES nodes(id),
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',      -- active | expired | released
  days INTEGER NOT NULL,
  paid INTEGER NOT NULL,
  install_token TEXT,                           -- one-time; NULL once used
  install_expires INTEGER NOT NULL DEFAULT 0,
  agent_hash TEXT,                              -- hash of the agent secret
  last_seen INTEGER NOT NULL DEFAULT 0,
  agent_info TEXT NOT NULL DEFAULT '',
  local_ip TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL,
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ips_node ON ips(node_id, status);
CREATE INDEX IF NOT EXISTS ips_agent ON ips(agent_hash);
CREATE TABLE IF NOT EXISTS traffic (
  id INTEGER PRIMARY KEY,
  ip_id INTEGER NOT NULL REFERENCES ips(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  rx INTEGER NOT NULL,
  tx INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_ip ON traffic(ip_id, ts);
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount INTEGER NOT NULL,
  kind TEXT NOT NULL,
  note TEXT NOT NULL,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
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
    if isinstance(v, bool):
        raise ApiError(400, f"{name} must be a whole number")
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ApiError(400, f"{name} must be a whole number")
    if (lo is not None and n < lo) or (hi is not None and n > hi):
        raise ApiError(400, f"{name} is out of range")
    return n


def opt_int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def locked(fn):
    @functools.wraps(fn)
    def wrapper(self, *a, **k):
        with self.lock:
            return fn(self, *a, **k)
    return wrapper


class Panel:
    _IP_SQL = """SELECT i.*, n.name AS node_name, n.country AS country,
                        n.price_per_day AS price_per_day, u.username AS owner
                 FROM ips i
                 JOIN nodes n ON n.id = i.node_id
                 JOIN users u ON u.id = i.user_id"""

    def __init__(self, db_path, admin_user, admin_pass):
        self.lock = threading.RLock()
        self.fails = {}
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('registration_open','1')")
        if not self.db.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
            pw = admin_pass or secrets.token_urlsafe(12)
            self._insert_user(admin_user or "admin", "", pw, "admin", 0)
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

    def _insert_user(self, username, email, pw, role, balance):
        self.db.execute(
            "INSERT INTO users(username,email,pass_hash,role,balance,created) VALUES(?,?,?,?,?,?)",
            (username, email, hash_password(pw), role, balance, now()),
        )

    def _txn(self, user_id, amount, kind, note):
        self.db.execute(
            "INSERT INTO transactions(user_id,amount,kind,note,created) VALUES(?,?,?,?,?)",
            (user_id, amount, kind, note, now()),
        )

    def _get_setting(self, key):
        r = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def _allocate(self, node):
        used = {r["address"] for r in self.db.execute(
            "SELECT address FROM ips WHERE node_id=? AND status='active'", (node["id"],))}
        for host in ipaddress.ip_network(node["cidr"]).hosts():
            if str(host) not in used:
                return str(host)
        raise ApiError(409, "No free IPv4 left on this node")

    def _view(self, r):
        t = now()
        recent = bool(r["agent_hash"]) and bool(r["last_seen"]) and t - r["last_seen"] <= HEARTBEAT_TTL
        if r["status"] == "released":
            state = "released"
        elif r["status"] == "expired":
            state = "expired"
        elif not r["agent_hash"]:
            state = "waiting"
        elif recent:
            state = "online"
        else:
            state = "offline"
        install_active = bool(r["install_token"]) and r["install_expires"] > t
        try:
            info = json.loads(r["agent_info"] or "{}")
        except ValueError:
            info = {}
        return {
            "id": r["id"],
            "name": r["name"],
            "address": r["address"],
            "status": state,
            "node_id": r["node_id"],
            "node_name": r["node_name"],
            "country": r["country"],
            "price_per_day": r["price_per_day"],
            "days": r["days"],
            "paid": r["paid"],
            "created": r["created"],
            "expires_at": r["expires_at"],
            "days_left": max(0, (r["expires_at"] - t) // 86400),
            "last_seen": r["last_seen"],
            "local_ip": r["local_ip"],
            "agent": info,
            "owner": r["owner"],
            "user_id": r["user_id"],
            "install_path": f"/i/{r['install_token']}.sh" if install_active else None,
            "install_expires": r["install_expires"] if install_active else 0,
        }

    def _get_ip(self, actor, ip_id):
        row = self.db.execute(self._IP_SQL + " WHERE i.id=?", (ip_id,)).fetchone()
        if not row or (actor["role"] != "admin" and row["user_id"] != actor["id"]):
            raise ApiError(404, "IPv4 not found")
        return self._view(row)

    def _new_session(self, user_id):
        raw = secrets.token_urlsafe(32)
        self.db.execute("DELETE FROM sessions WHERE expires<?", (now(),))
        self.db.execute("INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)",
                        (sha(raw), user_id, now() + SESSION_TTL))
        return raw

    # ---------- public ----------
    @locked
    def config(self):
        return {"registration_open": self._get_setting("registration_open") == "1", "days": DAY_CHOICES}

    @locked
    def register(self, body):
        if self._get_setting("registration_open") != "1":
            raise ApiError(403, "Registration is closed")
        username = str(body.get("username", "")).strip()
        email = str(body.get("email", "")).strip()[:120]
        pw = str(body.get("password", ""))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            raise ApiError(400, "Username: 3-32 characters, letters, digits, . _ -")
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise ApiError(400, "Email looks invalid")
        if len(pw) < 8:
            raise ApiError(400, "Password must be at least 8 characters")
        try:
            with self.tx():
                self._insert_user(username, email, pw, "user", 0)
                uid = self.db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
                raw = self._new_session(uid)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Username already taken")
        return raw

    @locked
    def login(self, body):
        username = str(body.get("username", "")).strip()
        t = now()
        recent = [x for x in self.fails.get(username, []) if t - x < LOGIN_WINDOW]
        if len(recent) >= LOGIN_MAX_FAILS:
            raise ApiError(429, "Too many failed attempts. Wait 10 minutes and try again.")
        row = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row or not check_password(str(body.get("password", "")), row["pass_hash"]):
            recent.append(t)
            self.fails[username] = recent
            raise ApiError(401, "Invalid username or password")
        self.fails.pop(username, None)
        return self._new_session(row["id"])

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
            """SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
               WHERE s.token_hash=? AND s.expires>?""", (sha(raw), now())).fetchone()

    @locked
    def install_script(self, token, panel_url):
        if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+", panel_url):
            raise ApiError(400, "Bad panel URL")
        row = self.db.execute("SELECT * FROM ips WHERE install_token=?", (token,)).fetchone()
        if not row or row["status"] != "active" or row["install_expires"] <= now():
            raise ApiError(404, "Install command is invalid, used or expired")
        name = f"ipv4-agent-ip{row['id']}"
        with open(os.path.join(HERE, "install_agent.sh.tpl"), encoding="utf-8") as f:
            tpl = f.read()
        return (tpl.replace("__PANEL__", panel_url)
                   .replace("__TOKEN__", token)
                   .replace("__NAME__", name))

    @locked
    def enroll(self, token, body):
        row = self.db.execute("SELECT * FROM ips WHERE install_token=?", (token,)).fetchone()
        t = now()
        if not row or row["status"] != "active" or row["install_expires"] <= t:
            raise ApiError(401, "Install token is invalid, already used or expired")
        secret = "ag_" + secrets.token_urlsafe(32)
        self.db.execute(
            """UPDATE ips SET agent_hash=?, install_token=NULL, install_expires=0,
                              last_seen=?, agent_info=? WHERE id=?""",
            (sha(secret), t, json.dumps({"hostname": str(body.get("hostname", ""))[:64],
                                         "version": str(body.get("version", ""))[:16]}), row["id"]))
        return {"agent_secret": secret, "address": row["address"]}

    @locked
    def heartbeat(self, secret, body):
        row = self.db.execute(self._IP_SQL + " WHERE i.agent_hash=?", (sha(secret),)).fetchone()
        if not row:
            raise ApiError(401, "Unknown or revoked agent")
        t = now()
        if row["status"] != "active":
            return {"ok": True, "action": "remove", "reason": row["status"], "address": row["address"]}
        local = str(body.get("local_ip", ""))[:45]
        self.db.execute(
            "UPDATE ips SET last_seen=?, agent_info=?, local_ip=? WHERE id=?",
            (t, json.dumps({"hostname": str(body.get("hostname", ""))[:64],
                            "version": str(body.get("version", ""))[:16]}), local, row["id"]))
        rx, tx = opt_int(body.get("rx")), opt_int(body.get("tx"))
        if rx is not None and tx is not None:
            self.db.execute("INSERT INTO traffic(ip_id,ts,rx,tx) VALUES(?,?,?,?)", (row["id"], t, rx, tx))
        return {"ok": True, "action": "keep", "address": row["address"], "prefix": 32}

    # ---------- user ----------
    @locked
    def me(self, user):
        row = self.db.execute("SELECT id,username,email,role,balance FROM users WHERE id=?",
                              (user["id"],)).fetchone()
        return dict(row)

    @locked
    def change_password(self, user, body):
        row = self.db.execute("SELECT pass_hash FROM users WHERE id=?", (user["id"],)).fetchone()
        if not check_password(str(body.get("old", "")), row["pass_hash"]):
            raise ApiError(400, "Current password is wrong")
        new = str(body.get("new", ""))
        if len(new) < 8:
            raise ApiError(400, "New password must be at least 8 characters")
        self.db.execute("UPDATE users SET pass_hash=? WHERE id=?", (hash_password(new), user["id"]))
        return {"ok": True}

    @locked
    def public_nodes(self):
        used = {r["node_id"]: r["c"] for r in self.db.execute(
            "SELECT node_id, COUNT(*) AS c FROM ips WHERE status='active' GROUP BY node_id")}
        out = []
        for n in self.db.execute("SELECT * FROM nodes WHERE enabled=1 ORDER BY country,name"):
            total = max(0, ipaddress.ip_network(n["cidr"]).num_addresses - 2)
            out.append({"id": n["id"], "name": n["name"], "country": n["country"],
                        "price_per_day": n["price_per_day"],
                        "free": max(0, total - used.get(n["id"], 0))})
        return out

    @locked
    def create_ip(self, actor, body):
        target = actor["id"]
        if body.get("user_id") not in (None, "") and actor["role"] == "admin":
            target = as_int(body.get("user_id"), "user_id", 1)
        days = as_int(body.get("days"), "Days")
        if days not in DAY_CHOICES:
            raise ApiError(400, "Days must be one of " + ", ".join(map(str, DAY_CHOICES)))
        name = str(body.get("name", "")).strip()[:40] or "IPv4"
        node_id = as_int(body.get("node_id"), "node_id", 1)
        with self.tx():
            node = self.db.execute("SELECT * FROM nodes WHERE id=? AND enabled=1", (node_id,)).fetchone()
            if not node:
                raise ApiError(404, "Node not available")
            user = self.db.execute("SELECT id, balance FROM users WHERE id=?", (target,)).fetchone()
            if not user:
                raise ApiError(404, "User not found")
            cost = days * node["price_per_day"]
            if user["balance"] < cost:
                raise ApiError(402, f"Insufficient balance: need ₹{cost}, balance is ₹{user['balance']}")
            addr = self._allocate(node)
            t = now()
            expires = t + days * 86400
            cur = self.db.execute(
                """INSERT INTO ips(user_id,node_id,name,address,status,days,paid,install_token,
                                   install_expires,expires_at,created)
                   VALUES(?,?,?,?,'active',?,?,?,?,?,?)""",
                (target, node_id, name, addr, days, cost, "ip4i_" + secrets.token_urlsafe(24),
                 min(t + INSTALL_TOKEN_TTL, expires), expires, t))
            new_id = cur.lastrowid
            self.db.execute("UPDATE users SET balance=balance-? WHERE id=?", (cost, target))
            self._txn(target, -cost, "purchase", f"{name} · {addr} · {days} day(s) · {node['name']}")
        return {"ip": self._get_ip(actor, new_id)}

    @locked
    def list_ips(self, actor):
        rows = self.db.execute(
            self._IP_SQL + " WHERE i.user_id=? AND i.status!='released' ORDER BY i.id DESC",
            (actor["id"],)).fetchall()
        return [self._view(r) for r in rows]

    @locked
    def get_ip(self, actor, ip_id):
        return self._get_ip(actor, ip_id)

    @locked
    def rotate_install(self, actor, ip_id):
        ip = self._get_ip(actor, ip_id)
        if ip["status"] in ("released", "expired"):
            raise ApiError(409, "This IPv4 is not active")
        t = now()
        self.db.execute("UPDATE ips SET install_token=?, install_expires=? WHERE id=?",
                        ("ip4i_" + secrets.token_urlsafe(24), min(t + INSTALL_TOKEN_TTL, ip["expires_at"]), ip_id))
        return {"ip": self._get_ip(actor, ip_id)}

    @locked
    def release_ip(self, actor, ip_id):
        self._get_ip(actor, ip_id)
        self.db.execute("UPDATE ips SET status='released', install_token=NULL, install_expires=0, "
                        "agent_hash=NULL WHERE id=?", (ip_id,))
        return {"ip": self._get_ip(actor, ip_id)}

    @locked
    def traffic(self, actor, ip_id, rng):
        self._get_ip(actor, ip_id)
        t = now()
        span = 1800 if rng == "live" else 86400
        rows = self.db.execute("SELECT ts,rx,tx FROM traffic WHERE ip_id=? AND ts>=? ORDER BY ts",
                               (ip_id, t - span)).fetchall()
        pts, buckets = [], {}
        for a, b in zip(rows, rows[1:]):
            dt, drx, dtx = b["ts"] - a["ts"], b["rx"] - a["rx"], b["tx"] - a["tx"]
            if dt <= 0 or drx < 0 or dtx < 0:   # counter reset (agent restarted / reboot)
                continue
            pts.append({"t": b["ts"], "down": drx / dt, "up": dtx / dt})
            hour = b["ts"] // 3600 * 3600
            bk = buckets.setdefault(hour, [0, 0])
            bk[0] += drx
            bk[1] += dtx
        out = {
            "range": rng,
            "total_down": sum(v[0] for v in buckets.values()),
            "total_up": sum(v[1] for v in buckets.values()),
            "peak_down": max((p["down"] for p in pts), default=0),
            "peak_up": max((p["up"] for p in pts), default=0),
        }
        if rng == "live":
            out["points"] = pts[-180:]
        else:
            out["buckets"] = [{"t": h, "down": v[0], "up": v[1]} for h, v in sorted(buckets.items())]
        return out

    @locked
    def traffic_summary(self, actor):
        out = []
        for ip in self.list_ips(actor):
            d = self.traffic(actor, ip["id"], "day")
            out.append({"id": ip["id"], "name": ip["name"], "address": ip["address"], "status": ip["status"],
                        "down": d["total_down"], "up": d["total_up"],
                        "peak_down": d["peak_down"], "peak_up": d["peak_up"]})
        return out

    @locked
    def transactions(self, actor, body):
        uid = actor["id"]
        if actor["role"] == "admin" and body.get("user_id"):
            uid = as_int(body.get("user_id"), "user_id", 1)
        limit = min(200, as_int(body.get("limit", 50), "limit", 1, 200))
        rows = self.db.execute(
            "SELECT id,amount,kind,note,created FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT ?",
            (uid, limit)).fetchall()
        return [dict(r) for r in rows]

    # ---------- nodes ----------
    @locked
    def admin_nodes(self):
        used = {r["node_id"]: r["c"] for r in self.db.execute(
            "SELECT node_id, COUNT(*) AS c FROM ips WHERE status='active' GROUP BY node_id")}
        out = []
        for n in self.db.execute("SELECT * FROM nodes ORDER BY id"):
            d = dict(n)
            d["used"] = used.get(n["id"], 0)
            d["total"] = max(0, ipaddress.ip_network(n["cidr"]).num_addresses - 2)
            out.append(d)
        return out

    @locked
    def add_node(self, body):
        name = str(body.get("name", "")).strip()[:60]
        country = str(body.get("country", "")).strip().upper()
        if not name:
            raise ApiError(400, "Node name is required")
        if not re.fullmatch(r"[A-Z]{2}", country):
            raise ApiError(400, "Country must be a 2-letter code, e.g. IN")
        try:
            net = ipaddress.ip_network(str(body.get("cidr", "")).strip(), strict=True)
        except ValueError:
            raise ApiError(400, "Pool must be a network like 103.10.4.0/24")
        if net.version != 4 or not (16 <= net.prefixlen <= 30):
            raise ApiError(400, "Pool must be IPv4 /16 to /30")
        price = as_int(body.get("price_per_day"), "Price per day", 1, 1_000_000)
        self.db.execute("INSERT INTO nodes(name,country,cidr,price_per_day,enabled,created) VALUES(?,?,?,?,1,?)",
                        (name, country, str(net), price, now()))
        return {"ok": True}

    @locked
    def toggle_node(self, node_id):
        cur = self.db.execute("UPDATE nodes SET enabled=1-enabled WHERE id=?", (node_id,))
        if cur.rowcount == 0:
            raise ApiError(404, "Node not found")
        return {"ok": True}

    # ---------- admin ----------
    @locked
    def admin_stats(self):
        q = lambda sql: self.db.execute(sql).fetchone()[0]  # noqa: E731
        return {
            "users": q("SELECT COUNT(*) FROM users"),
            "active_ips": q("SELECT COUNT(*) FROM ips WHERE status='active'"),
            "online_ips": q("SELECT COUNT(*) FROM ips WHERE status='active' AND agent_hash IS NOT NULL "
                            f"AND last_seen>={now() - HEARTBEAT_TTL}"),
            "nodes": q("SELECT COUNT(*) FROM nodes WHERE enabled=1"),
            "revenue": -q("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE kind='purchase'"),
            "credits": q("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE kind='credit'"),
        }

    @locked
    def admin_users(self):
        return [dict(r) for r in self.db.execute(
            "SELECT id,username,email,role,balance,created FROM users ORDER BY id")]

    @locked
    def admin_create_user(self, body):
        username = str(body.get("username", "")).strip()
        email = str(body.get("email", "")).strip()[:120]
        pw = str(body.get("password", ""))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            raise ApiError(400, "Username: 3-32 characters, letters, digits, . _ -")
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise ApiError(400, "Email looks invalid")
        if len(pw) < 8:
            raise ApiError(400, "Password must be at least 8 characters")
        try:
            with self.tx():
                self._insert_user(username, email, pw, "user", 0)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Username already taken")
        return {"ok": True}

    @locked
    def admin_credit(self, user_id, body):
        amount = as_int(body.get("amount"), "Amount", 1, 1_000_000_000)
        with self.tx():
            if not self.db.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone():
                raise ApiError(404, "User not found")
            self.db.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, user_id))
            self._txn(user_id, amount, "credit", "Balance added by admin")
        return {"ok": True}

    @locked
    def set_role(self, user_id, body):
        role = body.get("role")
        if role not in ("user", "admin"):
            raise ApiError(400, "Role must be user or admin")
        with self.tx():
            if role == "user":
                admins = self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
                cur_role = self.db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
                if cur_role and cur_role["role"] == "admin" and admins <= 1:
                    raise ApiError(409, "At least one admin must remain")
            cur = self.db.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
            if cur.rowcount == 0:
                raise ApiError(404, "User not found")
        return {"ok": True}

    @locked
    def admin_ips(self):
        rows = self.db.execute(self._IP_SQL + " WHERE i.status!='released' ORDER BY i.id DESC").fetchall()
        return [self._view(r) for r in rows]

    @locked
    def get_settings(self):
        return {"registration_open": self._get_setting("registration_open") == "1"}

    @locked
    def set_settings(self, body):
        if "registration_open" in body:
            self.db.execute("UPDATE settings SET value=? WHERE key='registration_open'",
                            ("1" if body["registration_open"] else "0",))
        return self.get_settings()

    # ---------- agent / maintenance ----------
    @locked
    def maintenance(self):
        t = now()
        with self.tx():
            self.db.execute("UPDATE ips SET status='expired' WHERE status='active' AND expires_at<=?", (t,))
            self.db.execute("UPDATE ips SET install_token=NULL, install_expires=0 "
                            "WHERE install_token IS NOT NULL AND install_expires<=?", (t,))
            self.db.execute("DELETE FROM traffic WHERE ts<?", (t - SAMPLE_KEEP,))


def maintenance_loop(panel):
    while True:
        try:
            panel.maintenance()
        except Exception as e:  # keep running no matter what
            print("maintenance error:", repr(e), flush=True)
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


@route("POST", r"/api/me/password", 1)
def _pw(p, u, b):
    return p.change_password(u, b)


@route("GET", r"/api/nodes", 1)
def _nodes(p, u, b):
    return p.public_nodes()


@route("GET", r"/api/ips", 1)
def _ips(p, u, b):
    return p.list_ips(u)


@route("POST", r"/api/ips", 1)
def _create(p, u, b):
    return p.create_ip(u, b)


@route("GET", r"/api/ips/(\d+)", 1)
def _get(p, u, b, i):
    return p.get_ip(u, int(i))


@route("GET", r"/api/ips/(\d+)/traffic", 1)
def _traffic(p, u, b, i):
    rng = "live" if b.get("range") == "live" else "day"
    return p.traffic(u, int(i), rng)


@route("POST", r"/api/ips/(\d+)/rotate", 1)
def _rotate(p, u, b, i):
    return p.rotate_install(u, int(i))


@route("POST", r"/api/ips/(\d+)/release", 1)
def _release(p, u, b, i):
    return p.release_ip(u, int(i))


@route("GET", r"/api/traffic/summary", 1)
def _tsum(p, u, b):
    return p.traffic_summary(u)


@route("GET", r"/api/transactions", 1)
def _tx(p, u, b):
    return p.transactions(u, b)


@route("POST", r"/api/agent/enroll", 0)
def _enroll(p, u, b):
    return p.enroll(str(b.get("install_token", "")), b)


@route("POST", r"/api/agent/heartbeat", 0)
def _hb(p, u, b):
    return p.heartbeat(str(b.get("agent_secret", "")), b)


@route("GET", r"/api/admin/stats", 2)
def _astats(p, u, b):
    return p.admin_stats()


@route("GET", r"/api/admin/nodes", 2)
def _anodes(p, u, b):
    return p.admin_nodes()


@route("POST", r"/api/admin/nodes", 2)
def _anode_add(p, u, b):
    return p.add_node(b)


@route("POST", r"/api/admin/nodes/(\d+)/toggle", 2)
def _anode_tog(p, u, b, i):
    return p.toggle_node(int(i))


@route("GET", r"/api/admin/users", 2)
def _ausers(p, u, b):
    return p.admin_users()


@route("POST", r"/api/admin/users", 2)
def _auser_add(p, u, b):
    return p.admin_create_user(b)


@route("POST", r"/api/admin/users/(\d+)/credit", 2)
def _acredit(p, u, b, i):
    return p.admin_credit(int(i), b)


@route("POST", r"/api/admin/users/(\d+)/role", 2)
def _arole(p, u, b, i):
    return p.set_role(int(i), b)


@route("GET", r"/api/admin/ips", 2)
def _aips(p, u, b):
    return p.admin_ips()


@route("GET", r"/api/admin/settings", 2)
def _aset(p, u, b):
    return p.get_settings()


@route("POST", r"/api/admin/settings", 2)
def _aset_post(p, u, b):
    return p.set_settings(b)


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

    def _file(self, name, ctype):
        try:
            with open(os.path.join(HERE, name), "rb") as f:
                self._send(200, ctype, f.read())
        except OSError:
            raise ApiError(404, "Not found")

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

    def _panel_url(self):
        env = os.environ.get("PUBLIC_URL", "").rstrip("/")
        if env:
            return env
        proto = "https" if (self.headers.get("X-Forwarded-Proto", "") == "https"
                            or self.server.secure_cookie) else "http"
        return f"{proto}://{self.headers.get('Host', '127.0.0.1:4000')}"

    def _dispatch(self, method):
        p = self.server.panel
        parsed = urlparse(self.path)
        path = parsed.path
        if method == "GET":
            if path in ("/", "/index.html"):
                return self._send(200, "text/html; charset=utf-8", PAGE.encode())
            if path == "/healthz":
                return self._json(200, {"ok": True})
            m = re.fullmatch(r"/i/([A-Za-z0-9_\-]{10,120})\.sh", path)
            if m:
                return self._send(200, "text/plain; charset=utf-8",
                                  p.install_script(m.group(1), self._panel_url()).encode())
            if path == "/agent/ipv4_agent.py":
                return self._file("ipv4_agent.py", "text/x-python; charset=utf-8")
        if not path.startswith("/api/"):
            raise ApiError(404, "Not found")
        if method == "POST" and "application/json" not in (self.headers.get("Content-Type") or ""):
            raise ApiError(415, "Content-Type must be application/json")
        if method == "GET":
            body = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        else:
            body = self._read_body()
        secure = "; Secure" if self.server.secure_cookie else ""

        if method == "GET" and path == "/api/config":
            return self._json(200, p.config())
        if method == "POST" and path in ("/api/login", "/api/register"):
            raw = p.login(body) if path == "/api/login" else p.register(body)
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
:root{--bg:#0a0b0f;--side:#0d0f14;--card:#12151c;--line:#1f2430;--txt:#e8ecf4;--muted:#8a94a7;--acc:#4f8cff;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--down:#5b9dff;--up:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--acc);text-decoration:none}
h1{font-size:24px;margin:0}h3{margin:0 0 12px;font-size:15px}
.brand{font-weight:800;letter-spacing:.5px}.brand span{color:var(--acc)}
.muted{color:var(--muted)}.small{font-size:12px}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.ok{color:var(--ok)}.sp{flex:1}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.between{justify-content:space-between}
.app{display:flex;min-height:100vh}
.side{width:240px;background:var(--side);border-right:1px solid var(--line);padding:16px 12px;position:sticky;top:0;height:100vh;overflow:auto;display:flex;flex-direction:column}
.side .sect{font-size:11px;letter-spacing:1px;color:var(--muted);margin:16px 10px 6px;text-transform:uppercase}
.side a{display:block;color:var(--txt);padding:8px 12px;border-radius:9px;margin:2px 0}
.side a:hover{background:#161a23}.side a.on{background:#1a2030;font-weight:600}
.side-foot{margin-top:auto;display:flex;align-items:center;justify-content:space-between;gap:8px;border-top:1px solid var(--line);padding-top:12px}
.side-head{padding:6px 10px 14px}
.main{flex:1;min-width:0}
.top{display:flex;gap:12px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:5}
.crumbs{color:var(--muted)}.crumbs b{color:var(--txt)}
.bal{background:var(--card);border:1px solid var(--line);border-radius:999px;padding:4px 12px}
.page{padding:18px;max-width:1120px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:16px}
.card.narrow{max-width:560px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px}
.stat small,.lbl{color:var(--muted);font-size:12px;display:block;margin-bottom:6px}
.stat b{font-size:22px}
.big{font-size:20px;font-weight:700;margin:6px 0}
.tile{background:#0e1118;border:1px solid var(--line);border-radius:12px;padding:14px}
.tile b{font-size:26px;display:block}.tile.down b{color:var(--down)}.tile.up b{color:var(--up)}
input,select{background:#0c0f16;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;min-width:0;width:100%}
label{display:block;margin-bottom:12px;color:var(--muted);font-size:12px}
label input,label select{margin-top:6px;color:var(--txt);font-size:14px}
button,.btn{background:var(--acc);color:#fff;border:0;border-radius:9px;padding:9px 14px;cursor:pointer;font-weight:600;font-size:13px;display:inline-block}
button:disabled{opacity:.45;cursor:default}
button.ghost,.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}
button.danger{background:var(--bad)}
button.tiny{padding:3px 8px;font-size:11px}
.wide{width:100%}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:6px}
.chip{background:#0c0f16;border:1px solid var(--line);color:var(--txt);padding:7px 12px}
.chip.on{background:var(--acc);border-color:var(--acc)}
.summary{display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:12px 0;margin:8px 0 14px}
.summary b{font-size:20px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}
tr.click{cursor:pointer}tr.click:hover{background:#0e1118}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700;background:#222838;color:var(--muted);vertical-align:middle;margin-left:6px}
.pill.online{background:rgba(34,197,94,.14);color:var(--ok)}
.pill.offline{background:rgba(245,158,11,.14);color:var(--warn)}
.pill.waiting{background:rgba(91,157,255,.14);color:var(--down)}
.pill.expired,.pill.released{background:rgba(239,68,68,.14);color:var(--bad)}
.head{display:flex;gap:12px;align-items:flex-start;flex-wrap:wrap;margin-bottom:16px}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.seg{display:inline-flex;background:#0c0f16;border:1px solid var(--line);border-radius:10px;padding:3px}
.seg button{background:transparent;color:var(--muted);padding:6px 12px}
.seg button.on{background:#1d2433;color:var(--txt)}
.cmd{display:flex;gap:10px;align-items:center;background:#070910;border:1px solid var(--line);border-radius:10px;padding:12px;margin-top:10px}
.cmd code{flex:1;overflow:auto;white-space:nowrap;color:var(--ok);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.chart{width:100%;height:160px;display:block;margin-top:8px}
.fill-down{fill:rgba(91,157,255,.18)}.stroke-down{fill:none;stroke:var(--down);stroke-width:2}
.fill-up{fill:rgba(245,158,11,.14)}.stroke-up{fill:none;stroke:var(--up);stroke-width:2}
.bar-down{fill:var(--down)}.bar-up{fill:var(--up)}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;margin-top:4px}
.legend{display:flex;gap:18px;font-size:12px;margin-bottom:6px}
.legend .down{color:var(--down)}.legend .up{color:var(--up)}
.empty{color:var(--muted);padding:26px 0;text-align:center;font-size:13px}
.auth{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:380px;padding:26px}
.tabs{display:flex;gap:6px;margin:14px 0 18px}
.tabs button{flex:1;background:transparent;color:var(--muted);border:1px solid var(--line)}
.tabs button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.err{color:var(--bad);font-size:13px;min-height:18px;margin-top:6px}
#toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);background:#1a1f2b;border:1px solid var(--line);padding:10px 16px;border-radius:10px;display:none;z-index:50;max-width:90vw}
#toast.show{display:block}
.menu{display:none}
@media(max-width:900px){
 .side{position:fixed;left:-260px;z-index:20;transition:left .2s;background:var(--side)}
 .side.open{left:0}
 .menu{display:inline-block}
 .grid3,.grid2,.stats{grid-template-columns:1fr}
}
</style></head>
<body>
<div id="root"></div>
<div id="toast"></div>
<script>
const $=(s,el=document)=>el.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtDate=t=>t?new Date(t*1000).toLocaleString():'—';
const fmtRel=t=>{ if(!t) return 'never'; const s=Math.round(Date.now()/1000-t); if(s<60) return s+' s ago'; if(s<3600) return Math.round(s/60)+' min ago'; return Math.round(s/3600)+' h ago'; };
const kbps=bps=>(bps*8/1000).toFixed(1)+' kbps';
const mb=b=>(b/1048576).toFixed(2)+' MB';
const pillLabel={online:'Online',offline:'Offline',waiting:'Waiting for VPS',expired:'Expired',released:'Released'};
const pill=s=>`<span class="pill ${s}">${pillLabel[s]||s}</span>`;
const STATE={me:null,cfg:{days:[1,3,7,14,30,60,90,180,365],registration_open:true},timer:null};

async function api(method,url,body){
  const opt={method,credentials:'same-origin',headers:{}};
  if(method!=='GET'){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body||{});}
  const r=await fetch(url,opt);
  let d={}; try{d=await r.json()}catch(e){}
  if(!r.ok) throw new Error(d.error||('Error '+r.status));
  return d;
}
let toastT=null;
function toast(msg,ok){ const t=$('#toast'); t.textContent=msg; t.style.borderColor=ok===false?'#ef4444':'#2a3346'; t.classList.add('show'); clearTimeout(toastT); toastT=setTimeout(()=>t.classList.remove('show'),3200); }
const act=fn=>async(ev)=>{ try{ await fn(ev); }catch(e){ toast(e.message,false); } };
function copyText(txt){
  if(navigator.clipboard && window.isSecureContext){ return navigator.clipboard.writeText(txt).then(()=>toast('Copied')); }
  const ta=document.createElement('textarea'); ta.value=txt; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); toast('Copied'); }catch(e){ toast('Copy failed, select the text manually',false); }
  ta.remove();
}
async function loadMe(){ try{ STATE.me=await api('GET','/api/me'); }catch(e){ STATE.me=null; } }
async function loadCfg(){ try{ STATE.cfg=await api('GET','/api/config'); }catch(e){} }

function go(h){ location.hash=h; }
function isAdmin(){ return STATE.me && STATE.me.role==='admin'; }

function renderAuth(mode){
  clearInterval(STATE.timer);
  const open=STATE.cfg.registration_open;
  $('#root').innerHTML=`<div class="auth"><div class="card auth-card">
    <div class="brand" style="font-size:20px">HERO CLOUD <span>IPv4</span></div>
    <div class="muted small">Public IPv4 for your VPS</div>
    <div class="tabs"><button data-m="login" class="${mode==='login'?'on':''}">Sign in</button><button data-m="register" class="${mode==='register'?'on':''}">Create account</button></div>
    ${mode==='login'?`
      <label>Username<input id="lu" autocomplete="username"></label>
      <label>Password<input id="lp" type="password" autocomplete="current-password"></label>
      <button class="wide" id="lgo">Sign in</button>`
    :`${open?`
      <label>Username<input id="ru" placeholder="3-32 letters, digits, . _ -"></label>
      <label>Email (optional)<input id="re"></label>
      <label>Password<input id="rp" type="password" placeholder="at least 8 characters"></label>
      <button class="wide" id="rgo">Create account</button>`
      :'<p class="muted">Registration is currently closed. Ask the admin for an account.</p>'}`}
    <div class="err" id="aerr"></div></div></div>`;
  document.querySelectorAll('[data-m]').forEach(b=>b.onclick=()=>renderAuth(b.dataset.m));
  const doneAuth=async()=>{ await loadMe(); go('overview'); render(); };
  if(mode==='login'){
    const submit=async()=>{ $('#aerr').textContent=''; try{ await api('POST','/api/login',{username:$('#lu').value.trim(),password:$('#lp').value}); await doneAuth(); }catch(e){ $('#aerr').textContent=e.message; } };
    $('#lgo').onclick=submit; $('#lp').onkeydown=e=>{ if(e.key==='Enter') submit(); };
  }else if(open){
    $('#rgo').onclick=async()=>{ $('#aerr').textContent=''; try{ await api('POST','/api/register',{username:$('#ru').value.trim(),email:$('#re').value.trim(),password:$('#rp').value}); await doneAuth(); }catch(e){ $('#aerr').textContent=e.message; } };
  }
}

function route(){ const h=(location.hash||'#/overview').replace(/^#\/?/,'').split('/'); return h; }

async function render(){
  clearInterval(STATE.timer);
  if(!STATE.me){ return renderAuth('login'); }
  const [sec,id]=route();
  const key= sec==='admin' && id ? 'admin/'+id : sec;
  const crumb={overview:'Overview',ips:'Public IPv4',create:'Create IPv4',traffic:'Traffic',nodes:'Nodes',billing:'Billing',settings:'Settings','admin':'Admin · Dashboard','admin/nodes':'Admin · Nodes','admin/users':'Admin · Users','admin/ips':'Admin · All IPv4','admin/settings':'Admin · Settings'}[key] || 'Overview';
  const link=(h,label)=>`<a href="#/${h}" class="${key===h?'on':''}">${label}</a>`;
  $('#root').innerHTML=`<div class="app">
   <aside class="side" id="side">
     <div class="side-head"><div class="brand">HERO CLOUD <span>IPv4</span></div></div>
     <div class="sect">Public IPv4</div>
     ${link('overview','Overview')}${link('ips','My IPv4')}${link('create','Create IPv4')}${link('traffic','Traffic')}
     <div class="sect">Nodes</div>
     ${link('nodes','Locations')}
     <div class="sect">Account</div>
     ${link('billing','Billing')}${link('settings','Settings')}
     ${isAdmin()?`<div class="sect">Admin</div>${link('admin','Dashboard')}${link('admin/nodes','Nodes')}${link('admin/users','Users')}${link('admin/ips','All IPv4')}${link('admin/settings','Panel settings')}`:''}
     <div class="side-foot"><div><b>${esc(STATE.me.username)}</b><div class="muted small">${esc(STATE.me.role)}</div></div><button class="ghost tiny" id="logout">Log out</button></div>
   </aside>
   <div class="main">
     <div class="top"><button class="ghost menu" id="menu">☰</button><div class="crumbs">HERO CLOUD / <b>${esc(crumb)}</b></div><div class="sp"></div><div class="bal">Balance <b>₹${STATE.me.balance}</b></div></div>
     <div class="page" id="page"></div>
   </div></div>`;
  $('#menu').onclick=()=>$('#side').classList.toggle('open');
  $('#logout').onclick=act(async()=>{ await api('POST','/api/logout',{}); STATE.me=null; go('overview'); render(); });
  const el=$('#page');
  try{
    if(sec==='overview') await pageOverview(el);
    else if(sec==='ips') id? await pageIp(el,id) : await pageIps(el);
    else if(sec==='create') await pageCreate(el);
    else if(sec==='traffic') await pageTraffic(el);
    else if(sec==='nodes') await pageNodes(el);
    else if(sec==='billing') await pageBilling(el);
    else if(sec==='settings') await pageSettings(el);
    else if(sec==='admin' && !isAdmin()) el.innerHTML='<p class="muted">Admin only.</p>';
    else if(sec==='admin' && id==='nodes') await pageAdminNodes(el);
    else if(sec==='admin' && id==='users') await pageAdminUsers(el);
    else if(sec==='admin' && id==='ips') await pageAdminIps(el);
    else if(sec==='admin' && id==='settings') await pageAdminSettings(el);
    else if(sec==='admin') await pageAdminDash(el);
    else el.innerHTML='<p class="muted">Page not found.</p>';
  }catch(e){ el.innerHTML=`<div class="card"><p class="warn">${esc(e.message)}</p></div>`; }
}

function bindRows(el){ el.querySelectorAll('[data-go]').forEach(r=>r.onclick=()=>go(r.dataset.go)); }
function ipTable(list){
  if(!list.length) return '<p class="muted">No IPv4 yet. Create your first one.</p>';
  return `<table><thead><tr><th>Name</th><th>IPv4</th><th>Node</th><th>Status</th><th>Expires</th></tr></thead><tbody>
  ${list.map(i=>`<tr class="click" data-go="ips/${i.id}"><td>${esc(i.name)}</td><td class="mono">${esc(i.address)}</td><td>${esc(i.country)} · ${esc(i.node_name)}</td><td>${pill(i.status)}</td><td>${fmtDate(i.expires_at)}<div class="muted small">${i.days_left} day(s) left</div></td></tr>`).join('')}
  </tbody></table>`;
}
function txTable(list){
  if(!list.length) return '<p class="muted">No transactions yet.</p>';
  return `<table><thead><tr><th>When</th><th>Type</th><th>Note</th><th>Amount</th></tr></thead><tbody>
  ${list.map(t=>`<tr><td>${fmtDate(t.created)}</td><td>${esc(t.kind)}</td><td>${esc(t.note)}</td><td class="${t.amount<0?'warn':'ok'}">${t.amount<0?'-':'+'}₹${Math.abs(t.amount)}</td></tr>`).join('')}
  </tbody></table>`;
}
const stat=(label,val)=>`<div class="stat"><small>${label}</small><b>${val}</b></div>`;

async function pageOverview(el){
  const draw=async()=>{
    const [ips,tx]=await Promise.all([api('GET','/api/ips'),api('GET','/api/transactions?limit=5')]);
    await loadMe();
    const active=ips.filter(i=>i.status!=='expired');
    const online=ips.filter(i=>i.status==='online').length;
    const soon=ips.filter(i=>i.status!=='expired'&&i.days_left<=3).length;
    el.innerHTML=`
      <div class="stats">${stat('Balance','₹'+STATE.me.balance)}${stat('Active IPv4',active.length)}${stat('Online now',online)}${stat('Expiring in 3 days',soon)}</div>
      <div class="card"><div class="row between"><h3>Your IPv4</h3><a class="btn" href="#/create">Create IPv4</a></div>${ipTable(ips.slice(0,8))}</div>
      <div class="card"><h3>Recent transactions</h3>${txTable(tx)}</div>`;
    bindRows(el);
  };
  await draw(); STATE.timer=setInterval(()=>draw().catch(()=>{}),10000);
}

async function pageIps(el){
  const draw=async()=>{
    const ips=await api('GET','/api/ips');
    el.innerHTML=`<div class="card"><div class="row between"><h3>My IPv4</h3><a class="btn" href="#/create">+ Create IPv4</a></div>${ipTable(ips)}</div>`;
    bindRows(el);
  };
  await draw(); STATE.timer=setInterval(()=>draw().catch(()=>{}),10000);
}

async function pageCreate(el){
  const [nodes,users]=await Promise.all([api('GET','/api/nodes'), isAdmin()?api('GET','/api/admin/users'):Promise.resolve(null)]);
  const days=STATE.cfg.days;
  let pick=7;
  el.innerHTML=`<div class="card narrow">
    <h3>Create IPv4</h3>
    <label>Name<input id="cname" maxlength="40" placeholder="e.g. web-server-1"></label>
    <label>Node<select id="cnode">${nodes.length?nodes.map(n=>`<option value="${n.id}" data-price="${n.price_per_day}" ${n.free<=0?'disabled':''}>${esc(n.country)} · ${esc(n.name)} — ₹${n.price_per_day}/day · ${n.free} free</option>`).join(''):'<option value="">No node available</option>'}</select></label>
    <div class="lbl">Duration</div>
    <div class="chips" id="cdays">${days.map(d=>`<button type="button" class="chip ${d===pick?'on':''}" data-d="${d}">${d} day${d>1?'s':''}</button>`).join('')}</div>
    ${users?`<label style="margin-top:12px">Assign to user<select id="cuser">${users.map(u=>`<option value="${u.id}" ${u.id===STATE.me.id?'selected':''}>${esc(u.username)} (₹${u.balance})</option>`).join('')}</select></label>`:''}
    <div class="summary"><span class="muted">Total</span><b id="ctotal">₹0</b></div>
    <button class="wide" id="cgo" ${nodes.length?'':'disabled'}>Generate IPv4</button>
    <p class="muted small">The address is picked automatically from the node. The amount is taken from the balance now.</p>
  </div>`;
  const update=()=>{ const o=$('#cnode').selectedOptions[0]; const price=o&&o.dataset.price?+o.dataset.price:0; $('#ctotal').textContent='₹'+(price*pick); };
  el.querySelectorAll('#cdays .chip').forEach(c=>c.onclick=()=>{ pick=+c.dataset.d; el.querySelectorAll('#cdays .chip').forEach(x=>x.classList.toggle('on',x===c)); update(); });
  $('#cnode').onchange=update; update();
  $('#cgo').onclick=act(async()=>{
    const body={name:$('#cname').value.trim()||'IPv4',node_id:+$('#cnode').value,days:pick};
    if(users) body.user_id=+$('#cuser').value;
    const r=await api('POST','/api/ips',body);
    await loadMe(); toast('IPv4 generated: '+r.ip.address); go('ips/'+r.ip.id);
  });
}

async function pageIp(el,id){
  const draw=async()=>{
    const [ip,live,day]=await Promise.all([api('GET',`/api/ips/${id}`),api('GET',`/api/ips/${id}/traffic?range=live`),api('GET',`/api/ips/${id}/traffic?range=day`)]);
    const cur=live.points.length?live.points[live.points.length-1]:{down:0,up:0};
    const active=ip.status!=='released'&&ip.status!=='expired';
    const cmd=ip.install_path?`curl -fsSL ${location.origin}${ip.install_path} | sudo bash`:'';
    const backend=ip.status==='online'?'<span class="ok">● Connected</span>':`<span class="muted">● ${ip.status==='waiting'?'Waiting for VPS':'Disconnected'}</span>`;
    el.innerHTML=`
      <div class="head">
        <div><h1>${esc(ip.name)} ${pill(ip.status)}</h1>
        <div class="muted mono small">#${ip.id} · ${esc(ip.country)} · ${esc(ip.node_name)} · created ${fmtDate(ip.created)}</div></div>
        <div class="sp"></div>
        <div class="actions">
          ${cmd?'<button class="ghost" id="copycmd">Copy install command</button>':''}
          ${active?'<button class="ghost" id="rot">Reinstall</button><button class="danger" id="rel">Release</button>':''}
        </div>
      </div>
      <div class="grid3">
        <div class="card"><div class="lbl">Public IP ${ip.status==='online'?'<span class="ok">● Reachable</span>':'<span class="muted">● Not reachable</span>'}</div>
          <div class="big mono">${esc(ip.address)} <button class="ghost tiny" data-copy="${esc(ip.address)}">Copy</button></div>
          <div class="muted small">The address your visitors use</div></div>
        <div class="card"><div class="lbl">Node <span class="${ip.status!=='released'?'ok':'muted'}">● ${ip.status!=='released'?'Online':'Released'}</span></div>
          <div class="big">${esc(ip.node_name)}</div><div class="muted small">${esc(ip.country)}</div></div>
        <div class="card"><div class="lbl">Backend IP ${backend}</div>
          <div class="big mono">${esc(ip.local_ip||'—')}</div><div class="muted small">Last heartbeat ${fmtRel(ip.last_seen)}</div></div>
      </div>
      <div class="card">
        <div class="row between"><h3>Live bandwidth</h3><span class="muted small">refreshes every 5 s</span></div>
        <div class="grid2">
          <div class="tile down"><small class="muted">↓ Download</small><b>${kbps(cur.down)}</b></div>
          <div class="tile up"><small class="muted">↑ Upload</small><b>${kbps(cur.up)}</b></div>
        </div>
        ${chartSVG(live.points)}
        <p class="muted small">Live throughput is an estimate from the last 30 minutes. Totals are exact.</p>
      </div>
      <div class="card">
        <div class="row between"><h3>History (24 h)</h3><span class="muted small mono">${mb(day.total_down+day.total_up)} transferred</span></div>
        <div class="legend"><span class="down">↓ Download peak ${kbps(day.peak_down)}</span><span class="up">↑ Upload peak ${kbps(day.peak_up)}</span></div>
        ${barsSVG(day.buckets)}
      </div>
      <div class="grid2">
        <div class="card"><h3>Plan</h3>
          <p>Expires <b>${fmtDate(ip.expires_at)}</b> (${ip.days_left} day(s) left)</p>
          <p>Paid ₹${ip.paid} for ${ip.days} day(s) at ₹${ip.price_per_day}/day</p></div>
        <div class="card"><h3>Addresses and status</h3>
          <p>Public: <span class="mono">${esc(ip.address)}</span></p>
          <p>VPS: <span class="mono">${esc((ip.agent&&ip.agent.hostname)||'—')}</span> · agent ${esc((ip.agent&&ip.agent.version)||'—')}</p></div>
      </div>
      <div class="card">
        <div class="row between"><h3>Install on your VPS</h3>
          <div class="seg"><button class="on">Linux</button><button disabled title="Coming soon">Windows (soon)</button></div></div>
        <p class="muted small">Run this on the VPS that should own the address. It needs root, python3 (3.9+), curl and iproute2 on a systemd Linux.</p>
        ${cmd?`<div class="cmd"><code id="cmdtext">${esc(cmd)}</code><button class="ghost" id="copycmd2">Copy</button></div>
               <p class="muted small">Token expires ${fmtDate(ip.install_expires)} and works once. <a href="#" id="rot2">Generate a new one</a></p>`
             :`<p class="muted">No active install command.</p>${active?'<button id="rot3">Generate install command</button>':''}`}
      </div>`;
    const bindCopy=()=>{ const c=$('#copycmd')||$('#copycmd2'); if(c) c.onclick=()=>copyText(cmd); };
    bindCopy();
    el.querySelectorAll('[data-copy]').forEach(b=>b.onclick=()=>copyText(b.dataset.copy));
    const rot=async()=>{ await api('POST',`/api/ips/${id}/rotate`,{}); toast('New install command ready'); await draw(); };
    ['rot','rot2','rot3'].forEach(x=>{ const b=$('#'+x); if(b) b.onclick=act(async(ev)=>{ ev.preventDefault&&ev.preventDefault(); await rot(); }); });
    const rel=$('#rel');
    if(rel) rel.onclick=act(async()=>{
      if(!confirm('Release '+ip.address+'? It will be removed from the VPS and cannot be restored.')) return;
      await api('POST',`/api/ips/${id}/release`,{}); await loadMe(); toast('Released'); go('ips');
    });
  };
  await draw(); STATE.timer=setInterval(()=>draw().catch(()=>{}),5000);
}

function chartSVG(pts){
  if(!pts||pts.length<2) return '<div class="empty">Waiting for samples from the VPS…</div>';
  const W=600,H=160,P=8;
  const max=Math.max(1,...pts.map(p=>Math.max(p.down,p.up)));
  const x=i=>P+(W-2*P)*i/(pts.length-1);
  const y=v=>H-P-(H-2*P)*v/max;
  const line=k=>pts.map((p,i)=>`${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(' ');
  const area=k=>`${x(0)},${H-P} ${line(k)} ${x(pts.length-1)},${H-P}`;
  return `<svg viewBox="0 0 ${W} ${H}" class="chart" preserveAspectRatio="none">
    <polygon points="${area('down')}" class="fill-down"/><polyline points="${line('down')}" class="stroke-down"/>
    <polygon points="${area('up')}" class="fill-up"/><polyline points="${line('up')}" class="stroke-up"/></svg>
    <div class="axis"><span>peak ${kbps(max)}</span><span>now</span></div>`;
}
function barsSVG(bk){
  if(!bk||!bk.length) return '<div class="empty">No traffic recorded in the last 24 hours.</div>';
  const W=600,H=140,P=6,n=bk.length,bw=(W-2*P)/n;
  const max=Math.max(1,...bk.map(b=>b.down+b.up));
  const bars=bk.map((b,i)=>{ const hd=(H-2*P)*b.down/max, hu=(H-2*P)*b.up/max, bx=P+i*bw+bw*0.15, w=bw*0.7;
    return `<rect x="${bx.toFixed(1)}" y="${(H-P-hd).toFixed(1)}" width="${w.toFixed(1)}" height="${hd.toFixed(1)}" class="bar-down"/><rect x="${bx.toFixed(1)}" y="${(H-P-hd-hu).toFixed(1)}" width="${w.toFixed(1)}" height="${hu.toFixed(1)}" class="bar-up"/>`; }).join('');
  const step=Math.max(1,Math.ceil(n/6));
  const lbl=bk.filter((_,i)=>i%step===0).map(b=>`<span>${new Date(b.t*1000).getHours()}:00</span>`).join('');
  return `<svg viewBox="0 0 ${W} ${H}" class="chart" preserveAspectRatio="none">${bars}</svg><div class="axis">${lbl}</div>`;
}

async function pageTraffic(el){
  const draw=async()=>{
    const list=await api('GET','/api/traffic/summary');
    el.innerHTML=`<div class="card"><h3>Traffic · last 24 hours</h3>
      ${list.length?`<table><thead><tr><th>Name</th><th>IPv4</th><th>Status</th><th>Download</th><th>Upload</th><th>Peak ↓</th><th>Peak ↑</th></tr></thead><tbody>
      ${list.map(i=>`<tr class="click" data-go="ips/${i.id}"><td>${esc(i.name)}</td><td class="mono">${esc(i.address)}</td><td>${pill(i.status)}</td><td>${mb(i.down)}</td><td>${mb(i.up)}</td><td>${kbps(i.peak_down)}</td><td>${kbps(i.peak_up)}</td></tr>`).join('')}
      </tbody></table>`:'<p class="muted">No IPv4 yet.</p>'}</div>`;
    bindRows(el);
  };
  await draw(); STATE.timer=setInterval(()=>draw().catch(()=>{}),15000);
}

async function pageNodes(el){
  const nodes=await api('GET','/api/nodes');
  el.innerHTML=`<div class="card"><h3>Locations</h3>
    ${nodes.length?`<table><thead><tr><th>Location</th><th>Country</th><th>Price / day</th><th>Free addresses</th><th></th></tr></thead><tbody>
    ${nodes.map(n=>`<tr><td>${esc(n.name)}</td><td>${esc(n.country)}</td><td>₹${n.price_per_day}</td><td>${n.free}</td><td><a class="btn" href="#/create">Create here</a></td></tr>`).join('')}
    </tbody></table>`:'<p class="muted">No location is open right now.</p>'}</div>`;
}

async function pageBilling(el){
  const tx=await api('GET','/api/transactions?limit=200');
  el.innerHTML=`<div class="stats">${stat('Balance','₹'+STATE.me.balance)}</div>
    <div class="card"><h3>Transactions</h3>${txTable(tx)}</div>
    <p class="muted small">To add balance, contact the admin. Payment gateways can be connected later.</p>`;
}

async function pageSettings(el){
  el.innerHTML=`<div class="card narrow"><h3>Account</h3>
    <p>Username: <b>${esc(STATE.me.username)}</b></p>
    <p>Email: ${esc(STATE.me.email||'—')}</p>
    <h3 style="margin-top:18px">Change password</h3>
    <label>Current password<input id="po" type="password"></label>
    <label>New password (8+)<input id="pn" type="password"></label>
    <button id="pgo">Update password</button></div>`;
  $('#pgo').onclick=act(async()=>{ await api('POST','/api/me/password',{old:$('#po').value,new:$('#pn').value}); $('#po').value=''; $('#pn').value=''; toast('Password updated'); });
}

async function pageAdminDash(el){
  const s=await api('GET','/api/admin/stats');
  el.innerHTML=`<div class="stats">${stat('Users',s.users)}${stat('Active IPv4',s.active_ips)}${stat('Online agents',s.online_ips)}${stat('Open nodes',s.nodes)}</div>
    <div class="stats">${stat('Revenue (₹)',s.revenue)}${stat('Balance added (₹)',s.credits)}</div>`;
}

async function pageAdminNodes(el){
  const draw=async()=>{
    const nodes=await api('GET','/api/admin/nodes');
    el.innerHTML=`
    <div class="card"><h3>Add node (IPv4 pool)</h3>
      <div class="row">
        <input id="nn" placeholder="Name e.g. Mumbai-2" style="max-width:200px">
        <input id="nc" placeholder="IN" maxlength="2" style="max-width:90px">
        <input id="np" placeholder="Pool e.g. 103.10.4.0/24" style="max-width:240px">
        <input id="npr" type="number" placeholder="₹ per day" min="1" style="max-width:140px">
        <button id="nadd">Add node</button>
      </div>
      <p class="muted small">The pool must be routed by your upstream provider to the VPS network. Only addresses from these pools are handed out.</p>
    </div>
    <div class="card"><h3>Nodes</h3><table><thead><tr><th>Name</th><th>Country</th><th>Pool</th><th>₹/day</th><th>Used</th><th>State</th><th></th></tr></thead><tbody>
    ${nodes.map(n=>`<tr><td>${esc(n.name)}</td><td>${esc(n.country)}</td><td class="mono">${esc(n.cidr)}</td><td>${n.price_per_day}</td><td>${n.used} / ${n.total}</td><td>${n.enabled?'<span class="pill online">open</span>':'<span class="pill released">closed</span>'}</td><td><button class="ghost tiny" data-tog="${n.id}">${n.enabled?'Close':'Open'}</button></td></tr>`).join('')||'<tr><td colspan="7" class="muted">No nodes yet</td></tr>'}
    </tbody></table></div>`;
    $('#nadd').onclick=act(async()=>{ await api('POST','/api/admin/nodes',{name:$('#nn').value,country:$('#nc').value,cidr:$('#np').value,price_per_day:+$('#npr').value}); toast('Node added'); await draw(); });
    el.querySelectorAll('[data-tog]').forEach(b=>b.onclick=act(async()=>{ await api('POST',`/api/admin/nodes/${b.dataset.tog}/toggle`,{}); await draw(); }));
  };
  await draw();
}

async function pageAdminUsers(el){
  const draw=async()=>{
    const users=await api('GET','/api/admin/users');
    el.innerHTML=`
    <div class="card"><h3>Create user</h3>
      <div class="row">
        <input id="nu" placeholder="Username" style="max-width:200px">
        <input id="ne" placeholder="Email (optional)" style="max-width:220px">
        <input id="np" type="password" placeholder="Password (8+)" style="max-width:200px">
        <button id="nadd">Create user</button>
      </div></div>
    <div class="card"><h3>Users</h3><table><thead><tr><th>User</th><th>Email</th><th>Role</th><th>Balance</th><th>Joined</th><th></th></tr></thead><tbody>
    ${users.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.email||'—')}</td><td>${esc(u.role)}</td><td>₹${u.balance}</td><td>${fmtDate(u.created)}</td>
      <td class="row"><button class="ghost tiny" data-credit="${u.id}" data-name="${esc(u.username)}">Add balance</button>
      <button class="ghost tiny" data-role="${u.id}" data-to="${u.role==='admin'?'user':'admin'}">${u.role==='admin'?'Make user':'Make admin'}</button></td></tr>`).join('')}
    </tbody></table></div>`;
    $('#nadd').onclick=act(async()=>{ await api('POST','/api/admin/users',{username:$('#nu').value,email:$('#ne').value,password:$('#np').value}); toast('User created'); await draw(); });
    el.querySelectorAll('[data-credit]').forEach(b=>b.onclick=act(async()=>{
      const a=+prompt('Amount to add for '+b.dataset.name+' (₹)','');
      if(!a) return;
      await api('POST',`/api/admin/users/${b.dataset.credit}/credit`,{amount:a}); toast('Balance added'); await draw();
    }));
    el.querySelectorAll('[data-role]').forEach(b=>b.onclick=act(async()=>{
      await api('POST',`/api/admin/users/${b.dataset.role}/role`,{role:b.dataset.to}); toast('Role updated'); await draw();
    }));
  };
  await draw();
}

async function pageAdminIps(el){
  const draw=async()=>{
    const ips=await api('GET','/api/admin/ips');
    el.innerHTML=`<div class="card"><h3>All IPv4</h3><table><thead><tr><th>Name</th><th>IPv4</th><th>Owner</th><th>Node</th><th>Status</th><th>Expires</th><th></th></tr></thead><tbody>
    ${ips.map(i=>`<tr class="click" data-go="ips/${i.id}"><td>${esc(i.name)}</td><td class="mono">${esc(i.address)}</td><td>${esc(i.owner)}</td><td>${esc(i.country)} · ${esc(i.node_name)}</td><td>${pill(i.status)}</td><td>${fmtDate(i.expires_at)}</td><td><button class="danger tiny" data-rel="${i.id}">Release</button></td></tr>`).join('')||'<tr><td colspan="7" class="muted">None</td></tr>'}
    </tbody></table></div>`;
    el.querySelectorAll('[data-rel]').forEach(b=>b.onclick=act(async(ev)=>{
      ev.stopPropagation();
      if(!confirm('Release this IPv4?')) return;
      await api('POST',`/api/ips/${b.dataset.rel}/release`,{}); toast('Released'); await draw();
    }));
    el.querySelectorAll('tr[data-go]').forEach(r=>r.onclick=()=>go(r.dataset.go));
  };
  await draw();
}

async function pageAdminSettings(el){
  const s=await api('GET','/api/admin/settings');
  el.innerHTML=`<div class="card narrow"><h3>Panel settings</h3>
    <label style="display:flex;gap:10px;align-items:center"><input id="reg" type="checkbox" style="width:auto" ${s.registration_open?'checked':''}> Allow new users to register</label>
    <button id="sgo">Save</button></div>`;
  $('#sgo').onclick=act(async()=>{ await api('POST','/api/admin/settings',{registration_open:$('#reg').checked}); toast('Saved'); STATE.cfg.registration_open=$('#reg').checked; });
}

async function boot(){
  await loadCfg();
  await loadMe();
  window.addEventListener('hashchange',()=>render());
  if(!location.hash) history.replaceState(null,'','#/overview');
  render();
}
boot();
</script></body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="HERO CLOUD IPv4 panel")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=4000)
    ap.add_argument("--db", default="ipv4_panel.db")
    ap.add_argument("--secure-cookie", action="store_true", help="set when served over HTTPS")
    a = ap.parse_args()

    panel = Panel(a.db, os.environ.get("ADMIN_USER"), os.environ.get("ADMIN_PASS"))
    threading.Thread(target=maintenance_loop, args=(panel,), daemon=True).start()

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.panel = panel
    srv.secure_cookie = a.secure_cookie
    print(f"HERO CLOUD IPv4 panel on http://{a.host}:{a.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
