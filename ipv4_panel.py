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


def public_ip_text(raw):
    """Return the IPv4 text of a client address, or '' if it is not a plain IPv4."""
    try:
        return str(ipaddress.IPv4Address(str(raw).strip()))
    except ValueError:
        return ""


def ip_note(vps_ip, address):
    lines = [f"Main VPS IPv4: {vps_ip or 'waiting for the VPS to connect'}",
             f"Dedicated IPv4: {address} · SSH port 22"]
    return "\n".join(lines)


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
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(ips)")}
        if "vps_ip" not in cols:
            self.db.execute("ALTER TABLE ips ADD COLUMN vps_ip TEXT NOT NULL DEFAULT ''")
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
        install_active = (r["status"] == "active" and bool(r["install_token"])
                          and r["install_expires"] > t)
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
            "vps_ip": r["vps_ip"] or "",
            "ssh_port": 22,
            "note": ip_note(r["vps_ip"] or "", r["address"]),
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
        vps_ip = public_ip_text(body.get("_remote", ""))
        self.db.execute(
            """UPDATE ips SET agent_hash=?, install_token=NULL, install_expires=0,
                              last_seen=?, agent_info=?, vps_ip=? WHERE id=?""",
            (sha(secret), t, json.dumps({"hostname": str(body.get("hostname", ""))[:64],
                                         "version": str(body.get("version", ""))[:16]}), vps_ip, row["id"]))
        return {"agent_secret": secret, "address": row["address"], "vps_ip": vps_ip}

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
        """Add (positive) or deduct (negative) balance for a user. Any amount, with a note."""
        amount = as_int(body.get("amount"), "Amount", -1_000_000_000, 1_000_000_000)
        if amount == 0:
            raise ApiError(400, "Amount cannot be zero")
        note = str(body.get("note", "")).strip()[:120]
        with self.tx():
            row = self.db.execute("SELECT balance FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise ApiError(404, "User not found")
            if row["balance"] + amount < 0:
                raise ApiError(402, f"Cannot deduct ₹{-amount}: balance is only ₹{row['balance']}")
            self.db.execute("UPDATE users SET balance=balance+? WHERE id=?", (amount, user_id))
            kind = "credit" if amount > 0 else "debit"
            label = note or ("Admin credit" if amount > 0 else "Admin deduction")
            self._txn(user_id, amount, kind, label)
            new_balance = row["balance"] + amount
        return {"ok": True, "balance": new_balance}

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
                return self._file("index.html", "text/html; charset=utf-8")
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
        body["_remote"] = self.client_address[0]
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


# The web UI lives in index.html next to this file.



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
