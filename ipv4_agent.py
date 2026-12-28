#!/usr/bin/env python3
"""HERO CLOUD IPv4 agent (Linux, Python 3.9+, standard library only).

Served by the panel and installed by the one-line command from the IPv4 page.
Environment (set by the installer):
  PANEL          panel base URL
  INSTALL_TOKEN  one-time token; used once to enroll, then the agent keeps its own secret
  IFACE          network interface that should carry the public IPv4
  STATE_FILE     where the agent secret is saved
  BANNER_FILE    optional; the SSH login banner. Written as HERO CLOUD / Public IPv4 / Status

Behaviour:
  - Enrolls once with INSTALL_TOKEN and saves the agent secret in STATE_FILE.
  - Every 20 s sends a heartbeat with the interface byte counters. The panel shows ONLINE
    while heartbeats keep arriving.
  - On "keep" it adds the public IPv4 to IFACE (ip addr add <ip>/32 dev <iface>).
  - On "remove" (expired or suspended) it removes the address and keeps heartbeating.
  - If the IPv4 was released or reinstalled, it removes the address and exits with code 2
    (systemd does not restart it).
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request

VERSION = "2.0"
STOP = threading.Event()


def post(panel, path, data):
    req = urllib.request.Request(
        panel.rstrip("/") + path,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(path, st):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, path)


def read_counters(iface):
    try:
        with open(f"/sys/class/net/{iface}/statistics/rx_bytes") as f:
            rx = int(f.read())
        with open(f"/sys/class/net/{iface}/statistics/tx_bytes") as f:
            tx = int(f.read())
        return rx, tx
    except (OSError, ValueError):
        return None, None


def local_ip(iface):
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface],
                             capture_output=True, text=True).stdout
    except OSError:
        return ""
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else ""


def write_banner(path, addr, status, apply):
    """Write the SSH login banner (shown by sshd on every login). Empty path = no banner."""
    if not path:
        return
    text = "HERO CLOUD\n"
    text += f"Public IPv4: {addr}\n" if addr else "Public IPv4: none\n"
    text += f"Status: {status}\n"
    print(f"banner: {status} {addr or '-'}", flush=True)
    if not apply:
        return
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as e:
        print("could not write banner:", e, flush=True)


def ip_cmd(action, addr, iface, apply):
    cmd = ["ip", "addr", action, f"{addr}/32", "dev", iface]
    print("+", " ".join(cmd), flush=True)
    if not apply:
        return True
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode == 0:
        return True
    if action == "add" and "File exists" in r.stderr:
        return True
    if action == "del" and "Cannot find" in r.stderr:
        return True
    print("ip command failed:", r.stderr.strip(), flush=True)
    return False


def main():
    ap = argparse.ArgumentParser(description="HERO CLOUD IPv4 agent")
    ap.add_argument("--panel", default=os.environ.get("PANEL", ""))
    ap.add_argument("--install-token", default=os.environ.get("INSTALL_TOKEN", ""))
    ap.add_argument("--iface", default=os.environ.get("IFACE", "eth0"))
    ap.add_argument("--state", default=os.environ.get("STATE_FILE", "/var/lib/ipv4-agent/state.json"))
    ap.add_argument("--banner", default=os.environ.get("BANNER_FILE", ""))
    ap.add_argument("--interval", type=int, default=20)
    ap.add_argument("--apply", action="store_true", help="really add/remove addresses (needs root)")
    a = ap.parse_args()

    if not a.panel:
        sys.exit("PANEL is required")
    if a.apply and os.geteuid() != 0:
        sys.exit("--apply needs root")
    if a.apply and shutil.which("ip") is None:
        sys.exit("ip command not found")

    host = socket.gethostname()[:64]
    st = load_state(a.state)

    while not st.get("agent_secret") and not STOP.is_set():
        if not a.install_token:
            print("No install token and no saved state. Cannot enroll.", flush=True)
            return 2
        try:
            res = post(a.panel, "/api/agent/enroll",
                       {"install_token": a.install_token, "hostname": host, "version": VERSION})
            st = {"agent_secret": res["agent_secret"], "address": res.get("address", "")}
            save_state(a.state, st)
            print(f"Enrolled. IPv4 {st['address']}", flush=True)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                print("Install token is invalid, already used or expired. "
                      "Generate a new install command in the panel.", flush=True)
                return 2
            print(f"panel answered HTTP {e.code}; retrying", flush=True)
            STOP.wait(10)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"panel unreachable ({e}); retrying", flush=True)
            STOP.wait(10)
    if not st.get("agent_secret"):
        return 0

    current = None
    fails = 0
    try:
        while not STOP.is_set():
            rx, tx = read_counters(a.iface)
            body = {"agent_secret": st["agent_secret"], "hostname": host, "version": VERSION,
                    "local_ip": local_ip(a.iface), "rx": rx, "tx": tx}
            wait = a.interval
            try:
                res = post(a.panel, "/api/agent/heartbeat", body)
                fails = 0
                if res.get("action") == "keep":
                    addr = res["address"]
                    if addr != current:
                        if current:
                            ip_cmd("del", current, a.iface, a.apply)
                        current = None
                        if ip_cmd("add", addr, a.iface, a.apply):
                            current = addr
                            print(f"IPv4 {addr} is up on {a.iface}", flush=True)
                            write_banner(a.banner, addr, "Active", a.apply)
                elif res.get("action") == "remove":
                    if current:
                        ip_cmd("del", current, a.iface, a.apply)
                        print(f"IPv4 {current} removed ({res.get('reason', 'panel request')})", flush=True)
                        current = None
                    write_banner(a.banner, "", "Inactive", a.apply)
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    print("Agent was revoked (IPv4 released or reinstalled). Removing address.", flush=True)
                    if current:
                        ip_cmd("del", current, a.iface, a.apply)
                        current = None
                    write_banner(a.banner, "", "Inactive", a.apply)
                    try:
                        os.remove(a.state)
                    except OSError:
                        pass
                    return 2
                fails += 1
                print(f"panel answered HTTP {e.code}", flush=True)
            except (urllib.error.URLError, OSError, ValueError) as e:
                fails += 1
                print(f"panel unreachable: {e}", flush=True)
            if fails:
                wait = min(120, 5 * fails)
            STOP.wait(wait)
    finally:
        if current:
            ip_cmd("del", current, a.iface, a.apply)
            write_banner(a.banner, "", "Inactive", a.apply)
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    sys.exit(main())
