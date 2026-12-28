#!/usr/bin/env python3
"""HERO CLOUD IPv4 agent - run this on the VPS (Python 3.9+, standard library only).

  sudo python3 ipv4_agent.py --panel https://panel.example.com --token ip4_XXXX --iface eth0 --apply

- Sends a heartbeat every 20 seconds. The panel marks the IPv4 ONLINE while heartbeats arrive.
- With --apply it adds the address to the interface (ip addr add <ip>/32 dev <iface>) and
  removes it when the panel says so (suspended / released) or when the agent stops.
- Without --apply it only talks to the panel and prints the commands it would run.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request

VERSION = "1.0"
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
    ap.add_argument("--panel", required=True, help="panel base URL, e.g. https://panel.example.com")
    ap.add_argument("--token", required=True, help="token created in the panel")
    ap.add_argument("--iface", default="eth0", help="network interface on this VPS")
    ap.add_argument("--interval", type=int, default=20, help="heartbeat seconds")
    ap.add_argument("--apply", action="store_true", help="really add/remove the address (needs root)")
    a = ap.parse_args()

    if a.apply:
        if os.geteuid() != 0:
            sys.exit("--apply needs root: run with sudo")
        if shutil.which("ip") is None:
            sys.exit("'ip' command not found")

    info = {"hostname": socket.gethostname()[:64], "version": VERSION}
    current = None
    fails = 0

    while not STOP.is_set():
        wait = a.interval
        try:
            res = post(a.panel, "/api/agent/heartbeat", {"token": a.token, **info})
            fails = 0
            if res.get("action") == "keep":
                addr = res["address"]
                if addr != current:
                    if current:
                        ip_cmd("del", current, a.iface, a.apply)
                    if ip_cmd("add", addr, a.iface, a.apply):
                        current = addr
                        print(f"IPv4 {addr} is up on {a.iface}", flush=True)
            elif res.get("action") == "remove":
                if current:
                    ip_cmd("del", current, a.iface, a.apply)
                    print(f"IPv4 {current} removed ({res.get('reason', 'panel request')})", flush=True)
                    current = None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                print("Token is invalid or was rotated/released. Removing address and exiting.", flush=True)
                if current:
                    ip_cmd("del", current, a.iface, a.apply)
                return 1
            fails += 1
            print(f"panel answered HTTP {e.code}, retrying", flush=True)
        except (urllib.error.URLError, OSError, ValueError) as e:
            fails += 1
            print(f"panel unreachable ({e}), retrying", flush=True)
        if fails:
            wait = min(120, 5 * fails)
        STOP.wait(wait)

    if current:
        ip_cmd("del", current, a.iface, a.apply)
    return 0


if __name__ == "__main__":
    import signal

    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    sys.exit(main())
