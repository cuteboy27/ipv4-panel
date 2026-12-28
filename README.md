# IPv4 Panel

Two files, no third-party packages (Python 3.9+):

- `ipv4_panel.py` - the panel (web UI + API + SQLite + billing)
- `ipv4_agent.py` - runs on each VPS; it takes the token and brings the IPv4 online

## What it does

1. Admin adds a **location** with an IPv4 **pool** (e.g. `103.10.4.0/24`) and a price per month.
2. User picks a location and clicks **Create IPv4**. An address is allocated automatically from the pool. The first month is charged from the wallet, and it renews every 30 days.
3. User opens the IPv4 and clicks **Create token**. The token is shown once.
4. User runs the agent on the VPS with that token. The IPv4 shows **ONLINE** while the VPS keeps sending heartbeats (every 20 s). If the VPS goes down, it shows **OFFLINE** after 90 s.
5. If the balance cannot cover a renewal, the IPv4 is **suspended** and the agent removes it from the VPS. When the balance is topped up, it comes back automatically.

## 1) Run the panel

```bash
ADMIN_USER=admin ADMIN_PASS='a-strong-password' \
python3 ipv4_panel.py --host 0.0.0.0 --port 8080 --db /var/lib/hero-ipv4/ipv4.db
```

Put it behind HTTPS (nginx/Caddy) and start it with `--secure-cookie`.

## 2) Run the agent on the VPS

```bash
sudo python3 ipv4_agent.py --panel https://panel.example.com --token ip4_XXXX --iface eth0 --apply
```

Without `--apply` it only talks to the panel and prints the `ip addr` commands.
For a permanent setup, use a systemd unit like this (one per IPv4 token):

```ini
# /etc/systemd/system/hero-ipv4@.service   (use: systemctl enable --now hero-ipv4@1)
[Unit]
Description=HERO CLOUD IPv4 agent %i
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/hero-ipv4/ipv4_agent.py --panel https://panel.example.com --token TOKEN_HERE --iface eth0 --apply
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## Important: the network part

The panel can only hand out addresses. For a public IPv4 to actually receive traffic, the
pool must be **routed to your VPS network by your upstream provider** (a block assigned to
you, or BGP / a routed subnet). Adding an address to the VPS interface does not make the
internet route packets to it. Test with a pool you really control before selling anything.

## Not included (you need to add these)

- Payment gateway: balances are added by the admin (**Admin > Add balance**). Connect Razorpay / UPI / a webhook to call `POST /api/admin/users/<id>/credit` (or the same logic) when a payment succeeds.
- Refunds on release (releasing gives no refund for the current period).
- IPv6.

## API summary

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | /api/login, /api/logout | - | session cookie |
| GET | /api/me | user | balance and role |
| GET | /api/locations | user | enabled locations |
| POST | /api/ips `{location_id,label}` | user | create IPv4 (auto address, charged now) |
| GET | /api/ips, /api/ips/<id> | user | list / details, status, billing |
| POST | /api/ips/<id>/token | user | create or rotate token (shown once) |
| POST | /api/ips/<id>/release | user | release IPv4 |
| POST | /api/agent/heartbeat `{token}` | token | VPS heartbeat; returns keep/remove |
| GET/POST | /api/admin/users, /api/admin/users/<id>/credit | admin | users and balances |
| GET/POST | /api/admin/locations, /api/admin/locations/<id>/toggle | admin | pools and prices |
| GET | /api/admin/ips | admin | all IPv4s |

Every POST needs `Content-Type: application/json`.
