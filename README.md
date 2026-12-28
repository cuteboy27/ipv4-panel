# IPv4 Panel

A public IPv4 panel for VPS users. Users pick a node, choose how many days, and get an address
automatically. A one-line command installs the agent on the VPS, and the IPv4 comes online while
the VPS is online.

Files:

- `ipv4_panel.py` - the panel (web UI, API, SQLite, billing, expiry). Standard library only.
- `ipv4_agent.py` - the agent that runs on each VPS. Served by the panel itself.
- `install_agent.sh.tpl` - template for the per-IPv4 install script the panel generates.
- `install.sh` - installs the panel on the server.

## Install the panel (one line, on the server)

```bash
curl -fsSL https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main/install.sh | sudo bash
```

It asks for the admin username and password, then runs the panel on port **4000**:
open `http://SERVER_IP:4000`.

## Use it

1. **Admin > Nodes**: add a node with a routed IPv4 pool (e.g. `103.10.4.0/24`), a country code and a price per day.
2. Users register (or the admin creates them) and get balance from **Admin > Users > Add balance**.
3. **Create IPv4**: type a name, choose a node and days (1 to 365), click **Generate IPv4**. The amount is taken from the balance and an address is picked automatically.
4. On the IPv4 page, click **Copy install command** and run it on the VPS as root:
   ```bash
   curl -fsSL http://SERVER_IP:4000/i/ip4i_XXXX.sh | sudo bash
   ```
5. The agent enrolls, the address is added to the VPS, and the IPv4 shows **Online**. Live bandwidth and 24-hour history are recorded from the VPS interface counters.
6. When the days end, the IPv4 expires and the agent removes the address.

The install command works once (one enrollment) and is valid for 7 days or until the IPv4 expires, whichever is first. **Reinstall** creates a new command.

## Important: the network part

The panel hands out addresses. For a public IPv4 to receive traffic from the internet, the pool must be
routed to the VPS network by your upstream provider (an assigned block, or BGP/routed subnet).
Adding an address to the VPS interface does not make the internet route packets to it. Test with a
pool you control before selling.

## Production notes

- Put HTTPS in front of the panel (nginx or Caddy). Then set `PUBLIC_URL=https://your-domain` in `/etc/ipv4-panel/panel.env`, restart with `systemctl restart ipv4-panel`, and use the HTTPS URL for install commands. Start the panel with `--secure-cookie` in that case.
- The database is in `/var/lib/ipv4-panel/ipv4.db` (root only). Back it up.
- Login locks for 10 minutes after 5 failed attempts per username.

## Not included yet

- Payment gateway (balance is added by the admin). Razorpay/UPI can call `POST /api/admin/users/<id>/credit`.
- Windows agent (the install page shows Windows as "soon").
- IPv6, edge firewall, DDoS protection.
- Refunds on release.

## API summary

| Method | Path | Who | Purpose |
|---|---|---|---|
| GET | /api/config | public | registration status, allowed days |
| POST | /api/register, /api/login, /api/logout | public | sessions |
| GET | /i/<token>.sh | public (token) | per-IPv4 install script |
| POST | /api/agent/enroll, /api/agent/heartbeat | agent | enroll; heartbeat with counters |
| GET | /api/me, POST /api/me/password | user | account |
| GET | /api/nodes | user | open nodes with free addresses |
| GET/POST | /api/ips | user | list; create (`name,node_id,days`) |
| GET | /api/ips/<id> | user | details, status, install command |
| GET | /api/ips/<id>/traffic?range=live\|day | user | bandwidth |
| POST | /api/ips/<id>/rotate | user | new install command |
| POST | /api/ips/<id>/release | user | release |
| GET | /api/traffic/summary, /api/transactions | user | reports |
| GET/POST | /api/admin/nodes, /api/admin/nodes/<id>/toggle | admin | nodes |
| GET/POST | /api/admin/users, `.../credit`, `.../role` | admin | users, balances, roles |
| GET | /api/admin/ips, /api/admin/stats | admin | all IPv4, dashboard |
| GET/POST | /api/admin/settings | admin | registration on/off |
