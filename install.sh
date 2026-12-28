#!/usr/bin/env bash
# HERO CLOUD IPv4 Panel installer (Linux with systemd, Python 3.9+, no pip packages)
#
# One-line install on the panel server (asks for the admin username and password):
#   curl -fsSL https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main/install.sh | sudo bash
#
# Or from a cloned repo:
#   sudo ./install.sh
#
# After install, open http://SERVER_IP:4000 . VPS install commands come from the IPv4 page.
#
# Overrides (environment variables):
#   REPO_RAW                  raw URL of the repo (default: GitHub main branch)
#   PANEL_HOST / PANEL_PORT   default 0.0.0.0 / 4000
#   ADMIN_USER / ADMIN_PASS   skip the interactive prompt (first install only)
#   PUBLIC_URL                public URL used in install commands, e.g. https://ipv4.example.com
set -euo pipefail

REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ipv4-panel}"
DATA_DIR="${DATA_DIR:-/var/lib/ipv4-panel}"
ENV_DIR="${ENV_DIR:-/etc/ipv4-panel}"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
FILES="ipv4_panel.py ipv4_agent.py install_agent.sh.tpl index.html"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# Program files: next to this script if it is a cloned repo, otherwise downloaded.
WORK_DIR=""
prepare_sources() {
  local script="${BASH_SOURCE[0]:-}"
  if [ -n "$script" ] && [ -f "$script" ] && [ -f "$(dirname "$script")/ipv4_panel.py" ]; then
    WORK_DIR="$(cd "$(dirname "$script")" && pwd)"
    return
  fi
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  info "Downloading program files from $REPO_RAW"
  for f in $FILES; do
    curl -fsSL "$REPO_RAW/$f" -o "$WORK_DIR/$f" || die "could not download $f"
  done
}

ask() {
  local ans=""
  read -rp "$1" ans </dev/tty || die "no terminal for input; set ADMIN_USER and ADMIN_PASS instead"
  printf '%s' "$ans"
}
ask_secret() {
  local ans=""
  read -rsp "$1" ans </dev/tty || die "no terminal for input; set ADMIN_USER and ADMIN_PASS instead"
  echo >/dev/tty
  printf '%s' "$ans"
}

[ "$(id -u)" -eq 0 ] || die "run as root: put sudo in front of the command"
command -v python3 >/dev/null 2>&1 || die "python3 not found (apt install python3)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9+ is required"
[ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v curl >/dev/null 2>&1 || die "curl is required"

prepare_sources

HOST="${PANEL_HOST:-0.0.0.0}"
PORT="${PANEL_PORT:-4000}"
ENV_FILE="$ENV_DIR/panel.env"

info "Installing panel to $INSTALL_DIR"
install -d -m 755 "$INSTALL_DIR" "$ENV_DIR"
install -m 755 "$WORK_DIR/ipv4_panel.py" "$INSTALL_DIR/ipv4_panel.py"
install -m 755 "$WORK_DIR/ipv4_agent.py" "$INSTALL_DIR/ipv4_agent.py"
install -m 644 "$WORK_DIR/install_agent.sh.tpl" "$INSTALL_DIR/install_agent.sh.tpl"
install -m 644 "$WORK_DIR/index.html" "$INSTALL_DIR/index.html"
install -d -m 750 "$DATA_DIR"

if [ ! -f "$ENV_FILE" ]; then
  admin_user="${ADMIN_USER:-}"
  admin_pass="${ADMIN_PASS:-}"
  if [ ! -f "$DATA_DIR/ipv4.db" ] && [ -z "$admin_pass" ]; then
    admin_user="$(ask "Admin username [admin]: ")"
    admin_user="${admin_user:-admin}"
    while :; do
      admin_pass="$(ask_secret "Admin password (8+ chars): ")"
      [ "${#admin_pass}" -ge 8 ] && break
      echo "Too short, try again." >/dev/tty
    done
  fi
  umask 077
  {
    echo "ADMIN_USER=${admin_user:-admin}"
    echo "ADMIN_PASS=${admin_pass}"
    echo "PANEL_HOST=${HOST}"
    echo "PANEL_PORT=${PORT}"
    [ -n "${PUBLIC_URL:-}" ] && echo "PUBLIC_URL=${PUBLIC_URL}"
  } > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  info "Saved settings to $ENV_FILE (root only)"
else
  info "Keeping existing admin settings in $ENV_FILE (host and port updated)"
  sed -i -e "/^PANEL_HOST=/d" -e "/^PANEL_PORT=/d" "$ENV_FILE"
  printf 'PANEL_HOST=%s\nPANEL_PORT=%s\n' "$HOST" "$PORT" >> "$ENV_FILE"
fi

info "Writing systemd unit ipv4-panel.service"
cat > "$UNIT_DIR/ipv4-panel.service" <<EOF
[Unit]
Description=HERO CLOUD IPv4 Panel
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/env python3 $INSTALL_DIR/ipv4_panel.py --host \${PANEL_HOST} --port \${PANEL_PORT} --db $DATA_DIR/ipv4.db
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ipv4-panel.service
ok=0
for _ in $(seq 1 20); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" -eq 1 ]; then
  info "Panel is running on port ${PORT}. Open http://SERVER_IP:${PORT}"
else
  echo "---- service status ----" >&2
  systemctl --no-pager status ipv4-panel.service >&2 || true
  echo "---- last log lines ----" >&2
  journalctl -u ipv4-panel -n 40 --no-pager >&2 || true
  if command -v ss >/dev/null 2>&1; then
    echo "---- who uses port ${PORT} ----" >&2
    ss -ltnp "sport = :${PORT}" >&2 || true
  fi
  die "panel did not answer on port ${PORT}. See the log above. Common causes: port ${PORT} already in use, or wrong ADMIN_PASS/settings in $ENV_FILE"
fi

cat <<EOF

Next steps:
  1. Open http://SERVER_IP:${PORT} and sign in as the admin.
  2. Admin > Nodes: add a node with a routed IPv4 pool and a price per day.
  3. Put HTTPS in front (nginx or Caddy). Then set PUBLIC_URL in $ENV_FILE and run: systemctl restart ipv4-panel
EOF
