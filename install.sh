#!/usr/bin/env bash
# IPv4 Panel installer (Linux with systemd, Python 3.9+, no pip packages needed)
#
# One-line panel install (prompts for admin username/password):
#   curl -fsSL https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main/install.sh | sudo bash -s -- panel
#
# One-line VPS agent install:
#   curl -fsSL https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main/install.sh | sudo bash -s -- agent ip1 https://panel.example.com ip4_XXXX eth0
#
# From a cloned repo:
#   sudo ./install.sh panel
#   sudo ./install.sh agent NAME PANEL_URL TOKEN [IFACE]
#
# Environment overrides:
#   REPO_RAW                  raw URL of the repo (default: GitHub main branch)
#   PANEL_HOST / PANEL_PORT   default 127.0.0.1 / 8080 (put an HTTPS reverse proxy in front)
#   ADMIN_USER / ADMIN_PASS   skip the interactive prompt
set -euo pipefail

REPO_RAW="${REPO_RAW:-https://raw.githubusercontent.com/cuteboy27/ipv4-panel/main}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ipv4-panel}"
DATA_DIR="${DATA_DIR:-/var/lib/ipv4-panel}"
ENV_DIR="${ENV_DIR:-/etc/ipv4-panel}"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
AGENT_DIR="${AGENT_DIR:-/opt/ipv4-agent}"
AGENT_ENV_DIR="${AGENT_ENV_DIR:-/etc/ipv4-agent}"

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
  for f in ipv4_panel.py ipv4_agent.py; do
    curl -fsSL "$REPO_RAW/$f" -o "$WORK_DIR/$f" || die "could not download $f"
  done
}

need_root() {
  [ "$(id -u)" -eq 0 ] || die "run as root: put sudo in front of the command"
}

check_python() {
  command -v python3 >/dev/null 2>&1 || die "python3 not found (apt install python3)"
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "Python 3.9+ is required"
}

have_systemd() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

# Ask on the terminal even when this script arrived through a pipe (curl | bash).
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

install_panel() {
  need_root
  check_python
  prepare_sources

  info "Copying panel to $INSTALL_DIR"
  install -d -m 755 "$INSTALL_DIR" "$ENV_DIR"
  install -m 755 "$WORK_DIR/ipv4_panel.py" "$INSTALL_DIR/ipv4_panel.py"
  install -d -m 750 "$DATA_DIR"

  local host="${PANEL_HOST:-127.0.0.1}"
  local port="${PANEL_PORT:-8080}"
  local env_file="$ENV_DIR/panel.env"

  if [ ! -f "$env_file" ]; then
    local admin_user="${ADMIN_USER:-}"
    local admin_pass="${ADMIN_PASS:-}"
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
      echo "PANEL_HOST=${host}"
      echo "PANEL_PORT=${port}"
    } > "$env_file"
    chmod 600 "$env_file"
    info "Saved settings to $env_file (root only)"
  else
    info "Keeping existing settings in $env_file"
  fi

  if have_systemd; then
    info "Writing systemd unit ipv4-panel.service"
    cat > "$UNIT_DIR/ipv4-panel.service" <<EOF
[Unit]
Description=IPv4 Panel
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$env_file
ExecStart=/usr/bin/env python3 $INSTALL_DIR/ipv4_panel.py --host \${PANEL_HOST} --port \${PANEL_PORT} --db $DATA_DIR/ipv4.db
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now ipv4-panel.service
    sleep 2
    if curl -fsS "http://${host}:${port}/healthz" >/dev/null 2>&1; then
      info "Panel is running at http://${host}:${port}"
    else
      echo "Service started but the health check failed. Check: journalctl -u ipv4-panel -n 50" >&2
    fi
  else
    info "systemd not found. Start manually:"
    echo "  set -a; . $env_file; set +a; python3 $INSTALL_DIR/ipv4_panel.py --host \$PANEL_HOST --port \$PANEL_PORT --db $DATA_DIR/ipv4.db"
  fi

  cat <<EOF

Next steps:
  1. Put HTTPS in front of http://${host}:${port} (nginx or Caddy reverse proxy).
  2. Log in as admin and add a location with your routed IPv4 pool.
  3. On each VPS run the agent command shown for the token (install.sh agent ...).
EOF
}

install_agent() {
  need_root
  check_python
  local name="${1:-}" panel="${2:-}" token="${3:-}" iface="${4:-eth0}"
  [ -n "$name" ] && [ -n "$panel" ] && [ -n "$token" ] \
    || die "usage: install.sh agent NAME PANEL_URL TOKEN [IFACE]"
  [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "NAME may only contain letters, digits, _ and -"
  command -v ip >/dev/null 2>&1 || die "'ip' command (iproute2) not found"
  ip link show "$iface" >/dev/null 2>&1 || die "interface $iface does not exist"
  prepare_sources

  info "Copying agent to $AGENT_DIR"
  install -d -m 755 "$AGENT_DIR" "$AGENT_ENV_DIR"
  install -m 755 "$WORK_DIR/ipv4_agent.py" "$AGENT_DIR/ipv4_agent.py"

  local env_file="$AGENT_ENV_DIR/$name.env"
  umask 077
  {
    echo "PANEL=${panel}"
    echo "TOKEN=${token}"
    echo "IFACE=${iface}"
  } > "$env_file"
  chmod 600 "$env_file"
  info "Saved $env_file (root only)"

  if have_systemd; then
    info "Writing systemd unit ipv4-agent@.service"
    cat > "$UNIT_DIR/ipv4-agent@.service" <<EOF
[Unit]
Description=IPv4 Agent %i
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$AGENT_ENV_DIR/%i.env
ExecStart=/usr/bin/env python3 $AGENT_DIR/ipv4_agent.py --panel \${PANEL} --token \${TOKEN} --iface \${IFACE} --apply
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now "ipv4-agent@${name}.service"
    sleep 3
    systemctl --no-pager --lines=5 status "ipv4-agent@${name}.service" || true
    info "Agent installed. The IPv4 goes ONLINE in the panel after the first heartbeat."
  else
    info "systemd not found. Run manually:"
    echo "  sudo python3 $AGENT_DIR/ipv4_agent.py --panel '$panel' --token '$token' --iface $iface --apply"
  fi
}

case "${1:-}" in
  panel)  install_panel ;;
  agent)  shift; install_agent "$@" ;;
  *)
    cat <<EOF
Usage:
  sudo ./install.sh panel
  sudo ./install.sh agent NAME PANEL_URL TOKEN [IFACE]
EOF
    exit 1 ;;
esac
