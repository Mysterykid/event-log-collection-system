#!/bin/sh
# IT-BB Agent installer for Linux (served by the IT-BB server at /install.sh).
#
#   curl -fsSL __SERVER__/install.sh | sudo sh -s -- ENROLLMENT_TOKEN
#
# Installs the agent to /opt/itbb-agent, registers this device with the token and
# runs the agent in the background (systemd service "itbb-agent"), also after a reboot.
# Run it again with a new token to re-install; without a token it only updates the files.
set -eu

SERVER=__SERVER_QUOTED__
DIR=/opt/itbb-agent
SERVICE=itbb-agent
REGISTRATION=/var/lib/eventlogagent/cloud.json

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Everything is inside main() so the whole script is downloaded before anything runs.
main() {
  TOKEN="${1:-}"
  [ "$(id -u)" -eq 0 ] || fail "run it as root:  curl -fsSL $SERVER/install.sh | sudo sh -s -- TOKEN"
  command -v python3 >/dev/null 2>&1 || fail "python3 is needed (for example: sudo apt install python3)"
  command -v curl >/dev/null 2>&1 || fail "curl is needed (for example: sudo apt install curl)"

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  say "Downloading the IT-BB Agent from $SERVER ..."
  curl -fsSL "$SERVER/download/agent/linux" -o "$TMP/agent.tar.gz" || fail "download failed"
  tar -xzf "$TMP/agent.tar.gz" -C "$TMP" || fail "the download is not a valid package"
  [ -f "$TMP/itbb-agent/main.py" ] || fail "the download is not a valid agent package"

  HAS_SYSTEMD=0
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then HAS_SYSTEMD=1; fi
  if [ "$HAS_SYSTEMD" = 1 ]; then systemctl stop "$SERVICE" 2>/dev/null || true; fi

  rm -rf "$DIR"
  mkdir -p "$(dirname "$DIR")"
  mv "$TMP/itbb-agent" "$DIR"
  chmod 755 "$DIR/run_linux.sh"
  say "Installed to $DIR"

  if [ -n "$TOKEN" ]; then
    python3 "$DIR/main.py" --register "$SERVER" "$TOKEN" < /dev/null \
      || fail "registration failed - is the token still valid? Create a new one on the device page."
  fi
  if [ ! -f "$REGISTRATION" ]; then
    say "Not registered yet. Run again with the enrollment token from the device page:"
    say "  curl -fsSL $SERVER/install.sh | sudo sh -s -- TOKEN"
    exit 1
  fi

  if [ "$HAS_SYSTEMD" = 1 ]; then
    cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=IT-BB Agent (event log collection)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$(command -v python3) $DIR/main.py --headless
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$SERVICE" >/dev/null
    say "Done. The agent runs in the background (service $SERVICE) and starts at boot."
    say "Status: systemctl status $SERVICE     Stop: sudo systemctl disable --now $SERVICE"
  else
    say "Done. systemd was not found, so start the agent yourself:"
    say "  sudo python3 $DIR/main.py --headless"
  fi
}

main "$@"
