#!/usr/bin/env bash
# IT-BB server setup for a fresh Ubuntu 24.04 EC2 instance.
#
#   curl -fsSL https://raw.githubusercontent.com/Mysterykid/event-log-collection-system/main/EventLogServer/deploy/setup.sh \
#     | sudo bash -s -- it-bb.site you@example.com [Asia/Kuala_Lumpur]
#
# Installs nginx, PostgreSQL, the IT-BB server (systemd service "itbb"), a free
# Let's Encrypt HTTPS certificate (renews itself) and a nightly database backup.
# The e-mail is given to Let's Encrypt for certificate expiry notices; running the
# script means you accept the Let's Encrypt terms (https://letsencrypt.org/repository/).
#
# Safe to run again: it keeps the existing database, passwords and secret key.
# Progress is printed as timestamped INFO lines; the full output of every command
# goes to /var/log/itbb-install.log.
set -euo pipefail

DOMAIN="${1:-}"
EMAIL="${2:-}"
TZONE="${3:-Asia/Kuala_Lumpur}"   # device IDs and report times use the server's date
REPO="https://github.com/Mysterykid/event-log-collection-system.git"
ROOT=/opt/itbb
SRC=$ROOT/src
APP=$SRC/EventLogServer
VENV=$ROOT/venv
DOWNLOADS=$ROOT/downloads
ENV_FILE=/etc/itbb/itbb.env
SVC=itbb

LOG=/var/log/itbb-install.log
STARTED=$(date +%s)

# Timestamped progress lines, also kept in the install log
log() {
  local level=$1; shift
  local line
  line="$(date '+%d/%m/%Y %H:%M:%S') $level: $*"
  if [ "$level" = INFO ]; then echo "$line"; else echo "$line" >&2; fi
  echo "$line" >>"$LOG" 2>/dev/null || true
}
info()    { log INFO "$@"; }
warn()    { log WARNING "$@"; }
section() { log INFO "--- $* ---"; }
fail()    { log ERROR "$@"; log ERROR "Installation stopped. Full log: $LOG"; exit 1; }
# Runs a command quietly; its output goes to the log, and is shown only if it fails
run() {
  echo "+ $*" >>"$LOG"
  if ! "$@" >>"$LOG" 2>&1; then
    local out
    out=$(tail -n 15 "$LOG" | sed 's/^/    /')
    log ERROR "Command failed: $*"
    echo "$out" >&2
    fail "See the command output above."
  fi
}

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run it with sudo" >&2; exit 1; }
: >"$LOG"; chmod 600 "$LOG"
[ -n "$DOMAIN" ] && [ -n "$EMAIL" ] || fail "usage: sudo bash setup.sh DOMAIN EMAIL   (e.g. it-bb.site you@example.com)"
. /etc/os-release
[ "${ID:-}" = ubuntu ] || fail "this script is for Ubuntu (found ${ID:-unknown})"
OWNER="${SUDO_USER:-ubuntu}"      # the login that copies the agent downloads with scp
cd /tmp                            # sudo -u postgres cannot read /root

info "Starting IT-BB installation for $DOMAIN."
info "Install log: $LOG"

# ------------------------------------------------------------------ checks
section "Checks"
info "Verifying that the system meets the minimum requirements."
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
DISK_GB=$(df -Pm / | awk 'NR==2{print int($4/1024)}')
info "Found $(nproc) CPU core(s), ${MEM_MB} MB memory and ${DISK_GB} GB free disk on Ubuntu ${VERSION_ID:-?}."
[ "$MEM_MB" -ge 900 ] || fail "IT-BB needs at least 1 GB of memory (found ${MEM_MB} MB)."
[ "$DISK_GB" -ge 2 ]  || fail "IT-BB needs at least 2 GB of free disk (found ${DISK_GB} GB)."
[ "${VERSION_ID:-}" = 24.04 ] || warn "Tested on Ubuntu 24.04; this is ${VERSION_ID:-unknown}."
info "Checking that $DOMAIN points to this server."
MY_IP=$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]') || fail "cannot find this server's public IP"
DNS_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)
[ "$DNS_IP" = "$MY_IP" ] || fail "$DOMAIN points to '${DNS_IP:-nothing}', but this server is $MY_IP.
Fix the A record in Route 53 (or wait for DNS to update) and run the script again."
NAMES=(-d "$DOMAIN")
SERVER_NAMES="$DOMAIN"
if [ "$(getent ahostsv4 "www.$DOMAIN" | awk 'NR==1{print $1}')" = "$MY_IP" ]; then
  NAMES+=(-d "www.$DOMAIN"); SERVER_NAMES="$DOMAIN www.$DOMAIN"
  info "$DOMAIN and www.$DOMAIN point to $MY_IP."
else
  info "$DOMAIN points to $MY_IP."
  warn "www.$DOMAIN does not point here; the certificate will only cover $DOMAIN."
fi

# ------------------------------------------------------------------ packages
section "System packages"
if ! swapon --show | grep -q .; then
  info "Adding 1 GB swap as a safety margin for small servers."
  run fallocate -l 1G /swapfile
  chmod 600 /swapfile; run mkswap /swapfile; run swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
info "Updating the package lists."
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
run apt-get update
info "Installing nginx, PostgreSQL, Python and certbot. This can take a few minutes."
run apt-get install -y git curl python3 python3-venv nginx postgresql certbot python3-certbot-nginx
info "System packages installed."
timedatectl set-timezone "$TZONE" >>"$LOG" 2>&1 || fail "Unknown timezone $TZONE."
info "Timezone set to $TZONE."

# ------------------------------------------------------------------ code
section "IT-BB server"
id "$SVC" >/dev/null 2>&1 || useradd --system --home "$ROOT" --shell /usr/sbin/nologin "$SVC"
mkdir -p "$ROOT"
if [ -d "$SRC/.git" ]; then
  info "Updating the IT-BB code from GitHub."
  run git -C "$SRC" pull --ff-only
else
  info "Downloading the IT-BB code from GitHub."
  run git clone --depth 1 "$REPO" "$SRC"
fi
info "Code is at version $(git -C "$SRC" rev-parse --short HEAD)."
mkdir -p "$DOWNLOADS"
chown "$OWNER:$SVC" "$DOWNLOADS"; chmod 755 "$DOWNLOADS"
info "Downloading the IT-BB agent files from GitHub Releases."
if bash "$APP/deploy/get-agent.sh" "$DOWNLOADS" >>"$LOG" 2>&1; then
  info "Agent files are ready for the Add device page."
else
  warn "The agent files could not be downloaded. The server still works; run 'sudo itbb-update' later."
fi

info "Installing the Python packages."
[ -x "$VENV/bin/python" ] || run python3 -m venv "$VENV"
run "$VENV/bin/pip" install --upgrade pip
run "$VENV/bin/pip" install -r "$APP/requirements.txt"
info "Python packages installed."

# ------------------------------------------------------------------ database + settings
section "Database"
info "Starting PostgreSQL."
run systemctl enable --now postgresql
psql_do() { sudo -u postgres psql -v ON_ERROR_STOP=1 -tAc "$1"; }
if [ ! -f "$ENV_FILE" ]; then
  DB_PW=$(openssl rand -hex 24)
  SECRET=$(openssl rand -base64 48 | tr -d '\n/+=')
  if [ "$(psql_do "SELECT 1 FROM pg_roles WHERE rolname='eventlog'")" = 1 ]; then
    psql_do "ALTER ROLE eventlog WITH LOGIN PASSWORD '$DB_PW'" >/dev/null
  else
    psql_do "CREATE ROLE eventlog WITH LOGIN PASSWORD '$DB_PW'" >/dev/null
  fi
  mkdir -p /etc/itbb
  umask 027
  cat > "$ENV_FILE" <<EOF
# IT-BB server settings (created by setup.sh). Keep ELS_SECRET_KEY safe and never
# change it: it encrypts the saved bot token, SMTP password and AI key.
ELS_DATABASE_URL=postgresql+psycopg://eventlog:$DB_PW@localhost:5432/eventlog
ELS_SECRET_KEY=$SECRET
ELS_PUBLIC_URL=https://$DOMAIN
ELS_COOKIE_SECURE=1
ELS_BEHIND_PROXY=1
ELS_TELEGRAM_MODE=webhook
ELS_DOWNLOADS_DIR=$DOWNLOADS
ELS_RETENTION_DAYS=90
ELS_UPLOAD_INTERVAL=30
ELS_NOTIFY_PER_HOUR=30
EOF
  umask 022
  info "Created the settings file $ENV_FILE with a new database password and secret key."
else
  info "Keeping the existing settings file $ENV_FILE."
fi
chown root:"$SVC" /etc/itbb "$ENV_FILE"; chmod 750 /etc/itbb; chmod 640 "$ENV_FILE"
ln -sfn "$ENV_FILE" "$APP/.env"       # manage.py reads the same settings
[ "$(psql_do "SELECT 1 FROM pg_database WHERE datname='eventlog'")" = 1 ] \
  || psql_do "CREATE DATABASE eventlog OWNER eventlog" >/dev/null
info "PostgreSQL database 'eventlog' is ready."

# ------------------------------------------------------------------ service
section "IT-BB service"
info "Creating the $SVC service and the itbb-manage, itbb-update commands."
cat > /etc/systemd/system/$SVC.service <<EOF
[Unit]
Description=IT-BB Event Log Collection Server
After=network-online.target postgresql.service
Wants=network-online.target
Requires=postgresql.service

[Service]
User=$SVC
Group=$SVC
WorkingDirectory=$APP
EnvironmentFile=$ENV_FILE
# one process only: the background jobs (alerts, offline checks, cleanup) run inside it
ExecStart=$VENV/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 --proxy-headers --forwarded-allow-ips 127.0.0.1 --no-server-header
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/itbb-manage <<EOF
#!/bin/sh
# Runs the IT-BB admin tool, e.g.: sudo itbb-manage create-admin admin
cd $APP && exec sudo -u $SVC $VENV/bin/python manage.py "\$@"
EOF
cat > /usr/local/bin/itbb-update <<EOF
#!/bin/sh
# Gets the latest code and agent files from GitHub and restarts IT-BB: sudo itbb-update
set -e
git -C $SRC pull --ff-only
$VENV/bin/pip install -q -r $APP/requirements.txt
bash $APP/deploy/get-agent.sh $DOWNLOADS || echo "WARNING: the agent files were not updated." >&2
systemctl restart $SVC
sleep 3
systemctl --no-pager --lines=5 status $SVC
EOF
chmod 755 /usr/local/bin/itbb-manage /usr/local/bin/itbb-update

run systemctl daemon-reload
run systemctl enable $SVC
info "Starting service $SVC."
run systemctl restart $SVC
for _ in $(seq 1 30); do
  curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:8000/api/v1/health 2>/dev/null && break
  sleep 1
done
if curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:8000/api/v1/health 2>/dev/null; then
  info "$SVC service started."
else
  journalctl -u $SVC -n 30 --no-pager >>"$LOG" 2>&1 || true
  fail "The $SVC service did not start. See: sudo journalctl -u $SVC -n 50"
fi

# ------------------------------------------------------------------ nginx + HTTPS
section "Web server and HTTPS"
info "Configuring nginx."
# Newer Ubuntu images already switch server_tokens on in nginx.conf; a second
# copy makes nginx refuse to start, so keep only ours.
sed -i 's/^\(\s*\)server_tokens/\1# server_tokens/' /etc/nginx/nginx.conf
cat > /etc/nginx/conf.d/itbb-hardening.conf <<'EOF'
server_tokens off;
EOF
cat > /etc/nginx/sites-available/itbb <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $SERVER_NAMES;

    client_max_body_size 12m;          # agent uploads (the app limits them to 10 MB)
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;   # replaces any value sent by the client
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 120s;                         # AI explanations can take a while
    }
}
EOF
ln -sfn /etc/nginx/sites-available/itbb /etc/nginx/sites-enabled/itbb
rm -f /etc/nginx/sites-enabled/default
run nginx -t
run systemctl reload nginx
info "nginx configured."
info "Requesting the HTTPS certificate from Let's Encrypt."
run certbot --nginx --non-interactive --agree-tos -m "$EMAIL" --redirect --keep-until-expiring "${NAMES[@]}"
run systemctl reload nginx
info "HTTPS certificate installed. It renews itself."

# ------------------------------------------------------------------ backups
section "Backups"
info "Setting up the nightly database backup (03:00, kept 14 days)."
cat > /usr/local/bin/itbb-backup <<'EOF'
#!/bin/sh
# Database backup to /var/backups/itbb (kept 14 days). Restore with:
#   sudo -u postgres pg_restore --clean -d eventlog FILE
set -e
DIR=/var/backups/itbb
umask 077
mkdir -p "$DIR"; chmod 700 "$DIR"
FILE="$DIR/eventlog-$(date +%Y%m%d-%H%M).dump"
trap 'rm -f "$FILE.part"' EXIT
# After a reboot PostgreSQL may need a moment before it accepts connections
n=0
until pg_isready -q; do
  n=$((n + 1))
  [ "$n" -lt 60 ] || { echo "PostgreSQL is not ready" >&2; exit 1; }
  sleep 1
done
# Written under another name first, so a failed backup never looks like a good one
sudo -u postgres pg_dump -Fc eventlog > "$FILE.part"
mv "$FILE.part" "$FILE"
find "$DIR" -name 'eventlog-*.dump' -mtime +14 -delete
echo "Backup written: $FILE"
EOF
chmod 755 /usr/local/bin/itbb-backup
cat > /etc/systemd/system/itbb-backup.service <<'EOF'
[Unit]
Description=IT-BB database backup
Wants=postgresql.service
After=postgresql.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/itbb-backup
EOF
cat > /etc/systemd/system/itbb-backup.timer <<'EOF'
[Unit]
Description=Nightly IT-BB database backup
[Timer]
OnCalendar=*-*-* 03:00:00
# Learner Lab servers are often off at night: run at the next start instead
Persistent=true
[Install]
WantedBy=timers.target
EOF
run systemctl daemon-reload
run systemctl enable --now itbb-backup.timer
info "Backup timer enabled."

# ------------------------------------------------------------------ check
section "Summary"
sleep 2
if curl -fsS -o /dev/null --max-time 15 "https://$DOMAIN/api/v1/health" 2>>"$LOG"; then
  info "https://$DOMAIN is up."
else
  warn "The website did not answer yet. See: sudo journalctl -u $SVC -n 50"
fi
TOOK=$(( $(date +%s) - STARTED ))
info "Installation finished in $((TOOK / 60)) min $((TOOK % 60)) s."
info "You can access the web interface at https://$DOMAIN"

cat <<EOF

Next steps:
  1. Create the first admin:      sudo itbb-manage create-admin admin --email you@example.com
  2. Open https://$DOMAIN, sign in and fill in Settings (Telegram, e-mail, AI).

Useful commands:
  sudo itbb-update                  get the latest code and agent from GitHub and restart
  sudo systemctl status $SVC        is it running?
  sudo journalctl -u $SVC -f        live server log
  sudo itbb-backup                  back up the database now
EOF
