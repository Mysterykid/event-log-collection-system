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

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "run it with sudo"
[ -n "$DOMAIN" ] && [ -n "$EMAIL" ] || fail "usage: sudo bash setup.sh DOMAIN EMAIL   (e.g. it-bb.site you@example.com)"
. /etc/os-release
[ "${ID:-}" = ubuntu ] || fail "this script is for Ubuntu (found ${ID:-unknown})"
OWNER="${SUDO_USER:-ubuntu}"      # the login that copies the agent downloads with scp
cd /tmp                            # sudo -u postgres cannot read /root

# ------------------------------------------------------------------ DNS check
say "Checking that $DOMAIN points to this server"
MY_IP=$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]') || fail "cannot find this server's public IP"
DNS_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)
[ "$DNS_IP" = "$MY_IP" ] || fail "$DOMAIN points to '${DNS_IP:-nothing}', but this server is $MY_IP.
Fix the A record in Route 53 (or wait for DNS to update) and run the script again."
NAMES=(-d "$DOMAIN")
SERVER_NAMES="$DOMAIN"
if [ "$(getent ahostsv4 "www.$DOMAIN" | awk 'NR==1{print $1}')" = "$MY_IP" ]; then
  NAMES+=(-d "www.$DOMAIN"); SERVER_NAMES="$DOMAIN www.$DOMAIN"
else
  echo "www.$DOMAIN does not point here - the certificate will only cover $DOMAIN"
fi

# ------------------------------------------------------------------ packages
if ! swapon --show | grep -q .; then
  say "Adding 1 GB swap (safety margin for a 2 GB server)"
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

say "Installing packages (nginx, PostgreSQL, Python, certbot)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q git curl python3 python3-venv nginx postgresql certbot python3-certbot-nginx
timedatectl set-timezone "$TZONE" || fail "unknown timezone $TZONE"

# ------------------------------------------------------------------ code
id "$SVC" >/dev/null 2>&1 || useradd --system --home "$ROOT" --shell /usr/sbin/nologin "$SVC"
mkdir -p "$ROOT"
if [ -d "$SRC/.git" ]; then
  say "Updating the code"
  git -C "$SRC" pull --ff-only
else
  say "Downloading the code"
  git clone --depth 1 "$REPO" "$SRC"
fi
mkdir -p "$DOWNLOADS"
chown "$OWNER:$SVC" "$DOWNLOADS"; chmod 755 "$DOWNLOADS"

say "Installing the Python packages"
[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -r "$APP/requirements.txt"

# ------------------------------------------------------------------ database + settings
say "Setting up PostgreSQL"
systemctl enable --now postgresql >/dev/null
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
  echo "Created $ENV_FILE"
else
  echo "Keeping the existing $ENV_FILE"
fi
chown root:"$SVC" /etc/itbb "$ENV_FILE"; chmod 750 /etc/itbb; chmod 640 "$ENV_FILE"
ln -sfn "$ENV_FILE" "$APP/.env"       # manage.py reads the same settings
[ "$(psql_do "SELECT 1 FROM pg_database WHERE datname='eventlog'")" = 1 ] \
  || psql_do "CREATE DATABASE eventlog OWNER eventlog" >/dev/null

# ------------------------------------------------------------------ service
say "Creating the $SVC service"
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
# Gets the latest code from GitHub and restarts IT-BB: sudo itbb-update
set -e
git -C $SRC pull --ff-only
$VENV/bin/pip install -q -r $APP/requirements.txt
systemctl restart $SVC
sleep 3
systemctl --no-pager --lines=5 status $SVC
EOF
chmod 755 /usr/local/bin/itbb-manage /usr/local/bin/itbb-update

systemctl daemon-reload
systemctl enable $SVC >/dev/null
systemctl restart $SVC

# ------------------------------------------------------------------ nginx + HTTPS
say "Configuring nginx"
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
nginx -t
systemctl reload nginx

say "Getting the HTTPS certificate from Let's Encrypt"
certbot --nginx --non-interactive --agree-tos -m "$EMAIL" --redirect --keep-until-expiring "${NAMES[@]}"
systemctl reload nginx

# ------------------------------------------------------------------ backups
say "Setting up the nightly database backup"
cat > /usr/local/bin/itbb-backup <<'EOF'
#!/bin/sh
# Database backup to /var/backups/itbb (kept 14 days). Restore with:
#   sudo -u postgres pg_restore --clean -d eventlog FILE
set -e
DIR=/var/backups/itbb
mkdir -p "$DIR"; chmod 700 "$DIR"
FILE="$DIR/eventlog-$(date +%Y%m%d-%H%M).dump"
sudo -u postgres pg_dump -Fc eventlog > "$FILE"
chmod 600 "$FILE"
find "$DIR" -name 'eventlog-*.dump' -mtime +14 -delete
echo "Backup written: $FILE"
EOF
chmod 755 /usr/local/bin/itbb-backup
cat > /etc/systemd/system/itbb-backup.service <<'EOF'
[Unit]
Description=IT-BB database backup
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
systemctl daemon-reload
systemctl enable --now itbb-backup.timer >/dev/null

# ------------------------------------------------------------------ check
say "Checking the website"
sleep 3
if curl -fsS -o /dev/null --max-time 15 "https://$DOMAIN/api/v1/health"; then
  echo "https://$DOMAIN is up."
else
  echo "The website did not answer yet. See: sudo journalctl -u $SVC -n 50"
fi

cat <<EOF

Done. Next steps:
  1. Create the first admin:      sudo itbb-manage create-admin admin --email you@example.com
  2. Copy the agent downloads from your PC (PowerShell, in EventLogServer):
       scp -i <key.pem> downloads/* $OWNER@$DOMAIN:$DOWNLOADS/
  3. Open https://$DOMAIN, sign in and fill in Settings (Telegram, e-mail, AI).

Useful commands:
  sudo itbb-update                  get the latest code from GitHub and restart
  sudo systemctl status $SVC        is it running?
  sudo journalctl -u $SVC -f        live server log
  sudo itbb-backup                  back up the database now
EOF
