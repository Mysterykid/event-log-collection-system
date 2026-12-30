# IT-BB (IT BlackBox) - Event Log Collection Server

**IT-BB** is the brand name of the **Multi-Platform Event Log Collection System**.
This is its central server, used by the **IT-BB Agent** (Multi-Platform Event Log Collection Agent).
Agents on Windows and Linux register with it and upload their logs over HTTPS.
The data is stored in a database and served to the monitoring dashboard.

```
 Agents (Windows / Linux)                    Server (FastAPI)                  Database
┌─────────────────────┐  HTTPS + gzip JSON  ┌──────────────────────────┐   ┌──────────────┐
│ collect -> offline  │ ──────────────────► │ /api/v1/agents/register  │   │ agents       │
│ queue -> upload     │   X-Agent-Key       │ /api/v1/logs             │──►│ events       │
│ heartbeat (1/30 s)  │                     │ /api/v1/agents/heartbeat │   │ users        │
└─────────────────────┘                     │ website (Jinja2 pages)   │   │ alerts       │
                       browser (user/admin)►│ /api/v1/events, /stats   │   │ settings ... │
                                            └──────────────────────────┘   └──────────────┘
```

**Status:** complete and running on AWS EC2 at https://it-bb.site: the agent API, the website
(dashboard, devices, log explorer, alerts, reports, admin pages), Telegram and e-mail alerts,
AI explanations and the agent downloads. See [Deploy to AWS EC2](#deploy-to-aws-ec2).

## Run it locally

```powershell
cd "D:\FYP C Work\EventLogServer"
python -m venv .venv           # first time only
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python manage.py create-admin admin --email admin@example.com
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

* Website: <http://127.0.0.1:8000>. Users create their own account with **Sign up**; the administrator
  account can only be created with `manage.py create-admin` on the server.
* Interactive API docs: <http://127.0.0.1:8000/docs>. Click **Authorize** and log in with a user to try the read API.
* Local data lives in `data/eventlog.db` (SQLite). Delete the file to start fresh.
  `data/secret.key` is created on first start (development only, see Configuration).

## Connect an agent

On the website, go to **Devices → Add device**, choose Windows or Linux and a name. You get an enrollment token
(viewable any time on the device page, valid for 48 hours, works once).
The device page shows how to install the agent:

* **Windows**: one command in PowerShell (as administrator) that downloads the agent to
  `C:\Program Files\IT-BB Agent`, checks its SHA-256, registers the device, asks whether the agent should
  start at login, adds a Start menu shortcut and starts it in the tray:
  `& ([scriptblock]::Create((irm https://SERVER/install.ps1))) -Token 'TOKEN'` (add `-Startup yes` or `no`
  to skip the question). Because PowerShell downloads the file, SmartScreen does not show
  "Windows protected your PC". A **Download IT-BB Agent for Windows** button (`IT-BB-Agent.exe`) is also
  offered: run it, open the **Cloud** tab, enter the server URL and token and click **Register this device**.
  That `.exe` is not code-signed, so SmartScreen asks once: **More info -> Run anyway**.
* **Start at login** is the user's choice: the agent asks after registering, and it can be changed any time
  with the checkbox in the **Cloud** tab or **Options -> Start at login**.
* **Linux**: one command that downloads the agent, registers the device and runs it as the
  `itbb-agent` systemd service (needs `python3` and `curl`):
  `curl -fsSL https://SERVER/install.sh | sudo sh -s -- TOKEN`.
  A `.tar.gz` download for running the agent with its desktop window is also offered.

### Agent downloads

The files are not in Git. Build them on a Windows PC (the `.exe` can only be built on Windows) with a
Python that has PyInstaller, pystray and Pillow:

```powershell
py -m pip install pyinstaller pystray Pillow
py build_agent.py
```

This writes `IT-BB-Agent.exe`, `itbb-agent-linux.tar.gz` and `manifest.json` (version, size, SHA-256)
to `downloads/` (or `ELS_DOWNLOADS_DIR`). Copy that folder to the server whenever the agent changes.
They are served at `/download/agent/windows`, `/download/agent/linux`, `/install.sh` and `/install.ps1` without a login:
the agent code is not secret, only an enrollment token can register a device.

Or register from the command line:

```powershell
python main.py --register http://127.0.0.1:8000 elt_xxxxxxxx
python main.py --headless      # upload-only mode, no GUI (servers, Linux services)
```

## Agent IDs and API keys

```
Agent ID   AG3064-01-011226              API key   AK3064-01_x7Kp2QmZ...(40 letters/digits)
           │ │    │  └ registration date           │ │    │  └ secret part: random, only its
           │ │    │    DDMMYY (01 Dec 2026)         │ │    │    SHA-256 hash is stored
           │ │    └ 01 = Windows, 02 = Linux        │ │    └ same OS code as the ID
           │ └ 4 random digits, unique              │ └ same 4 digits as the ID
           └ AG = agent                              └ AK = agent key
```

* The 4-digit number is random and **never reused**, so both the ID and the key pointer (`AK3064-01`) are unique.
  That gives room for 10,000 devices.
* The pointer at the front of the key is **not secret**. It tells you which device a key belongs to, in logs, in the dashboard, or when revoking.
  The 40-character random part (about 238 bits) is what keeps the key secure.
* The ID is created when the user adds the device on the website. If the device must register again, the owner
  generates a new token for it: it keeps its ID and history and gets a new secret. The old key stops working at once.
* **Rotate key:** the new key is handed to the agent with its next heartbeat; the old key stops working as soon as
  the agent uses the new one.
* The date uses the server's local time; `deploy/setup.sh` sets the AWS server to `Asia/Kuala_Lumpur`.

## How it works

| Part | Details |
|---|---|
| Enrollment | The device owner adds the device on the website and gets a token. It works **once**, only for the chosen platform, and expires after **48 hours** (then the owner can generate a new one). A device that never connects is removed after **7 days**. The token is stored hashed for lookup and encrypted so the owner can view it again |
| Agent auth | Every call sends the `X-Agent-Key` header (`AK3064-01_...`). Keys in the wrong format are rejected before any database lookup. The server stores only the **SHA-256 hash** of each key. Revoking an agent (`revoke-agent AG3064-01-011226`) stops it immediately |
| Key on the agent | Windows: encrypted with **DPAPI**, so only that Windows user can decrypt it. Linux: file with 600 permissions |
| Uploads | Batches of up to 500 events, **gzip**-compressed (about 10x smaller). Limits are 1000 events and 10 MB unzipped per request, which also blocks zip bombs |
| No duplicates | Each event has a `record_key` (a hash of its source, record ID and time), and the database has a unique constraint on (agent, record_key). Re-sending is always safe |
| Offline | The agent keeps a local SQLite queue. If the server is unreachable it retries with back-off (15 s up to 5 min), then sends the backlog |
| Heartbeat | Every 30 s. It updates last seen, IP, MAC and queue length. Full device info is sent every 30 min. An agent counts as offline after 3 minutes without contact |
| Website logins | Passwords are hashed with **scrypt** (random salt). Signed session cookie (HttpOnly, SameSite=Lax, Secure on HTTPS), CSRF token on every form, 5 wrong passwords lock the account for 15 minutes, 20 failures per IP per 15 minutes block that IP. The JSON API, which also accepts HTTP Basic, uses the same limits and the same count |
| Roles | `user`: sees only their own devices and logs. `admin`: manages the system (agents, keys, users, settings, traffic) and **cannot read log contents** |
| Stored secrets | Enrollment tokens and admin settings such as AI / Telegram / SMTP keys are encrypted with Fernet, using a key derived from `ELS_SECRET_KEY` |
| Times | Stored in UTC. The API returns ISO-8601 times with `Z` |
| Log Explorer | Click a column title (priority, time, device, log type, source, event ID) to sort; click again to reverse. Rows load 100 at a time as you scroll down (no pages). The list refreshes every 10 seconds and keeps your place. CSV export uses the same filters and order |
| Cause & solution | For each event the Log Explorer shows a possible cause and solution. Order: built-in **knowledge base** (common Windows event IDs and Linux messages) → saved answer → **AI** (turned on by the admin, labelled "AI-suggested") → general guidance for the log type. Only the event's source, ID, level and message are sent to the AI, never device names or IPs. AI answers are cached, so the same problem is asked only once |
| Overview charts | Hand-drawn SVG (no chart library). Buckets are in the viewer's local time. Priority colours were checked for colour-blind safety in light and dark themes |
| Alerts | Critical and Error events from the last 24 hours create alerts. Repeats of the same problem (device + source + event ID + level) are **grouped** into the open alert, which counts them. Status: New → Acknowledged → Resolved; if a resolved problem happens again a new alert opens. A device without contact for 3 minutes gets an **offline** alert, resolved automatically when it is back |
| Notifications | Each user picks Telegram and/or e-mail and which levels go where (My Account). Only new alerts are sent, not repeats; at most 30 messages per user and channel per hour. Every attempt is kept in the notification log. Messages are sent after the upload response, so agents never wait for them |
| Telegram | The user clicks **Connect Telegram** and opens `t.me/<bot>?start=<code>`. The code is random, works once and expires after 15 minutes; no phone number is shared. The server reads bot messages by **polling** (local) or a **webhook** with a secret header (AWS). `/stop` in the chat disconnects |
| My Account | Profile, password change (signs out other sessions), alert channels with test buttons. Changing the e-mail needs the current password; wrong passwords there are limited to 5 per 15 minutes |
| Admin pages | **System Dashboard** (CPU, memory, disk, database size, uptime, live every 10 s), **Agents & Keys** (revoke / restore, rotate key, delete), **Users** (disable, unlock, reset password, delete), **Traffic Monitor**, **Settings**, **Reports**. The admin sees counts and request facts, never log contents |
| Traffic Monitor | A middleware records each agent API request (time, path, status, agent, IP, size, events, duration) for 7 days. Shows requests and events per minute/hour, uploads per agent, refused keys by IP and failed logins by IP |
| System alerts | Checked every minute: CPU or memory above the limit for 3 checks in a row, disk above the limit, too many failed logins or invalid agent keys in 10 minutes. Not repeated within 30 minutes. Sent to admins on their own Telegram / e-mail |
| Settings | AI on/off switch and API key with a Test button, Telegram bot token, SMTP, log retention, devices per user, alert limits. Secrets are encrypted and only shown masked; leaving a secret field empty keeps the saved value |
| AI API key | The admin only pastes a key. The start of the key shows the likely service (`sk-ant-` Claude, `sk-` OpenAI or DeepSeek, `AIza` or `AQ.` Gemini, `gsk_` Groq, `xai-` xAI, `sk-or-` OpenRouter, anything else is tried on Mistral). The server asks that service for its model list, which also proves the key works, and picks a small chat model unless a model is entered in the **AI model** field (the server checks the key can use it). Gemini uses its own API and the others the OpenAI-compatible chat API, so no extra packages are needed (Claude keys need `pip install anthropic`). |
| Reports | Users: per device, per log type, most frequent problems and alerts for 24 h / 7 d / 30 d / custom dates and one or all devices. Admin: users, agents, traffic, system alerts, notifications and failed logins. **Save as PDF** uses the browser's print (with a print layout); **CSV** downloads the same tables |

## API

| Method | Path | Who | Purpose |
|---|---|---|---|
| GET | `/api/v1/health` | anyone | Health check (agent "Test connection", AWS) |
| POST | `/api/v1/agents/register` | enrollment token | Register an agent, returns its ID and key |
| POST | `/api/v1/agents/heartbeat` | agent key | Status and device info |
| POST | `/api/v1/logs` | agent key | Upload a batch of events |
| GET | `/api/v1/agents` | user | List own devices with online status |
| GET | `/api/v1/agents/{id}` | user | One own device, including full device info |
| GET | `/api/v1/events` | user | Search events. Filters: `agent_id`, `level`, `category`, `since`, `until`, `q`. `sort=priority` puts Critical first |
| GET | `/api/v1/stats` | user | Counts per level and category, and devices online |
| GET | `/api/v1/overview` | user | Dashboard data. `period=24h\|7d\|30d`, `tz` = minutes east of UTC |
| GET | `/api/v1/events/{id}` | user | One own event with device name and platform |
| GET | `/api/v1/events/{id}/explain` | user | Possible cause and solution for an event |
| GET | `/api/v1/events/export.csv` | user | CSV export with the same filters as `/events` (max 50 000 rows) |
| GET | `/api/v1/alerts` | user | Own alerts. `status=open\|new\|acknowledged\|resolved\|all`, `level`, `agent_id`, `q` |
| GET | `/api/v1/admin/system` | admin | Server resources and totals |
| GET | `/api/v1/admin/traffic` | admin | Traffic Monitor data. `period=1h\|24h\|7d`, `tz` |

## Deploy to AWS EC2

One Ubuntu 24.04 server runs everything: nginx (HTTPS, Let's Encrypt) -> the IT-BB app (uvicorn,
systemd service `itbb`, one process) -> PostgreSQL on the same machine.

```
Agents / browsers / Telegram --HTTPS 443--> nginx --> 127.0.0.1:8000 itbb (uvicorn) --> PostgreSQL
```

**AWS (console):** EC2 `t3.small`, Ubuntu 24.04, 30 GB gp3, key pair; an **Elastic IP** attached to it;
a security group with SSH 22 (your IP only), HTTP 80 and HTTPS 443 (anywhere); a **Route 53** hosted
zone for the domain with `A` records for `@` and `www` pointing to the Elastic IP (the domain's name
servers set to the zone's 4 NS values at the registrar).

**On the server** (`ssh -i labsuser.pem ubuntu@<domain>`):

```
curl -fsSL https://raw.githubusercontent.com/Mysterykid/event-log-collection-system/main/EventLogServer/deploy/setup.sh   | sudo bash -s -- it-bb.site you@example.com
sudo itbb-manage create-admin admin --email you@example.com
```

`setup.sh` checks that the domain points to the server, installs the packages, creates the database,
writes the settings to `/etc/itbb/itbb.env` (random database password and `ELS_SECRET_KEY`, HTTPS cookies,
proxy mode, Telegram webhook), starts the service, gets the HTTPS certificate (renews itself) and adds a
nightly database backup (`/var/backups/itbb`, kept 14 days). Running it again keeps the database and keys.
It prints one timestamped `INFO:` line per step and the total install time at the end; the full output of
every command goes to `/var/log/itbb-install.log`, and if a step fails its last lines are shown.

**Agent downloads:** `setup.sh` and `itbb-update` get the newest agent from this repository's GitHub
Releases and check its SHA-256. To publish a new version, raise `__version__` in
`EventLogAgent/agent/__init__.py`, then on Windows (with the GitHub CLI signed in):

```
py build_agent.py
py publish_agent.py
```

Then run `sudo itbb-update` on the server.

**Day to day:** `sudo itbb-update` (latest code and agent from GitHub + restart), `sudo journalctl -u itbb -f` (log),
`sudo itbb-backup` (backup now). With the AWS Learner Lab the server stops when the lab session ends and
starts again with the lab; agents keep their events and upload them when the server is back.

## Admin commands

```
python manage.py create-admin NAME --email ADDRESS     the only way to create an administrator
python manage.py create-user NAME --email ADDRESS
python manage.py reset-password NAME
python manage.py list-users
python manage.py list-agents        |  revoke-agent AGENT_ID
python manage.py purge [--days 90]  delete events older than the retention period
python manage.py setting KEY [VALUE]   show / change an admin setting, e.g. telegram_bot_token (secrets are asked for)
python manage.py telegram-webhook      point the bot at this server (done automatically when the token is saved in webhook mode)
```

On the AWS server use `sudo itbb-manage ...` instead of `python manage.py ...` (same commands).

## Configuration

Settings come from environment variables or a `.env` file. See `.env.example`.
On AWS, set at least `ELS_DATABASE_URL` (PostgreSQL), `ELS_SECRET_KEY`, `ELS_COOKIE_SECURE=1`,
`ELS_PUBLIC_URL` and `ELS_BEHIND_PROXY=1`. Without `ELS_SECRET_KEY` a key is generated once and kept in
`data/secret.key` (fine for development).

Telegram: create a bot with @BotFather and save its token (`python manage.py setting telegram_bot_token`,
or the admin Settings page). Locally the server polls Telegram (`ELS_TELEGRAM_MODE=polling`, the default).
On AWS (`ELS_TELEGRAM_MODE=webhook`) saving the bot token in Settings also tells Telegram to send the bot's
messages to `https://<domain>/api/v1/telegram/webhook`.
E-mail: set the `smtp_*` settings (host, port, user, password, from, `smtp_tls` = starttls | ssl | none).
