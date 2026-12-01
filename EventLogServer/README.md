# Event Log Collection Server

The central server for the **Multi-Platform Event Log Collection Agent**.
Agents on Windows and Linux register with it and upload their logs over HTTPS.
The data is stored in a database and served to the monitoring dashboard.

```
 Agents (Windows / Linux)                    Server (FastAPI)                  Database
┌─────────────────────┐  HTTPS + gzip JSON  ┌──────────────────────────┐   ┌──────────────┐
│ collect -> offline  │ ──────────────────► │ /api/v1/agents/register  │   │ agents       │
│ queue -> upload     │   X-Agent-Key       │ /api/v1/logs             │──►│ events       │
│ heartbeat (1/30 s)  │                     │ /api/v1/agents/heartbeat │   │ users        │
└─────────────────────┘                     │ /api/v1/events, /stats   │   │ enrollment   │
                         dashboard login ──►│ (read API for dashboard) │   │   tokens     │
                                            └──────────────────────────┘   └──────────────┘
```

**Status:** step 1 of the plan is done (API, database, admin tool, and the agent uploader).
Next come the web dashboard (step 2) and deployment to AWS EC2 (step 3).

## Run it locally

```powershell
cd "D:\FYP C Work\EventLogServer"
python -m venv .venv           # first time only
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python manage.py create-user admin --role admin
.venv\Scripts\python manage.py create-token --label "My PCs" --uses 10 --days 7
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

* Interactive API docs: <http://127.0.0.1:8000/docs>. Click **Authorize** and log in with the admin user to try the read API.
* Local data lives in `data/eventlog.db` (SQLite). Delete the file to start fresh.

## Connect an agent

In the agent, open the **Cloud** tab, enter the server URL and the enrollment token, then click **Register this device**.
Or use the command line:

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
* When a device registers again (same hostname and MAC), it keeps its ID and gets a new secret. The old key stops working at once.
* The date uses the server's local time, so on AWS set the server's timezone (`sudo timedatectl set-timezone Asia/Kuala_Lumpur`).

## How it works

| Part | Details |
|---|---|
| Enrollment | The admin creates a token (`create-token`) with a use limit and an expiry date. The agent swaps it for its own **agent ID and API key**. A device that registers again (same hostname and MAC) keeps its history |
| Agent auth | Every call sends the `X-Agent-Key` header (`AK3064-01_...`). Keys in the wrong format are rejected before any database lookup. The server stores only the **SHA-256 hash** of each key. Revoking an agent (`revoke-agent AG3064-01-011226`) stops it immediately |
| Key on the agent | Windows: encrypted with **DPAPI**, so only that Windows user can decrypt it. Linux: file with 600 permissions |
| Uploads | Batches of up to 500 events, **gzip**-compressed (about 10x smaller). Limits are 1000 events and 10 MB unzipped per request, which also blocks zip bombs |
| No duplicates | Each event has a `record_key` (a hash of its source, record ID and time), and the database has a unique constraint on (agent, record_key). Re-sending is always safe |
| Offline | The agent keeps a local SQLite queue. If the server is unreachable it retries with back-off (15 s up to 5 min), then sends the backlog |
| Heartbeat | Every 30 s. It updates last seen, IP, MAC and queue length. Full device info is sent every 30 min. An agent counts as offline after 3 minutes without contact |
| Dashboard logins | Passwords are hashed with **scrypt**. Two roles: `admin` and `viewer` |
| Times | Stored in UTC. The API returns ISO-8601 times with `Z` |

## API

| Method | Path | Who | Purpose |
|---|---|---|---|
| GET | `/api/v1/health` | anyone | Health check (agent "Test connection", AWS) |
| POST | `/api/v1/agents/register` | enrollment token | Register an agent, returns its ID and key |
| POST | `/api/v1/agents/heartbeat` | agent key | Status and device info |
| POST | `/api/v1/logs` | agent key | Upload a batch of events |
| GET | `/api/v1/agents` | user | List devices with online status |
| GET | `/api/v1/agents/{id}` | user | One device, including full device info |
| POST | `/api/v1/agents/{id}/revoke` | admin | Revoke a device's key |
| GET | `/api/v1/events` | user | Search events. Filters: `agent_id`, `level`, `category`, `since`, `until`, `q`. `sort=priority` puts Critical first |
| GET | `/api/v1/stats` | user | Counts per level and category, and devices online |

## Admin commands

```
python manage.py create-user NAME --role admin|viewer
python manage.py create-token --label TEXT --uses N --days N     (0 = unlimited / never)
python manage.py list-tokens        |  revoke-token ID
python manage.py list-agents        |  revoke-agent AGENT_ID
python manage.py purge [--days 90]  delete events older than the retention period
```

## Configuration

Settings come from environment variables or a `.env` file. See `.env.example`.
On AWS, set at least `ELS_DATABASE_URL` (PostgreSQL), `ELS_SECRET_KEY` and `ELS_BEHIND_PROXY=1`.
