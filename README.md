# NOXGUARD

**See the Threat. Stop the Breach.**

A custom-built mini-SIEM (Security Information and Event Management) platform
for a Windows and Linux home lab. It collects real security events from
endpoints, normalizes them, runs detection rules and raises alerts. It uses no
existing SIEM and no paid services.

## Objectives

Practise Blue Team and SOC skills: log collection, normalization, event
correlation, threat detection, investigation and secure application design.

## Project status

| Milestone | State |
|---|---|
| 1. Foundation | Done and tested |
| 2. Event ingestion | Done and tested |
| 3. Linux agent | Verified on Kali: failed SSH logins, invalid users, sudo commands |
| 4. Windows agent | Verified: failed logon, user creation, group change, PowerShell |
| 5. Detection engine | Done; all 12 rules verified live |
| 6. Alert and incident management | Done; alert and incident creation verified live |
| 7. SOC dashboard | Done; verified with live Kali data |
| 8. Threat intelligence and hardening | Done; reputation lookup not tried with a real key |
| 9. Testing and deployment | Done; all 12 rules tested, Docker tested with the Windows agent |

## Features

- Separate Windows and Linux agents with checkpoints, a disk queue and retries
- HTTPS ingestion API with certificate verification
- One-time enrollment tokens and a separate API key per agent
- Duplicate protection, input validation, size limits and rate limiting
- Common event format for both operating systems
- YAML detection rules: threshold, sequence, distinct-count and heartbeat
- Alert grouping and suppression to prevent alert floods
- Command-line view of alerts and rule settings
- Web dashboard: overview, live events, alerts, incidents, endpoints, rules,
  analytics, threat intelligence and settings, with live updates
- Suspicious source analysis with optional AbuseIPDB reputation
- Dashboard logins (Argon2, JWT) with admin, analyst and viewer roles
- Alert workflow, incidents, notes, evidence references and an audit trail

## Technology stack

Python 3.12+, FastAPI, Uvicorn, SQLAlchemy, Alembic, Pydantic, SQLite, HTTPX,
argon2-cffi, PyJWT, HTML, CSS, JavaScript, Chart.js, pywin32, journald, PyYAML, cryptography, pytest.

## Architecture

```mermaid
flowchart LR
    W[Windows agent] -->|HTTPS| API[Ingestion API]
    L[Linux agent] -->|HTTPS| API
    API --> N[Validate and normalize]
    N --> DB[(SQLite)]
    DB --> D[Detection engine]
    R[YAML rules] --> D
    H[Heartbeat check] --> D
    D --> A[Alerts]
    A --> I[Incidents]
    DB --> UI[Dashboard]
    A --> UI
    I --> UI
```

Agents only send data. They never run commands received from the server.

## Project layout

```text
backend/    API, database models, migrations, detection engine, tests
agents/     common, linux and windows agents, tests
rules/      detection rules (YAML)
scripts/    certificate generator and lab port scan
frontend/   dashboard (no framework)
docs/       validation, deployment and hardening notes
certs/      generated certificates (never committed)
```

## Installation (Windows server)

PowerShell, from the repository root:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
Copy-Item .env.example .env
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
```

## Lab network

Use a VirtualBox Host-Only adapter between Windows and Kali. Find the Windows
address with `ipconfig`. The examples use `192.168.56.1`; use your own.

Create certificates once, from the repository root:

```powershell
.venv\Scripts\python.exe scripts\make_certs.py --ip 192.168.56.1
```

Running this again replaces the certificates, so copy the new `ca.crt` to each
agent. Allow the port from the lab subnet only (Administrator PowerShell):

```powershell
New-NetFirewallRule -DisplayName "NOXGUARD" -Direction Inbound -Protocol TCP -LocalPort 8000 -LocalAddress 192.168.56.1 -RemoteAddress 192.168.56.0/24 -Action Allow
```

## Configuration

Set in `.env` or as environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `NOXGUARD_ENVIRONMENT` | `development` | `production` disables API docs |
| `NOXGUARD_LOG_LEVEL` | `INFO` | Log detail |
| `NOXGUARD_DATABASE_URL` | `backend/noxguard.db` | Database location |
| `NOXGUARD_RULES_DIR` | `rules/` | Rule files |
| `NOXGUARD_AGENT_TIMEOUT_SECONDS` | `120` | Silence before an agent alert |
| `NOXGUARD_DETECTION_INTERVAL_SECONDS` | `30` | Heartbeat check; `0` disables |

Never commit `.env`, keys, databases or real logs.

## Running

### Server

From `backend/`:

```powershell
..\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 192.168.56.1 --port 8000 --ssl-certfile ..\certs\server.crt --ssl-keyfile ..\certs\server.key
```

Each agent needs a one-time enrollment token (from `backend/`, valid 60 minutes):

```powershell
..\.venv\Scripts\python.exe -m app.cli create-enrollment-token
```

### Linux agent (Kali)

Needs Python 3.11+, `httpx` and journal access (`adm` group). Copy the
`agents/` folder and `certs/ca.crt` to Kali. **Never copy `server.key`.**

```bash
cp ca.crt agents/linux/
cp agents/linux/agent.example.toml agents/linux/agent.toml   # set server_url
python3 -m agents.linux.agent register
python3 -m agents.linux.agent run
```

### Windows agent

Run from the repository root in an **Administrator** terminal.

```powershell
.venv\Scripts\python.exe -m pip install -r agents\windows\requirements.txt
Copy-Item agents\windows\agent.example.toml agents\windows\agent.toml   # set server_url
.venv\Scripts\python.exe -m agents.windows.agent register
.venv\Scripts\python.exe -m agents.windows.agent run
```

Enable the required logging (English Windows names):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
$k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item $k -Force
Set-ItemProperty $k -Name EnableScriptBlockLogging -Value 1
```

### Firewall logs for port-scan detection (Kali)

Replace `eth1` with your Host-Only interface.

```bash
sudo nft add table inet noxguard
sudo nft add chain inet noxguard input '{ type filter hook input priority 0; }'
sudo nft add rule inet noxguard input iifname "eth1" tcp flags '& (syn|ack) == syn' limit rate 50/second log prefix '"NOXGUARD "'
# Remove afterwards:
sudo nft delete table inet noxguard
```

## User accounts

From `backend/`, then restart the server:

```powershell
..\.venv\Scripts\python.exe -m app.cli init-secret
..\.venv\Scripts\python.exe -m app.cli create-user yourname --role admin
```

| Role | Can |
|---|---|
| viewer | read alerts, incidents and rules |
| analyst | also work on alerts and incidents |
| admin | also change rules and read the audit trail |

Log in with `POST /api/v1/auth/login`, then use the returned token.

Alert states: new, acknowledged, investigating, resolved, false positive.
Incident states: open, investigating, resolved, closed. Resolving needs a
written resolution, and closed incidents cannot be changed.

## Dashboard

Download Chart.js once (from the repository root):

```powershell
Invoke-WebRequest https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.js -OutFile frontend\vendor\chart.umd.js
```

Start the server and open `https://<server address>:8000/`. Sign in with an
account created by `app.cli create-user`.

## Alerts and rules

From `backend/`:

```powershell
..\.venv\Scripts\python.exe -m app.cli alerts
..\.venv\Scripts\python.exe -m app.cli rules
..\.venv\Scripts\python.exe -m app.cli rules NG-001 --threshold 3
..\.venv\Scripts\python.exe -m app.cli rules NG-009 --disable
```

| Rule | Detects | Likely false positives |
|---|---|---|
| NG-001 | SSH brute force (5 in 2 min) | mistyped passwords, scripts |
| NG-002 | Windows login failures (5 in 5 min) | stale saved passwords |
| NG-003 | Success after 3 failures | user finally typing it right |
| NG-004 | Member added to Administrators | planned admin changes |
| NG-005 | New local user | software creating accounts |
| NG-006 | Suspicious PowerShell | admin scripts, installers |
| NG-007 | Port scan (15 ports in 1 min) | busy clients |
| NG-008 | One source, 10 failures | shared or NAT address |
| NG-009 | 500 events a minute | updates, backlog after downtime |
| NG-010 | Agent silent for 2 min | shutdown, sleep |
| NG-011 | Failed sudo | mistyped password |
| NG-012 | Sensitive sudo command | routine administration |

## API

| Method | Path | Authentication |
|---|---|---|
| GET | `/health` | none |
| POST | `/api/v1/agents/register` | one-time enrollment token |
| POST | `/api/v1/agents/heartbeat` | `Authorization: Bearer <api key>` |
| POST | `/api/v1/events` | `Authorization: Bearer <api key>` |
| POST | `/api/v1/auth/login` | username and password |
| GET | `/api/v1/auth/me` | user token |
| GET, PATCH | `/api/v1/alerts`, `/api/v1/alerts/{id}` | user token |
| POST | `/api/v1/alerts/{id}/notes` | analyst or admin |
| GET, POST, PATCH | `/api/v1/incidents` and `/{id}` | user token |
| POST | `/api/v1/incidents/{id}/alerts`, `notes`, `evidence` | analyst or admin |
| GET | `/api/v1/rules` | user token |
| PATCH | `/api/v1/rules/{rule_id}` | admin |
| GET | `/api/v1/audit` | admin |

Interactive docs are at `/docs` in development. A batch holds up to 500 events
(5 MiB). The response lists accepted, duplicate and rejected events.

## Testing

```powershell
.venv\Scripts\python.exe -m pytest agents      # from the repository root
cd backend
..\.venv\Scripts\python.exe -m pytest
```

Automated tests use synthetic data. "Verified" in the status table means real
events from the lab. Run attack simulations only on machines you own or are
authorized to test.

## More documentation

- [Detection validation](docs/validation.md)
- [Docker deployment](docs/deployment.md)
- [Threat intelligence and hardening](docs/hardening.md)

## Screenshots

![Overview](docs/screenshots/overview.png)
![Live events](docs/screenshots/events.png)
![Alert investigation](docs/screenshots/alert.png)
![Incident](docs/screenshots/incident.png)

## Known limitations

- Tokens cannot be revoked individually; disable the user instead.
- Rate limits are per server process and reset on restart.
- Very late events may not be correlated; only newly received events are evaluated.
- NG-009 uses a fixed limit, not a learned baseline.
- Pattern rules can be evaded by obfuscation.
- The Linux agent collects authentication messages and warnings or worse.
  Kernel messages are kept only if critical or from the firewall.
- The Windows agent does not collect process creation or firewall events.
- PowerShell script text is stored and may contain secrets.
- History from before an agent's first run is not collected.
- An attacker with admin or root on an endpoint can tamper with logs or the agent.

## Future improvements

PostgreSQL support, baseline-based anomaly detection, process creation events,
Windows agent as a service and token revocation.
