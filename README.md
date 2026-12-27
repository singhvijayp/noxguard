# NOXGUARD

**See the Threat. Stop the Breach.**

A custom-built mini-SIEM for a Windows and Linux home lab.

## Status

- Milestones 1-2 (foundation, ingestion): verified, 29 tests passed on Windows.
- Milestone 3 (Linux agent): verified on Kali for failed SSH logins, invalid
  users and sudo commands. Successful SSH login, sudo failure and new user
  events are not yet tested on a real system.
- Milestone 4 (Windows agent): verified for failed logon, user creation, group change and PowerShell events.
- Milestone 5 (detection engine): 41 backend tests pass; NG-001 and NG-010 verified with real events.

No dashboard yet.

## Run (Windows, PowerShell, Python 3.12+)

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
Copy-Item .env.example .env
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m pytest
..\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
```

- Health check: http://127.0.0.1:8000/health
- API docs (development only): http://127.0.0.1:8000/docs

## API

| Method | Path | Authentication |
|---|---|---|
| POST | `/api/v1/agents/register` | one-time enrollment token |
| POST | `/api/v1/agents/heartbeat` | `Authorization: Bearer <api key>` |
| POST | `/api/v1/events` | `Authorization: Bearer <api key>` |

Create an enrollment token (from `backend/`):

```powershell
..\.venv\Scripts\python.exe -m app.cli create-enrollment-token
```

Batches hold up to 500 events (5 MiB). The response lists accepted, duplicate
and rejected events. Agents must not resend rejected ones.

Limitations: rate limits are per process and reset on restart. Do not expose the
API to the network until TLS is configured.

## Linux agent

Windows (repo root), using the Host-Only adapter address:

```powershell
.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
.venv\Scripts\python.exe scripts\make_certs.py --ip <HOST_ONLY_IP>
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host <HOST_ONLY_IP> --port 8000 --ssl-certfile ..\certs\server.crt --ssl-keyfile ..\certs\server.key
```

Kali: copy the `agents/` folder and `certs/ca.crt` (never `server.key`), put
`ca.crt` in `agents/linux/`, copy `agent.example.toml` to `agent.toml`, then:

```bash
python3 -m agents.linux.agent register
python3 -m agents.linux.agent run
```

Requires Python 3.11+ and `httpx`. The user needs journal access (`adm` group).

Kernel messages are dropped unless critical or a firewall packet log, and
`rtkit-daemon` messages are ignored.

Limitations: collects auth messages and warnings or worse only; history before
the first run is skipped; journal entries deleted while the agent is stopped
are lost; a root attacker on the endpoint can tamper with logs or the agent.

## Windows agent

```powershell
.venv\Scripts\python.exe -m pip install -r agents\windows\requirements.txt
Copy-Item agents\windows\agent.example.toml agents\windows\agent.toml   # set the IP
.venv\Scripts\python.exe -m agents.windows.agent register
.venv\Scripts\python.exe -m agents.windows.agent run
```

Reading the Security log needs an Administrator terminal (or membership of
Event Log Readers). Events depend on Windows audit policy, and PowerShell 4104
needs Script Block Logging. Script text is stored and may contain secrets.
Process creation (4688) and firewall events are not collected yet.

## Detection rules

Rules live in `rules/*.yaml`. From `backend/`:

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
| NG-003 | success after 3 failures | user finally typing it right |
| NG-004 | added to Administrators | planned admin changes |
| NG-005 | new local user | software creating accounts |
| NG-006 | suspicious PowerShell | admin scripts and installers |
| NG-007 | port scan (15 ports in 1 min) | busy clients; needs firewall logs |
| NG-008 | one source, 10 failures | shared or NAT address |
| NG-009 | 500 events a minute | updates, backlog after downtime |
| NG-010 | agent silent for 2 min | shutdown, sleep |
| NG-011 | failed sudo | mistyped password |
| NG-012 | sensitive sudo command | routine administration |

Limitations: only events received after this version are evaluated; very late
events may not be correlated; NG-009 uses a fixed limit, not a learned baseline;
patterns are easy to evade by obfuscation.

## Configuration

Environment variables or `.env`: `NOXGUARD_ENVIRONMENT`, `NOXGUARD_LOG_LEVEL`,
`NOXGUARD_DATABASE_URL`. See `.env.example`.

## Architecture

Agents (Windows, Linux) → Ingest API → Normalizer → Database → Detection
→ Alerts → Incidents → Dashboard.

## Cost

The core uses free, open-source software only. IP reputation lookups will be
optional and off by default.
