# NOXGUARD

**See the Threat. Stop the Breach.**

A custom-built mini-SIEM for a Windows and Linux home lab.

## Status

- Milestone 1 (foundation): verified, 10 tests passed on Windows.
- Milestone 2 (ingestion): code written, awaiting a test run.

No log collection, detection or dashboard yet.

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

## Configuration

Environment variables or `.env`: `NOXGUARD_ENVIRONMENT`, `NOXGUARD_LOG_LEVEL`,
`NOXGUARD_DATABASE_URL`. See `.env.example`.

## Architecture

Agents (Windows, Linux) → Ingest API → Normalizer → Database → Detection
→ Alerts → Incidents → Dashboard.

## Cost

The core uses free, open-source software only. IP reputation lookups will be
optional and off by default.
