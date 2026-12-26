# NOXGUARD

**See the Threat. Stop the Breach.**

A custom-built mini-SIEM for a Windows and Linux home lab.

## Status

Milestone 1 (foundation): code written, **not yet verified by a test run**.
No event collection, detection, authentication or dashboard yet.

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

## Configuration

Environment variables or `.env`: `NOXGUARD_ENVIRONMENT`, `NOXGUARD_LOG_LEVEL`,
`NOXGUARD_DATABASE_URL`. See `.env.example`.

## Architecture

Agents (Windows, Linux) → Ingest API → Normalizer → Database → Detection
→ Alerts → Incidents → Dashboard.

## Cost

The core uses free, open-source software only. IP reputation lookups will be
optional and off by default.
