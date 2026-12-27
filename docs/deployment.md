# Deployment with Docker

Needs Docker Desktop (free for personal use), `.env` with a login secret,
certificates from `scripts/make_certs.py`, and Chart.js in `frontend/vendor`.
Stop the local server first, because both use port 8000.

```powershell
$env:NOXGUARD_BIND_IP = "192.168.56.1"   # your address
docker compose up -d --build
docker compose exec server python -m app.cli create-user yourname --role admin
docker compose logs -f
```

The container has its own empty database, so agents must register again:

```powershell
docker compose exec server python -m app.cli create-enrollment-token
```

Delete `credentials.json` and `queue.db` in the agent's state directory first.

Notes:

- API docs are disabled (production mode).
- Behind Docker's network the server may see a gateway address instead of each
  agent's address. This affects the endpoint IP column and per-address limits.
- `docker compose down` keeps the data; adding `-v` deletes it.
