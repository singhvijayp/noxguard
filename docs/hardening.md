# Threat intelligence and hardening

## IP reputation (optional)

Create a free AbuseIPDB account, add `NOXGUARD_ABUSEIPDB_API_KEY=...` to `.env`
and restart. Only public addresses are sent, only when an analyst clicks Check,
and answers are cached for an hour. Lab addresses are never sent.

## Data retention

From `backend/`, delete events older than 30 days (alert evidence is kept):

```powershell
..\.venv\Scripts\python.exe -m app.cli purge --days 30
```

Back up `noxguard.db` first: this cannot be undone.

## Linux agent as a service (not yet tested)

Edit `agents/linux/noxguard-agent.service`, then on Kali:

```bash
sudo cp agents/linux/noxguard-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now noxguard-agent
journalctl -u noxguard-agent -f
```

## Security measures

- TLS with certificate verification; the CA private key is never saved
- Argon2 passwords, expiring tokens, three roles, audit trail
- Hashed per-agent keys, revoked by removing the agent
- Input validation, body size limits, rate limits
- Content Security Policy; log text is never rendered as HTML

## Remaining risks

- Changing a password does not end existing sessions; disable the user instead.
- Rate limits are per process and reset on restart.
- The database and certificates rely on Windows file permissions.
- An administrator on an endpoint can tamper with its logs or agent.
