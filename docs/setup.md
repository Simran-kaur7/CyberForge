# Local setup

Use Python 3.11 or later with SQLite JSON functions. Run from the repository root. For Linux or macOS development use

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
cp -n .env.example .env
chmod 600 .env
python -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Save the generated key as `CYBERFORGE_API_KEY` in .env. Keep credentials, databases and backups outside version control and shared or cloud-synced folders. For sensitive logs use a private local data directory owned by the service account. Restrict file creation with `umask 077`.

For Linux collection leave sample mode off. Configure the files your distribution writes, for example `CYBERFORGE_LOG_PATHS=/var/log/secure,/var/log/messages`. Grant read-only access to just those logs, including rotated replacements. On journal-only systems configure an authorized text export in a supported format. The collector reads regular files on the server.

```sh
python -m uvicorn app.main:app --host 127.0.0.1 --env-file .env
```

Open [CyberForge](http://127.0.0.1:8000/). Sign in, collect logs, and inspect each source's status. Set a positive poll interval for ongoing collection. Use one application worker for polling. Missing, denied and unsupported sources are reported separately. A source marked more has unread data or an unfinished line.

Use [the Windows instructions](../README.md) for the bundled example. Use separate databases for sample and live work. Earlier local session and simulation JSON files remain archival data. They are not imported or treated as authorization. Back up an existing database with SQLite's backup API or while the application is stopped.

## Troubleshooting

- A 503 on sign-in can indicate missing or duplicate configured keys. Restart after configuration changes.
- If a session expires, sign in again. An incident and its history persist independently of the browser session.
- If a decision times out, reload the incident and inspect the latest state. Verify approved or uncertain outcomes before making another request.
- Keep the app bound to loopback. Remote deployment needs transport protection, access restrictions and a trusted proxy configuration.
