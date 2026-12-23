![CyberForge](assets/banner.svg)

# CyberForge

CyberForge is a standalone incident investigation dashboard. FastAPI reads configured Linux log files, groups related activity, and stores normalized evidence, risk assessments and analyst decisions in SQLite. An optional model can explain the findings. The analyst chooses whether to request and authorize a specific response.

## Local sample

Use Python 3.11+ and a fresh virtual environment. From the repository root in PowerShell, run

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put the generated key in `CYBERFORGE_API_KEY` in your private `.env`. Set `CYBERFORGE_SAMPLE=1` and `CYBERFORGE_DB=runtime/sample.sqlite3`. Leave the real firewall disabled.

```powershell
.venv\Scripts\python.exe -m uvicorn app.main:app --env-file .env --host 127.0.0.1
```

Open [the dashboard](http://127.0.0.1:8000/), sign in with the key and click **Collect logs**. Open INC-1024 to review the evidence. Request a simulated block, approve or reject it, then review the timeline. Removing a recorded block requires a separate request and approval.

## How it works

1. **Investigate** by collecting known event formats and opening a host or IP investigation.
2. **Correlate** observations using time, host, account and peer address.
3. **Assess** risk with an inspectable score and optional, explicitly unverified AI commentary.
4. **Approve** or reject the exact target and action under an authenticated identity.
5. **Contain** using the selected adapter, verify rule state, and record the result.

The default firewall is simulated. The optional Linux adapter manages tagged iptables rules. No model output becomes an executable instruction. This is a local application. Validate log coverage, network policy, access controls and recovery procedures before operational use.

See [Linux setup](docs/setup.md), [configuration](docs/configuration.md), [architecture](docs/architecture.md), [API](docs/api.md), [sample walkthrough](docs/demo.md) and [testing](docs/testing.md).
