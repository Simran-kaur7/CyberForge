# Tests

From a Python virtual environment in the repository root, run

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Tests isolate SQLite and file paths per case. They clear provider and real firewall settings. Linux command tests mock the process runner and provider tests stub requests. The API suite exercises sign-in, sample ingestion, investigation, stale approvals, rejection, restart, verification and rollback. Concurrency tests use separate SQLite connections.

For the optional UI smoke test, install Playwright in a development environment with Microsoft Edge available.

```sh
python -m pip install playwright
python tests/browser_smoke.py
```

This starts a temporary loopback server with a random key, isolated SQLite file and simulated firewall, then exercises the dashboard and mobile report using headless Edge. No live firewall, model or production log access is required.
