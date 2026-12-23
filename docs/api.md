# HTTP API

See the running [OpenAPI console](http://127.0.0.1:8000/docs) for schemas. Use an Authorization header with the Bearer scheme and a configured analyst key for all data calls. Browser login exchanges the header for an eight-hour HttpOnly SameSite=Strict cookie. Cookie requests also require `X-CyberForge: dashboard`. Logout revokes that session. Keys belong in headers only.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Public database readiness |
| POST | /api/login, /api/logout | Create or revoke a browser session |
| GET | /api/monitor | Source status, normalized event count, firewall mode, local Linux activity when available |
| POST | /api/logs/ingest | Read configured files and assess new evidence |
| GET | /api/events?q=admin&limit=50 | Search normalized events, newest first |
| GET | /api/sessions, /api/incidents | List incident summaries |
| POST | /api/investigate | Investigate a target or refresh an incident |
| GET | /api/incidents/{id}, /api/incidents/{id}/investigate | Read the current report |
| GET | /api/incidents/{id}/evidence, /risk, /history | Read evidence, scoring or versioned history under the same incident prefix |
| POST | /api/incidents/{id}/resolve?revision=1 | Close a review without firewall changes |
| POST | /api/approvals/request | Request BLOCK or UNBLOCK for a session |
| GET | /api/approvals/pending | Pending decisions and outcomes needing verification |
| POST | /api/approvals/approve, /reject, /verify | Submit a decision or reconcile without re-executing |
| GET | /api/firewall | Last verified rules for the configured mode |
| GET | /api/audit?after=0 | Up to 500 audit entries after a numeric ID |

## Example bodies

Start with ingestion. Investigate an IP or supply an existing incident ID. The query is required and may contain a literal IP. The service binds the target to persisted evidence. Numeric INC identifiers are assigned by collection.

```json
{"query":"Review recent SSH activity","target_ip":"192.0.2.10"}
```

For an eligible report, submit its returned session ID and current revision to the request endpoint.

```json
{"session_id":"<session_id>","revision":1,"action":"BLOCK"}
```

Review the server-selected target and mode. The approve, reject and verify endpoints all take the corresponding pair of IDs.

```json
{"session_id":"<session_id>","action_id":"<action_id>"}
```

Inspect status and result even on HTTP 200. Only completed represents verified execution. A rejected request is terminal. Failed requests require fresh authorization. Verify uncertain or interrupted approved actions before considering another request. Duplicate, stale or conflicting decisions return 409. Invalid input returns 422, missing records 404, authentication failures 401 or 403, and unavailable storage or missing credentials 503.
