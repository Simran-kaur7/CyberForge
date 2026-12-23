# Standalone architecture

The browser serves as an analyst console. FastAPI authenticates each API request, then calls the investigation engine and native Python services. A single SQLite file stores durable state. The application requires no JavaScript build step.

## Data flow

| Stage | Implementation | Durable output |
| --- | --- | --- |
| Investigate | app/services/logs.py reads configured files. app/services/monitor.py reads aggregate Linux activity. | Normalized events, cursor positions and source health |
| Correlate | agent/agent.py and app/services/investigations.py select a host, time window and peer. | Event IDs and findings in the incident revision |
| Assess | agent/risk_score.py assigns points. agent/provider.py optionally explains observations during explicit investigation. | Report snapshot and audit entries |
| Approve | app/services/response.py binds the target, revision, rule tag, action and firewall mode. | Pending request, analyst, timestamps and decision |
| Contain | app/services/firewall.py changes and checks a tagged rule. | Result, verified rule ownership and timeline |

## Evidence and limits

Ingestion reads up to 5,000 complete lines per file per pass. A device/inode pair, byte offset and hash of the preceding bytes detect common rotations and truncations. Reading starts again at zero on replacement. A digest of timestamp and line suppresses exact replays, including mirrored entries. Indistinguishable identical lines at the same timestamp count once. Collect before rotation because an unread rotated file is not followed automatically. Raw lines and command arguments are discarded.

Automatic assessment considers 30-minute groups per host and peer. Five failed logins in ten minutes trigger a suspected SSH brute force finding. A successful login must occur after repeated failures and match a failed account. Host-only indicators attach to a peer only when the most recent login for the same account on that host came from that peer within ten minutes. Independent host alerts can also produce review-only cases. These are associations. Shared accounts, clock skew, missing logs and delayed arrivals can affect interpretation.

The score is capped at 100. A burst earns 20 points, a peak of 20 or more earns another 20, subsequent login and process indicators earn 25 each, port 4444 earns 20, unusual sudo earns 30 and multiple targeted accounts earn 15. Scores of 30, 60 and 80 begin medium, high and critical respectively. Confidence is a heuristic based on supporting indicator count, not a calibrated probability. Missing evidence leaves risk unassessed.

## Failure handling

Collection, cursor movement and automatic reports commit together. An interruption rolls them back. Explicit investigations call the provider outside write transactions and check for competing revisions before saving. Reassessment keeps earlier snapshots and supersedes stale pending requests.

A SQLite writer transaction serializes pending decisions. Rejection records a terminal decision without invoking an adapter. Approval commits before dispatch. Only the winning request attempts a change. A failed preflight is recorded as failed. An ambiguous dispatch becomes uncertain. A crash may leave approved state. The verification endpoint checks existing rule state without sending a change. Outstanding actions prevent conflicting requests. New evidence arriving during unresolved execution can open a separate review.

A verified block records the owning session and tag. Rollback is a separate approval for the same tag. Verification checks rule presence or absence, not packet delivery or persistence across system reboots. The dashboard displays the last verified state. External rule edits can cause drift. Audit history is stored locally and requires protected storage and backups.
