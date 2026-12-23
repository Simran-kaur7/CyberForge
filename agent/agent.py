"""Deterministic detection and assessment with optional model commentary."""
from collections import Counter, deque
from datetime import datetime, timedelta

from agent.risk_score import compute_risk_score
from app.services.logs import address

WINDOW = timedelta(minutes=10)


def extract_target_ip(query):
    for token in query.split():
        try:
            return address(token.strip("[](),;"))
        except ValueError:
            continue
    return None


def correlate(events, target, host):
    """Consider one host and peer. Host-only evidence needs a recent matching login."""
    recent = {}
    result = []
    for event in events:
        if event["host"] != host:
            continue
        at = datetime.fromisoformat(event["timestamp"])
        user = event["username"]
        peer = event["source_ip"]
        if event["event_type"] == "login_success":
            recent[user] = (at, peer)
        if peer == target:
            result.append(event)
        elif peer is None and user and user in recent:
            logged_at, origin = recent[user]
            if origin == target and timedelta(0) <= at - logged_at <= WINDOW:
                result.append(event)
    return result


def assess(events, target, host):
    evidence = correlate(events, target, host)
    counts = Counter(e["event_type"] for e in evidence)
    failures = deque()
    peak = 0
    multiple = success = False
    for event in evidence:
        at = datetime.fromisoformat(event["timestamp"])
        while failures and at - failures[0][0] > WINDOW:
            failures.popleft()
        if event["event_type"] == "login_failed":
            failures.append((at, event["username"]))
            peak = max(peak, len(failures))
            if len(failures) >= 5:
                multiple |= len({user for _, user in failures}) >= 3
        if event["event_type"] == "login_success" and len(failures) >= 5:
            success |= any(user == event["username"] and when < at for when, user in failures)

    burst = peak >= 5
    indicators = dict(failed_attempts=peak, successful_suspicious_login=success,
                      suspicious_process=bool(counts["process_alert"]),
                      unusual_connection=bool(counts["network_alert"]),
                      sudo_alert=bool(counts["sudo_alert"]), source_ip=target,
                      multiple_users=multiple, burst=burst)
    risk = compute_risk_score(indicators) if evidence else None
    findings = [part["reason"] for part in risk["breakdown"].values() if part["points"]] if risk else []
    if burst:
        kind = "Suspected SSH brute force"
    elif counts["sudo_alert"]:
        kind = "Suspicious sudo activity"
    elif counts["process_alert"]:
        kind = "Suspicious process activity"
    elif counts["network_alert"]:
        kind = "Unusual network activity"
    else:
        kind = "Activity review"
    recommend = bool(target and burst)
    summary = (f"{len(evidence)} related events. Peak of {peak} failed SSH logins in ten minutes. "
               + " ".join(findings)) if evidence else "No matching observations. Risk is unassessed."
    return dict(incident_type=kind, source_ip=target, target_ip=target, host=host,
                risk_score=risk, risk_level=risk["level"] if risk else "UNKNOWN",
                counts=dict(counts), findings=findings, summary=summary.strip(),
                evidence=evidence, ai_summary=None,
                recommended_action="BLOCK" if recommend else "REVIEW",
                requires_approval=recommend,
                recommendation="Review a source IP block." if recommend else "Review the available evidence.",
                confidence=round(min(0.95, 0.5 + 0.1 * len(findings)), 2) if findings else None)
