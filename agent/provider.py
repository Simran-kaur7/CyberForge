"""Optional, bounded model commentary from anonymized, deterministic indicators."""
import json
import logging
import os
from urllib.parse import urlsplit

import httpx


def commentary(report):
    url = os.getenv("CYBERFORGE_AI_URL")
    model = os.getenv("CYBERFORGE_AI_MODEL")
    if not url or not model or not report["evidence"]:
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}
        ):
            raise ValueError
        headers = {}
        key = os.getenv("CYBERFORGE_AI_KEY")
        if key:
            headers["Authorization"] = f"Bearer {key}"
        payload = {"model": model, "max_tokens": 240, "messages": [
            {"role": "system", "content": "Explain these observations and suggest analyst checks. "
             "Separate uncertainty from evidence. Never provide commands or authorize actions."},
            {"role": "user", "content": json.dumps({
                "counts": report["counts"], "findings": report["findings"],
                "risk": report["risk_level"]})}]}
        response = httpx.post(url, json=payload, headers=headers, timeout=6,
                              follow_redirects=False, trust_env=False)
        response.raise_for_status()
        value = response.json()["choices"][0]["message"]["content"]
        if isinstance(value, str) and value.strip():
            return value.strip()[:1800]
    except (httpx.HTTPError, ValueError, IndexError, TypeError, KeyError, OSError):
        logging.getLogger(__name__).warning("AI commentary unavailable")
    return None
