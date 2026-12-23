"""Analyst identity comes from configured credentials, never the request body."""
import hashlib
import json
import os
import secrets
import time

from fastapi import HTTPException, Request, Response

from app.db import transaction


def credentials():
    raw = os.getenv("CYBERFORGE_ANALYSTS")
    try:
        keys = json.loads(raw) if raw else {"analyst": os.getenv("CYBERFORGE_API_KEY")}
        if (isinstance(keys, dict) and keys and all(isinstance(v, str) and v and v.isascii()
                                                   and k for k, v in keys.items())
                and len(set(keys.values())) == len(keys)):
            return keys
    except ValueError:
        pass
    raise HTTPException(503, "Configure unique analyst credentials before using the API")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def analyst(request: Request):
    keys = credentials()
    header = request.headers.get("authorization")
    if header:
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(401, "Bearer token required")
        for name, key in keys.items():
            if secrets.compare_digest(key.encode(), token.strip().encode()):
                return name
        raise HTTPException(403, "Invalid credentials")
    cookie = request.cookies.get("cf_session")
    if cookie and request.headers.get("x-cyberforge") == "dashboard":
        with transaction() as db:
            session = db.execute("SELECT * FROM logins WHERE token=? AND expires>?",
                                 (digest(cookie), time.time())).fetchone()
        if session and session["key_id"] == digest(keys.get(session["actor"], "")):
            return session["actor"]
    raise HTTPException(401, "Sign in with an analyst key")


def sign_in(request: Request, response: Response):
    if not request.headers.get("authorization"):
        raise HTTPException(401, "Bearer token required")
    actor = analyst(request)
    token = secrets.token_urlsafe(32)
    with transaction(True) as db:
        db.execute("DELETE FROM logins WHERE expires<=?", (time.time(),))
        db.execute("INSERT INTO logins VALUES(?,?,?,?)",
                   (digest(token), actor, digest(credentials()[actor]), time.time() + 28800))
    response.set_cookie("cf_session", token, max_age=28800, httponly=True,
                        secure=request.url.scheme == "https", samesite="strict", path="/api")
    return {"analyst": actor}


def sign_out(request: Request, response: Response):
    analyst(request)
    with transaction(True) as db:
        db.execute("DELETE FROM logins WHERE token=?", (digest(request.cookies.get("cf_session", "")),))
    response.delete_cookie("cf_session", path="/api")
    return {"status": "signed out"}
