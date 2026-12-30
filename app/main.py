"""A small notes API, secure by default.

Run:  uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header
"""
import logging
import os
import secrets
import sqlite3

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .db import Database
from .schemas import Credentials, NoteIn, NoteOut, Token
from .security import RateLimiter, hash_password, issue_token, read_token, verify_password

MAX_BODY = 16 * 1024
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}
audit = logging.getLogger("audit")


class BodyLimit:
    """Refuse large bodies by counting the bytes that arrive, not by trusting Content-Length."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        body, more = b"", True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return None
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > self.limit:
                return await JSONResponse({"detail": "body too large"}, 413, headers=HEADERS)(scope, receive, send)
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        return await self.app(scope, replay, send)


def create_app(db_path: str | None = None, secret: str | None = None, ttl: int = 900,
               auth_limit: int = 5) -> FastAPI:
    secret = secret or os.environ.get("APP_SECRET") or secrets.token_hex(32)
    if len(secret.encode()) < 32:
        raise RuntimeError("APP_SECRET must be at least 32 bytes")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    db = Database(db_path or os.environ.get("APP_DB", "notes.db"))
    limiter = RateLimiter(auth_limit, 60)
    bearer = HTTPBearer(auto_error=False)
    dummy_hash = hash_password(secrets.token_hex(16))  # keeps unknown users as slow as known ones

    app = FastAPI(title="secure-fastapi-lab", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, limit=MAX_BODY)
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=os.environ.get("APP_HOSTS", "127.0.0.1,localhost").split(","))

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError):
        # Never echo the input back: it may hold a password.
        errors = [{"field": ".".join(map(str, e["loc"])), "error": e["type"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, 422)

    def throttle(request: Request):
        ip = request.client.host if request.client else "unknown"
        if not limiter.allow(ip):
            audit.warning("event=rate_limited ip=%s", ip)
            raise HTTPException(429, "too many attempts", headers={"Retry-After": "60"})

    def current_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> int:
        unauthorised = HTTPException(401, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
        if cred is None:
            raise unauthorised
        try:
            return read_token(cred.credentials, secret)
        except (jwt.InvalidTokenError, ValueError):
            audit.warning("event=bad_token")
            raise unauthorised from None

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/register", status_code=201, dependencies=[Depends(throttle)])
    def register(body: Credentials):
        try:
            _, user_id, _ = db.run("INSERT INTO users(username, password) VALUES (?, ?)",
                                   (body.username, hash_password(body.password)))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "username not available") from None
        audit.info("event=registered user_id=%s", user_id)
        return {"id": user_id}

    @app.post("/login", response_model=Token, dependencies=[Depends(throttle)])
    def login(body: Credentials):
        rows, _, _ = db.run("SELECT id, password FROM users WHERE username = ?", (body.username,))
        ok = verify_password(body.password, rows[0]["password"] if rows else dummy_hash)
        if not (rows and ok):
            audit.warning("event=login_failed username=%s", body.username)
            raise HTTPException(401, "wrong username or password")
        audit.info("event=login user_id=%s", rows[0]["id"])
        return Token(access_token=issue_token(rows[0]["id"], secret, ttl))

    @app.post("/notes", status_code=201, response_model=NoteOut)
    def create_note(note: NoteIn, user: int = Depends(current_user)):
        _, note_id, _ = db.run("INSERT INTO notes(owner_id, title, body) VALUES (?, ?, ?)",
                               (user, note.title, note.body))
        return NoteOut(id=note_id, title=note.title, body=note.body)

    @app.get("/notes", response_model=list[NoteOut])
    def list_notes(user: int = Depends(current_user)):
        rows, _, _ = db.run("SELECT id, title, body FROM notes WHERE owner_id = ? ORDER BY id LIMIT 100", (user,))
        return [NoteOut(**dict(r)) for r in rows]

    # The owner is part of every query, so another user's note looks exactly like a missing one.
    @app.get("/notes/{note_id}", response_model=NoteOut)
    def get_note(note_id: int, user: int = Depends(current_user)):
        rows, _, _ = db.run("SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?", (note_id, user))
        if not rows:
            audit.warning("event=note_not_found user_id=%s note_id=%s", user, note_id)
            raise HTTPException(404, "not found")
        return NoteOut(**dict(rows[0]))

    @app.delete("/notes/{note_id}", status_code=204)
    def delete_note(note_id: int, user: int = Depends(current_user)):
        _, _, count = db.run("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, user))
        if not count:
            audit.warning("event=note_not_found user_id=%s note_id=%s", user, note_id)
            raise HTTPException(404, "not found")

    return app
