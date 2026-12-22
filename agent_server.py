"""Local-only NetPrint API for the original React/Three.js frontend.

The server binds to loopback only. Browser requests from the hosted Streamlit
app must include the per-installation pairing token.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from fastapi import Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from fp import config as C
from server import app as app  # Full original API: sample, upload, training, and live capture.

APP_VERSION = "1.1.0"
TOKEN_FILE = C.DATA_ROOT / "agent_token.txt"

def get_or_create_token() -> str:
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(token, encoding="utf-8")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass
    return token

_AGENT_TOKEN = get_or_create_token()
app.title = "NetPrint Local Capture Agent"
app.version = APP_VERSION
app.docs_url = None
app.redoc_url = None

@app.get("/health")
def health():
    return {"ok": True, "service": "NetPrint Local Capture Agent", "version": APP_VERSION}

@app.middleware("http")
async def require_pairing_token(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method != "OPTIONS":
        supplied = request.headers.get("x-netprint-token", "")
        if not supplied or not secrets.compare_digest(supplied, _AGENT_TOKEN):
            return JSONResponse({"detail": "Agent pairing token is missing or incorrect."}, status_code=401)
    return await call_next(request)

# Add CORS after the auth middleware so preflight and auth errors receive CORS headers.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=(
        r"^https://([A-Za-z0-9-]+\.)?streamlit\.(app|io)$|"
        r"^http://(localhost|127\.0\.0\.1)(:\d+)?$"
    ),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-NetPrint-Token"],
    max_age=600,
)

class AllowLoopbackPrivateNetwork:
    """Add the private-network preflight opt-in used by Chromium browsers."""
    def __init__(self, wrapped):
        self.wrapped = wrapped

    async def __call__(self, scope, receive, send):
        async def send_with_private_network(message):
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                headers.append((b"access-control-allow-private-network", b"true"))
                message["headers"] = headers
            await send(message)
        await self.wrapped(scope, receive, send_with_private_network)

# Export a plain ASGI wrapper for uvicorn while keeping `app`'s FastAPI routes.
fastapi_app = app
app = AllowLoopbackPrivateNetwork(fastapi_app)
