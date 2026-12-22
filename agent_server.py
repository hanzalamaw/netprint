"""Local-only NetPrint agent API used by the hosted Streamlit dashboard."""
from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from fp import config as C
from fp.live import DEMO, engine, find_tool, list_interfaces, list_wireshark_interfaces
from server import make_payload

APP_VERSION = "1.0.0"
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
app = FastAPI(title="NetPrint Local Capture Agent", version=APP_VERSION, docs_url=None, redoc_url=None)

# The browser component is served by the user's Streamlit Cloud app. Limit CORS to
# Streamlit app origins and localhost development; the API itself binds to loopback only.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https://([A-Za-z0-9-]+\.)?streamlit\.(app|io)$|^http://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-NetPrint-Token"],
    max_age=600,
)


def require_token(x_netprint_token: str | None = Header(default=None, alias="X-NetPrint-Token")):
    if not x_netprint_token or not secrets.compare_digest(x_netprint_token, _AGENT_TOKEN):
        raise HTTPException(status_code=401, detail="Agent pairing token is missing or incorrect.")


@app.get("/health")
def health():
    # Intentionally does not reveal the pairing token or network information.
    return {"ok": True, "service": "NetPrint Local Capture Agent", "version": APP_VERSION}


@app.get("/interfaces", dependencies=[Depends(require_token)])
def interfaces(backend: Literal["direct", "wireshark"] = "direct"):
    try:
        found = list_wireshark_interfaces() if backend == "wireshark" else list_interfaces()
    except Exception as exc:
        detail = ("Scapy could not enumerate capture adapters. Install Npcap, then restart the agent. "
                  f"Details: {exc}")
        raise HTTPException(400, detail) from exc
    if backend == "wireshark" and not found:
        raise HTTPException(400, "Wireshark dumpcap was not found or did not list adapters. Install Wireshark with Npcap and restart the agent.")
    if backend == "direct" and not found:
        raise HTTPException(400, "No capture adapters were listed. Install Npcap, then restart the agent.")
    return found


@app.get("/wireshark-status", dependencies=[Depends(require_token)])
def wireshark_status():
    return {"dumpcap": find_tool("dumpcap"), "wireshark": find_tool("wireshark")}


class OpenWireshark(BaseModel):
    iface: str = Field(min_length=1, max_length=80)


@app.post("/open-wireshark", dependencies=[Depends(require_token)])
def open_wireshark(body: OpenWireshark):
    ws = find_tool("wireshark")
    if not ws:
        raise HTTPException(400, "Wireshark.exe was not found. Install Wireshark with Npcap, then restart NetPrint Agent.")
    valid_ids = {str(item.get("name")) for item in list_wireshark_interfaces()}
    if body.iface not in valid_ids:
        raise HTTPException(400, "The selected Wireshark adapter is not available. Refresh the interface list.")
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen([ws, "-i", body.iface, "-k"], creationflags=flags)
    except OSError as exc:
        raise HTTPException(500, f"Could not launch Wireshark: {exc}") from exc
    return {"ok": True}


class LiveStart(BaseModel):
    iface: str = Field(min_length=1, max_length=200)
    backend: Literal["direct", "wireshark"] = "direct"
    save: bool = True


@app.post("/live/start", dependencies=[Depends(require_token)])
def live_start(body: LiveStart):
    if body.iface != DEMO:
        choices = list_wireshark_interfaces() if body.backend == "wireshark" else list_interfaces()
        if not any(str(item.get("name")) == body.iface for item in choices):
            raise HTTPException(400, "The selected adapter is no longer available. Refresh the interface list.")
    engine.start(body.iface, body.save, body.backend)
    state = engine.meta()
    if state.get("error"):
        raise HTTPException(400, state["error"])
    return state


@app.post("/live/stop", dependencies=[Depends(require_token)])
def live_stop():
    engine.stop()
    return engine.meta()


@app.post("/live/clear", dependencies=[Depends(require_token)])
def live_clear():
    engine.clear()
    return engine.meta()


@app.get("/live/state", dependencies=[Depends(require_token)])
def live_state(threshold: float = Query(default=C.DEFAULT_THRESHOLD, ge=0.0, le=1.0)):
    meta = engine.meta()
    payload = make_payload("captures", engine.records(), threshold, live=True)
    engine.track(payload["devices"], payload["stats"]["baseline"])
    payload["stats"]["seconds"] = meta["elapsed"]
    payload["live"] = dict(meta, events=list(engine.events))
    return payload


@app.post("/live/trust", dependencies=[Depends(require_token)])
def live_trust():
    from fp import baseline as B
    base = B.load()
    for rec in engine.records():
        if rec["mac"] not in base:
            B.add(base, rec["mac"], rec.get("dhcp_hostname", ""), "")
    B.save(base)
    return {"ok": True, "trusted": len(engine.records())}
