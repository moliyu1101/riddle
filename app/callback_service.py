"""Standalone decoupled callback plane ASGI service (OOB interaction receiver).

Run independently from the admin Control Plane so external target callbacks
never share a port or process with administrative APIs or the Vault key:

    uvicorn app.callback_service:app --host 0.0.0.0 --port 18899

Events are recorded directly via the unified DB gateway or optionally signed
with HMAC-SHA256 (``RIDDLE_CALLBACK_SECRET``) and forwarded to
``RIDDLE_CONTROL_PLANE_URL``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.tools.oob_verifier import record_oob_interaction

app = FastAPI(title="Riddle Callback Plane", version="3.0.0")


def sign_callback_event(payload: dict[str, Any], secret: str) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "service": "callback_plane", "decoupled": True, "ts": int(time.time())}


@app.api_route("/oob/{token}", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
@app.api_route("/oob/{token}/{subpath:path}", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
async def receive_oob(token: str, request: Request, subpath: str = "") -> JSONResponse:
    raw_body = await request.body()
    body_preview = raw_body[:500].decode("utf-8", errors="replace") if raw_body else ""
    remote_ip = request.client.host if request.client else ""
    full_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    event = {
        "token": token,
        "protocol": request.url.scheme or "http",
        "remote_ip": remote_ip,
        "method": request.method,
        "path": full_path,
        "headers": dict(request.headers),
        "body_preview": body_preview,
        "ts": int(time.time()),
    }
    secret = os.environ.get("RIDDLE_CALLBACK_SECRET", "").strip()
    control_url = os.environ.get("RIDDLE_CONTROL_PLANE_URL", "").strip().rstrip("/")
    if control_url and secret:
        try:
            import httpx

            sig = sign_callback_event(event, secret)
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    f"{control_url}/api/p1/oob/ingest",
                    json=event,
                    headers={"X-Riddle-Callback-Sig": sig},
                )
            return JSONResponse({"ok": True, "forwarded": True})
        except Exception:
            pass

    record_oob_interaction(
        token,
        protocol=event["protocol"],
        remote_ip=remote_ip,
        method=request.method,
        path=full_path,
        headers=event["headers"],
        body_preview=body_preview,
    )
    return JSONResponse({"ok": True, "forwarded": False})
