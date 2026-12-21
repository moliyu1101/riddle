"""v1 Sandbox Plane, Identity Broker & Callback Plane Telemetry API."""
from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter

from app.sandbox.factory import sandbox_runtime_status
from app.sandbox.identity_broker import IdentityBroker
from app.tools.registry import default_registry

router = APIRouter(prefix="/sandbox", tags=["v1-sandbox"])


@router.get("/status")
def get_sandbox_status() -> dict[str, Any]:
    sbx = sandbox_runtime_status()
    broker = IdentityBroker().status()
    from app.agents.tool_handlers import register_v3_core_tools

    reg = register_v3_core_tools(default_registry)
    return {
        "sandbox": sbx,
        "identity_broker": broker,
        "callback_plane": {
            "decoupled_url": os.environ.get("RIDDLE_OOB_BASE_URL", ""),
            "hmac_configured": bool(os.environ.get("RIDDLE_CALLBACK_SECRET", "").strip()),
            "service_module": "app.callback_service:app",
        },
        "registered_v3_tools": [s.name for s in reg.list_specs()],
    }
