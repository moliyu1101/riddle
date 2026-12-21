"""v1 Multi-Principal RBAC & Immutable Audit Trail API."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from app.rbac_audit import (
    create_principal,
    list_audit_events,
    list_principals,
    record_audit_event,
    revoke_principal,
)

router = APIRouter(prefix="/audit", tags=["v1-audit-rbac"])


class CreatePrincipalBody(BaseModel):
    name: str
    role: str = "auditor"


@router.get("/events")
def get_audit_events(action: str = Query(""), actor: str = Query(""), limit: int = Query(100, ge=1, le=500)):
    items = list_audit_events(action=action.strip(), actor=actor.strip(), limit=limit)
    return {"items": items, "count": len(items)}


@router.get("/principals")
def get_principals():
    items = list_principals()
    return {"items": items, "count": len(items)}


@router.post("/principals")
def add_principal(body: CreatePrincipalBody):
    try:
        prn = create_principal(body.name, body.role)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    record_audit_event("rbac.principal.create", resource_type="principal", resource_id=prn["id"], detail={"name": prn["name"], "role": prn["role"]})
    return prn


@router.delete("/principals/{principal_id}")
def disable_principal(principal_id: str):
    ok = revoke_principal(principal_id)
    if not ok:
        raise HTTPException(404, "Principal not found")
    record_audit_event("rbac.principal.revoke", resource_type="principal", resource_id=principal_id)
    return {"ok": True, "id": principal_id}
