"""Phase 6 backend tests: unified /api/v1/* routers, multi-principal RBAC, immutable audit trail, and console local-dev marker."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import rbac_audit, security
from app.api.v1 import router as v1_router


def test_rbac_principals_and_audit_events(tmp_path, monkeypatch):
    db = tmp_path / "rbac.db"
    prn = rbac_audit.create_principal("alice_sec", "operator", db_path=db)
    assert prn["token"].startswith("rdl_")
    assert prn["role"] == "operator"

    resolved = rbac_audit.resolve_principal_token(prn["token"], db_path=db)
    assert resolved is not None and resolved["name"] == "alice_sec"

    # Security resolve_role integrates with RBAC principals
    monkeypatch.setenv("RIDDLE_API_TOKEN", "master-admin-token")
    monkeypatch.setattr("app.db.session.DB_PATH", str(db))
    assert security.resolve_role("master-admin-token") == "full"
    assert security.resolve_role(prn["token"]) == "operator"

    assert rbac_audit.revoke_principal(prn["id"], db_path=db) is True
    assert rbac_audit.resolve_principal_token(prn["token"], db_path=db) is None

    eid = rbac_audit.record_audit_event("workflow.approval.approve", actor="alice_sec", role="operator", resource_id="ws_1", db_path=db)
    assert eid > 0
    events = rbac_audit.list_audit_events(actor="alice_sec", db_path=db)
    assert len(events) == 1 and events[0]["action"] == "workflow.approval.approve"


def test_v1_api_end_to_end(tmp_path, monkeypatch):
    db = tmp_path / "v1.db"
    monkeypatch.setattr("app.db.session.DB_PATH", str(db))

    app = FastAPI()
    app.include_router(v1_router)
    client = TestClient(app)

    # Sandbox status
    st = client.get("/api/v1/sandbox/status")
    assert st.status_code == 200
    assert "sandbox" in st.json() and "identity_broker" in st.json()

    # Workflows create -> list -> approve
    wf = client.post(
        "/api/v1/workflows",
        json={"name": "v1 Demo", "task_id": "T1", "steps": [{"step_key": "g", "title": "Gate", "step_type": "approval"}]},
    )
    assert wf.status_code == 200
    rid = wf.json()["id"]
    sid = wf.json()["steps"][0]["id"]
    apr = client.post(f"/api/v1/workflows/{rid}/steps/{sid}/approve", json={"decision": "approve", "actor": "bob"})
    assert apr.status_code == 200 and apr.json()["state"] == "completed"

    # Hypotheses seed -> list -> chain synthesize
    seed = client.post(
        "/api/v1/hypotheses/seed",
        json={"task_id": "T1", "target_url": "https://demo.local", "has_credentials": True, "signals": ["graphql"]},
    )
    assert seed.status_code == 200 and seed.json()["count"] >= 2
    ch = client.post(
        "/api/v1/hypotheses/chains/synthesize",
        json={"task_id": "T1", "facts": [{"kind": "ssrf", "title": "SSRF"}, {"kind": "internal_service", "title": "Internal Redis"}]},
    )
    assert ch.status_code == 200 and ch.json()["chains_found"] >= 1

    # Audit events captured
    ev = client.get("/api/v1/audit/events")
    assert ev.status_code == 200 and ev.json()["count"] >= 2

    # RBAC principal CRUD
    p = client.post("/api/v1/audit/principals", json={"name": "rev1", "role": "reviewer"})
    assert p.status_code == 200 and p.json()["token"].startswith("rdl_")
    assert client.delete(f"/api/v1/audit/principals/{p.json()['id']}").status_code == 200
