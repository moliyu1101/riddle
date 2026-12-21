"""Phase 4 tests: Inbound MCP auth + new tools + Watchdog adaptive self-tuning & session self-healing."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.mcp_server import server as mcp_server
from app.superagent.mandate import add_mandate_token_usage, upsert_mandate
from app.swarm.board import SwarmBoard
from app.swarm.frontier import SwarmFrontier
from app.swarm.watchdog import SwarmWatchdog


def test_inbound_mcp_token_auth_and_new_tools(tmp_path: Path, monkeypatch):
    app = FastAPI()
    app.include_router(mcp_server.router, prefix="/api/v1")
    client = TestClient(app)

    # Without token env set, open local access works & exposes 8 tools
    monkeypatch.delenv("RIDDLE_MCP_SERVER_TOKEN", raising=False)
    r_open = client.get("/api/v1/mcp/tools")
    assert r_open.status_code == 200
    tool_names = {t["name"] for t in r_open.json()["tools"]}
    assert len(tool_names) == 8
    assert {"riddle_approve_intercept", "riddle_inject_directive", "riddle_get_sarif"}.issubset(tool_names)

    # With token env set, unauthorized requests get 401 and Bearer / X-Riddle-MCP-Token pass
    monkeypatch.setenv("RIDDLE_MCP_SERVER_TOKEN", "s3cr3t-mcp-token")
    assert client.get("/api/v1/mcp/tools").status_code == 401
    assert client.post("/api/v1/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
    assert (
        client.get("/api/v1/mcp/tools", headers={"Authorization": "Bearer s3cr3t-mcp-token"}).status_code == 200
    )
    assert (
        client.get("/api/v1/mcp/tools", headers={"X-Riddle-MCP-Token": "s3cr3t-mcp-token"}).status_code == 200
    )

    # Test riddle_inject_directive & riddle_get_sarif via JSON-RPC
    db = tmp_path / "p4_mcp.db"
    from app.db import session as db_session

    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    resp = client.post(
        "/api/v1/mcp",
        headers={"Authorization": "Bearer s3cr3t-mcp-token"},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "riddle_inject_directive",
                "arguments": {"task_id": "t_mcp_1", "directive": "focus on /api/admin"},
            },
        },
    )
    assert resp.status_code == 200
    assert resp.json()["result"]["structuredContent"]["ok"] is True


def test_watchdog_adaptive_tuning_and_session_self_healing(tmp_path: Path):
    db = tmp_path / "p4_wd.db"
    upsert_mandate("t_wd", goal="test", scope_hosts=["app.example.com"], max_token_budget=10000, db_path=db)
    add_mandate_token_usage("t_wd", 8500, db_path=db)  # 85% -> downgrade_fast_tier adaptive signal

    wd = SwarmWatchdog(db_path=db)
    report = wd.inspect_and_heal("t_wd")
    assert any(a["action"] == "downgrade_fast_tier" for a in report["adaptive_actions"])

    signals = SwarmBoard(db_path=db).list_signals("t_wd", active_only=True)
    assert any(s.kind == "AdaptiveTuningSignal" for s in signals)

    # Repeated 401 triggers autonomous session_heal ticket
    no_heal = wd.detect_session_expiry_and_heal("t_wd", "app.example.com", [200, 401, 200], threshold=3)
    assert no_heal["triggered"] is False

    healed = wd.detect_session_expiry_and_heal("t_wd", "app.example.com", [401, 401, 401], threshold=3)
    assert healed["triggered"] is True and healed["ticket_id"]
    tickets = SwarmFrontier(db_path=db).list_tickets("t_wd")
    assert any(t.kind == "session_heal" for t in tickets)
