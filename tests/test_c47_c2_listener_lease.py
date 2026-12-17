"""C47 C2 监听租约（TTL 到期自动停止）与防火墙临时放行计划回归。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import p4_advanced
from app.tools import c2_lab


def test_firewall_lease_plan_is_readonly_plan() -> None:
    plan = c2_lab.firewall_lease_plan("0.0.0.0", 4444, ttl_seconds=1800)
    assert plan["executed"] is False
    assert plan["port"] == 4444 and plan["ttl_seconds"] == 1800
    assert any("4444" in c and "iptables" in c for c in plan["open_commands"])
    assert any("4444" in c and "nft" in c for c in plan["open_commands"])
    assert any("4444" in c and "-D INPUT" in c for c in plan["cleanup_commands"])
    assert any("4444" in c and "delete rule" in c for c in plan["cleanup_commands"])


def test_listener_lease_validation_expiry_and_sweep() -> None:
    c2_lab._LISTENERS.clear()
    bad = c2_lab.start_listener(mode="direct", port=0, confirm=True, ttl_seconds=-1)
    assert bad["ok"] is False and "负数" in bad["error"]
    bad2 = c2_lab.start_listener(mode="direct", port=0, confirm=True, ttl_seconds="abc")  # type: ignore[arg-type]
    assert bad2["ok"] is False and "整数" in bad2["error"]

    started = c2_lab.start_listener(task_id="lease_t1", mode="direct", port=0, confirm=True, ttl_seconds=60)
    assert started["ok"] is True
    lid = started["listener_id"]
    assert started["lease_seconds"] == 60 and started["expires_at"]
    assert "firewall_plan" not in started  # 回环监听不产生防火墙计划
    try:
        rows = c2_lab.listener_status()
        row = next(r for r in rows if r["listener_id"] == lid)
        assert row["active"] is True and row["lease_seconds"] == 60 and row["expires_at"]
        assert 0 < row["remaining_seconds"] <= 60

        # 人为把租约拨到过去，sweep 应立即停止该监听
        with c2_lab._LOCK:
            c2_lab._LISTENERS[lid]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        swept = c2_lab.sweep_expired_listeners()
        assert lid in swept["listener_ids"] and swept["stopped"] >= 1
        row2 = next(r for r in c2_lab.listener_status() if r["listener_id"] == lid)
        assert row2["active"] is False and row2["remaining_seconds"] == 0
        assert c2_lab.sweep_expired_listeners()["stopped"] == 0
    finally:
        c2_lab.stop_listener(lid)
        c2_lab._LISTENERS.clear()


def test_c2_listener_lease_api(tmp_path, monkeypatch) -> None:
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "c2lease.db"))
    c2_lab._LISTENERS.clear()
    app = FastAPI()
    app.include_router(p4_advanced.router)
    client = TestClient(app, raise_server_exceptions=False)

    denied = client.post("/api/p4/c2/listener/start", json={"confirm": False})
    assert denied.status_code == 200 and denied.json().get("approval_required") is True

    plan = client.post("/api/p4/c2/listener/firewall-plan", json={"bind_host": "0.0.0.0", "port": 5555, "ttl_seconds": 600})
    assert plan.status_code == 200
    pdata = plan.json()
    assert pdata["ok"] is True and pdata["executed"] is False and pdata["port"] == 5555

    started = client.post("/api/p4/c2/listener/start", json={"confirm": True, "ttl_seconds": 30, "task_id": "api_lease"})
    assert started.status_code == 200
    sdata = started.json()
    assert sdata["ok"] is True and sdata["lease_seconds"] == 30 and sdata["expires_at"]
    lid = sdata["listener_id"]
    try:
        status = client.get("/api/p4/c2/listener/status")
        assert status.status_code == 200
        row = next(r for r in status.json()["items"] if r["listener_id"] == lid)
        assert row["lease_seconds"] == 30 and row["remaining_seconds"] > 0
        sweep = client.post("/api/p4/c2/listener/sweep")
        assert sweep.status_code == 200 and sweep.json()["ok"] is True
    finally:
        c2_lab.stop_listener(lid)
        c2_lab._LISTENERS.clear()
