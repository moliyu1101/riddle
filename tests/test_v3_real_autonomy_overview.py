"""Tests verifying v3 tools are exposed to real workers and /api/v1/autonomy reads real DB state."""
from __future__ import annotations

import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import router as v1_router
from app.db import models
from app.db import session as db_session
from app.fusion import intercept
from app.tools.schemas import TOOL_SCHEMAS


def test_all_v3_capability_schemas_exposed_to_real_workers():
    names = {(t.get("function") or {}).get("name") for t in TOOL_SCHEMAS if isinstance(t, dict)}
    expected = {
        "sandbox_python",
        "authz_matrix_check",
        "concurrency_race_check",
        "static_to_dynamic_bridge",
        "browser_runtime_audit",
        "risk_chain_synthesize",
        "graphql_audit",
        "websocket_origin_audit",
    }
    assert expected <= names


def test_autonomy_overview_reads_real_task_intents_findings_and_approvals(tmp_path, monkeypatch):
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    db_file = tmp_path / "real_autonomy.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db_file))
    test_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    test_session_local = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(db_session, "SessionLocal", test_session_local)
    from app.api.v1 import autonomy as autonomy_mod

    monkeypatch.setattr(autonomy_mod, "SessionLocal", test_session_local)

    async def _seed():
        async with test_engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with test_session_local() as s:
            t = models.Task(id="task_real_1", name="Real EduSRC Task", status="running", track_mode="deep_pentest", src_type="edusrc")
            s.add(t)
            tgt = models.Target(id="tgt_1", task_id="task_real_1", host="app.real.edu.cn", url="https://app.real.edu.cn", status="running", priority_score=92.0)
            s.add(tgt)
            it = models.ExplorationIntent(
                id="int_1",
                task_id="task_real_1",
                target_url="https://app.real.edu.cn",
                host="app.real.edu.cn",
                dimension="auth_idor",
                title="核验订单越权边界",
                hypothesis="跨用户订单 ID 可能缺少归属校验",
                state="done",
                facts=["发现 /api/orders/{id} 返回他人手机号"],
                reflection="实证越权可读",
            )
            s.add(it)
            f = models.Finding(
                id="fnd_1",
                task_id="task_real_1",
                target_id="tgt_1",
                title="订单详情水平越权",
                vuln_type="IDOR",
                severity_claimed="高危",
                target_url="https://app.real.edu.cn/api/orders/1002",
                status="pending_review",
            )
            s.add(f)
            await s.commit()

    asyncio.run(_seed())
    intercept.clear_intercepts()
    ic = intercept.evaluate_command("nc -lvp 45678", task_id="task_real_1", record=True)
    assert ic.get("entry_id")

    app = FastAPI()
    app.include_router(v1_router)
    client = TestClient(app)

    res = client.get("/api/v1/autonomy/overview?task_id=task_real_1")
    assert res.status_code == 200
    data = res.json()
    assert data["selected_task"]["id"] == "task_real_1"
    assert len(data["targets"]) == 1
    assert len(data["intents"]) == 1 and data["intents"][0]["title"] == "核验订单越权边界"
    assert len(data["findings"]) == 1 and data["findings"][0]["title"] == "订单详情水平越权"
    assert data["pending_approvals"]["total"] >= 1
    assert data["coverage_matrix"]["covered_count"] >= 1

    dec = client.post(
        "/api/v1/autonomy/approvals/decide",
        json={"source": "intercept", "item_id": ic["entry_id"], "decision": "deny", "note": "不予放行", "actor": "admin"},
    )
    assert dec.status_code == 200 and dec.json()["approved"] is False

    ev = client.get("/api/v1/audit/events")
    assert ev.status_code == 200
    assert any(x["action"] == "approval.intercept.deny" for x in ev.json()["items"])

    intercept.clear_intercepts()
    asyncio.run(test_engine.dispose())
