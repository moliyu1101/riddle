"""Regression tests for restart persistence, honest session spinners, instant directive replies,
multi-asset batch dispatch, and component vuln lookup caching.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api import sessions_lineage
from app.db import gateway, session as db_session
from app.db.models import ExplorationIntent, Target, Task, TaskEvent
from app.fusion import vuln_lookup_engine
from app.main import app
from app.orchestrator import manager
from app.orchestrator.runner import TaskRunner


def test_relative_db_path_resolves_to_project_root(monkeypatch):
    monkeypatch.setenv("DB_PATH", "data/custom_relative.db")
    p = Path(gateway.default_sqlite_path())
    assert p.is_absolute()
    assert p == (gateway._PROJECT_ROOT / "data" / "custom_relative.db").resolve()


def test_restart_persistence_and_wal_checkpoint():
    tid = f"t_persist_{uuid.uuid4().hex[:10]}"

    async def _seed_checkpoint_verify():
        await db_session.init_db()
        now = datetime.now(timezone.utc)
        async with db_session.SessionLocal() as s:
            s.add(
                Task(
                    id=tid,
                    name="重启持久化验证任务",
                    status="paused",
                    src_type="enterprise",
                    track_mode="src_sweep",
                    vuln_types=[],
                    target_source="manual",
                    engine="fofa",
                    fofa_query="",
                    concurrency=2,
                    created_at=now,
                    updated_at=now,
                )
            )
            await s.commit()

        # Simulate graceful shutdown WAL checkpoint + engine dispose + reopen
        await db_session.checkpoint_and_dispose()
        async with db_session.SessionLocal() as s:
            loaded = await s.get(Task, tid)
            assert loaded is not None
            assert loaded.name == "重启持久化验证任务"
            await s.delete(loaded)
            await s.commit()

    asyncio.run(_seed_checkpoint_verify())


def test_session_statuses_honest_and_directive_replies_immediately():
    tid = f"t_ux_{uuid.uuid4().hex[:10]}"
    tgt_id = f"tg_ux_{uuid.uuid4().hex[:10]}"

    with TestClient(app) as client:

        async def _seed():
            now = datetime.now(timezone.utc)
            async with db_session.SessionLocal() as s:
                s.add(
                    Task(
                        id=tid,
                        name="协同与回复闭环验证",
                        status="running",
                        src_type="enterprise",
                        track_mode="hybrid",
                        vuln_types=[],
                        target_source="manual",
                        engine="fofa",
                        fofa_query="",
                        concurrency=2,
                        model_config_json={"inherit_global": False, "model": "mock-m", "api_key": ""},
                        created_at=now,
                        updated_at=now,
                    )
                )
                await s.flush()
                s.add(
                    Target(
                        id=tgt_id,
                        task_id=tid,
                        host="demo.example.com",
                        url="https://demo.example.com",
                        title="Demo Portal",
                        status="scanning",  # stale DB status with NO live worker!
                        priority_score=90.0,
                        created_at=now,
                        updated_at=now,
                    )
                )
                s.add(
                    ExplorationIntent(
                        id=f"it_{uuid.uuid4().hex[:10]}",
                        task_id=tid,
                        host="demo.example.com",
                        target_url="https://demo.example.com",
                        dimension="authz_idor",
                        title="Stale running intent",
                        state="running",  # stale running intent must NOT spin planner!
                        priority=80,
                        facts=[],
                        reflection={},
                        created_at=now,
                        updated_at=now,
                    )
                )
                s.add(
                    TaskEvent(
                        task_id=tid,
                        agent="worker",
                        kind="llm_round_start",
                        level="info",
                        message="",
                        payload={"target_id": tgt_id, "round": 1},
                        ts=now,
                    )
                )
                s.add(
                    TaskEvent(
                        task_id=tid,
                        agent="worker",
                        kind="worker_thought",
                        level="info",
                        message="正在探测 /api/login",
                        payload={"target_id": tgt_id, "text": "正在探测 /api/login", "round": 1},
                        ts=now,
                    )
                )
                await s.commit()

        asyncio.run(_seed())
        try:
            # 1. Idle lead/planner/stale worker must NOT spin!
            with (
                patch.object(manager, "board_snapshot", return_value={"live_workers": [], "planner_running": False, "active": True}),
                patch("app.api.chat.is_conversation_busy", return_value=False),
            ):
                ov = client.get(f"/api/hub/tasks/{tid}/sessions").json()
            assert ov["ok"] is True
            by_key = {s["key"]: s for s in ov["sessions"]}
            assert by_key["lead"]["status"] == "idle"
            assert by_key["planner"]["status"] == "done"
            assert ov["workers"][0]["status"] == "queued"

            # 2. Truly busy lead & planner DO report running
            with (
                patch.object(
                    manager,
                    "board_snapshot",
                    return_value={
                        "live_workers": [{"target_id": tgt_id, "round": 3, "action": "http GET /api/user"}],
                        "planner_running": True,
                        "active": True,
                    },
                ),
                patch("app.api.chat.is_conversation_busy", return_value=True),
            ):
                ov2 = client.get(f"/api/hub/tasks/{tid}/sessions").json()
            by_key2 = {s["key"]: s for s in ov2["sessions"]}
            assert by_key2["lead"]["status"] == "running"
            assert by_key2["planner"]["status"] == "running"
            assert ov2["workers"][0]["status"] == "running"

            # 3. Noise llm_round_start filtered out from detail steps
            det = client.get(f"/api/hub/tasks/{tid}/sessions/worker:{tgt_id}/detail").json()
            kinds = [st["kind"] for st in det["steps"]]
            assert "llm_round_start" not in kinds
            assert "worker_thought" in kinds

            # 4. Pure status question ("怎么样了") on non-live worker replies immediately without re-queuing
            with patch.object(sessions_lineage.manager, "inject_directive", return_value={"ok": False, "error": "not running"}):
                r_q = client.post(
                    f"/api/hub/tasks/{tid}/sessions/steer",
                    json={"session_key": f"worker:{tgt_id}", "message": "怎么样了"},
                )
            assert r_q.status_code == 200
            body_q = r_q.json()
            assert body_q["ok"] is True
            assert body_q["mode"] == "status_replied"
            assert body_q["user_step"]["step_type"] == "directive"
            assert body_q["reply_step"]["step_type"] == "assistant"
            assert "Demo Portal" in body_q["reply_step"]["detail"]

            # 5. Global planner status question also replies immediately
            r_p = client.post(
                f"/api/hub/tasks/{tid}/sessions/steer",
                json={"session_key": "planner", "message": "进度如何？"},
            )
            assert r_p.status_code == 200
            body_p = r_p.json()
            assert body_p["reply_step"]["step_type"] == "assistant"
            assert "已提交漏洞" in body_p["reply_step"]["detail"]
        finally:
            async def _cleanup():
                from sqlalchemy import delete as sa_delete

                async with db_session.SessionLocal() as s:
                    await s.execute(sa_delete(TaskEvent).where(TaskEvent.task_id == tid))
                    await s.execute(sa_delete(ExplorationIntent).where(ExplorationIntent.task_id == tid))
                    await s.execute(sa_delete(Target).where(Target.task_id == tid))
                    await s.execute(sa_delete(Task).where(Task.id == tid))
                    await s.commit()

            asyncio.run(_cleanup())


def test_batch_pop_queued_and_vuln_lookup_cache(tmp_path: Path):
    tid = f"t_batch_{uuid.uuid4().hex[:10]}"

    async def _run():
        await db_session.init_db()
        now = datetime.now(timezone.utc)
        async with db_session.SessionLocal() as s:
            s.add(
                Task(
                    id=tid,
                    name="批调度测试",
                    status="running",
                    src_type="enterprise",
                    track_mode="src_sweep",
                    vuln_types=[],
                    target_source="manual",
                    engine="fofa",
                    fofa_query="",
                    concurrency=5,
                    created_at=now,
                    updated_at=now,
                )
            )
            await s.flush()
            for i in range(25):
                s.add(
                    Target(
                        id=f"bt_{i}_{uuid.uuid4().hex[:6]}",
                        task_id=tid,
                        host=f"sub{i}.example.com",
                        url=f"https://sub{i}.example.com",
                        title=f"Sub {i}",
                        status="queued",
                        priority_score=float(100 - i),
                        created_at=now,
                        updated_at=now,
                    )
                )
            await s.commit()

        try:
            runner = TaskRunner(tid)
            runner._is_enterprise = True

            async def _fake_probe(targets):
                return {t.id: {"alive": True, "url": t.url, "status": 200} for t in targets}

            with patch.object(runner, "_probe_queued_liveness", side_effect=_fake_probe):
                async with db_session.SessionLocal() as s:
                    picked = await runner._pop_queued_batch(s, 5)
            assert len(picked) == 5
            assert picked[0].priority_score >= picked[4].priority_score
        finally:
            from sqlalchemy import delete as sa_delete

            async with db_session.SessionLocal() as s:
                await s.execute(sa_delete(Target).where(Target.task_id == tid))
                await s.execute(sa_delete(Task).where(Task.id == tid))
                await s.commit()

    asyncio.run(_run())

    # Cache hit check for vuln_lookup_engine
    vuln_lookup_engine.clear_lookup_cache()
    sigs = [{"id": "nginx", "display_name": "Nginx", "category": "server", "version": "1.24.0", "cpe_keyword": "nginx"}]
    with patch("app.fusion.vuln_lookup_engine.query_nvd_by_keyword") as mock_nvd, patch(
        "app.fusion.vuln_lookup_engine.query_ghsa_by_keyword"
    ) as mock_ghsa:
        mock_nvd.return_value = {"source": "nvd", "ok": True, "total_results": 2, "items": []}
        mock_ghsa.return_value = {"source": "ghsa", "ok": True, "total_results": 1, "items": []}
        r1 = vuln_lookup_engine.lookup_component_vulns(sigs, online=True, db_path=tmp_path / "cache_test.db")
        r2 = vuln_lookup_engine.lookup_component_vulns(sigs, online=True, db_path=tmp_path / "cache_test.db")
        assert r1["ok"] and r2["ok"]
        assert mock_nvd.call_count == 1
        assert mock_ghsa.call_count == 1
