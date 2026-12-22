"""Regression tests for Pojun Playbook template import & task start revival/executor recovery."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

import app.agent_runtime as ar
from app.db.models import Target, Task
from app.db.session import SessionLocal, init_db
from app.fusion.task_drafts import list_task_templates
from app.orchestrator.runner import TaskRunner


def test_pojun_playbook_templates_imported(tmp_path):
    items = list_task_templates(db_path=tmp_path / "tpl_test.db")
    builtin = [x for x in items if x.get("builtin")]
    pojun = [x for x in builtin if str(x.get("id", "")).startswith("tpl_builtin_pojun_")]
    assert len(builtin) == 21
    assert len(pojun) == 17
    for tpl in pojun:
        cfg = tpl.get("config") or {}
        brief = str(cfg.get("task_brief") or "").strip()
        assert brief, f"Template {tpl['id']} missing task_brief"
        assert tpl.get("goal") == brief
    by_id = {x["id"]: x for x in pojun}
    assert by_id["tpl_builtin_pojun_03"]["config"]["task_category"] == "mobile_app"
    assert by_id["tpl_builtin_pojun_04"]["config"]["dry_run"] is True
    assert by_id["tpl_builtin_pojun_05"]["config"]["task_category"] == "miniprogram"
    assert by_id["tpl_builtin_pojun_12"]["config"]["task_category"] == "firmware_device"


def test_collector_io_executor_recreates_after_shutdown():
    orig = ar.COLLECTOR_IO_EXECUTOR
    try:
        dead_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="test-dead")
        dead_pool.shutdown(wait=True)
        ar.COLLECTOR_IO_EXECUTOR = dead_pool
        new_pool = ar.get_collector_io_executor()
        assert new_pool is not dead_pool
        assert not getattr(new_pool, "_shutdown", False)
        assert new_pool.submit(lambda: 42).result(timeout=5) == 42
        new_pool.shutdown(wait=True)
    finally:
        ar.COLLECTOR_IO_EXECUTOR = orig


@pytest.mark.asyncio
async def test_probe_queued_liveness_defers_on_shutdown_runtime_error():
    runner = TaskRunner("test-shutdown-defer")
    fake_target = Target(
        id="t1",
        task_id="test-shutdown-defer",
        url="http://example.edu.cn",
        host="example.edu.cn",
        status="queued",
    )
    loop = asyncio.get_running_loop()
    with patch.object(
        loop,
        "run_in_executor",
        side_effect=RuntimeError("cannot schedule new futures after shutdown"),
    ):
        res = await runner._probe_queued_liveness([fake_target])
    assert res["t1"]["alive"] is True
    assert res["t1"]["skip"] is True
    assert "重启" in res["t1"]["reason"]


@pytest.mark.asyncio
async def test_start_task_revives_dead_targets_when_no_active():
    await init_db()
    tid = "test-revive-dead-task-001"
    async with SessionLocal() as session:
        existing = await session.get(Task, tid)
        if existing:
            await session.delete(existing)
            await session.commit()
        session.add(Task(id=tid, name="revive-test", status="incomplete", src_type="edusrc", task_version=1))
        session.add(Target(
            id="revive-tgt-1",
            task_id=tid,
            url="http://demo.zzuli.edu.cn",
            host="demo.zzuli.edu.cn",
            status="dead",
            verdict="unreachable",
            dead_reason="派发前探活异常：cannot schedule new futures after shutdown",
            retry_count=2,
        ))
        await session.commit()

    from app.main import app

    try:
        with patch("app.api.tasks.manager.ensure_running", new=AsyncMock()):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                r = await client.post(f"/api/tasks/{tid}/start")
                assert r.status_code == 200, r.text
                body = r.json()
                assert body["status"] == "running"

        async with SessionLocal() as session:
            tgt = (await session.execute(select(Target).where(Target.id == "revive-tgt-1"))).scalar_one()
            assert tgt.status == "queued"
            assert tgt.dead_reason == ""
            assert tgt.verdict == ""
            assert tgt.retry_count == 0
    finally:
        from sqlalchemy import delete
        from app.db.models import TaskEvent

        async with SessionLocal() as session:
            await session.execute(delete(TaskEvent).where(TaskEvent.task_id == tid))
            await session.execute(delete(Target).where(Target.task_id == tid))
            await session.execute(delete(Task).where(Task.id == tid))
            await session.commit()
