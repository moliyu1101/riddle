"""Phase A tests: Role-free Super-Agent, Mandate auto-preapproval, and Attention Inbox."""
from __future__ import annotations

import asyncio
import json

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import chat
from app.db import models
from app.db import session as db_session
from app.fusion import intercept
from app.superagent import (
    build_attention_inbox,
    evaluate_mandate_preapproval,
    get_mandate,
    launch_mandate_task,
    upsert_mandate,
)


def test_mandate_preapproval_allows_in_scope_and_blocks_redlines(tmp_path, monkeypatch):
    db_file = tmp_path / "phase_a.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db_file))
    intercept.clear_intercepts()

    m = upsert_mandate(
        "task_m1",
        goal="核验越权与敏感接口",
        scope_hosts=["app.example.com"],
        forbidden_actions=["drop_db", "brute_force"],
        max_active_bees=4,
        max_fission_depth=2,
        max_token_budget=100000,
        db_path=db_file,
    )
    loaded = get_mandate("task_m1", db_path=db_file)
    assert loaded is not None and loaded.id == m.id
    assert loaded.scope_hosts == ["app.example.com"]

    # In-scope read-only probe is auto pre-approved
    ok_ro = evaluate_mandate_preapproval(
        "task_m1", "run_shell", "curl -sI https://app.example.com/api/health", "ask", db_path=db_file
    )
    assert ok_ro["preapproved"] is True

    # In-scope OOB check is auto pre-approved
    ok_oob = evaluate_mandate_preapproval(
        "task_m1", "oob_channel", "dig abc.callback.local", "ask", db_path=db_file
    )
    assert ok_oob["preapproved"] is True

    # Out-of-scope host MUST NOT be pre-approved
    oos = evaluate_mandate_preapproval(
        "task_m1", "run_shell", "curl -sI https://evil.other.org/", "ask", db_path=db_file
    )
    assert oos["preapproved"] is False
    assert "out_of_scope_host" in oos["reason"]

    # Forbidden action MUST NOT be pre-approved
    fb = evaluate_mandate_preapproval(
        "task_m1", "run_shell", "python verify.py --mode brute_force", "ask", db_path=db_file
    )
    assert fb["preapproved"] is False
    assert "mandate_forbidden" in fb["reason"]

    # Deny tier and destructive patterns MUST NEVER be pre-approved
    assert evaluate_mandate_preapproval("task_m1", "run_shell", "rm -rf /", "ask", db_path=db_file)["preapproved"] is False
    assert evaluate_mandate_preapproval("task_m1", "run_shell", "curl -sI https://app.example.com", "deny", db_path=db_file)["preapproved"] is False

    # Intercept integration: non-destructive judge/ask inside Mandate auto-allows
    ic_ok = intercept.evaluate_command(
        "curl -sI https://app.example.com/status",
        task_id="task_m1",
        record=True,
    )
    assert ic_ok["allowed"] is True
    # Hard redline still blocked
    ic_deny = intercept.evaluate_command("rm -rf /", task_id="task_m1", record=True)
    assert ic_deny["allowed"] is False
    intercept.clear_intercepts()


def test_attention_inbox_and_launch_mandate_task(tmp_path, monkeypatch):
    db_file = tmp_path / "phase_a_launch.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db_file))
    test_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    test_sf = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)

    async def _run():
        async with test_engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)

        res = await launch_mandate_task(
            goal="自主核验门户越权与未授权",
            targets=["https://portal.example.edu.cn", "api.example.edu.cn"],
            forbidden_actions=["drop_db"],
            auto_start=False,
            session_factory=test_sf,
        )
        assert res["ok"] is True
        assert res["src_type"] == "edusrc"
        assert res["targets_added"] == 2
        tid = res["task_id"]

        # Seed one pending intercept & check inbox
        intercept.clear_intercepts()
        intercept.evaluate_command("nc -lvp 45678", task_id=tid, record=True)
        inbox = build_attention_inbox(task_id=tid, db_path=db_file)
        assert inbox["attention_count"] == 1
        assert len(inbox["boundary_approvals"]) == 1
        assert inbox["verified_deliverables"] == []
        intercept.clear_intercepts()

        # Verify unified chat agent exposes single superagent and normalizes legacy keys
        assert len(chat.CHAT_AGENTS) == 1
        assert chat.CHAT_AGENTS[0]["key"] == "superagent"
        assert chat._normalize_agent_key("commander") == "superagent"
        assert chat._normalize_agent_key("recon") == "superagent"
        raw_inbox = await chat._execute_chat_tool("conv_x", "get_attention_inbox", {"task_id": tid})
        assert json.loads(raw_inbox)["task_id"] == tid

    asyncio.run(_run())


def test_standard_create_task_auto_provisions_mandate_and_swarm(tmp_path, monkeypatch):
    from app.api import tasks as tasks_api
    from app.swarm.frontier import SwarmFrontier

    db_file = tmp_path / "phase_a_unified_create.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db_file))
    test_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    test_sf = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)

    async def _run():
        async with test_engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with test_sf() as session:
            req = tasks_api.CreateTaskRequest(
                name="统一新建任务测试",
                src_type="enterprise",
                target_source="manual",
                manual_targets=["https://shop.example.com", "api.example.com"],
                guard_ops=["db_dump", "dos"],
                concurrency=5,
            )
            dto = await tasks_api.create_task(req, session=session)
            tid = dto.id
            mandate = get_mandate(tid, db_path=db_file)
            assert mandate is not None
            assert mandate.max_active_bees == 5
            assert "shop.example.com" in mandate.scope_hosts
            assert "db_dump" in mandate.forbidden_actions
            tickets = SwarmFrontier(db_path=db_file).list_tickets(tid)
            assert len(tickets) == 2

    asyncio.run(_run())
