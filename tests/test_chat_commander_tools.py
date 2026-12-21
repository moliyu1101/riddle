"""End-to-end tests for real AI Commander chat tools (zero simulation)."""
from __future__ import annotations

import asyncio
import json

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app import rbac_audit
from app.api import chat
from app.db import models
from app.db import session as db_session
from app.fusion import intercept
from app.orchestrator.manager import manager


def test_commander_agent_and_tools_declared():
    assert chat.CHAT_AGENTS[0]["key"] == "superagent"
    assert chat._normalize_agent_key("commander") == "superagent"
    names = {(t.get("function") or {}).get("name") for t in chat.CHAT_TOOLS}
    assert {
        "set_task_mandate",
        "get_attention_inbox",
        "create_and_configure_task",
        "update_task_config",
        "control_task_lifecycle",
        "get_task_live_status",
        "inject_task_directive",
        "enqueue_exploration_intent",
        "decide_task_approval",
    } <= names


def test_commander_tools_execute_real_db_and_audit(tmp_path, monkeypatch):
    db_file = tmp_path / "cmd_chat.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db_file))
    test_engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    test_session_local = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(chat, "SessionLocal", test_session_local)

    # Avoid spawning real background loops during unit test
    injected: list[tuple[str, str, str]] = []

    class _FakeRunner:
        def live_workers(self):
            return [{"target_id": "tg_live_1", "host": "demo.edu.cn", "round": 3, "action": "http_request"}]

    monkeypatch.setattr(manager, "get_runner", lambda tid: _FakeRunner())
    monkeypatch.setattr(manager, "inject_directive", lambda tid, target_id, d: (injected.append((tid, target_id, d)) or {"ok": True}))
    monkeypatch.setattr(manager, "trigger_planner_wakeup", lambda tid: True)

    async def _run():
        async with test_engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)

        # 1. Create & configure real task
        raw_c = await chat._execute_chat_tool(
            "conv_1",
            "create_and_configure_task",
            {
                "name": "AI 指挥创建测试",
                "targets": ["https://a.example.edu.cn", "b.example.edu.cn"],
                "src_type": "edusrc",
                "track_mode": "deep_pentest",
                "guard_ops": ["drop_db"],
                "max_concurrency": 4,
                "auto_start": False,
            },
        )
        created = json.loads(raw_c)
        assert created["ok"] is True
        tid = created["task_id"]
        assert created["targets_added"] == 2
        assert created["detail_url"] == f"/function/tasks/detail?id={tid}"

        # 2. Update config + append target
        raw_u = await chat._execute_chat_tool(
            "conv_1",
            "update_task_config",
            {"task_id": tid, "add_targets": ["c.example.edu.cn"], "max_concurrency": 6},
        )
        upd = json.loads(raw_u)
        assert upd["ok"] is True and upd["targets_added"] == 1

        # 3. Enqueue high-priority exploration intent
        raw_i = await chat._execute_chat_tool(
            "conv_1",
            "enqueue_exploration_intent",
            {"task_id": tid, "target_url": "https://a.example.edu.cn", "title": "优先测水平越权", "dimension": "auth_idor"},
        )
        assert json.loads(raw_i)["planner_woken"] is True

        # 4. Broadcast live directive to active worker
        raw_d = await chat._execute_chat_tool(
            "conv_1",
            "inject_task_directive",
            {"task_id": tid, "directive": "优先核验 /api/orders 接口"},
        )
        assert json.loads(raw_d)["injected_targets"] == ["tg_live_1"]
        assert injected == [(tid, "tg_live_1", "优先核验 /api/orders 接口")]

        # 5. Live status reflects real DB rows
        raw_s = await chat._execute_chat_tool("conv_1", "get_task_live_status", {"task_id": tid})
        snap = json.loads(raw_s)
        assert snap["target_counts"]["queued"] == 3
        assert snap["intents_total"] == 1
        assert len(snap["live_workers"]) == 1

        # 6. Approve/deny real pending intercept item
        intercept.clear_intercepts()
        ic = intercept.evaluate_command("nc -lvp 45679", task_id=tid, record=True)
        raw_a = await chat._execute_chat_tool(
            "conv_1",
            "decide_task_approval",
            {"source": "intercept", "item_id": ic["entry_id"], "decision": "deny", "note": "禁止"},
        )
        assert json.loads(raw_a)["approved"] is False
        intercept.clear_intercepts()

    asyncio.run(_run())
    events = rbac_audit.list_audit_events(actor="commander", db_path=db_file)
    actions = {e["action"] for e in events}
    assert {"chat.task.create", "chat.task.update", "chat.intent.enqueue", "chat.directive.broadcast", "chat.approval.intercept.deny"} <= actions
    asyncio.run(test_engine.dispose())
