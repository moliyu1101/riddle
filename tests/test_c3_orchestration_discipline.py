"""C3 编排纪律回归：意图 CAS/依赖、完成判定接线、worker 上下文预算。"""
from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.context_budget import (
    SUMMARY_MAX_BYTES,
    enforce_worker_context_budget,
    utf8_byte_len,
)
from app.api.console_compat import _map_task_status
from app.db.models import Base, ExplorationIntent, Task
from app.orchestrator.deep_track import (
    DeepTrackMixin,
    claim_intent_atomic,
    intent_dependencies_satisfied,
)


@pytest.mark.asyncio
async def test_intent_cas_claim_and_dependencies():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    Session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with Session() as session:
            t = Task(id="t_cas_1", name="CAS 测试")
            dep = ExplorationIntent(id="it_dep", task_id="t_cas_1", title="前置", state="open")
            child = ExplorationIntent(
                id="it_child", task_id="t_cas_1", title="依赖", state="open",
                depends_on=["it_dep"],
            )
            session.add_all([t, dep, child])
            await session.commit()

            # 依赖未终态：不可领取
            assert await intent_dependencies_satisfied(session, "t_cas_1", ["it_dep"]) is False
            # 不存在的依赖按满足处理（避免永久卡死）
            assert await intent_dependencies_satisfied(session, "t_cas_1", ["no_such"]) is True

            # 第一次 CAS 成功，第二次领取失败（同一意图只会被一个执行者拿到）
            assert await claim_intent_atomic(session, "it_dep", "intent-1") is True
            assert await claim_intent_atomic(session, "it_dep", "intent-2") is False
            await session.refresh(dep)
            assert dep.state == "running" and dep.attempt_count == 1 and dep.assigned_worker == "intent-1"

            # 前置进入终态后子意图依赖满足
            dep.state = "done"
            await session.commit()
            assert await intent_dependencies_satisfied(session, "t_cas_1", ["it_dep"]) is True

            # 子意图携带 depends_on 可持久化
            row = (await session.execute(select(ExplorationIntent).where(ExplorationIntent.id == "it_child"))).scalar_one()
            assert row.depends_on == ["it_dep"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_goal_terminal_state_wires_incomplete(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    Session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    from app.db.models import FusionGoal

    async def _fake_log(self, session, agent, kind, message, level="info", **payload):
        return None

    try:
        async with Session() as session:
            t = Task(id="t_goal_term", name="目标终态", status="running")
            g = FusionGoal(
                task_id="t_goal_term", goal_key="g1", title="取得 RCE 回显",
                criteria="返回 HTTP 200 且命令输出包含 uid=", kind="capability",
                match_terms=["rce"], status="open",
            )
            session.add_all([t, g])
            await session.commit()

            class _Fake(DeepTrackMixin):
                task_id = "t_goal_term"

                async def _log(self, session, agent, kind, message, level="info", **payload):
                    return None

            fake = _Fake()
            await fake._apply_goal_terminal_state(session, t)
            await session.refresh(t)
            # 目标未达成 -> idle 被收敛为 incomplete
            assert t.status == "incomplete"

            # 目标已达成（人工标记 met + evidence_ref）：终态保持 idle
            t2 = Task(id="t_goal_term2", name="目标达成", status="idle")
            g2 = FusionGoal(
                task_id="t_goal_term2", goal_key="g1", title="未授权接口返回字段",
                criteria="匿名请求返回 200 且有响应字段", kind="existence",
                match_terms=["未授权"], status="met", evidence_ref="f-1",
            )
            session.add_all([t2, g2])
            await session.commit()
            await fake._apply_goal_terminal_state(session, t2)
            await session.refresh(t2)
            assert t2.status == "idle"
    finally:
        await engine.dispose()


def test_console_status_maps_incomplete_honestly():
    assert _map_task_status("incomplete") == "incomplete"
    assert _map_task_status("idle") == "done"
    assert _map_task_status("running") == "running"


def test_worker_context_budget_folds_old_messages_but_keeps_discipline():
    msgs = [{"role": "system", "content": "SYS" * 50}]
    # 旧历史大消息
    for i in range(12):
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": "A" * 3000})
    # 纪律/人工指令消息（不得被折叠）
    msgs.append({"role": "user", "content": "# 人工实时指令（优先执行）\n只测 /api/admin 并保留证据"})
    # 最近消息（keep_recent 保留原样）
    msgs.append({"role": "user", "content": "Z" * 2000})
    total_before = sum(utf8_byte_len(m["content"]) for m in msgs)
    assert total_before > SUMMARY_MAX_BYTES

    out = enforce_worker_context_budget(msgs, keep_recent=2, min_keep_bytes=300)
    assert out is not msgs
    total_after = sum(utf8_byte_len(m["content"]) for m in out)
    assert total_after <= SUMMARY_MAX_BYTES
    # 原始入参未被原地修改
    assert sum(utf8_byte_len(m["content"]) for m in msgs) == total_before
    # system / 纪律 / 最近消息保留原文
    assert out[0]["content"] == msgs[0]["content"]
    disc = next(m for m in out if "# 人工实时指令" in m["content"])
    assert disc["content"] == msgs[-2]["content"]
    assert out[-1]["content"] == "Z" * 2000
    # 旧消息被折叠出预算标记
    folded = [m for m in out[1:-2] if "上下文预算折叠" in m["content"]]
    assert folded and all(utf8_byte_len(m["content"]) <= 300 for m in folded)
