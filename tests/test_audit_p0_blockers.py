"""Stage A tests: verify all 4 P0 audit blockers are completely resolved."""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db.models import Base, Task
from app.knowledge_memory.evolution import distill_from_bee_result, maybe_promote_to_skill
from app.knowledge_memory.vector_store import VectorExperienceStore
from app.sandbox.factory import create_sandbox_provider, sandbox_runtime_status
from app.superagent.router import launch_mandate_task
from app.swarm.bee import SwarmBee
from app.swarm.frontier import SwarmFrontier
from app.swarm.worker_daemon import list_active_swarm_tasks
from app.tools.atomic_primitives import build_atomic_primitive_registry


class _StaticLLM:
    def __init__(self, content: str, *, tool_calls=None, usage=None):
        self._content = content
        self._tool_calls = tool_calls or []
        self._usage = usage

    def chat(self, *, messages, tools):
        return SimpleNamespace(content=self._content, tool_calls=self._tool_calls, usage=self._usage)


def test_p0_1_lifecycle_fencing_blocks_non_running_tasks(tmp_path: Path):
    db = tmp_path / "p0_1.db"

    async def _seed():
        eng = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, expire_on_commit=False)
        async with maker() as s:
            for st in ("created", "paused", "running", "stopped"):
                s.add(Task(id=f"t_{st}", name=st, src_type="enterprise", status=st))
            await s.commit()
        await eng.dispose()

    asyncio.run(_seed())
    frontier = SwarmFrontier(db_path=db)
    for st in ("created", "paused", "running", "stopped"):
        frontier.enqueue_ticket(task_id=f"t_{st}", kind="explore", target_url=f"https://{st}.example.com/", title=st)

    eligible = list_active_swarm_tasks(db_path=db)
    assert eligible == ["t_running"]

    # Claiming directly on non-running tasks must return None
    assert frontier.claim_ticket_atomic("t_created", "bee_1") is None
    assert frontier.claim_ticket_atomic("t_paused", "bee_1") is None
    assert frontier.claim_ticket_atomic("t_stopped", "bee_1") is None
    claimed = frontier.claim_ticket_atomic("t_running", "bee_1")
    assert claimed is not None and claimed.task_id == "t_running"


def test_p0_1_superagent_launch_creates_created_status_not_idle(tmp_path: Path, monkeypatch):
    db = tmp_path / "p0_1_launch.db"
    from app.db import session as db_session

    monkeypatch.setattr(db_session, "DB_PATH", str(db))

    async def _run():
        eng = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, expire_on_commit=False)
        res = await launch_mandate_task(
            goal="check auth",
            targets=["https://demo.example.com"],
            auto_start=False,
            session_factory=maker,
        )
        async with maker() as s:
            t = await s.get(Task, res["task_id"])
            assert t is not None and t.status == "created"
        await eng.dispose()

    asyncio.run(_run())


def test_p0_2_cas_completion_rejects_stale_worker_result(tmp_path: Path):
    db = tmp_path / "p0_2.db"
    frontier = SwarmFrontier(db_path=db)
    tk = frontier.enqueue_ticket(task_id="t_cas", kind="explore", target_url="https://cas.example.com/", title="cas")
    assert tk is not None

    # Bee A claims attempt 1
    claim_a = frontier.claim_ticket_atomic("t_cas", "bee_A")
    assert claim_a is not None and claim_a.attempt_count == 1

    # Watchdog reopens and Bee B claims attempt 2
    frontier.reopen_ticket(tk.id, reason="timeout")
    claim_b = frontier.claim_ticket_atomic("t_cas", "bee_B")
    assert claim_b is not None and claim_b.attempt_count == 2 and claim_b.claimed_by_bee_id == "bee_B"

    # Bee A submits stale result -> MUST be rejected and NOT overwrite Bee B
    stale_out = frontier.complete_ticket(
        tk.id,
        "done",
        summary="stale result from A",
        expected_bee_id="bee_A",
        expected_attempt=claim_a.attempt_count,
    )
    assert stale_out is None
    cur = frontier.list_tickets("t_cas")[0]
    assert cur.state == "running"
    assert cur.claimed_by_bee_id == "bee_B"
    assert cur.result_summary != "stale result from A"

    # Bee B completes legitimately -> accepted
    good_out = frontier.complete_ticket(
        tk.id,
        "done",
        summary="fresh result from B",
        expected_bee_id="bee_B",
        expected_attempt=claim_b.attempt_count,
    )
    assert good_out is not None and good_out.state == "done" and good_out.result_summary == "fresh result from B"


def test_p0_3_honest_sandbox_isolation_and_fail_closed(monkeypatch):
    monkeypatch.setenv("RIDDLE_SANDBOX_MODE", "container")
    monkeypatch.setattr("app.sandbox.factory.docker_available", lambda: False)

    status = sandbox_runtime_status()
    assert status["configured_mode"] == "container"
    assert status["docker_available"] is False
    assert status["actual_backend"] == "unavailable"
    assert status["zero_trust_isolation"] is False
    assert status["ready"] is False

    provider = create_sandbox_provider()
    res = provider.exec_command("echo hello")
    assert res.ok is False
    assert "container_isolation_unavailable" in res.error


def test_p0_4_strict_bee_statuses_and_evolution_gate(tmp_path: Path):
    db = tmp_path / "p0_4.db"
    frontier = SwarmFrontier(db_path=db)
    tk = frontier.enqueue_ticket(task_id="t_strict", kind="explore", target_url="https://s.example.com/", title="strict")
    reg = build_atomic_primitive_registry(db_path=db)

    # Non-JSON output -> protocol_error (NOT done)
    bee_bad = SwarmBee(_StaticLLM("sorry I just wrote prose"), reg, task_id="t_strict", max_rounds=3, db_path=db)
    r_bad = bee_bad.run(tk)
    assert r_bad.status == "protocol_error"
    assert r_bad.tokens_source == "estimated"

    # Max rounds exhausted -> incomplete (NOT done)
    loop_llm = _StaticLLM(
        "",
        tool_calls=[{"id": "c1", "function": {"name": "task_control", "arguments": '{"op":"mandate"}'}}],
        usage={"total_tokens": 50},
    )
    bee_loop = SwarmBee(loop_llm, reg, task_id="t_strict", max_rounds=2, db_path=db)
    r_loop = bee_loop.run(tk)
    assert r_loop.status == "incomplete"
    assert r_loop.tokens_source == "measured"

    # Unverified candidate & protocol_error contribute ZERO positive credit to recalled experiences
    store = VectorExperienceStore(db_path=db)
    exp = store.store_experience(kind="idor", fingerprint="app", method_summary="Test experience for gating", host="a.test")
    sc_before = store.get_experience(exp["id"])["success_count"]

    distill_from_bee_result(
        "t_strict",
        SimpleNamespace(kind="explore", host="b.test", target_url="https://b.test/", title="unverified"),
        SimpleNamespace(status="done", summary="maybe vuln", facts=[], candidates=[{"vuln_type": "idor"}], recalled_experience_ids=[exp["id"]]),
        db_path=db,
    )
    distill_from_bee_result(
        "t_strict",
        SimpleNamespace(kind="verify_peer", host="b.test", target_url="https://b.test/", title="bad json"),
        SimpleNamespace(status="protocol_error", summary="bad", facts=[], candidates=[], recalled_experience_ids=[exp["id"]]),
        db_path=db,
    )
    assert store.get_experience(exp["id"])["success_count"] == sc_before

    # Promoted skill defaults to writable DB data dir, NOT source tree skills_packages
    store.record_outcome(exp["id"], succeeded=True, host="a.test")
    store.record_outcome(exp["id"], succeeded=True, host="b.test")
    store.record_outcome(exp["id"], succeeded=True, host="b.test")
    promo = maybe_promote_to_skill(exp["id"], db_path=db)
    assert promo["promoted"] is True
    expected_path = db.resolve().parent / "promoted_skills" / promo["skill_name"] / "SKILL.md"
    assert expected_path.is_file()
