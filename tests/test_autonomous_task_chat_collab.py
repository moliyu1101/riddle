"""Comprehensive regression suite for Riddle 1.0 Autonomous Task & Interactive Chat Collab (Doc 2)."""
from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import tasks as tasks_api
from app.api.v1.timeline import get_task_timeline
from app.db import models
from app.db import session as db_session
from app.fusion import goal_gate
from app.orchestrator.autopilot import compute_progress_snapshot, controller_snapshot, evaluate_autopilot_watchdog
from app.reporting.sarif_export import export_task_sarif
from app.superagent.inbox import build_attention_inbox
from app.superagent.task_chat_bridge import (
    list_input_requests,
    pending_input_counts_by_conversation,
    request_human_input,
    resolve_input_request,
)
from app.swarm.frontier import SwarmFrontier


def test_human_rejection_excludes_sarif_inbox_goalgate_and_timeline_uses_verdict(tmp_path: Path, monkeypatch):
    db = tmp_path / "doc2_reject.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
    sf = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def _run():
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with sf() as s:
            s.add(models.Task(id="t_doc2", name="协作测试任务", status="running", guard_ops=["dos"]))
            s.add(models.Target(id="tg_1", task_id="t_doc2", url="https://a.example.com", host="a.example.com"))
            # Finding 1: accepted + reproduced + passed
            s.add(models.Finding(id="f_ok", task_id="t_doc2", target_id="tg_1", title="Real IDOR", vuln_type="idor", severity_claimed="high", target_url="https://a.example.com/1"))
            s.add(models.Review(finding_id="f_ok", task_id="t_doc2", verdict="accepted", confidence="confirmed", reproduced=True, user_status="passed"))
            # Finding 2: accepted + reproduced, then REJECTED by human
            s.add(models.Finding(id="f_rej", task_id="t_doc2", target_id="tg_1", title="Rejected FP", vuln_type="idor", severity_claimed="high", target_url="https://a.example.com/2"))
            s.add(models.Review(finding_id="f_rej", task_id="t_doc2", verdict="accepted", confidence="confirmed", reproduced=True, user_status="rejected"))
            # Goal with empty match_terms MUST NOT match unrelated finding
            s.add(models.FusionGoal(task_id="t_doc2", goal_key="g_empty", title="Empty match", criteria="status 200", kind="existence", match_terms=[]))
            s.add(models.FusionGoal(task_id="t_doc2", goal_key="g_rej", title="Rejected only", criteria="status 200", kind="existence", match_terms=["rejected fp"]))
            await s.commit()

            gmap = await goal_gate.evaluate_task_goals(s, ["t_doc2"])
            assert gmap["t_doc2"]["met_count"] == 0
            assert gmap["t_doc2"]["goal_met"] is False
        await engine.dispose()

    asyncio.run(_run())

    # SARIF excludes rejected finding
    sarif = export_task_sarif("t_doc2", db_path=db)
    sarif_text = json.dumps(sarif, ensure_ascii=False)
    assert "Real IDOR" in sarif_text
    assert "Rejected FP" not in sarif_text

    # Inbox excludes rejected finding
    inbox = build_attention_inbox("t_doc2", db_path=db)
    deliv_ids = {d["id"] for d in inbox["verified_deliverables"]}
    assert "f_ok" in deliv_ids and "f_rej" not in deliv_ids

    # Timeline queries r.verdict (NOT nonexistent r.decision) and reports accurate counts
    tl = get_task_timeline("t_doc2")
    assert tl.verified_count == 1
    assert tl.rejected_count == 1
    assert any(e.category == "authorization" and "任务创建即授权" in e.summary for e in tl.events)


def test_frontier_fail_closed_on_deleted_or_paused_parent_and_autopilot_persistence(tmp_path: Path):
    db = tmp_path / "doc2_frontier.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, status TEXT, track_mode TEXT)")
    conn.execute("INSERT INTO tasks (id, status, track_mode) VALUES ('t_live', 'running', 'hybrid')")
    conn.commit()
    conn.close()

    frontier = SwarmFrontier(db_path=db)
    tk_orphan = frontier.enqueue_ticket(task_id="t_deleted", kind="explore", target_url="https://o.test/", title="orphan")
    # Deleted parent task MUST fail closed when tasks table is non-empty
    assert frontier.claim_ticket_atomic("t_deleted", "bee_1") is None

    # Live task claims, then pauses -> late completion MUST be rejected
    tk_live = frontier.enqueue_ticket(task_id="t_live", kind="explore", target_url="https://l.test/", title="live")
    claimed = frontier.claim_ticket_atomic("t_live", "bee_1")
    assert claimed is not None and claimed.id == tk_live.id

    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE tasks SET status = 'paused' WHERE id = 't_live'")
    conn.commit()
    conn.close()

    late = frontier.complete_ticket(tk_live.id, "done", summary="late write", expected_bee_id="bee_1", expected_attempt=1)
    assert late is None

    # Autopilot recognizes open swarm_tickets as 'working' (not idle) and persists watchdog state
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE tasks SET status = 'idle' WHERE id = 't_live'")
    existing_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(exploration_intents)").fetchall()}
    if not existing_cols:
        conn.execute(
            "CREATE TABLE exploration_intents (id TEXT PRIMARY KEY, task_id TEXT, state TEXT, facts TEXT, priority REAL)"
        )
        conn.execute("INSERT INTO exploration_intents (id, task_id, state, facts, priority) VALUES ('i1', 't_live', 'waiting_input', '[\"fact A\", \"fact A\"]', 100.0)")
        conn.execute("INSERT INTO exploration_intents (id, task_id, state, facts, priority) VALUES ('i2', 't_live', 'blocked', '[\"fact A\"]', 100.0)")
    else:
        info_rows = conn.execute("PRAGMA table_info(exploration_intents)").fetchall()
        for iid, st in (("i1", "waiting_input"), ("i2", "blocked")):
            row_vals: dict[str, object] = {}
            for _cid, cname, ctype, notnull, dflt, _pk in info_rows:
                if cname == "id":
                    row_vals[cname] = iid
                elif cname == "task_id":
                    row_vals[cname] = "t_live"
                elif cname == "state":
                    row_vals[cname] = st
                elif cname == "facts":
                    row_vals[cname] = '["fact A", "fact A"]' if iid == "i1" else '["fact A"]'
                elif cname == "priority":
                    row_vals[cname] = 100.0
                elif cname == "depends_on":
                    row_vals[cname] = "[]"
                elif notnull and dflt is None:
                    row_vals[cname] = 0 if "INT" in (ctype or "").upper() else (0.0 if "REAL" in (ctype or "").upper() else "")
            use_cols = list(row_vals.keys())
            conn.execute(
                f"INSERT INTO exploration_intents ({', '.join(use_cols)}) VALUES ({', '.join('?' for _ in use_cols)})",
                [row_vals[c] for c in use_cols],
            )
    conn.commit()
    conn.close()
    frontier.enqueue_ticket(task_id="t_live", kind="explore", target_url="https://l2.test/", title="open swarm ticket")

    ctrl = controller_snapshot("t_live", db_path=db)
    assert ctrl["stage"] == "working"
    snap = compute_progress_snapshot("t_live", db_path=db)
    assert snap["completed_intents"] == 0  # waiting_input & blocked excluded
    assert snap["facts_count"] == 1  # deduplicated 'fact A'

    evaluate_autopilot_watchdog("t_live", db_path=db)
    conn = sqlite3.connect(str(db))
    row = conn.execute("SELECT task_id FROM autopilot_watchdog_state WHERE task_id = 't_live'").fetchone()
    conn.close()
    assert row is not None


def test_task_create_idempotent_and_zero_plaintext_auth_bindings(tmp_path: Path, monkeypatch):
    db = tmp_path / "doc2_task_vault.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
    sf = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    secret_pw = "SuperSecret!Pass#2026"

    async def _run():
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with sf() as s:
            req = tasks_api.CreateTaskRequest(
                name="保险库零明文测试",
                target_source="manual",
                manual_targets=["https://vault.example.com"],
                auth_bindings=[{"target": "*", "username": "alice", "password": secret_pw}],
                request_id="idem_req_001",
            )
            dto1 = await tasks_api.create_task(req, session=s)
            dto2 = await tasks_api.create_task(req, session=s)
            assert dto1.id == dto2.id
            row = await s.get(models.Task, dto1.id)
            assert secret_pw not in json.dumps(row.auth_bindings, ensure_ascii=False)
            assert row.auth_bindings[0]["vault_backed"] is True
            assert row.auth_bindings[0]["credential_id"]
        await engine.dispose()

    asyncio.run(_run())


def test_input_request_lazy_single_chat_merge_secret_isolation_and_targeted_resume(tmp_path: Path):
    db = tmp_path / "doc2_chat_collab.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, name TEXT, status TEXT, task_version INTEGER DEFAULT 1)")
    conn.execute("INSERT INTO tasks (id, name, status, task_version) VALUES ('t_collab', '自主评估项目', 'running', 1)")
    conn.commit()
    conn.close()

    frontier = SwarmFrontier(db_path=db)
    tk_a = frontier.enqueue_ticket(task_id="t_collab", kind="explore", target_url="https://c.test/a", title="A")
    tk_b = frontier.enqueue_ticket(task_id="t_collab", kind="explore", target_url="https://c.test/b", title="B")
    tk_free = frontier.enqueue_ticket(task_id="t_collab", kind="explore", target_url="https://c.test/free", title="FREE")

    # 1. Lazy creation: before any request, zero conversations exist
    assert pending_input_counts_by_conversation(db_path=db) == {}

    # 2. Two WorkItems missing same material_key merge into 1 pending InputRequest in 1 conversation
    r1 = request_human_input(
        "t_collab",
        work_item_id=tk_a.id,
        reason_kind="missing_credential",
        material_key="admin_cookie",
        prompt_text="请补充管理员会话 Cookie 以继续验证管理后台。",
        is_secret=True,
        db_path=db,
    )
    r2 = request_human_input(
        "t_collab",
        work_item_id=tk_b.id,
        reason_kind="missing_credential",
        material_key="admin_cookie",
        prompt_text="请补充管理员会话 Cookie。",
        is_secret=True,
        db_path=db,
    )
    assert r1["ok"] is True and r1["merged"] is False
    assert r2["ok"] is True and r2["merged"] is True
    assert r2["request"]["id"] == r1["request"]["id"]
    assert set(r2["request"]["work_item_ids"]) == {tk_a.id, tk_b.id}

    # Unrelated WorkItem MUST remain open and claimable while A & B wait!
    by_id = {t.id: t for t in frontier.list_tickets("t_collab")}
    assert by_id[tk_a.id].state == "blocked"
    assert by_id[tk_b.id].state == "blocked"
    assert by_id[tk_free.id].state == "open"

    # A second different request reuses the EXACT SAME conversation
    r3 = request_human_input(
        "t_collab",
        work_item_id="",
        reason_kind="business_clarification",
        material_key="vip_rule",
        prompt_text="请确认普通用户是否允许查询同部门订单？",
        options=[{"id": "yes", "label": "允许"}, {"id": "no", "label": "禁止"}],
        db_path=db,
    )
    assert r3["request"]["conversation_id"] == r1["request"]["conversation_id"]
    assert pending_input_counts_by_conversation(db_path=db)[r1["request"]["conversation_id"]] == 2

    # 3. Secret submission isolates raw secret inside encrypted vault (ZERO leak in chat_activities or request payload)
    raw_secret = "SESSIONID=TOP_SECRET_DO_NOT_LOG_XYZ987"
    ans = resolve_input_request(r1["request"]["id"], secret_payload=raw_secret, db_path=db)
    assert ans["ok"] is True and ans["vault_credential_id"]

    # Duplicate submit is idempotent
    ans_dup = resolve_input_request(r1["request"]["id"], secret_payload="OTHER", db_path=db)
    assert ans_dup["ok"] is True and ans_dup["already_resolved"] is True

    # Verify zero plaintext secret anywhere in chat_activities or task_input_requests
    conn = sqlite3.connect(str(db))
    chat_dump = json.dumps(conn.execute("SELECT text, detail, meta FROM chat_activities").fetchall(), ensure_ascii=False)
    req_dump = json.dumps(conn.execute("SELECT answer_summary, answer_payload_json FROM task_input_requests").fetchall(), ensure_ascii=False)
    conv_cnt = conn.execute("SELECT COUNT(*) FROM chat_conversations WHERE task_id = 't_collab'").fetchone()[0]
    conn.close()
    assert raw_secret not in chat_dump
    assert raw_secret not in req_dump
    assert conv_cnt == 1

    # Verify targeted resume of A & B only
    by_id_after = {t.id: t for t in frontier.list_tickets("t_collab")}
    assert by_id_after[tk_a.id].state == "open"
    assert by_id_after[tk_b.id].state == "open"
    assert by_id_after[tk_a.id].context["input_resolution"]["vault_credential_id"] == ans["vault_credential_id"]

    # 4. Replies after task stopped are cancelled and never resume work
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE tasks SET status = 'stopped' WHERE id = 't_collab'")
    conn.commit()
    conn.close()
    late_ans = resolve_input_request(r3["request"]["id"], selected_option="禁止", db_path=db)
    assert late_ans["ok"] is False and late_ans["status"] == "cancelled"
    assert list_input_requests("t_collab", status="cancelled", db_path=db)
