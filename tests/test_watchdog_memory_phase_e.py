"""Phase E tests: Swarm External Watchdog, condition-checked vector memory & distributed worker daemon."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.db.gateway import sync_connection
from app.knowledge_memory import VectorExperienceStore
from app.superagent.mandate import add_mandate_token_usage, upsert_mandate
from app.swarm.bee import register_bee, update_bee_heartbeat
from app.swarm.board import SwarmBoard
from app.swarm.frontier import SwarmFrontier
from app.swarm.watchdog import SwarmWatchdog
from app.swarm.worker_daemon import run_once


def test_swarm_watchdog_heals_stalled_looping_waf_and_budget(tmp_path):
    db_file = tmp_path / "wd_e.db"
    upsert_mandate("twd", goal="wd", scope_hosts=["a.example.com"], max_token_budget=1000, db_path=db_file)
    add_mandate_token_usage("twd", 950, db_path=db_file)

    fr = SwarmFrontier(db_path=db_file)
    tk_stalled = fr.enqueue_ticket(task_id="twd", target_url="https://a.example.com/alpha", title="stalled")
    tk_loop = fr.enqueue_ticket(task_id="twd", target_url="https://a.example.com/beta", title="loop")

    bee_stalled = register_bee("twd", ticket_id=tk_stalled.id, focus="hang", db_path=db_file)
    bee_loop = register_bee("twd", ticket_id=tk_loop.id, focus="loop", db_path=db_file)
    update_bee_heartbeat(bee_loop, repeat_tool_count=5, db_path=db_file)

    # Mark both tickets running & age bee_stalled heartbeat
    old_ts = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
    with sync_connection(db_file, commit=True) as conn:
        conn.execute("UPDATE swarm_bees SET heartbeat_at = ? WHERE id = ?", (old_ts, bee_stalled))
        conn.execute("UPDATE swarm_tickets SET state = 'running', claimed_by_bee_id = ? WHERE id = ?", (bee_stalled, tk_stalled.id))
        conn.execute("UPDATE swarm_tickets SET state = 'running', claimed_by_bee_id = ? WHERE id = ?", (bee_loop, tk_loop.id))

    wd = SwarmWatchdog(db_path=db_file, heartbeat_timeout_seconds=120, max_repeat_tool_calls=4)
    rep = wd.inspect_and_heal("twd")
    assert rep["stalled_bees_recovered"] == 1
    assert rep["looping_bees_aborted"] == 1
    assert len(rep["budget_alerts"]) == 1 and rep["budget_alerts"][0]["stage"] == "convergence"

    # Both tickets reopened cleanly
    states = {t.id: t.state for t in fr.list_tickets("twd")}
    assert states[tk_stalled.id] == "open"
    assert states[tk_loop.id] == "open"

    # WAF 429 cascade triggers pheromone alert
    assert wd.record_http_status_cascade("twd", "a.example.com", [200, 429, 429, 403]) is True
    assert SwarmBoard(db_path=db_file).active_waf_throttle("twd", "a.example.com") is not None


def test_vector_experience_store_semantic_and_precondition_filtering(tmp_path):
    db_file = tmp_path / "vec_e.db"
    store = VectorExperienceStore(db_path=db_file)
    e1 = store.store_experience(
        kind="bypass",
        fingerprint="spring-boot",
        preconditions={"framework": "spring", "auth": "jwt"},
        method_summary="Spring Boot JWT none algorithm bypass verification",
        payload_template="alg=none",
    )
    store.store_experience(
        kind="bypass",
        fingerprint="php-thinkphp",
        preconditions={"framework": "thinkphp"},
        method_summary="ThinkPHP RCE invokefunction verification",
        payload_template="s=/index/\\think\\app/invokefunction",
    )
    store.record_outcome(e1["id"], succeeded=True)

    # Matching precondition returns Spring Boot item only
    hits = store.recall_verified_experiences(
        "spring jwt bypass",
        target_context={"framework": "spring", "auth": "jwt"},
    )
    assert len(hits) == 1
    assert hits[0]["fingerprint"] == "spring-boot"
    assert hits[0]["preconditions_met"] is True

    # Mismatched precondition filters it out
    empty = store.recall_verified_experiences(
        "spring jwt bypass",
        target_context={"framework": "django", "auth": "cookie"},
    )
    assert empty == []


def test_worker_daemon_single_tick(tmp_path):
    db_file = tmp_path / "daemon_e.db"
    upsert_mandate("tdm", goal="daemon", scope_hosts=["d.example.com"], db_path=db_file)
    SwarmFrontier(db_path=db_file).enqueue_ticket(task_id="tdm", target_url="https://d.example.com/", title="daemon root")

    class _FakeLLM:
        def chat(self, messages, tools):
            return {"content": '{"status":"done","summary":"daemon ok","facts":[],"candidates":[]}', "usage": {"total_tokens": 90}}

    out = run_once(_FakeLLM(), db_path=db_file, worker_host="node-worker-01")
    assert out["claimed"] is True
    assert out["task_id"] == "tdm"
    assert out["result"]["status"] == "done"

    # Second tick finds nothing left
    out2 = run_once(_FakeLLM(), db_path=db_file, worker_host="node-worker-01")
    assert out2["claimed"] is False
