"""Comprehensive regression suite for Riddle 1.0 Judgment, Learning & Revocation Audit (Doc 1)."""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents import intel as intel_mod
from app.agents.context_budget import build_tiered_context_bundle
from app.agents.planner import build_deterministic_reflection
from app.db import models
from app.evidence_graph.graph import EvidenceGraph
from app.evidence_graph.verifier import PeerBlindVerifier
from app.knowledge_memory.evolution import (
    distill_from_bee_result,
    maybe_promote_to_skill,
    run_experience_offline_eval,
    verify_evolution_replay_guard,
)
from app.knowledge_memory.vector_store import VectorExperienceStore, list_evolution_events
from app.swarm.bee import SwarmBee
from app.swarm.frontier import SwarmFrontier
from app.tools.atomic_primitives import build_atomic_primitive_registry


def test_evidence_graph_cas_conflict_stale_dep_and_full_recheck(tmp_path: Path):
    db = tmp_path / "ev_audit.db"
    g = EvidenceGraph(db_path=db)

    root = g.assert_fact(task_id="t1", fact_key="root", subject="auth", predicate="bypass", value=True)
    # Create 7 downstream dependents (> old [:5] cap)
    children = [
        g.assert_fact(task_id="t1", fact_key=f"c{i}", subject="api", predicate=f"p{i}", value=True, depends_on=[root["id"]])
        for i in range(7)
    ]
    assert len(children) == 7

    # First revision succeeds & queues ALL 7 recheck tickets (no silent [:5] truncation)
    r1 = g.revise_fact(root["id"], 21, reason="first_revision", source_bee_id="peer_1")
    assert r1["ok"] is True
    assert len(r1["invalidated_ids"]) == 7
    assert len(r1["recheck_tickets"]) == 7

    # Second concurrent revision on the same already-revised parent MUST conflict (never create a second valid v2)
    r2 = g.revise_fact(root["id"], 22, reason="stale_second_revision", source_bee_id="peer_2")
    assert r2["ok"] is False
    assert r2.get("conflict") is True
    valid_v2 = [f for f in g.list_facts("t1", validity="valid") if f["fact_key"] == "root"]
    assert len(valid_v2) == 1
    assert valid_v2[0]["value"]["value"] == 21

    # Late-arriving fact depending on nonexistent or already-invalidated parent MUST NOT enter valid
    late_missing = g.assert_fact(task_id="t1", fact_key="late_m", subject="x", predicate="y", value=1, depends_on=["fact_does_not_exist"])
    assert late_missing["validity"] == "invalidated"
    assert "missing_dependency" in late_missing["revision_reason"]

    late_stale = g.assert_fact(task_id="t1", fact_key="late_s", subject="x", predicate="y", value=1, depends_on=[root["id"]])
    assert late_stale["validity"] == "invalidated"
    assert "stale_dependency" in late_stale["revision_reason"]


def test_peer_blind_verifier_dedups_peers_and_empty_obs_inconclusive(tmp_path: Path):
    db = tmp_path / "peer_audit.db"
    g = EvidenceGraph(db_path=db)
    v = PeerBlindVerifier(db_path=db)
    fact = g.assert_fact(task_id="tp", fact_key="idor", subject="/orders", predicate="vuln", value=True)

    # Duplicate peer identity must NOT meet quorum=2
    dup_res = v.verify_candidate(
        task_id="tp",
        discovering_bee_id="bee_orig",
        candidate={"title": "IDOR"},
        runner_fn=lambda c, pid: {"reproduced": True, "negative_control_passed": True},
        peer_bee_ids=["peer_1", "peer_1"],
        quorum=2,
    )
    assert dup_res.verdict != "confirmed"
    assert dup_res.quorum_met == 1

    # Empty observation {} MUST return inconclusive and MUST NOT falsify original fact
    empty_res = v.verify_candidate(
        task_id="tp",
        discovering_bee_id="bee_orig",
        candidate={"title": "IDOR"},
        runner_fn=lambda c, pid: {},
        peer_bee_ids=["peer_1"],
        related_fact_id=fact["id"],
    )
    assert empty_res.verdict == "inconclusive"
    assert g.get_fact(fact["id"])["validity"] == "valid"


def test_same_source_dedup_idempotent_reversible_credit_and_full_revocation(tmp_path: Path):
    db = tmp_path / "mem_audit.db"
    skills_root = tmp_path / "promoted_skills"
    store = VectorExperienceStore(db_path=db)

    # Initial creation has 0 success_count & 0 independent_eval_count (unverified!)
    e1 = store.store_experience(
        kind="idor",
        fingerprint="nacos_idor",
        method_summary="Compare two accounts on /v1/orders to confirm horizontal IDOR data exposure.",
        source_ref="finding:f_rev_1",
        host="a.test",
        locked=True,
    )
    dto1 = store.get_experience(e1["id"])
    assert dto1["success_count"] == 0
    assert dto1["independent_eval_count"] == 0
    assert dto1["verified_status"] == "unverified"

    # Re-distilling the same source_ref deduplicates in place
    e2 = store.store_experience(
        kind="idor",
        fingerprint="nacos_idor",
        method_summary="Updated summary for the same finding /v1/orders horizontal IDOR exposure.",
        source_ref="finding:f_rev_1",
        source_version=2,
        host="a.test",
    )
    assert e2["id"] == e1["id"]
    assert e2["deduplicated"] is True
    assert len(store.list_experiences(q="nacos_idor")) == 1

    # Idempotent feedback event: repeating same event_id only credits once
    fb1 = store.record_outcome(e1["id"], succeeded=True, host="a.test", event_id="ev_same_1")
    fb_dup = store.record_outcome(e1["id"], succeeded=True, host="a.test", event_id="ev_same_1")
    assert fb1["applied"] is True and fb_dup["deduped"] is True
    assert store.get_experience(e1["id"])["success_count"] == 1
    assert store.get_experience(e1["id"])["independent_eval_count"] == 1

    # Reversible rollback: reverting a positive credit decreases success_count without adding fail_count
    rv = store.revert_outcome("ev_same_1", reason="withdrawn_eval")
    assert rv["reverted"] is True
    after_rv = store.get_experience(e1["id"])
    assert after_rv["success_count"] == 0
    assert after_rv["fail_count"] == 0

    # Promote with 3 independent validations, then revoke by source_ref -> MUST override locked=1 & promoted!
    for i in range(3):
        store.record_outcome(e1["id"], succeeded=True, host=f"h{i}.test", event_id=f"ev_p_{i}")
    promo = maybe_promote_to_skill(e1["id"], db_path=db, skills_root=skills_root)
    assert promo["promoted"] is True
    sk_md = skills_root / promo["skill_name"] / "SKILL.md"
    assert sk_md.is_file()

    # Guard distinguishes static text check from real offline replay
    guard_ok, guard_reason = verify_evolution_replay_guard(store.get_experience(e1["id"]), store)
    assert guard_ok is True and guard_reason == "text_guard_passed_no_replay"
    eval_res = run_experience_offline_eval(
        e1["id"],
        [{"name": "contains_idor", "must_contain": ["idor"], "expect_match": True}],
        db_path=db,
    )
    assert eval_res["offline_eval_passed"] is True

    # Full-path revocation overrides locked=1 & promoted status and retires SKILL.md
    rev = store.revoke_by_source("finding:f_rev_1", reason="human_rejected", skills_root=skills_root)
    assert rev["revoked_count"] == 1
    assert store.get_experience(e1["id"])["status"] == "revoked"
    assert not sk_md.exists()
    assert (skills_root / promo["skill_name"] / "SKILL.md.revoked").is_file()
    # Recall strictly excludes revoked experiences
    assert store.recall_verified_experiences("nacos_idor", top_k=5) == []

    # Credit & revocation events are all logged in evolution_events
    ev_kinds = {e["kind"] for e in list_evolution_events(db_path=db)}
    assert {"credit_positive", "credit_reverted", "revoked", "offline_eval"}.issubset(ev_kinds)


def test_intel_rejection_disables_knowledge_article(tmp_path: Path):
    db = tmp_path / "intel_rev.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
    sf = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def _run():
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with sf() as s:
            f = models.Finding(
                id="f_kb_1",
                task_id="t1",
                target_id="tg1",
                title="Test IDOR",
                vuln_type="idor",
                severity_claimed="high",
                target_url="https://app.example.com/api/orders/1",
                poc="GET /api/orders/2",
            )
            r = models.Review(
                finding_id="f_kb_1",
                task_id="t1",
                verdict="accepted",
                confidence="confirmed",
                reproduced=True,
                user_status="rejected",
                user_notes="误报：需要管理员权限",
            )
            kb = models.Intel(
                kind="knowledge",
                match_key="app.example.com:idor",
                dedup_hash="dh_kb_1",
                payload={"enabled": True, "source_finding_id": "f_kb_1", "source_ref": "finding:f_kb_1"},
                summary="distilled kb",
                confidence="verified",
            )
            s.add_all([f, r, kb])
            await s.commit()
            res = await intel_mod.apply_human_review_feedback(s, f, r, user_status="rejected", user_notes="误报")
            await s.commit()
            assert res["kb_revoked"] == 1
            kb_after = await s.get(models.Intel, kb.id)
            assert kb_after.payload["enabled"] is False
            assert kb_after.payload["revoked"] is True
        await engine.dispose()

    asyncio.run(_run())


def test_context_errata_hoisting_reflection_and_bee_evolution_isolation(tmp_path: Path):
    # 1. Context errata at position 19 and >260 chars MUST NOT be truncated or dropped
    long_errata = "[更正] 之前关于 /api/v2/export 无需鉴权的结论已撤回：" + ("核实后发现前置网关仅放行内网白名单。" * 20)
    facts = [f"普通事实 #{i}" for i in range(18)] + [long_errata]
    bundle = build_tiered_context_bundle(
        task_name="t_ctx",
        candidate_urls=["https://a.test"],
        coverage_matrix={"dimensions": [], "coverage_ratio": 0.5, "asset_matrix": {"uncovered_cells": [], "cell_coverage_ratio": 0.5}},
        active_intent_count=1,
        completed_intent_count=2,
        findings_count=0,
        hot_facts=facts,
    )
    assert long_errata in bundle["prompt"]
    assert bundle["critical_errata_count"] == 1
    assert "dropped_facts_count" in bundle

    # 2. Reflection never labels unreviewed finding as "已证实漏洞" or parse error as "exhausted"
    f_facts, f_ref, f_state = build_deterministic_reflection(
        SimpleNamespace(),
        {"findings": [{"title": "疑似越权", "severity_claimed": "high", "target_url": "https://a.test"}], "verdict": "found", "rounds": 2},
    )
    assert "待复核候选问题" in f_facts[0]
    assert "待复核" in f_ref and f_state == "done"

    _, _, p_state = build_deterministic_reflection(
        SimpleNamespace(),
        {"findings": [], "verdict": "parse_error", "error": "invalid json", "rounds": 1},
    )
    assert p_state == "incomplete"

    # 3. SwarmBee filters unmet preconditions & never credits negative anti-patterns or waiting/blocked/empty verify_peer
    db = tmp_path / "bee_audit.db"
    store = VectorExperienceStore(db_path=db)
    pos_req = store.store_experience(
        kind="nacos",
        fingerprint="nacos",
        preconditions={"framework": "nacos_v1"},
        method_summary="Only valid for nacos_v1 deployments",
    )
    neg_exp = store.store_experience(
        kind="anti_pattern",
        fingerprint="nacos",
        method_summary="Trap soft-404 on nacos path",
        polarity="negative",
    )
    reg = build_atomic_primitive_registry(db_path=db)
    bee = SwarmBee(llm=None, registry=reg, task_id="t_bee", db_path=db)
    frontier = SwarmFrontier(db_path=db)
    tk = frontier.enqueue_ticket(
        task_id="t_bee",
        kind="explore",
        target_url="https://n.test/nacos/",
        title="nacos explore",
        context={"framework": "other_v2"},
    )
    pos_recalled, neg_recalled = bee._recall_experiences_for_ticket(tk)
    assert all(x["id"] != pos_req["id"] for x in pos_recalled)
    assert all(x["id"] != neg_exp["id"] for x in bee._last_recalled_pos_ids)

    # Blocked / waiting_input / empty verify_peer MUST cause zero credit/distill
    for st in ("blocked", "waiting_input", "timeout", "incomplete"):
        out = distill_from_bee_result(
            "t_bee",
            SimpleNamespace(id="tk_1", kind="verify_peer", host="n.test", target_url="https://n.test", title="t"),
            SimpleNamespace(status=st, summary="wait", facts=[], candidates=[], recalled_positive_ids=[pos_req["id"]]),
            db_path=db,
        )
        assert out["credit_updated"] == 0 and out["distilled_ids"] == []
    # Empty verify_peer marked done (no facts, no candidates) MUST NOT distill positive playbook
    empty_vp = distill_from_bee_result(
        "t_bee",
        SimpleNamespace(id="tk_empty", kind="verify_peer", host="n.test", target_url="https://n.test", title="empty"),
        SimpleNamespace(status="done", summary="ok", facts=[], candidates=[], recalled_positive_ids=[pos_req["id"]]),
        db_path=db,
    )
    assert empty_vp["credit_updated"] == 0 and empty_vp["distilled_ids"] == []
    assert store.get_experience(pos_req["id"])["success_count"] == 0
