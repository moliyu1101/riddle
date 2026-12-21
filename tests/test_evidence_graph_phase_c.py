"""Phase C tests: Revision-aware Evidence Graph, zero-plaintext Capability unlock & Peer Blind Verifier."""
from __future__ import annotations

import asyncio
import json

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import models
from app.evidence_graph import CapabilityUnlocker, EvidenceGraph, PeerBlindVerifier
from app.orchestrator import review as review_mod
from app.swarm.frontier import SwarmFrontier


def test_evidence_graph_cascading_invalidation_and_recheck_tickets(tmp_path):
    db_file = tmp_path / "ev_c.db"
    g = EvidenceGraph(db_path=db_file)

    f1 = g.assert_fact(task_id="t1", fact_key="auth", subject="api", predicate="allows_anon", value=True, source_bee_id="bee_1")
    f2 = g.assert_fact(task_id="t1", fact_key="idor", subject="orders", predicate="exposed", value=True, depends_on=[f1["id"]], source_bee_id="bee_2")
    f3 = g.assert_fact(task_id="t1", fact_key="impact", subject="pii", predicate="leaked", value=True, depends_on=[f2["id"]], source_bee_id="bee_3")

    res = g.revise_fact(f1["id"], False, reason="negative_control_required_login", source_bee_id="bee_peer")
    assert res["ok"] is True
    assert res["new_fact"]["version"] == 2
    assert res["new_fact"]["supersedes_id"] == f1["id"]
    assert set(res["invalidated_ids"]) == {f2["id"], f3["id"]}
    assert len(res["recheck_tickets"]) == 2

    assert g.get_fact(f1["id"])["validity"] == "revised"
    assert g.get_fact(f2["id"])["validity"] == "invalidated"
    assert g.get_fact(f3["id"])["validity"] == "invalidated"


def test_capability_unlocker_encrypts_secret_and_spawns_tickets(tmp_path):
    db_file = tmp_path / "cap_c.db"
    unlocker = CapabilityUnlocker(db_path=db_file)
    secret = "eyJhbGciOiJIUzI1NiJ9.supersecret.signature"
    out = unlocker.register_capability(
        task_id="tc",
        kind="jwt",
        label="admin_jwt",
        secret_material=secret,
        scope="api.example.com",
        host="api.example.com",
        source_bee_id="bee_1",
    )
    assert out["ok"] is True
    assert out["vault_ref"].startswith("vault://tc/")
    assert out["unlocked_tickets_count"] >= 1

    # Verify zero plaintext secret stored in evidence_capabilities
    snap = EvidenceGraph(db_path=db_file).snapshot("tc")
    raw_blob = json.dumps(snap, ensure_ascii=False)
    assert secret not in raw_blob
    assert snap["capabilities"][0]["metadata"]["encrypted_secret"].startswith("v2:")

    tickets = SwarmFrontier(db_path=db_file).list_tickets("tc")
    assert any(t.kind == "capability_exploit" for t in tickets)


def test_peer_blind_verifier_blocks_self_verify_and_requires_negative_control(tmp_path):
    db_file = tmp_path / "peer_c.db"
    verifier = PeerBlindVerifier(db_path=db_file)
    g = EvidenceGraph(db_path=db_file)
    fact = g.assert_fact(task_id="tp", fact_key="sqli", subject="/search", predicate="vuln", value=True)

    # Self-verify MUST be rejected
    sv = verifier.verify_candidate(
        task_id="tp",
        discovering_bee_id="bee_alpha",
        candidate={"title": "SQLi"},
        runner_fn=lambda c, pid: {"reproduced": True, "negative_control_passed": True},
        peer_bee_ids=["bee_alpha"],
    )
    assert sv.verdict == "self_verify_rejected" and sv.reproduced is False

    # Passing positive PoC WITHOUT negative control is falsified & revises fact
    bad = verifier.verify_candidate(
        task_id="tp",
        discovering_bee_id="bee_alpha",
        candidate={"title": "SQLi"},
        runner_fn=lambda c, pid: {"reproduced": True, "negative_control_passed": False},
        peer_bee_ids=["bee_beta"],
        related_fact_id=fact["id"],
    )
    assert bad.verdict == "falsified"
    assert g.get_fact(fact["id"])["validity"] == "revised"

    # Full quorum=2 confirmation with both positive & negative control passes
    good = verifier.verify_candidate(
        task_id="tp",
        discovering_bee_id="bee_alpha",
        candidate={"title": "SQLi"},
        runner_fn=lambda c, pid: {"reproduced": True, "negative_control_passed": True, "evidence": f"ok_{pid}"},
        peer_bee_ids=["bee_beta", "bee_gamma"],
        quorum=2,
    )
    assert good.verdict == "confirmed" and good.reproduced is True and good.quorum_met == 2


def test_review_fail_once_never_auto_accepts_unverified_finding(tmp_path, monkeypatch):
    db_file = tmp_path / "rev_c.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    sf = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(review_mod, "SessionLocal", sf)

    class _DummyReviewer(review_mod.ReviewMixin):
        def __init__(self):
            self._review_attempts = {"f_unv": review_mod.REVIEW_MAX_ATTEMPTS - 1}
            self._review_backoff = {}

        async def _log(self, *args, **kwargs):
            return None

    async def _run():
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with sf() as s:
            t = models.Task(id="t_r", name="rev test")
            tg = models.Target(id="tg_r", task_id="t_r", url="https://a.example.com", host="a.example.com")
            f = models.Finding(
                id="f_unv",
                task_id="t_r",
                target_id="tg_r",
                title="unverified",
                vuln_type="idor",
                severity_claimed="high",
                target_url="https://a.example.com/api/orders/1",
                status="pending_review",
            )
            s.add_all([t, tg, f])
            await s.commit()

        await _DummyReviewer()._review_fail_once("f_unv", "t_r", "timeout")

        async with sf() as s:
            f_after = await s.get(models.Finding, "f_unv")
            r_after = (await s.execute(select(models.Review).where(models.Review.finding_id == "f_unv"))).scalar_one()
            assert f_after.status == "unverified_dropped"
            assert r_after.verdict != "accepted"
            assert r_after.reproduced is False

    asyncio.run(_run())
