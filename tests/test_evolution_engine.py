"""Phase 2 tests: Autonomous 3-layer self-evolving memory, distillation, pruning, skill promotion & intel compilation."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import evolution as evolution_api
from app.knowledge_memory.evolution import (
    compile_vulnintel_to_experiences,
    distill_from_bee_result,
    maybe_promote_to_skill,
    sanitize_experience_text,
)
from app.knowledge_memory.vector_store import VectorExperienceStore, list_evolution_events
from app.swarm.board import SwarmBoard
from app.tools.verify_chain import get_verify_actions


def test_sanitize_strips_host_ip_and_bearer():
    raw = "GET https://secret.example.com/api\nHost: secret.example.com\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef\nX-Origin: 10.20.30.40:8080"
    clean = sanitize_experience_text(raw, host="secret.example.com")
    assert "secret.example.com" not in clean
    assert "eyJhbGciOiJIUzI1NiJ9" not in clean
    assert "10.20.30.40" not in clean
    assert "<REDACTED>" in clean


def test_positive_negative_evasion_distillation_and_credit_pruning(tmp_path: Path):
    db = tmp_path / "p2.db"
    store = VectorExperienceStore(db_path=db)

    # 1. Seed a low-performing unlocked experience and verify Darwinian pruning
    weak = store.store_experience(
        kind="probe",
        fingerprint="legacy_fp",
        method_summary="Unreliable legacy path check",
        polarity="positive",
        origin="distilled",
    )
    for _ in range(5):
        store.record_outcome(weak["id"], succeeded=False)
    pruned = store.prune_low_reliability(min_trials=4, min_reliability=0.35)
    assert pruned == 1
    assert store.get_experience(weak["id"])["status"] == "archived"

    # Locked experience is immune to pruning
    locked = store.store_experience(
        kind="probe",
        fingerprint="locked_fp",
        method_summary="Protected experience",
        polarity="positive",
        locked=True,
    )
    for _ in range(5):
        store.record_outcome(locked["id"], succeeded=False)
    assert store.prune_low_reliability(min_trials=4, min_reliability=0.35) == 0
    assert store.get_experience(locked["id"])["status"] == "active"

    # 2. Positive distillation from peer-verified finding
    SwarmBoard(db_path=db).publish_signal("t_evo", "WafThrottleAlert", {"status_code": 429}, host="app.target.test")
    tk_pos = SimpleNamespace(kind="verify_peer", host="app.target.test", target_url="https://app.target.test/nacos/v1/auth/users", title="Nacos auth bypass")
    res_pos = SimpleNamespace(
        status="done",
        summary="Confirmed unauthorized user list disclosure on Nacos endpoint",
        facts=["HTTP 200 returned real user records"],
        candidates=[{"vuln_type": "auth_bypass", "poc": "GET /nacos/v1/auth/users?pageNo=1", "probe_path": "/nacos/v1/auth/users?pageNo=1", "expect": ["username"]}],
        recalled_experience_ids=[],
    )
    out = distill_from_bee_result("t_evo", tk_pos, res_pos, db_path=db)
    assert len(out["distilled_ids"]) >= 2  # positive + evasion (since WafThrottleAlert active)

    # 3. Negative anti-pattern distillation from disproved FP
    tk_neg = SimpleNamespace(kind="verify_peer", host="b.target.test", target_url="https://b.target.test/fake", title="Soft 404 trap")
    res_neg = SimpleNamespace(
        status="done",
        summary="假阳性 软 404，返回统一模板页面",
        facts=["no real data"],
        candidates=[],
        recalled_experience_ids=[],
    )
    out_neg = distill_from_bee_result("t_evo", tk_neg, res_neg, db_path=db)
    assert len(out_neg["distilled_ids"]) == 1
    assert store.get_experience(out_neg["distilled_ids"][0])["polarity"] == "negative"

    # Events logged
    events = list_evolution_events(db_path=db)
    kinds = {e["kind"] for e in events}
    assert "distill_positive" in kinds
    assert "distill_negative" in kinds
    assert "distill_evasion" in kinds
    assert "pruned" in kinds


def test_cross_host_auto_skill_promotion_and_intel_compilation(tmp_path: Path):
    db = tmp_path / "p2_promo.db"
    skills_root = tmp_path / "skills_packages"
    store = VectorExperienceStore(db_path=db)

    exp = store.store_experience(
        kind="idor",
        fingerprint="spring_actuator",
        preconditions={"framework": "spring_actuator"},
        method_summary="Compare two low-priv tokens on /api/v1/orders/{id} to verify horizontal IDOR exposure.",
        payload_template="GET /api/v1/orders/1002",
        host="a.example.com",
    )
    store.record_outcome(exp["id"], succeeded=True, host="a.example.com")
    store.record_outcome(exp["id"], succeeded=True, host="b.example.com")
    store.record_outcome(exp["id"], succeeded=True, host="b.example.com")
    promo = maybe_promote_to_skill(exp["id"], db_path=db, skills_root=skills_root)
    assert promo["ok"] is True and promo["promoted"] is True
    skill_md = skills_root / promo["skill_name"] / "SKILL.md"
    assert skill_md.is_file()
    assert store.get_experience(exp["id"])["status"] == "promoted"

    # VulnIntel compilation + dynamic verify_chain probe pickup
    intel = [
        {
            "cve_id": "CVE-2026-9999",
            "cvss": 9.8,
            "kev": True,
            "products": ["nacos"],
            "summary": "Critical unauthenticated config dump in Nacos",
            "probe_path": "/nacos/v1/cs/configs?dataId=test",
            "expect": ["content"],
        },
        {"cve_id": "CVE-2026-0001", "cvss": 3.1, "kev": False, "products": ["foo"], "summary": "Low issue"},
    ]
    comp = compile_vulnintel_to_experiences(intel, db_path=db)
    assert comp["compiled"] == 1 and comp["skipped"] == 1

    acts = get_verify_actions("nacos", include_dynamic=True, db_path=str(db))
    assert acts is not None and any(a.get("path") == "/nacos/v1/cs/configs?dataId=test" for a in acts)


def test_evolution_api_endpoints(tmp_path: Path, monkeypatch):
    db = tmp_path / "p2_api.db"
    from app.db import session as db_session

    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    store = VectorExperienceStore(db_path=db)
    rec = store.store_experience(
        kind="ssrf",
        fingerprint="grafana",
        method_summary="Check Grafana plugin path traversal /public/plugins/alertlist/../../../../etc/passwd",
        host="g.example.com",
    )

    app = FastAPI()
    app.include_router(evolution_api.router, prefix="/api/v1")
    client = TestClient(app)

    assert client.get("/api/v1/evolution/overview").status_code == 200
    assert client.get("/api/v1/evolution/experiences").json()["count"] == 1
    r_rec = client.post("/api/v1/evolution/recall", json={"query": "grafana traversal", "top_k": 3})
    assert r_rec.status_code == 200 and r_rec.json()["count"] == 1
    r_lock = client.post(f"/api/v1/evolution/experiences/{rec['id']}/lock", json={"locked": True})
    assert r_lock.status_code == 200 and r_lock.json()["locked"] is True
