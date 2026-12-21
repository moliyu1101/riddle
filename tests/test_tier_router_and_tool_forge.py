"""Phase 3 tests: Zero-config capability-tiered model router and AST-audited Autonomous Tool-Forge."""
from __future__ import annotations

from pathlib import Path

from app.llm.tier_router import (
    infer_model_tier,
    probe_and_classify_endpoints,
    record_endpoint_outcome,
    select_model_for_ticket,
    upsert_model_tier_profile,
)
from app.superagent.engine_policy import update_engine_policy
from app.tools.atomic_primitives import build_atomic_primitive_registry
from app.tools.tool_forge import audit_forged_python_code, forge_reusable_tool, list_forged_tools


def test_tier_inference_budget_downgrade_and_circuit_breaker(tmp_path: Path):
    db = tmp_path / "p3_llm.db"
    assert infer_model_tier("gpt-4o-mini") == "fast"
    assert infer_model_tier("deepseek-reasoner") == "deep"
    assert infer_model_tier("qwen-vl-max", supports_vision=True) == "vision"
    assert infer_model_tier("custom-balanced-model", latency_ms=1200) == "standard"

    probe = probe_and_classify_endpoints(
        endpoints=[
            {"id": "ep_fast", "model": "gpt-4o-mini"},
            {"id": "ep_std", "model": "claude-balanced"},
            {"id": "ep_deep", "model": "deepseek-reasoner"},
        ],
        prober=lambda ep: {"ok": True, "latency_ms": 220 if "mini" in ep["model"] else 1400},
        db_path=db,
    )
    assert probe["probed"] == 3

    # Peer verification always gets deep tier
    s_verify = select_model_for_ticket("verify_peer", depth=0, budget_ratio=0.90, db_path=db)
    assert s_verify["desired_tier"] == "deep"
    assert s_verify["selected"]["endpoint_id"] == "ep_deep"

    # Routine explore downgrades to fast at >= 80% budget
    s_budget = select_model_for_ticket("explore", depth=0, budget_ratio=0.85, db_path=db)
    assert s_budget["desired_tier"] == "fast"
    assert s_budget["downgraded_for_budget"] is True
    assert s_budget["selected"]["endpoint_id"] == "ep_fast"

    # Circuit breaker trips after 3 consecutive failures
    for _ in range(3):
        record_endpoint_outcome("ep_deep", succeeded=False, circuit_threshold=3, db_path=db)
    s_cb = select_model_for_ticket("verify_peer", depth=2, budget_ratio=0.1, db_path=db)
    assert s_cb["selected"]["endpoint_id"] != "ep_deep"


def test_tool_forge_ast_blocks_unsafe_and_mounts_safe_tool(tmp_path: Path):
    db = tmp_path / "p3_forge.db"

    bad_codes = [
        "import subprocess\nsubprocess.run(['id'])",
        "import os\nos.system('whoami')",
        "eval('1+1')",
        "x = ().__class__.__base__.__subclasses__()",
    ]
    for code in bad_codes:
        res = audit_forged_python_code(code)
        assert res["ok"] is False and len(res["violations"]) >= 1

    # Policy disabled rejects forging
    update_engine_policy({"auto_tool_forge_enabled": False}, db_path=db)
    denied = forge_reusable_tool(
        name="safe_signer",
        description="sha256 helper",
        script_code='import hashlib, json\nprint(json.dumps({"ok": True}))',
        db_path=db,
    )
    assert denied["ok"] is False and denied["error"] == "auto_tool_forge_disabled"

    # Enable forging and forge a safe deterministic signer
    update_engine_policy({"auto_tool_forge_enabled": True}, db_path=db)
    safe_script = (
        'import hashlib, json, os\n'
        'args = json.loads(os.environ.get("RIDDLE_TOOL_ARGS", "{}"))\n'
        'text = str(args.get("text", "riddle"))\n'
        'print(json.dumps({"ok": True, "sha256": hashlib.sha256(text.encode()).hexdigest()[:12]}))\n'
    )
    forged = forge_reusable_tool(
        name="safe_signer",
        description="Compute deterministic sha256 prefix for target signing",
        script_code=safe_script,
        sample_args={"text": "demo"},
        fingerprint="custom_app",
        task_id="task_f1",
        db_path=db,
    )
    assert forged["ok"] is True
    assert forged["llm_tool_name"] == "custom_safe_signer"

    listed = list_forged_tools(db_path=db)
    assert any(t["name"] == "safe_signer" for t in listed)

    reg = build_atomic_primitive_registry(include_custom_tools=True, respect_policy=True, db_path=db)
    reg_names = {s["function"]["name"] for s in reg.export_schemas()}
    assert "custom_safe_signer" in reg_names
