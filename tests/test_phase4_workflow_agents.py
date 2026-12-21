"""Phase 4 tests: DurableWorkflowEngine, Strategist HypothesisTree, SpecialistAgent, and VerificationSpec runner."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from app.agents.specialist import (
    STATIC_SPECIALIST_SYSTEM_PROMPT,
    SpecialistAgent,
    build_cache_stable_messages,
)
from app.agents.strategist import Strategist
from app.tools.registry import ToolRegistry, ToolSpec
from app.verification import compile_finding_to_spec, run_verification_spec_in_sandbox
from app.workflow import DurableWorkflowEngine, WorkflowState


def test_durable_workflow_approval_suspend_resume_and_recovery(tmp_path):
    db = tmp_path / "wf.db"
    engine = DurableWorkflowEngine(db_path=db)

    run = engine.start_workflow(
        "Demo Assessment",
        [
            {"step_key": "recon", "title": "Surface Recon", "step_type": "action"},
            {"step_key": "approve_high_risk", "title": "Approve Active Check", "step_type": "approval"},
            {"step_key": "verify", "title": "Verify Hypothesis", "step_type": "action"},
        ],
        task_id="T-WF1",
    )
    assert run.state == WorkflowState.pending.value
    handlers = {
        "recon": lambda r, s: {"ok": True, "context_updates": {"endpoints": ["/api/orders"]}},
        "verify": lambda r, s: {"ok": True, "found": len(r.context.get("endpoints") or [])},
    }

    # Step 0 executes and checkpoints context
    run = engine.advance_step(run.id, handlers)
    assert run.current_step_index == 1
    assert run.context["endpoints"] == ["/api/orders"]

    # Step 1 suspends cleanly for approval
    run = engine.advance_step(run.id, handlers)
    assert run.state == WorkflowState.awaiting_approval.value
    approval_step = run.steps[1]
    assert approval_step.state == WorkflowState.awaiting_approval.value

    # Human approves -> resumes cleanly to step 2
    run = engine.resume_approval(run.id, approval_step.id, "approve", actor="alice", note="OK")
    assert run.state == WorkflowState.pending.value
    assert run.current_step_index == 2

    # Step 2 completes workflow
    run = engine.advance_step(run.id, handlers)
    assert run.state == WorkflowState.completed.value
    assert run.steps[2].output_data["found"] == 1

    # Crash recovery resets interrupted running runs back to pending
    run2 = engine.start_workflow("Crash Test", [{"step_key": "s1"}], task_id="T-WF2")
    from app.db.gateway import sync_connection

    with sync_connection(db, commit=True) as conn:
        conn.execute("UPDATE workflow_runs SET state='running' WHERE id=?", (run2.id,))
        conn.execute("UPDATE workflow_steps SET state='running' WHERE run_id=?", (run2.id,))
    assert engine.recover_interrupted_runs() >= 1
    recovered = engine.get_run(run2.id)
    assert recovered is not None and recovered.state == WorkflowState.pending.value


def test_strategist_seeds_and_prunes_hypothesis_tree(tmp_path):
    db = tmp_path / "hyp.db"
    st = Strategist("T-HYP", db_path=db)
    created = st.seed_from_surface(
        "https://app.example.com",
        endpoints=["/api/orders/1"],
        has_credentials=True,
        signals=["graphql endpoint detected"],
    )
    assert len(created) >= 4
    top = st.tree.next_open()
    assert top is not None and top.dimension == "auth_idor"

    # Lower confidence -> pruned cleanly
    st.tree.update_status(created[-1].id, "open", confidence=0.1)
    assert st.prune_low_confidence(threshold=0.2) == 1
    assert any(n.status == "pruned" for n in st.tree.list_nodes())


def test_specialist_cache_stable_prefix_and_short_horizon(tmp_path):
    db = tmp_path / "spec.db"
    st = Strategist("T-SPEC", db_path=db)
    node = st.tree.add_node("Check /api/secret", target_url="https://app.example.com/api/secret", dimension="unauth_exposure")

    msgs = build_cache_stable_messages(node)
    assert msgs[0]["role"] == "system"
    assert msgs[0]["content"] == STATIC_SPECIALIST_SYSTEM_PROMPT

    reg = ToolRegistry()
    reg.register(
        ToolSpec(
            name="echo_probe",
            description="Echo probe",
            parameters={"type": "object", "properties": {"x": {"type": "string"}}},
            handler=lambda ctx, args: {"ok": True, "echo": args.get("x")},
        )
    )

    calls = {"n": 0}

    class _FakeLLM:
        def chat(self, messages, tools):
            calls["n"] += 1
            # Tools must be deterministically sorted
            assert [t["function"]["name"] for t in tools] == ["echo_probe"]
            if calls["n"] == 1:
                return SimpleNamespace(
                    content="",
                    tool_calls=[{"id": "c1", "function": {"name": "echo_probe", "arguments": json.dumps({"x": "ping"})}}],
                )
            return SimpleNamespace(
                content=json.dumps({"verdict": "verified", "confidence": 0.92, "facts": ["leaked secret"], "summary": "Confirmed"}),
                tool_calls=[],
            )

    agent = SpecialistAgent(_FakeLLM(), registry=reg, max_rounds=5)
    res = agent.run(node)
    assert res.verdict == "verified"
    assert res.tool_calls_made == 1
    assert res.rounds_used == 2
    assert res.facts == ["leaked secret"]


def test_verification_spec_runner_against_live_local_server():
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path == "/exposed":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"db_host":"internal-db","secret":"PROOF_XYZ"}')
            else:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"forbidden")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        finding = {
            "id": "f_001",
            "title": "Exposed config",
            "target_url": f"http://127.0.0.1:{port}/exposed",
            "raw_request": "GET /exposed HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "raw_response": "HTTP/1.1 200 OK\r\n\r\nPROOF_XYZ",
            "evidence": {"marker": "PROOF_XYZ"},
        }
        spec = compile_finding_to_spec(finding)
        res = run_verification_spec_in_sandbox(spec)
        assert res["verdict"] == "verified"
        assert res["verified"] is True

        # False positive / fixed case
        fixed_spec = compile_finding_to_spec({**finding, "target_url": f"http://127.0.0.1:{port}/fixed"})
        res_fp = run_verification_spec_in_sandbox(fixed_spec)
        assert res_fp["verdict"] == "false_positive"
        assert res_fp["verified"] is False
    finally:
        srv.shutdown()
        srv.server_close()
