"""Phase F tests: Bidirectional MCP server, SARIF 2.1.0 CI/CD gate, and Riddle 1.0 Swarm benchmark."""
from __future__ import annotations

import asyncio
import json

from app.cli import evaluate_ci_gate, main as cli_main
from app.eval.benchmark_harness import (
    BENCHMARK_SCENARIOS,
    RIDDLE_1_0_SWARM_BENCHMARK,
    run_riddle_1_0_swarm_benchmark,
)
from app.mcp_server import MCP_TOOLS, handle_jsonrpc_message
from app.reporting.sarif_export import export_findings_to_sarif


def test_mcp_server_jsonrpc_protocol(tmp_path, monkeypatch):
    from app.db import session as db_session

    monkeypatch.setattr(db_session, "DB_PATH", str(tmp_path / "mcp_f.db"))

    async def _run():
        init_res = await handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_res["result"]["serverInfo"]["name"] == "riddle-1.0-mcp"

        tools_res = await handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tools_res["result"]["tools"]}
        assert {
            "riddle_launch_mandate",
            "riddle_swarm_status",
            "riddle_attention_inbox",
            "riddle_list_verified_findings",
            "riddle_evidence_graph",
        } <= names
        assert len(MCP_TOOLS) >= 8
        assert {
            "riddle_approve_intercept",
            "riddle_inject_directive",
            "riddle_get_sarif",
        } <= names

        inbox_res = await handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "riddle_attention_inbox", "arguments": {}}}
        )
        structured = inbox_res["result"]["structuredContent"]
        assert "boundary_approvals" in structured and "verified_deliverables" in structured

        bad_res = await handle_jsonrpc_message({"jsonrpc": "2.0", "id": 4, "method": "nonexistent"})
        assert bad_res["error"]["code"] == -32601

    asyncio.run(_run())


def test_sarif_export_strictly_filters_unverified_and_cli_gate(tmp_path):
    findings = [
        {"id": "f1", "vuln_type": "idor", "severity": "high", "target_url": "https://a.example.com/orders/1", "reproduced": True, "verdict": "accepted", "title": "IDOR verified"},
        {"id": "f2", "vuln_type": "sqli", "severity": "critical", "target_url": "https://a.example.com/search", "reproduced": False, "verdict": "accepted", "title": "Unverified MUST be excluded"},
    ]
    sarif = export_findings_to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "idor"
    assert results[0]["level"] == "error"

    code_block, blocking = evaluate_ci_gate(findings, fail_on="high")
    assert code_block == 1 and len(blocking) == 1

    code_ok, _ = evaluate_ci_gate([findings[1]], fail_on="low")
    assert code_ok == 0

    out_path = tmp_path / "out.sarif"
    rc = cli_main(["scan", "--target", "https://a.example.com", "--ci", "--fail-on", "high", "--format", "sarif", "--output", str(out_path)])
    assert rc == 0
    assert json.loads(out_path.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_riddle_1_0_swarm_benchmark_and_legacy_count_preserved(tmp_path):
    # Preserve existing v3 regression assertion
    assert len(BENCHMARK_SCENARIOS) == 20
    assert len(RIDDLE_1_0_SWARM_BENCHMARK) >= 5

    report = run_riddle_1_0_swarm_benchmark(db_path=tmp_path / "bench_1_0.db")
    assert report["version"] == "1.0.0"
    assert report["recall"] == 1.0
    assert report["precision"] == 1.0
    assert report["false_positives"] == 0
    assert report["human_interventions"] == 0
