"""Riddle 1.0 Headless CLI & CI/CD PR Gate.

Usage:
    python -m app.cli scan --target https://staging.example.com --source ./src --ci --fail-on high --format sarif --output report.sarif
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from app.capabilities.static_to_dynamic import analyze_source_tree
from app.reporting.sarif_export import export_findings_to_sarif, severity_rank


def evaluate_ci_gate(findings: list[dict[str, Any]], *, fail_on: str = "high") -> tuple[int, list[dict[str, Any]]]:
    threshold = severity_rank(fail_on)
    blocking = [
        f for f in findings
        if bool(f.get("reproduced")) and severity_rank(str(f.get("severity") or "")) >= threshold
    ]
    return (1 if blocking else 0), blocking


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Riddle 1.0 Headless Security Scanner & CI Gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Run headless static/dynamic assessment and export SARIF/JSON")
    scan.add_argument("--target", required=True, help="Target staging URL")
    scan.add_argument("--source", default="", help="Optional source directory for whitebox AST/Semgrep analysis")
    scan.add_argument("--ci", action="store_true", help="Enable non-interactive CI/CD exit code gating")
    scan.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical"])
    scan.add_argument("--format", default="sarif", choices=["sarif", "json"])
    scan.add_argument("--output", default="", help="Output file path")
    scan.add_argument("--db-task-id", default="", help="Optional existing task_id to export verified findings from DB")

    args = parser.parse_args(argv)
    if args.cmd != "scan":
        return 2

    verified_findings: list[dict[str, Any]] = []
    if args.db_task_id:
        from app.reporting.sarif_export import export_task_sarif

        sarif_doc = export_task_sarif(args.db_task_id)
        for r in (sarif_doc.get("runs") or [{}])[0].get("results") or []:
            props = r.get("properties") or {}
            verified_findings.append({
                "id": props.get("finding_id", ""),
                "vuln_type": r.get("ruleId", ""),
                "severity": props.get("severity", "medium"),
                "target_url": args.target,
                "reproduced": bool(props.get("reproduced")),
                "verdict": "accepted",
                "title": (r.get("message") or {}).get("text", ""),
            })
    else:
        if args.source:
            audit = analyze_source_tree(args.source, base_url=args.target)
            for item in audit.get("findings") or []:
                verified_findings.append({
                    "id": f"ast_{item.get('line', 0)}",
                    "vuln_type": str(item.get("kind") or "static_finding"),
                    "severity": "high" if float(item.get("priority") or 0) >= 88 else "medium",
                    "target_url": str(item.get("target_url") or args.target),
                    "reproduced": False,  # Static candidate only until dynamically blind-verified
                    "verdict": "candidate",
                    "title": f"{item.get('kind')} @ {item.get('file')}:{item.get('line')}",
                })
        sarif_doc = export_findings_to_sarif(verified_findings)

    payload = sarif_doc if args.format == "sarif" else {"target": args.target, "findings": verified_findings}
    out_text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(out_text, encoding="utf-8")
    else:
        print(out_text)

    if args.ci:
        code, _ = evaluate_ci_gate(verified_findings, fail_on=args.fail_on)
        return code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
