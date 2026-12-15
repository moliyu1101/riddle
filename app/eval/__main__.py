"""评测 harness 命令行入口（等价于内置靶场评测的 CI 门禁）。

用法：
  python -m app.eval run [--mode deterministic_pipeline] [--db PATH] [--name NAME] [--out FILE]
  python -m app.eval compare <run_a_id> <run_b_id> [--db PATH]     # f1 回归时退出码 1
  python -m app.eval scenarios
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.eval", description="Riddle 评测基准 CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="运行内置靶场评测场景")
    p_run.add_argument("--mode", default="deterministic_pipeline")
    p_run.add_argument("--name", default="")
    p_run.add_argument("--db", default="")
    p_run.add_argument("--scenario", action="append", default=[])

    p_cmp = sub.add_parser("compare", help="A/B 对比两次评测，f1 回归退出码 1")
    p_cmp.add_argument("id_a")
    p_cmp.add_argument("id_b")
    p_cmp.add_argument("--db", default="")

    sub.add_parser("scenarios", help="列出内置场景")

    args = parser.parse_args(argv)

    from app.eval import benchmark_harness as bh

    if args.cmd == "scenarios":
        items = bh.list_benchmark_scenarios()
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "run":
        db = args.db or None
        res = bh.run_benchmark_suite(
            name=args.name or "CLI 评测",
            mode=args.mode,
            scenario_ids=args.scenario or None,
            db_path=db,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "compare":
        res = bh.compare_benchmark_runs(args.id_a, args.id_b, db_path=args.db or None)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        deltas = res.get("deltas") or {}
        if float(deltas.get("f1_delta") or 0.0) < 0:
            return 1
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
