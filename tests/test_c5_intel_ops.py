"""C5 情报与运营回归：NVD 分页 + GHSA、工具路由学习、评测 CLI 退出码。"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine as sync_create_engine

from app.agents.tool_routing import build_tool_routing_block, collect_tool_stats
from app.db.models import Base
from app.eval import __main__ as eval_cli
from app.fusion import config, vulnintel


def _nvd_cve(cid: str, score: float = 9.8) -> dict:
    return {"cve": {
        "id": cid,
        "descriptions": [{"lang": "en", "value": f"test {cid}"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
    }}


def test_sync_nvd_pagination_and_optional_ghsa():
    nvd_items = [_nvd_cve("CVE-2026-1001"), _nvd_cve("CVE-2026-1002"),
                 _nvd_cve("CVE-2026-1003"), _nvd_cve("CVE-2026-1004")]
    seen_start: list[int] = []

    def fake_fetcher(url, params, headers):
        if "cves/2.0" in url:
            start = int(params.get("startIndex") or 0)
            seen_start.append(start)
            size = int(params.get("resultsPerPage") or 500)
            return {
                "totalResults": len(nvd_items),
                "vulnerabilities": nvd_items[start:start + size],
            }
        if "advisories" in url:
            return [{
                "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
                "cve_id": "CVE-2026-2002",
                "summary": "demo lib vuln",
                "published_at": "2026-12-01T00:00:00Z",
                "vulnerabilities": [{"package": {"name": "demo-lib"}, "vulnerable_version_range": "< 2.0.0"}],
            }]
        return {}

    res = vulnintel.sync(
        fetcher=fake_fetcher,
        cfg=config.FusionConfig(intel_sync_enabled=True, intel_lookback_days=7),
        include_kev=False,
        include_ghsa=True,
        page_size=2,
        max_pages=5,
    )
    assert res["ok"] is True
    assert res["nvd_pages"] == 2
    assert seen_start == [0, 2]
    assert res["nvd_total_results"] == 4
    ids = {e["cve_id"] for e in res["entries"]}
    assert {"CVE-2026-1001", "CVE-2026-1004", "CVE-2026-2002"} <= ids

    # max_pages 限制生效：只拉 1 页
    seen_start.clear()
    res2 = vulnintel.sync(
        fetcher=fake_fetcher,
        cfg=config.FusionConfig(intel_sync_enabled=True),
        include_kev=False, include_ghsa=False, page_size=2, max_pages=1,
    )
    assert res2["nvd_pages"] == 1 and seen_start == [0]


def test_tool_routing_block_stats_and_threshold(tmp_path: Path):
    db_file = tmp_path / "c5_events.db"
    eng = sync_create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(eng)
    eng.dispose()

    import sqlite3
    conn = sqlite3.connect(str(db_file))
    try:
        rows = []
        for i in range(5):
            rows.append(("t1", "worker", "info", "tool_http", "", json.dumps({"method": "GET"}), "2026-12-01"))
        for i in range(3):
            rows.append(("t1", "worker", "info", "tool_shell", "", json.dumps({"command": "ls"}), "2026-12-01"))
        for i in range(4):
            rows.append(("t1", "worker", "error", "tool_exception", "", json.dumps({"tool": "run_shell"}), "2026-12-01"))
        conn.executemany(
            "INSERT INTO task_events (task_id, agent, level, kind, message, payload, ts) VALUES (?,?,?,?,?,?,?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    stats = collect_tool_stats(db_path=db_file)
    assert stats["http_request"]["calls"] == 5 and stats["http_request"]["errors"] == 0
    assert stats["run_shell"]["calls"] == 7 and stats["run_shell"]["errors"] == 4

    blk = build_tool_routing_block(db_path=db_file, min_calls=3)
    assert "工具路由学习" in blk
    assert "http_request" in blk and "run_shell" in blk
    assert "高错误率" in blk and "不是禁用" in blk

    # 样本不足阈值 -> 空串
    assert build_tool_routing_block(db_path=db_file, min_calls=50) == ""
    assert build_tool_routing_block(db_path=tmp_path / "no_such.db") == ""


def test_eval_cli_compare_exit_code_on_regression(capsys):
    assert eval_cli.main(["scenarios"]) == 0
    out = capsys.readouterr().out
    assert "unauth_actuator_env" in out

    regressed = {"ok": True, "deltas": {"f1_delta": -0.125}}
    with patch("app.eval.benchmark_harness.compare_benchmark_runs", return_value=regressed):
        assert eval_cli.main(["compare", "run-a", "run-b"]) == 1

    improved = {"ok": True, "deltas": {"f1_delta": 0.0}}
    with patch("app.eval.benchmark_harness.compare_benchmark_runs", return_value=improved):
        assert eval_cli.main(["compare", "run-a", "run-b"]) == 0
