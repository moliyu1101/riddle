"""Phase P3 自动化验收测试套件：
1. Index <= 3KB / Summary <= 12KB / Discipline 永不折叠三层上下文预算 + 探索图冷热 Digest 压缩与无损展开 + 跨 Worker 轨迹检索；
2. 任务级与意图级双层 Token/USD 成本预算网关（80% 自动切换轻量模型收敛、100% 诚实终态收尾）+ 跨任务双向 Reflection 经验库；
3. 确定性漏洞回归重放库（`token > diff > status` 优先级提取、Baseline + Proof 差分重放与报告复测记录同步）；
4. 内置真实本地 10 场景安全靶场评测基准（Benchmark Harness Recall/Precision/F1=100% 实测、防幻觉校验、A/B 回归对比与 `/api/p3/*` 接口）。
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.agents.context_budget import (
    INDEX_MAX_BYTES,
    SUMMARY_MAX_BYTES,
    build_tiered_context_bundle,
    compact_exploration_graph,
    utf8_byte_len,
)
from app.agents.worker import Worker
from app.eval.benchmark_harness import compare_benchmark_runs, run_benchmark_suite
from app.fusion.regression_suite import (
    build_regression_assertion,
    extract_and_upsert_regression,
    replay_finding_regression,
    sync_regressions_from_findings,
)
from app.llm.budget_gateway import (
    bind_intent_usage_context,
    evaluate_budget_gate,
    query_reflection_entries,
    record_budget_usage,
    record_reflection_entry,
    upsert_task_budget_policy,
)
from app.tools.executor import ToolExecutor


def _init_minimal_task_tables(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS exploration_intents (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                host TEXT DEFAULT '',
                target_url TEXT DEFAULT '',
                dimension TEXT DEFAULT 'recon',
                title TEXT DEFAULT '',
                hypothesis TEXT DEFAULT '',
                directive TEXT DEFAULT '',
                state TEXT DEFAULT 'done',
                attempt_count INTEGER DEFAULT 1,
                result_summary TEXT DEFAULT '',
                facts TEXT DEFAULT '[]',
                reflection TEXT DEFAULT '""',
                created_at TEXT,
                updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS fusion_graph_nodes (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                graph TEXT DEFAULT 'exploration',
                kind TEXT DEFAULT 'fact',
                label TEXT DEFAULT '',
                host TEXT DEFAULT '',
                url TEXT DEFAULT '',
                severity TEXT DEFAULT 'info',
                payload TEXT DEFAULT '{}',
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS task_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                agent TEXT DEFAULT 'worker',
                level TEXT DEFAULT 'info',
                kind TEXT DEFAULT '',
                message TEXT DEFAULT '',
                payload TEXT DEFAULT '{}',
                ts TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                vuln_type TEXT DEFAULT '',
                title TEXT DEFAULT '',
                severity_claimed TEXT DEFAULT '高危',
                target_url TEXT DEFAULT '',
                poc_http TEXT DEFAULT '',
                raw_request TEXT DEFAULT '',
                raw_response TEXT DEFAULT '',
                evidence TEXT DEFAULT '{}',
                status TEXT DEFAULT 'pending_review',
                created_at TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_three_tier_context_budget_and_cold_graph_digest_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "p3_ctx.db"
    _init_minimal_task_tables(db_file)
    task_id = "task_p3_ctx"
    now_iso = datetime.now(timezone.utc).isoformat()

    conn = sqlite3.connect(str(db_file))
    try:
        for idx in range(7):
            conn.execute(
                """
                INSERT INTO exploration_intents (
                    id, task_id, host, target_url, dimension, title, hypothesis, directive,
                    state, attempt_count, result_summary, facts, reflection, created_at, updated_at
                ) VALUES (?, ?, 'portal.example.com', 'https://portal.example.com/api', 'auth_idor', ?, 'hyp', 'dir',
                          'exhausted', 1, '已验证无越权', ?, ?, ?, ?)
                """,
                (
                    f"it_{idx}",
                    task_id,
                    f"第 {idx} 轮接口越权核查",
                    json.dumps([f"事实条目 #{idx}: /api/v1/profile 强校验会话归属"], ensure_ascii=False),
                    json.dumps(f"第 {idx} 轮排除 GET /api/v1/profile?uid={idx}", ensure_ascii=False),
                    now_iso,
                    now_iso,
                ),
            )
        conn.execute(
            """
            INSERT INTO fusion_graph_nodes (id, task_id, graph, kind, label, host, url, severity, payload, created_at)
            VALUES ('fnode_1', ?, 'exploration', 'fact', '网关启用统一 JWT 验签中间件', 'portal.example.com', 'https://portal.example.com', 'info', '{}', ?)
            """,
            (task_id, now_iso),
        )
        conn.execute(
            """
            INSERT INTO task_events (task_id, agent, kind, message, payload, ts)
            VALUES (?, 'worker', 'tool_http', 'GET https://portal.example.com/api/admin/users', ?, ?)
            """,
            (task_id, json.dumps({"method": "GET", "url": "https://portal.example.com/api/admin/users", "status_code": 403}), now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    comp = compact_exploration_graph(task_id, hot_keep=2, min_batch=2, db_path=db_file)
    assert comp["ok"] is True
    assert comp["created_count"] == 1
    assert comp["archived_intents"] == 5
    digest_id = comp["digests"][0]["id"]

    # 验证 ToolExecutor 的 Raw 层按需展开与跨兄弟 Worker 轨迹检索
    ex = ToolExecutor("https://portal.example.com", task_id=task_id)
    ex.db_path_override = str(db_file)
    expanded = ex.expand_graph_digest(digest_id)
    assert expanded["ok"] is True
    assert len(expanded["raw"]["intents"]) == 5
    assert any("JWT 验签" in f for f in expanded["raw"]["all_facts"])

    traces = ex.query_sibling_traces(keyword="/api/admin/users")
    assert traces["ok"] is True
    assert len(traces["events"]) == 1
    assert traces["events"][0]["status_code"] == 403

    # 验证三层上下文预算严格遵守字节上限且 Discipline 永不截断
    discipline_secret = "【合规死规矩】严禁访问 denied.example.com，请求头必须携带 X-Bug-Bounty: riddle-hunter"
    huge_urls = [f"https://sub-{i}-enterprise-gateway-cluster-node.portal-long-domain-name-for-budget-test.example.com/api/v2/entry" for i in range(120)]
    huge_cells = [{"host": f"node-{i}-internal-gateway.portal-long-domain.example.com", "dimension": "injection_rce"} for i in range(30)]
    huge_facts = [f"超长热点事实记录编号 {i}：" + ("测试载荷细节与响应摘要验证记录" * 24) for i in range(80)]
    bundle = build_tiered_context_bundle(
        task_name="超大规模长程渗透任务-" + ("多子域集群深度测试" * 20),
        candidate_urls=huge_urls,
        coverage_matrix={"coverage_ratio": 0.55, "dimensions": [], "asset_matrix": {"cell_coverage_ratio": 0.42, "uncovered_cells": huge_cells}},
        active_intent_count=4,
        completed_intent_count=7,
        findings_count=2,
        hot_facts=huge_facts,
        hot_reflections=[f"死胡同记录 #{i}: " + ("WAF 规则拦截详情与绕过失败分析" * 20) for i in range(30)],
        digests=comp["digests"],
        discipline_blocks=[discipline_secret],
    )
    assert bundle["layers"]["index"]["bytes"] <= INDEX_MAX_BYTES
    assert bundle["layers"]["index"]["truncated"] is True
    assert bundle["layers"]["summary"]["bytes"] <= SUMMARY_MAX_BYTES
    assert bundle["layers"]["summary"]["truncated"] is True
    assert discipline_secret in bundle["prompt"]
    assert utf8_byte_len(bundle["layers"]["discipline"]["text"]) == utf8_byte_len(discipline_secret)


def test_dual_layer_budget_gateway_80_economy_switch_100_convergence_and_reflections(tmp_path: Path) -> None:
    db_file = tmp_path / "p3_budget.db"
    task_id = "task_budget_01"
    intent_id = "intent_auth_01"

    upsert_task_budget_policy(
        task_id,
        {
            "max_task_tokens": 10000,
            "max_task_usd": 1.0,
            "max_intent_tokens": 5000,
            "max_intent_usd": 0.50,
            "warn_ratio": 0.80,
            "economy_model": "qwen-turbo",
        },
        db_path=db_file,
    )

    with bind_intent_usage_context(intent_id):
        record_budget_usage(task_id, "gpt-4o", prompt_tokens=2000, completion_tokens=500, db_path=db_file)
    g1 = evaluate_budget_gate(task_id, intent_id=intent_id, db_path=db_file)
    assert g1["tier"] == "normal"
    assert g1["allow_continue"] is True

    # 推升意图 Token 至 4200 / 5000 (84% >= 80%)，触发 economy_converge + 模型切换
    record_budget_usage(task_id, "gpt-4o", prompt_tokens=1500, completion_tokens=200, intent_id=intent_id, db_path=db_file)
    g2 = evaluate_budget_gate(task_id, intent_id=intent_id, db_path=db_file)
    assert g2["tier"] == "economy_converge"
    assert g2["economy_model"] == "qwen-turbo"
    assert "80%" in g2["nudge_prompt"]

    # 验证 Worker 在 >=80% 自动给 llm 挂载 economy_model_override，并在 >=100% 诚实收敛不报错
    class _MockLLM:
        def __init__(self) -> None:
            self.economy_model_override = ""
            self.calls = 0

        def chat(self, messages, tools=None, tool_choice="auto"):
            self.calls += 1
            # 第 1 轮后将预算推满至 100%
            record_budget_usage(task_id, "qwen-turbo", prompt_tokens=1000, completion_tokens=200, intent_id=intent_id, db_path=db_file)
            return SimpleNamespace(content="思考收敛中", tool_calls=None)

    mock_llm = _MockLLM()
    events: list[tuple[str, dict]] = []
    w = Worker(
        "https://app.example.com",
        llm=mock_llm,  # type: ignore[arg-type]
        on_event=lambda k, d: events.append((k, d)),
        task_id=task_id,
        intent_context={"intent_id": intent_id, "dimension": "auth_idor", "title": "越权测试"},
    )
    w.executor.db_path_override = str(db_file)
    res = w.run()
    assert mock_llm.economy_model_override == "qwen-turbo"
    assert mock_llm.calls == 1
    assert res.verdict.value == "no_vuln"
    assert "100%" in res.summary
    event_kinds = [k for k, _ in events]
    assert "budget_economy_switch" in event_kinds
    assert "budget_exhausted" in event_kinds

    # 验证跨任务双向 Reflection 负向经验按根域检索
    record_reflection_entry(
        task_id="old_task_99",
        intent_id="old_it_1",
        host="api.corp-target.com",
        dimension="injection_rce",
        terminal_state="blocked",
        failure_kind="waf_block",
        block_count=3,
        dead_ends=["POST /api/search 单引号触发云 WAF 403 阻断"],
        confirmed_facts=["后端框架为 Spring Boot 3.2"],
        summary="WAF 对常见 SQL 关键字拦截严格，同维度停止盲注字典爆破。",
        db_path=db_file,
    )
    cross = query_reflection_entries(
        exclude_task_id=task_id,
        host="admin.corp-target.com",
        db_path=db_file,
    )
    assert len(cross) == 1
    assert cross[0]["root_domain"] == "corp-target.com"
    assert cross[0]["terminal_state"] == "blocked"


def test_deterministic_regression_suite_token_diff_status_and_retest_sync(tmp_path: Path) -> None:
    db_file = tmp_path / "p3_reg.db"
    _init_minimal_task_tables(db_file)
    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Token 策略优先级验证（目录穿越命中 root:x:0:0:）
    f_token = {
        "id": "find_lfi_01",
        "task_id": "t_reg",
        "vuln_type": "任意文件读取",
        "title": "附件接口目录穿越读取 passwd",
        "severity_claimed": "高危",
        "target_url": "https://oa.example.com/api/download?file=../../etc/passwd",
        "raw_request": "GET /api/download?file=../../etc/passwd HTTP/1.1\r\nHost: oa.example.com\r\n\r\n",
        "raw_response": "HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/bash\n",
        "evidence": {},
    }
    built_tok = build_regression_assertion(f_token)
    assert built_tok["assertion_strategy"] == "token"
    assert "benign_baseline_check" in built_tok["baseline_request"]["url"]

    # 2. Diff 策略验证（携带鉴权头越权请求 vs 自动派生匿名对照请求）
    f_diff = {
        "id": "find_idor_02",
        "task_id": "t_reg",
        "vuln_type": "水平越权 IDOR",
        "title": "订单接口跨用户越权访问",
        "severity_claimed": "高危",
        "target_url": "https://shop.example.com/api/order/888",
        "raw_request": "GET /api/order/888 HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: Bearer user_a_tok\r\n\r\n",
        "raw_response": "HTTP/1.1 200 OK\r\n\r\nplain_non_json_sensitive_invoice_record_content_here",
        "evidence": {},
    }
    built_diff = build_regression_assertion(f_diff)
    assert built_diff["assertion_strategy"] == "diff"
    assert "Authorization" not in built_diff["baseline_request"]["headers"]

    # 写入 findings 表并同步回归断言，验证未修复 -> 已修复两次零 Token 重放闭环
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            """
            INSERT INTO findings (id, task_id, vuln_type, title, severity_claimed, target_url, raw_request, raw_response, evidence, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', 'reviewed', ?)
            """,
            (
                f_token["id"],
                f_token["task_id"],
                f_token["vuln_type"],
                f_token["title"],
                f_token["severity_claimed"],
                f_token["target_url"],
                f_token["raw_request"],
                f_token["raw_response"],
                now_iso,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    synced = sync_regressions_from_findings(task_id="t_reg", db_path=db_file)
    assert synced["synced_count"] == 1
    reg_id = synced["items"][0]["id"]

    # 第一次重放：目标尚未修复 -> reproduced
    r1 = replay_finding_regression(
        reg_id,
        requester=lambda spec: (
            (200, {}, "benign file content")
            if "benign_baseline_check" in spec["url"]
            else (200, {}, "root:x:0:0:root:/root:/bin/bash")
        ),
        db_path=db_file,
    )
    assert r1["ok"] is True
    assert r1["replay"]["status"] == "reproduced"

    # 第二次重放：目标已上线补丁拦截 -> fixed，且写回 findings.evidence["retests"]
    r2 = replay_finding_regression(
        reg_id,
        requester=lambda spec: (400, {}, "invalid path parameter"),
        db_path=db_file,
    )
    assert r2["ok"] is True
    assert r2["replay"]["status"] == "fixed"
    assert r2["regression"]["replay_count"] == 2

    conn = sqlite3.connect(str(db_file))
    try:
        ev_raw = conn.execute("SELECT evidence FROM findings WHERE id = ?", (f_token["id"],)).fetchone()[0]
        ev_obj = json.loads(ev_raw)
        assert len(ev_obj["retests"]) == 2
        assert ev_obj["retests"][-1]["status"] == "fixed"
    finally:
        conn.close()


def test_builtin_benchmark_harness_real_range_100_f1_ab_compare_and_p3_api(tmp_path: Path) -> None:
    db_file = tmp_path / "p3_bench.db"

    # 1. 启动真实本地 127.0.0.1 靶场跑完整 10 场景评测（8 漏洞 + 2 诱饵）
    run_full = run_benchmark_suite(
        name="Full Baseline v1",
        mode="deterministic_pipeline",
        db_path=db_file,
    )
    assert run_full["scenarios_total"] == 20
    assert run_full["true_positives"] == 16
    assert run_full["false_positives"] == 0
    assert run_full["false_negatives"] == 0
    assert run_full["true_negatives"] == 4
    assert run_full["recall"] == 1.0
    assert run_full["precision"] == 1.0
    assert run_full["f1_score"] == 1.0
    assert run_full["hallucination_blocked"] >= 1
    assert run_full["regression_replay_pass_rate"] == 1.0

    # 2. 再跑一次子集场景验证 compare_benchmark_runs A/B 对比
    run_sub = run_benchmark_suite(
        name="Subset Run v2",
        mode="deterministic_pipeline",
        scenario_ids=["unauth_actuator_env", "idor_order_detail", "decoy_public_health"],
        db_path=db_file,
    )
    cmp_res = compare_benchmark_runs(run_full["id"], run_sub["id"], db_path=db_file)
    assert cmp_res["ok"] is True
    assert cmp_res["deltas"]["f1_delta"] == 0.0

    # 3. 验证 FastAPI /api/p3/* 正式路由端到端联通
    from app.main import app

    with TestClient(app) as client:
        r_sc = client.get("/api/p3/benchmark/scenarios")
        assert r_sc.status_code == 200
        assert r_sc.json()["count"] == 20

        r_create_task = client.post(
            "/api/tasks",
            json={
                "name": f"P3API-{uuid.uuid4().hex[:6]}",
                "target_source": "manual",
                "manual_targets": ["https://demo.example.com"],
                "track_mode": "deep_pentest",
            },
        )
        assert r_create_task.status_code == 200
        tid = r_create_task.json()["id"]

        r_put_b = client.put(
            f"/api/p3/tasks/{tid}/budget",
            json={
                "max_task_tokens": 120000,
                "max_task_usd": 2.5,
                "max_intent_tokens": 25000,
                "max_intent_usd": 0.5,
                "warn_ratio": 0.8,
                "economy_model": "deepseek-chat",
            },
        )
        assert r_put_b.status_code == 200
        assert r_put_b.json()["policy"]["economy_model"] == "deepseek-chat"

        r_ctx = client.get(f"/api/p3/tasks/{tid}/context-preview")
        assert r_ctx.status_code == 200
        assert r_ctx.json()["layers"]["index"]["max_bytes"] == 3072
        assert r_ctx.json()["layers"]["summary"]["max_bytes"] == 12288

        r_reg = client.get("/api/p3/regressions")
        assert r_reg.status_code == 200
        assert r_reg.json()["ok"] is True

        r_ref = client.get("/api/p3/reflections")
        assert r_ref.status_code == 200
        assert r_ref.json()["ok"] is True

        client.delete(f"/api/tasks/{tid}")
