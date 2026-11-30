"""Phase P4 全量验收测试套件：
1. 按类别确定性证据复验器（SPA 空壳假 200 拦截、HTML 实体转义识别、密钥结构校验）与只读无害 Python/curl 复核脚本生成；
2. 纯 Python Android `.apk` 二进制静态审计（AXML 字符串常量池 + DEX 索引表解析 + 双图资产写回 + Zip-Slip 拦截）；
3. 子进程本地透明 HTTP 记录代理（`SubprocessRecordingProxy` 抓包落库 `FusionTraffic` + 被动敏感扫描 + `Program Profile` 阻断）；
4. Web 零代码自定义工具台（`custom_*` 动态挂载、元字符防命令注入）、多模态视觉取证分析（含反验证码求解合规硬护栏）、`PreToolUse` 钩子实时纠偏与 Autopilot 停滞看门狗；
5. 单任务独立 `.zip` 离线归档包导出/防篡改校验/无冲突导入恢复、飞书/钉钉 HMAC-SHA256 加签通知与 `/api/p4/*` 接口。
"""
from __future__ import annotations

import io
import json
import sqlite3
import struct
import threading
import uuid
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from app.agents.worker import Worker
from app.fusion.deterministic_validators import (
    generate_readonly_verification_bundle,
    run_deterministic_finding_audit,
)
from app.fusion.local_http_proxy import SubprocessRecordingProxy
from app.fusion.task_archive import export_task_archive_zip, import_task_archive_zip
from app.notify import build_channel_request
from app.orchestrator.autopilot import evaluate_autopilot_watchdog, reset_autopilot_state
from app.tools.apk_auditor import audit_apk_bytes
from app.tools.custom_tools import (
    build_custom_tool_schemas,
    execute_custom_tool_sync,
    upsert_custom_tool,
)
from app.tools.vision_inspector import inspect_image_metadata, inspect_visual_evidence_sync


def _build_minimal_axml(strings: list[str]) -> bytes:
    """构造标准 Android Binary XML (0x00080003) UTF-16LE String Pool Chunk 用于真实解析器测试。"""
    encoded_items: list[bytes] = []
    offsets: list[int] = []
    cur = 0
    for s in strings:
        u16 = s.encode("utf-16le")
        char_len = len(s)
        blob = struct.pack("<H", char_len) + u16 + b"\x00\x00"
        offsets.append(cur)
        encoded_items.append(blob)
        cur += len(blob)

    pool_data = b"".join(encoded_items)
    if len(pool_data) % 4 != 0:
        pool_data += b"\x00" * (4 - (len(pool_data) % 4))

    header_size = 28
    strings_start = header_size + len(strings) * 4
    chunk_size = strings_start + len(pool_data)
    str_chunk = (
        struct.pack("<HHI", 0x0001, header_size, chunk_size)
        + struct.pack("<IIIII", len(strings), 0, 0, strings_start, 0)
        + b"".join(struct.pack("<I", off) for off in offsets)
        + pool_data
    )
    total_size = 8 + len(str_chunk)
    return struct.pack("<II", 0x00080003, total_size) + str_chunk


def _build_minimal_dex(strings: list[str]) -> bytes:
    """构造带标准头部与 `string_ids` 偏移表的最小 `classes.dex` 字节流。"""
    header_size = 112
    ids_table_size = len(strings) * 4
    data_start = header_size + ids_table_size
    offsets: list[int] = []
    blobs: list[bytes] = []
    cur = data_start
    for s in strings:
        raw = s.encode("utf-8")
        # ULEB128 char len (<128 单字节) + utf8 + NUL
        item = bytes([min(len(s), 127)]) + raw + b"\x00"
        offsets.append(cur)
        blobs.append(item)
        cur += len(item)

    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", header, 56, len(strings), header_size)
    return bytes(header) + b"".join(struct.pack("<I", o) for o in offsets) + b"".join(blobs)


def test_deterministic_validators_spa_guard_escaped_xss_and_verification_script() -> None:
    # 1. SPA 兜底 index.html 假 200 未授权误报拦截
    spa_audit = run_deterministic_finding_audit({
        "vuln_type": "未授权访问",
        "title": "Spring Actuator 未授权暴露",
        "target_url": "https://portal.example.com/actuator/env",
        "raw_response": 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!doctype html><html><body><div id="app"></div></body></html>',
    })
    assert spa_audit["strategy"] == "spa_fallback_guard"
    assert spa_audit["blocking_false_positive"] is True

    # 2. 已实体转义 `&lt;script` 反射假阳性拦截 vs 真实未转义事件属性通过
    esc_audit = run_deterministic_finding_audit({
        "vuln_type": "反射型跨站脚本 XSS",
        "title": "搜索框回显问题",
        "target_url": "https://portal.example.com/search?q=test",
        "raw_response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<div>Search: &lt;script&gt;1&lt;/script&gt;</div>",
    })
    assert esc_audit["blocking_false_positive"] is True

    real_dom = run_deterministic_finding_audit({
        "vuln_type": "反射型跨站脚本 XSS",
        "title": "未转义事件属性渲染",
        "target_url": "https://portal.example.com/render",
        "raw_response": 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<img src="x" onerror="window.__riddle_probe=1">',
    })
    assert real_dom["verified"] is True
    assert real_dom["blocking_false_positive"] is False

    # 3. 验证生成的只读 Python 复核脚本语法 100% 合法可编译
    bundle = generate_readonly_verification_bundle({
        "id": "find_demo_9988",
        "vuln_type": "未授权配置泄露",
        "title": "Actuator 环境变量暴露",
        "target_url": "https://api.example.com/actuator/env",
        "raw_request": "GET /actuator/env HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "raw_response": 'HTTP/1.1 200 OK\r\n\r\n{"spring.datasource.password":"masked"}',
        "evidence": {},
    })
    assert bundle["ok"] is True
    assert bundle["assertion_strategy"] == "token"
    compile(bundle["python_script"], bundle["filename"], "exec")
    assert "curl " in bundle["curl_command"]


def test_apk_static_auditor_axml_dex_dual_graph_and_zip_slip_guard(tmp_path: Path) -> None:
    db_file = tmp_path / "p4_apk.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(
            """
            CREATE TABLE global_assets (
                id TEXT PRIMARY KEY,
                asset_type TEXT,
                dedup_key TEXT,
                value TEXT,
                company_id TEXT,
                company_name TEXT DEFAULT '',
                company_source TEXT DEFAULT 'scope',
                root_domain TEXT DEFAULT '',
                host TEXT DEFAULT '',
                ip TEXT DEFAULT '',
                c_segment TEXT DEFAULT '',
                port INTEGER DEFAULT 0,
                protocol TEXT DEFAULT '',
                status_code INTEGER DEFAULT 0,
                title TEXT DEFAULT '',
                technologies TEXT DEFAULT '[]',
                open_ports TEXT DEFAULT '[]',
                bound_domains TEXT DEFAULT '[]',
                method TEXT DEFAULT '',
                params TEXT DEFAULT '[]',
                source TEXT DEFAULT '',
                task_ids TEXT DEFAULT '[]',
                metadata_json TEXT DEFAULT '{}',
                first_seen TEXT,
                last_seen TEXT,
                UNIQUE(asset_type, dedup_key)
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    axml_bytes = _build_minimal_axml([
        "com.enterprise.mobilewallet",
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "com.enterprise.mobilewallet.MainActivity",
        "usesCleartextTraffic",
        "debuggable",
    ])
    dex_bytes = _build_minimal_dex([
        "https://gw.mobilewallet-corp.com/api/v2/wallet/balance",
        "/api/v2/internal/settlement/export",
        "CertificatePinner",
        "HmacSHA256",
        'accessKeyId="LTAI5tApkHardcodedKey889900"',
    ])

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml_bytes)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("assets/env.json", '{"gateway": "https://gw.mobilewallet-corp.com/mobile/auth/token"}')

    res = audit_apk_bytes(
        buf.getvalue(),
        filename="wallet.apk",
        task_id="task_apk_1",
        writeback_assets=True,
        db_path=db_file,
    )
    assert res["ok"] is True
    assert res["package_name"] == "com.enterprise.mobilewallet"
    assert "android.permission.INTERNET" in res["permissions"]
    assert any(r["kind"] == "debuggable_attr" for r in res["manifest_risks"])
    assert "CertificatePinner" in res["ssl_pinning_indicators"]
    assert "HmacSHA256" in res["request_signing_indicators"]
    assert "/api/v2/internal/settlement/export" in res["discovered_api_routes"]
    assert len(res["passive_secrets"]) >= 1
    assert res["asset_writeback"]["total_new"] >= 2

    # Zip-Slip 防护校验
    evil_buf = io.BytesIO()
    with zipfile.ZipFile(evil_buf, "w") as ezf:
        ezf.writestr("../../etc/cron.d/pwn", "bad")
    evil_res = audit_apk_bytes(evil_buf.getvalue(), db_path=db_file)
    assert evil_res["ok"] is False
    assert "Zip-Slip" in evil_res["error"]


def test_subprocess_http_recording_proxy_captures_traffic_and_enforces_profile(tmp_path: Path) -> None:
    db_file = tmp_path / "p4_proxy.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(
            """
            CREATE TABLE fusion_traffic (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                finding_id TEXT DEFAULT '',
                role TEXT,
                method TEXT,
                url TEXT,
                status_code INTEGER,
                request_head TEXT,
                response_head TEXT,
                body_sha256 TEXT,
                notes TEXT,
                created_at TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            payload = b'{"secret_ak": "LTAI5tSubprocLeakKey123456"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    u_port = upstream.server_address[1]
    u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    u_thread.start()

    proxy = SubprocessRecordingProxy(
        task_id="task_subproc_01",
        program_profile={"denied_hosts": ["forbidden.corp.local"]},
        db_path=str(db_file),
        allow_loopback_for_test=True,
    )
    try:
        proxy_url = proxy.start()
        with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5.0) as client:
            r_ok = client.get(f"http://127.0.0.1:{u_port}/api/config")
            assert r_ok.status_code == 200
            r_deny = client.get("http://forbidden.corp.local/admin")
            assert r_deny.status_code == 403

        assert proxy.captured_count == 1
        assert len(proxy.passive_alerts) >= 1

        conn = sqlite3.connect(str(db_file))
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM fusion_traffic WHERE task_id = 'task_subproc_01'").fetchone()[0]
            assert cnt == 1
        finally:
            conn.close()
    finally:
        proxy.close()
        upstream.shutdown()
        upstream.server_close()


def test_custom_tools_vision_compliance_pretool_steer_and_autopilot(tmp_path: Path) -> None:
    db_file = tmp_path / "p4_tools.db"

    # 1. 注册自定义命令行工具并验证元字符防注入拦截
    saved = upsert_custom_tool(
        {
            "name": "echo_header_probe",
            "description": "安全回显测试参数",
            "exec_kind": "command_template",
            "template_spec": {"command": "python -c \"print('PROBE_OK:{{tag}}')\"", "timeout": 10},
            "enabled": True,
        },
        db_path=db_file,
    )
    assert saved["llm_tool_name"] == "custom_echo_header_probe"
    schemas = build_custom_tool_schemas(db_path=db_file)
    assert any(s["function"]["name"] == "custom_echo_header_probe" for s in schemas)

    ok_exec = execute_custom_tool_sync("custom_echo_header_probe", {"tag": "v1_check"}, db_path=db_file)
    assert ok_exec["ok"] is True
    assert "PROBE_OK:v1_check" in ok_exec["output"]

    inj_exec = execute_custom_tool_sync("custom_echo_header_probe", {"tag": "v1;whoami"}, db_path=db_file)
    assert inj_exec["ok"] is False
    assert inj_exec["blocked"] is True

    # 2. 多模态视觉工具：PNG 宽高读取正常 + 验证码识别请求硬拦截
    png_1x1 = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
        b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    img_path = tmp_path / "dashboard.png"
    img_path.write_bytes(png_1x1)
    meta = inspect_image_metadata(png_1x1)
    assert meta["mime"] == "image/png" and meta["width"] == 1 and meta["height"] == 1

    blocked_captcha = inspect_visual_evidence_sync(
        img_path,
        question="请帮我识别图里的图形验证码是多少以便自动填入",
        allowed_roots=[tmp_path],
    )
    assert blocked_captcha["ok"] is False
    assert blocked_captcha["blocked"] is True

    ok_vision = inspect_visual_evidence_sync(
        img_path,
        question="请概括后台截图中的可见菜单路由",
        allowed_roots=[tmp_path],
        llm_client=SimpleNamespace(chat=lambda msgs, tools=None: SimpleNamespace(content="包含用户管理与审计日志菜单")),
    )
    assert ok_vision["ok"] is True
    assert "审计日志" in ok_vision["analysis"]

    # 3. Worker PreToolUse 钩子实时纠偏验证：单轮 2 个工具调用中途注入指令，立即跳过第 2 个工具并转向
    directive_queue: list[str] = []

    class _SteerMockLLM:
        def __init__(self) -> None:
            self.round_idx = 0

        def chat(self, messages, tools=None, tool_choice="auto"):
            self.round_idx += 1
            if self.round_idx == 1:
                # 在第一个工具执行前塞入实时指令（模拟第 1 个工具执行后、第 2 个工具执行前收到人工纠偏）
                return SimpleNamespace(
                    content="",
                    tool_calls=[
                        SimpleNamespace(
                            id="tc_1",
                            function=SimpleNamespace(name="custom_echo_header_probe", arguments='{"tag":"step1"}'),
                        ),
                        SimpleNamespace(
                            id="tc_2",
                            function=SimpleNamespace(name="custom_echo_header_probe", arguments='{"tag":"step2_should_skip"}'),
                        ),
                    ],
                )
            return SimpleNamespace(
                content="",
                tool_calls=[
                    SimpleNamespace(
                        id="tc_fin",
                        function=SimpleNamespace(name="finish", arguments='{"verdict":"no_vuln","summary":"目标不可达已按指令转向收尾"}'),
                    )
                ],
            )

    events: list[tuple[str, dict]] = []
    call_counter = {"n": 0}

    def _pop_dir() -> str | None:
        # 轮首第 1 次检查返回空；进入 tool_calls 循环后第 2 个工具前返回纠偏指令
        call_counter["n"] += 1
        if call_counter["n"] == 3:
            return "立即停止当前枚举并切入核心接口收尾"
        return None

    w = Worker(
        "https://demo.example.com",
        llm=_SteerMockLLM(),  # type: ignore[arg-type]
        on_event=lambda k, d: events.append((k, d)),
        pop_directive=_pop_dir,
    )
    w.executor.db_path_override = str(db_file)
    w_res = w.run()
    assert w_res.verdict.value == "no_vuln"
    assert any(k == "worker_pretool_steered" for k, _ in events)
    assert w._tool_counts.get("custom_echo_header_probe") == 1  # tc_2 被 PreToolUse 成功拦截跳过

    # 4. Autopilot 进展熵停滞看门狗验证
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(
            """
            CREATE TABLE exploration_intents (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                state TEXT,
                priority REAL,
                facts TEXT DEFAULT '[]',
                result_summary TEXT DEFAULT ''
            );
            """
        )
        conn.execute("INSERT INTO exploration_intents VALUES ('i_low', 't_auto', 'open', 120.0, '[]', '')")
        conn.execute("INSERT INTO exploration_intents VALUES ('i_high', 't_auto', 'open', 195.0, '[]', '')")
        conn.commit()
    finally:
        conn.close()

    reset_autopilot_state("t_auto")
    evaluate_autopilot_watchdog("t_auto", soft_threshold=2, hard_threshold=4, db_path=db_file)
    conn = sqlite3.connect(str(db_file))
    try:
        for i in range(4):
            conn.execute("INSERT INTO exploration_intents VALUES (?, 't_auto', 'exhausted', 130.0, '[]', '')", (f"done_{i}",))
        conn.commit()
    finally:
        conn.close()

    wd_res = evaluate_autopilot_watchdog("t_auto", soft_threshold=2, hard_threshold=4, db_path=db_file)
    assert wd_res["action"] == "idle_stop_converge"
    assert wd_res["paused_low_priority_intents"] == 1  # 仅暂停 priority=120，保留 priority=195 高优意图


def test_task_archive_zip_roundtrip_hmac_notify_and_p4_api() -> None:
    # 1. 验证飞书与钉钉 HMAC-SHA256 安全加签构造
    _, feishu_body = build_channel_request(
        "feishu",
        "高危告警测试",
        ["目标: https://example.com"],
        webhook_url="https://open.feishu.cn/open-apis/bot/v2/hook/demo",
        signing_secret="SEC_feishu_key_123",
    )
    assert "timestamp" in feishu_body and "sign" in feishu_body

    ding_url, _ = build_channel_request(
        "dingtalk",
        "高危告警测试",
        ["目标: https://example.com"],
        webhook_url="https://oapi.dingtalk.com/robot/send?access_token=demo",
        signing_secret="SEC_ding_key_456",
    )
    assert "timestamp=" in ding_url and "sign=" in ding_url

    # 2. 验证 `/api/p4/*` 单任务导出 .zip -> 防篡改校验 -> 无冲突导入恢复闭环
    from app.main import app

    with TestClient(app) as client:
        r_create = client.post(
            "/api/tasks",
            json={
                "name": f"ArchiveSource-{uuid.uuid4().hex[:6]}",
                "target_source": "manual",
                "manual_targets": ["https://archive-demo.example.com"],
                "track_mode": "deep_pentest",
            },
        )
        assert r_create.status_code == 200
        orig_tid = r_create.json()["id"]

        r_exp = client.get(f"/api/p4/tasks/{orig_tid}/archive/export")
        assert r_exp.status_code == 200
        zip_bytes = r_exp.content
        assert len(zip_bytes) > 100

        # 篡改 bundle 验证 SHA-256 完整性拦截
        tampered_buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(tampered_buf, "w") as zout:
            zout.writestr("manifest.json", zin.read("manifest.json"))
            zout.writestr("task_bundle.json", zin.read("task_bundle.json") + b"\n ")
        bad_imp = import_task_archive_zip(tampered_buf.getvalue())
        assert bad_imp["ok"] is False
        assert "SHA-256" in bad_imp["error"]

        # 正常恢复归档并验证新旧 task_id 隔离
        r_imp = client.post(
            "/api/p4/tasks/archive/import",
            files={"file": ("archive.zip", zip_bytes, "application/zip")},
        )
        assert r_imp.status_code == 200
        restored_tid = r_imp.json()["restored_task_id"]
        assert restored_tid != orig_tid

        # 清理测试任务
        client.delete(f"/api/tasks/{orig_tid}")
        client.delete(f"/api/tasks/{restored_tid}")
