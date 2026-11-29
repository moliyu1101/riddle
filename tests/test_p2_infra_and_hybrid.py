"""Phase P2 多出口代理池与回执、白盒源码混合审计、MCP 双传输协议客户端、工具链体检与只读协议探针测试。"""
from __future__ import annotations

import base64
import io
import json
import socket
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db.models import Base, ExplorationIntent, GlobalAsset, Task
from app.main import app
from app.tools.executor import ToolExecutor
from app.tools.mcp_client import call_mcp_tool_sync, create_mcp_server, list_mcp_servers, probe_and_sync_mcp_server
from app.tools.protocol_probes import check_service_auth
from app.tools.proxy_pool import (
    import_proxies,
    list_proxies,
    list_task_egress_receipts,
    report_proxy_outcome,
    select_proxy_for_request,
    update_pool_settings,
)
from app.tools.toolchain_doctor import run_toolchain_doctor
from app.tools.whitebox_auditor import audit_whitebox_and_seed_intents, audit_whitebox_zip_bytes


def test_proxy_pool_subscription_masking_breaker_and_egress_receipt(tmp_path):
    db_file = tmp_path / "p2_proxy.db"

    # 1. Base64 订阅解码导入 + 认证密码严格脱敏
    sub_lines = "http://scanner01:TopSecretProxyPass!@127.0.0.1:19999 # DeadProxy\nsocks5://10.0.0.2:1080 # Node2\n"
    b64_sub = base64.b64encode(sub_lines.encode("utf-8")).decode("ascii")
    imp = import_proxies(b64_sub, db_path=db_file)
    assert imp["ok"] is True and imp["added"] == 2

    nodes = list_proxies(db_path=db_file)
    assert len(nodes) == 2
    dumped = json.dumps(nodes, ensure_ascii=False)
    assert "TopSecretProxyPass!" not in dumped
    assert "******" in dumped

    update_pool_settings(global_enabled=True, strategy="round_robin", fallback_direct=True, db_path=db_file)

    # 2. 连续 3 次传输层失败触发 300s 熔断冷却，后续轮换自动跳过该故障节点
    dead_node = next(n for n in nodes if "19999" in n["masked_url"])
    healthy_node = next(n for n in nodes if "1080" in n["masked_url"])
    for _ in range(3):
        report_proxy_outcome(dead_node["id"], ok=False, error="Connection refused", db_path=db_file)

    refreshed = list_proxies(db_path=db_file)
    dead_after = next(n for n in refreshed if n["id"] == dead_node["id"])
    assert dead_after["circuit_open"] is True

    # 连续挑选 4 次均只会命中健康节点 healthy_node
    for _ in range(4):
        picked = select_proxy_for_request(db_path=db_file)
        assert picked is not None and picked["id"] == healthy_node["id"]

    # 3. 验证 ToolExecutor 在代理故障时自动回退直连并写入任务级出口回执
    from app.tools.proxy_pool import delete_or_toggle_proxy

    delete_or_toggle_proxy(healthy_node["id"], action="disable", db_path=db_file)
    delete_or_toggle_proxy(dead_node["id"], action="reset_breaker", db_path=db_file)

    class _TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK_DIRECT_FALLBACK")

    srv = HTTPServer(("127.0.0.1", 0), _TargetHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ex = ToolExecutor(
            f"http://127.0.0.1:{port}",
            work_dir=str(tmp_path / "w"),
            task_id="task_egress_01",
            program_profile={"use_proxy_pool": True},
        )
        ex.db_path_override = str(db_file)
        r = ex.http_request(f"http://127.0.0.1:{port}/health")
        assert r["ok"] is True and "OK_DIRECT_FALLBACK" in r["body"]

        receipts = list_task_egress_receipts("task_egress_01", db_path=db_file)
        assert len(receipts) == 1
        assert receipts[0]["egress_mode"] == "direct"
        assert receipts[0]["request_count"] == 1
    finally:
        srv.shutdown()


def test_whitebox_source_auditor_route_sink_extraction_and_zip_slip_guard(tmp_path):
    db_file = tmp_path / "p2_wb.db"
    sync_eng = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_eng)

    with Session(sync_eng) as s:
        t = Task(name="白盒混合联动", src_type="enterprise", track_mode="deep_pentest", status="created")
        s.add(t)
        s.commit()
        task_id = t.id

    src_root = tmp_path / "repo"
    (src_root / "src/controller").mkdir(parents=True)
    (src_root / "src/controller/BillingController.java").write_text(
        """
        @RestController
        @RequestMapping("/api/v1/billing")
        public class BillingController {
            @GetMapping("/list")
            public List<Bill> list(String sortCol) {
                String sql = "SELECT * FROM bills ORDER BY ${sortCol}";
                return jdbc.query(sql);
            }
        }
        """,
        encoding="utf-8",
    )
    (src_root / "app_routes.py").write_text(
        """
        from fastapi import APIRouter
        import requests
        router = APIRouter()

        @router.post("/api/v1/webhook/preview")
        def preview(target_url: str):
            return requests.get(target_url, timeout=3).text
        """,
        encoding="utf-8",
    )

    res = audit_whitebox_and_seed_intents(
        src_root,
        base_url="https://staging.corp.example.com",
        task_id=task_id,
        seed_intents=True,
        db_path=db_file,
    )
    assert res["ok"] is True
    assert res["routes_count"] == 2
    assert res["sinks_count"] >= 2
    assert res["asset_writeback"]["total_new"] >= 3
    assert res["seeded_intents_count"] >= 2

    with Session(sync_eng) as s:
        eps = s.scalars(select(GlobalAsset).where(GlobalAsset.asset_type == "endpoint")).all()
        assert any("/api/v1/billing/list" in e.value for e in eps)
        intents = s.scalars(select(ExplorationIntent).where(ExplorationIntent.task_id == task_id)).all()
        assert len(intents) >= 2
        assert any("BillingController.java" in it.title for it in intents)

    # Zip-Slip 路径穿越防御校验
    evil_buf = io.BytesIO()
    with zipfile.ZipFile(evil_buf, "w") as zf:
        zf.writestr("../../outside_escape.py", "print('bad')")
    slip_res = audit_whitebox_zip_bytes(evil_buf.getvalue(), tmp_path / "extract_safe", db_path=db_file)
    assert slip_res["ok"] is False and "Zip-Slip" in slip_res["error"]

    sync_eng.dispose()


def test_mcp_client_http_and_stdio_transports(tmp_path):
    db_file = tmp_path / "p2_mcp.db"

    # 1. HTTP JSON-RPC 2.0 MCP Server
    class _MCPHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            rid = req.get("id")
            if method == "initialize":
                resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}
            elif method == "tools/list":
                resp = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "tools": [
                            {
                                "name": "lookup_cmdb_owner",
                                "description": "Query asset owner from enterprise CMDB",
                                "inputSchema": {"type": "object", "properties": {"domain": {"type": "string"}}},
                            }
                        ]
                    },
                }
            elif method == "tools/call":
                dom = (req.get("params") or {}).get("arguments", {}).get("domain", "")
                resp = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": f"CMDB_OWNER({dom})=CorePaymentDept"}]},
                }
            else:
                resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode("utf-8"))

    srv = HTTPServer(("127.0.0.1", 0), _MCPHttpHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    # 2. stdio JSON-RPC 2.0 MCP Server 脚本
    stdio_script = tmp_path / "mock_stdio_mcp.py"
    stdio_script.write_text(
        """
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if rid is None:
        continue
    if m == "initialize":
        out = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05"}}
    elif m == "tools/list":
        out = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "stdio_echo", "description": "Echo check"}]}}
    elif m == "tools/call":
        val = (req.get("params") or {}).get("arguments", {}).get("msg", "")
        out = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"STDIO_OK:{val}"}]}}
    else:
        out = {"jsonrpc": "2.0", "id": rid, "result": {}}
    print(json.dumps(out), flush=True)
""",
        encoding="utf-8",
    )

    try:
        c_http = create_mcp_server(name="cmdb-http", transport="http", endpoint=f"http://127.0.0.1:{port}/mcp", db_path=db_file)
        assert c_http["ok"] is True
        sid_http = c_http["server"]["id"]

        sync_http = probe_and_sync_mcp_server(sid_http, db_path=db_file)
        assert sync_http["ok"] is True and sync_http["server"]["tools_count"] == 1

        call_http = call_mcp_tool_sync("cmdb-http", "lookup_cmdb_owner", {"domain": "pay.corp.com"}, db_path=db_file)
        assert call_http["ok"] is True and "CorePaymentDept" in call_http["body"]

        c_stdio = create_mcp_server(
            name="local-stdio",
            transport="stdio",
            endpoint=sys.executable,
            args=[str(stdio_script)],
            db_path=db_file,
        )
        sid_stdio = c_stdio["server"]["id"]
        sync_stdio = probe_and_sync_mcp_server(sid_stdio, db_path=db_file)
        assert sync_stdio["ok"] is True and sync_stdio["server"]["tools_count"] == 1

        call_stdio = call_mcp_tool_sync(sid_stdio, "stdio_echo", {"msg": "hello_p2"}, db_path=db_file)
        assert call_stdio["ok"] is True and "STDIO_OK:hello_p2" in call_stdio["body"]

        assert len(list_mcp_servers(db_path=db_file)) == 2
    finally:
        srv.shutdown()


def test_toolchain_doctor_readonly_service_probes_and_p2_api(monkeypatch):
    # 1. 宿主机工具链体检
    doc = run_toolchain_doctor(force_refresh=True)
    assert doc["ok"] is True
    assert doc["total"] >= 20
    by_id = {x["id"]: x for x in doc["items"]}
    assert by_id["py_httpx"]["installed"] is True
    assert by_id["py_sqlalchemy"]["installed"] is True

    # 2. 本地模拟 Redis 未授权 (+PONG) vs 开启鉴权 (-NOAUTH) 只读握手核验
    def _start_mock_redis(reply: bytes) -> tuple[socket.socket, int]:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(2)
        p = srv_sock.getsockname()[1]

        def _serve():
            try:
                conn, _ = srv_sock.accept()
                with conn:
                    conn.recv(256)
                    conn.sendall(reply)
            except Exception:
                pass

        threading.Thread(target=_serve, daemon=True).start()
        return srv_sock, p

    s_open, p_open = _start_mock_redis(b"+PONG\r\n")
    s_auth, p_auth = _start_mock_redis(b"-NOAUTH Authentication required.\r\n")
    try:
        r_open = check_service_auth("127.0.0.1", "redis", port=p_open)
        assert r_open["ok"] is True and r_open["unauthenticated_access"] is True

        r_auth = check_service_auth("127.0.0.1", "redis", port=p_auth)
        assert r_auth["ok"] is True and r_auth["unauthenticated_access"] is False and r_auth["auth_enforced"] is True

        # Program Profile 黑名单硬拦截必须在建连前生效
        r_blocked = check_service_auth(
            "core-db.prod.example.com",
            "redis",
            program_profile={"denied_hosts": ["*.prod.example.com"]},
        )
        assert r_blocked["ok"] is False and r_blocked.get("program_profile_blocked") is True
    finally:
        s_open.close()
        s_auth.close()

    # 3. FastAPI /api/p2/toolchain/doctor 路由连通校验
    monkeypatch.delenv("RIDDLE_API_TOKEN", raising=False)
    with TestClient(app) as client:
        resp = client.get("/api/p2/toolchain/doctor")
        assert resp.status_code == 200 and resp.json()["ok"] is True
