"""C11 回连/C2 实验台与云/AD 只读审计器回归。"""
from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.tools import c2_lab, cloud_ad_audit
from app.tools.executor import ToolExecutor


def test_c2_payload_lab_templates_and_encoding():
    r = c2_lab.generate_payload("bash", "203.0.113.7", 4444)
    assert r["ok"] is True and "203.0.113.7/4444" in r["payload"]

    r_b64 = c2_lab.generate_payload("python3", "203.0.113.7", 4444, encode="base64")
    assert r_b64["payload"].startswith("echo ") and "base64 -d | bash" in r_b64["payload"]

    r_ps = c2_lab.generate_payload("powershell", "203.0.113.7", 4444, encode="base64")
    assert "-EncodedCommand" in r_ps["payload"]

    r_url = c2_lab.generate_payload("nc", "203.0.113.7", 4444, encode="url")
    assert "%20" in r_url["payload"] or "%2F" in r_url["payload"]

    assert c2_lab.generate_payload("nope", "1.2.3.4", 4444)["ok"] is False
    assert c2_lab.generate_payload("bash", "", 0)["ok"] is False


def test_c2_listener_requires_confirm_and_captures_session():
    denied = c2_lab.start_listener(mode="direct", port=0, confirm=False)
    assert denied["ok"] is False and denied.get("approval_required") is True

    started = c2_lab.start_listener(task_id="t_c2_1", mode="direct", port=0, confirm=True)
    assert started["ok"] is True
    lid = started["listener_id"]
    bind_host, bind_port = started["bind"].rsplit(":", 1)
    assert started["callback_endpoint"].endswith(f":{bind_port}")

    # 用普通 socket 模拟被控端回连并发送一段输出
    with socket.create_connection((bind_host, int(bind_port)), timeout=3.0) as s:
        s.sendall(b"uid=0(root) gid=0(root)\n")
        time.sleep(0.1)

    sessions = []
    for _ in range(30):
        sessions = c2_lab.list_sessions(listener_id=lid)
        if sessions:
            break
        time.sleep(0.1)
    assert sessions, "监听端未捕获到回连会话"
    row = sessions[0]
    assert row["task_id"] == "t_c2_1"
    assert "uid=0(root)" in row["preview"]
    assert len(row["proof_sha256"]) == 64 and row["bytes_received"] > 0

    st = {x["listener_id"]: x for x in c2_lab.listener_status()}
    assert st[lid]["active"] is True and st[lid]["sessions"] >= 1

    stopped = c2_lab.stop_listener(lid)
    assert stopped["ok"] is True
    st2 = {x["listener_id"]: x for x in c2_lab.listener_status()}
    assert st2[lid]["active"] is False


def test_c2_listener_modes_manual_and_ssh_error():
    started = c2_lab.start_listener(
        mode="manual", port=0, manual_endpoint="203.0.113.5:4444", confirm=True,
    )
    assert started["ok"] is True and started["callback_endpoint"] == "203.0.113.5:4444"
    c2_lab.stop_listener(started["listener_id"])

    bad_manual = c2_lab.start_listener(mode="manual", port=0, confirm=True)
    assert bad_manual["ok"] is False and "manual_endpoint" in bad_manual["error"]


def test_audit_k8s_cluster_anonymous_readable():
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            if self.path == "/version":
                body = b'{"gitVersion":"v1.29.3","major":"1","minor":"29"}'
            elif self.path == "/api/v1/namespaces":
                body = b'{"items":[{"metadata":{"name":"default"}},{"metadata":{"name":"kube-system"}}]}'
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = cloud_ad_audit.audit_k8s_cluster(f"http://127.0.0.1:{port}")
        assert res["ok"] is True
        assert res["anonymous_readable"] is True
        assert "default" in res["namespaces"] and "kube-system" in res["namespaces"]
        assert res["version"]["gitVersion"] == "v1.29.3"
    finally:
        srv.shutdown()

    assert cloud_ad_audit.audit_k8s_cluster("not-a-url")["ok"] is False


def test_audit_ad_domain_readonly_and_program_profile_guard(monkeypatch):
    class _FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def settimeout(self, t):
            return None

        def sendall(self, data):
            self.sent = data

        def recv(self, n):
            return b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"

    monkeypatch.setattr(cloud_ad_audit, "_AD_PORTS", (88, 389, 445))
    monkeypatch.setattr(cloud_ad_audit, "_tcp_open", lambda host, port, timeout=1.5: True)
    monkeypatch.setattr(
        cloud_ad_audit.socket, "create_connection",
        lambda addr, timeout=None: _FakeSock(),
    )
    res = cloud_ad_audit.audit_ad_domain("dc.corp.local")
    assert res["ok"] is True
    assert res["open_ports"] == [88, 389, 445]
    assert res["ldap_anonymous_bind"] is True
    assert res["is_likely_dc"] is True

    # Program Profile 黑名单在工具入口拦截
    ex = ToolExecutor("dc.corp.local", program_profile={"denied_hosts": ["*.corp.local"]})
    blocked = ex.audit_ad_domain("dc.corp.local")
    assert blocked.get("blocked") is True and blocked.get("program_profile_blocked") is True
