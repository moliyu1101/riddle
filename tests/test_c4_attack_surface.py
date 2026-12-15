"""C4 攻击面补齐回归：新技能包可被解析/列出、协议探针扩展、LLM 知识库非占位。"""
from __future__ import annotations

import socket
import threading
from pathlib import Path

from app.fusion import skill_packages
from app.tools.protocol_probes import SUPPORTED_SERVICES, check_service_auth

ROOT = Path(__file__).resolve().parents[1]
NEW_SKILLS = (
    "cloud-k8s-audit",
    "active-directory-audit",
    "ai-llm-app-audit",
    "wireless-hardware-audit",
    "smart-contract-audit",
)


def test_new_skill_packages_parse_and_list():
    listed = skill_packages.list_skill_packages().get("items") or []
    by_name = {x["name"]: x for x in listed}
    for name in NEW_SKILLS:
        assert name in by_name, f"缺少技能包 {name}"
        item = by_name[name]
        assert item["builtin"] is True
        assert item["has_references"] is True
        meta = skill_packages.parse_skill_frontmatter(
            (ROOT / "skills_packages" / name / "SKILL.md").read_text(encoding="utf-8"), name
        )
        assert meta["title"] and meta["description"] and meta["tags"]


def test_skill_packages_copy_to_custom_root(tmp_path: Path):
    root = tmp_path / "custom_skills"
    skill_packages.ensure_builtin_skill_packages(root)
    for name in NEW_SKILLS:
        assert (root / name / "SKILL.md").is_file()
        assert (root / name / "references").is_dir()


def test_llm_kb_is_not_a_stub():
    text = (ROOT / "knowledge" / "kb" / "llm-security-test.md").read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) > 1500
    assert "工具真执行" in text and "假点" in text


def test_new_protocol_probes_registered_and_http_handshake_works():
    for svc in ("amqp", "mqtt", "ldap", "zookeeper", "cassandra", "kafka",
                "rabbitmq_mgmt", "clickhouse", "consul", "kubernetes_api", "solr", "druid", "influxdb", "yarn"):
        assert svc in SUPPORTED_SERVICES

    # 起一个本地 HTTP 服务模拟 clickhouse /ping 200
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D401
            return

        def do_GET(self):  # noqa: N802
            body = b"Ok.\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = check_service_auth("127.0.0.1", "clickhouse", port=port)
        assert res["ok"] is True
        assert res["unauthenticated_access"] is True
        assert res["status_code"] == 200
    finally:
        srv.shutdown()

    # 模拟 MQTT CONNACK 接受（返回 0x20 0x02 0x00 0x00）
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    mqtt_port = srv_sock.getsockname()[1]

    def _serve_mqtt():
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.recv(256)
                conn.sendall(b"\x20\x02\x00\x00")
        except Exception:
            pass

    threading.Thread(target=_serve_mqtt, daemon=True).start()
    try:
        mres = check_service_auth("127.0.0.1", "mqtt", port=mqtt_port)
        assert mres["ok"] is True
        assert mres["unauthenticated_access"] is True
    finally:
        srv_sock.close()
