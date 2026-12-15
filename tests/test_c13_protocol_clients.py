"""C13 只读协议枚举客户端回归：Redis/Memcached/ZooKeeper/Kafka/MQTT/SOAP/ES/Docker。"""
from __future__ import annotations

import json
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.tools import protocol_clients as pc
from app.tools.executor import ToolExecutor


def _tcp_server(handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def _http_server(routes: dict[str, tuple[int, object]]):
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            code, payload = routes.get(path, (404, {"error": "nf"}))
            body = json.dumps(payload).encode("utf-8") if not isinstance(payload, (bytes, str)) else (
                payload.encode("utf-8") if isinstance(payload, str) else payload
            )
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_redis_memcached_mqtt_tcp_enumerators():
    def redis_handler(conn):
        with conn:
            while True:
                try:
                    data = conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                if b"PING" in data:
                    conn.sendall(b"+PONG\r\n")
                elif b"INFO" in data:
                    conn.sendall(b"$60\r\nredis_version:7.0.0\r\nos:Linux\r\nconnected_clients:2\r\n\r\n")
                elif b"DBSIZE" in data:
                    conn.sendall(b":3\r\n")
                elif b"SCAN" in data:
                    conn.sendall(b"*2\r\n$1\r\n0\r\n*2\r\n$4\r\nkey1\r\n$4\r\nkey2\r\n")

    r_srv, r_port = _tcp_server(redis_handler)
    try:
        res = pc.redis_enumerate("127.0.0.1", r_port)
        assert res["ok"] is True and res["unauthenticated_access"] is True
        assert res["dbsize"] == 3
        assert set(res["keys_sample"]) == {"key1", "key2"}
        assert any("redis_version:7.0.0" in x for x in res["info"])
    finally:
        r_srv.close()

    def mem_handler(conn):
        with conn:
            conn.recv(256)
            conn.sendall(b"STAT version 1.6.9\r\nSTAT curr_items 5\r\nSTAT uptime 100\r\nEND\r\n")

    m_srv, m_port = _tcp_server(mem_handler)
    try:
        res = pc.memcached_enumerate("127.0.0.1", m_port)
        assert res["ok"] is True and res["unauthenticated_access"] is True
        assert res["stats"]["version"] == "1.6.9" and res["stats"]["curr_items"] == "5"
    finally:
        m_srv.close()

    def mqtt_handler(conn):
        with conn:
            conn.recv(512)
            conn.sendall(b"\x20\x02\x00\x00")
            conn.recv(512)
            conn.sendall(b"\x30\x0d\x00\x04testhello!")

    q_srv, q_port = _tcp_server(mqtt_handler)
    try:
        res = pc.mqtt_enumerate("127.0.0.1", q_port)
        assert res["ok"] is True and res["unauthenticated_access"] is True
        assert "hello!" in res["messages_sample"]
    finally:
        q_srv.close()


def test_kafka_metadata_parse_and_docker_es_soap_http():
    def _kstr(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack(">h", len(b)) + b

    body = struct.pack(">i", 1) + struct.pack(">i", 1) + struct.pack(">i", 1) + _kstr("b1.example") + struct.pack(">i", 9092)
    body += struct.pack(">i", 1) + struct.pack(">h", 0) + _kstr("orders") + struct.pack(">i", 0)
    frame = struct.pack(">i", len(body)) + body
    parsed = pc.parse_kafka_metadata_response(frame)
    assert parsed["brokers"] == ["b1.example:9092"]
    assert parsed["topics"] == ["orders"]

    srv, port = _http_server({
        "/": (200, "<wsdl:definitions><wsdl:operation name=\"GetUser\"/><wsdl:operation name=\"CreateOrder\"/></wsdl:definitions>"),
        "/_cat/indices": (200, [{"index": "logs-2026", "docs.count": "42", "store.size": "1mb"}]),
        "/_cat/nodes": (200, [{"name": "node-1", "ip": "10.0.0.5", "version": "8.12.0"}]),
        "/version": (200, {"Version": "24.0.7", "ApiVersion": "1.43", "Os": "linux", "Arch": "amd64"}),
        "/containers/json": (200, [{"Names": ["/web"], "Image": "nginx:1.25"}, {"Names": ["/db"], "Image": "mysql:8"}]),
    })
    try:
        soap = pc.soap_enumerate("127.0.0.1", port)
        assert soap["unauthenticated_access"] is True and "GetUser" in soap["operations"]

        es = pc.elasticsearch_enumerate("127.0.0.1", port)
        assert es["unauthenticated_access"] is True and es["indices"][0]["index"] == "logs-2026"
        assert es["nodes"][0]["name"] == "node-1"

        dock = pc.docker_enumerate("127.0.0.1", port)
        assert dock["unauthenticated_access"] is True
        assert dock["version"]["Version"] == "24.0.7" and dock["containers_count"] == 2
    finally:
        srv.shutdown()


def test_enumerate_service_dispatch_and_profile_guard():
    bad = pc.enumerate_service("unknown_svc", "127.0.0.1")
    assert bad["ok"] is False
    blocked = pc.enumerate_service(
        "redis", "db.internal.example", program_profile={"denied_hosts": ["*.internal.example"]},
    )
    assert blocked["ok"] is False and blocked.get("program_profile_blocked") is True

    # 通过 ToolExecutor 统一入口再校验一次
    ex = ToolExecutor("db.internal.example", program_profile={"denied_hosts": ["*.internal.example"]})
    res = ex.protocol_enumerate("db.internal.example", "redis")
    assert res.get("blocked") is True
