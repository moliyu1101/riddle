"""中间件与基础设施服务只读握手/未授权配置核验工具包（service_auth_check）。

安全红线（只读无害合规原则）：
1. 连接前强制执行任务级 `Program Profile` 域名/主机黑白名单校验；
2. 仅发送协议标准只读探活指令（如 Redis `PING`、Memcached `version`、HTTP `GET` 集群健康接口）或读取首包服务 Banner；
3. 严禁执行口令爆破、写入键值、修改配置或任何远程命令调用。
"""
from __future__ import annotations

import socket
import struct
from typing import Any

import httpx

from app.fusion.scope_guard import normalize_host
from app.tools.program_profile import enforce_http_profile

SUPPORTED_SERVICES: dict[str, dict[str, Any]] = {
    "redis": {"default_port": 6379, "mode": "tcp_redis"},
    "memcached": {"default_port": 11211, "mode": "tcp_memcached"},
    "mysql": {"default_port": 3306, "mode": "tcp_banner"},
    "postgresql": {"default_port": 5432, "mode": "tcp_pg"},
    "mongodb": {"default_port": 27017, "mode": "http_or_banner", "http_path": "/"},
    "ssh": {"default_port": 22, "mode": "tcp_banner"},
    "ftp": {"default_port": 21, "mode": "tcp_banner"},
    "smtp": {"default_port": 25, "mode": "tcp_banner"},
    "elasticsearch": {"default_port": 9200, "mode": "http", "http_path": "/_cluster/health"},
    "docker_api": {"default_port": 2375, "mode": "http", "http_path": "/version"},
    "etcd": {"default_port": 2379, "mode": "http", "http_path": "/version"},
    "kubelet_ro": {"default_port": 10255, "mode": "http", "http_path": "/pods"},
    "prometheus": {"default_port": 9090, "mode": "http", "http_path": "/api/v1/status/buildinfo"},
    "nacos": {"default_port": 8848, "mode": "http", "http_path": "/nacos/v1/console/server/state"},
    "amqp": {"default_port": 5672, "mode": "tcp_amqp"},
    "mqtt": {"default_port": 1883, "mode": "tcp_mqtt"},
    "ldap": {"default_port": 389, "mode": "tcp_ldap"},
    "zookeeper": {"default_port": 2181, "mode": "tcp_zookeeper"},
    "cassandra": {"default_port": 9042, "mode": "tcp_cassandra"},
    "kafka": {"default_port": 9092, "mode": "tcp_kafka"},
    "rabbitmq_mgmt": {"default_port": 15672, "mode": "http", "http_path": "/api/overview"},
    "clickhouse": {"default_port": 8123, "mode": "http", "http_path": "/ping"},
    "consul": {"default_port": 8500, "mode": "http", "http_path": "/v1/status/leader"},
    "kubernetes_api": {"default_port": 6443, "mode": "http", "http_path": "/version"},
    "solr": {"default_port": 8983, "mode": "http", "http_path": "/solr/admin/info/system?wt=json"},
    "druid": {"default_port": 8888, "mode": "http", "http_path": "/status"},
    "influxdb": {"default_port": 8086, "mode": "http", "http_path": "/ping"},
    "yarn": {"default_port": 8088, "mode": "http", "http_path": "/ws/v1/cluster/info"},
}


def _mqtt_remaining_length(n: int) -> bytes:
    out = bytearray()
    while True:
        digit = n % 128
        n //= 128
        if n > 0:
            digit |= 0x80
        out.append(digit)
        if n == 0:
            break
    return bytes(out)


def _tcp_exchange(host: str, port: int, send_bytes: bytes = b"", timeout: float = 4.0) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if send_bytes:
            sock.sendall(send_bytes)
        return sock.recv(2048)


def check_service_auth(
    host: str,
    service: str,
    *,
    port: int = 0,
    timeout: float = 4.0,
    program_profile: dict[str, Any] | None = None,
    task_id: str = "",
) -> dict[str, Any]:
    """对指定主机端口的中间件服务执行只读鉴权状态与版本 Banner 核验。"""
    svc = (service or "").strip().lower()
    if svc not in SUPPORTED_SERVICES:
        return {
            "ok": False,
            "error": f"不支持的 service 类型 `{service}`，可选：{sorted(SUPPORTED_SERVICES.keys())}",
        }

    clean_host = normalize_host(host) or (host or "").strip()
    if not clean_host:
        return {"ok": False, "error": "host 不能为空"}

    spec = SUPPORTED_SERVICES[svc]
    eff_port = int(port or spec["default_port"])

    # 强制复用 Program Profile 范围、时间窗与限速硬护栏
    allowed, block_reason, extra_hdrs = enforce_http_profile(
        program_profile,
        task_id=task_id,
        method="GET",
        url=f"http://{clean_host}:{eff_port}/",
        apply_throttle=True,
    )
    if not allowed:
        return {
            "ok": False,
            "blocked": True,
            "program_profile_blocked": True,
            "error": block_reason,
            "url": f"{svc}://{clean_host}:{eff_port}",
        }

    mode = spec["mode"]
    target_uri = f"{svc}://{clean_host}:{eff_port}"

    try:
        if mode == "tcp_redis":
            raw = _tcp_exchange(clean_host, eff_port, b"*1\r\n$4\r\nPING\r\n", timeout=timeout)
            text = raw.decode("utf-8", errors="replace").strip()
            unauth = "+PONG" in text.upper()
            auth_req = "-NOAUTH" in text.upper() or "AUTHENTICATION REQUIRED" in text.upper()
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": unauth,
                "auth_enforced": auth_req,
                "body": f"REDIS_PING_RESPONSE: {text[:300]}",
            }

        if mode == "tcp_memcached":
            raw = _tcp_exchange(clean_host, eff_port, b"version\r\n", timeout=timeout)
            text = raw.decode("utf-8", errors="replace").strip()
            unauth = text.upper().startswith("VERSION ")
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": unauth,
                "auth_enforced": not unauth,
                "body": f"MEMCACHED_VERSION_RESPONSE: {text[:300]}",
            }

        if mode == "tcp_pg":
            # PostgreSQL SSLRequest 包（8 字节只读协商包，返回单字节 'S' 或 'N'，零认证副作用）
            ssl_req = struct.pack(">II", 8, 80877103)
            raw = _tcp_exchange(clean_host, eff_port, ssl_req, timeout=timeout)
            ch = raw[:1].decode("latin-1", errors="replace")
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": False,
                "ssl_supported": ch == "S",
                "body": f"POSTGRES_SSL_NEGOTIATION: {ch!r}",
            }

        if mode == "tcp_amqp":
            # AMQP 0-9-1 协议头交换（仅协商，不进入认证与任何写操作）
            raw = _tcp_exchange(clean_host, eff_port, b"AMQP\x00\x00\x09\x01", timeout=timeout)
            replied = raw[:4] == b"AMQP"
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": False,
                "amqp_protocol": replied,
                "body": f"AMQP_HEADER_REPLY: {raw[:16]!r}",
            }

        if mode == "tcp_mqtt":
            client_id = b"riddle-probe"
            payload = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client_id)) + client_id
            packet = b"\x10" + _mqtt_remaining_length(len(payload)) + payload
            raw = _tcp_exchange(clean_host, eff_port, packet, timeout=timeout)
            # CONNACK: 0x20 len=2 <session_present> <return_code>；return_code 0 = 匿名连接被接受
            accepted = len(raw) >= 4 and raw[0] == 0x20 and raw[3] == 0x00
            denied = len(raw) >= 4 and raw[0] == 0x20 and raw[3] in (0x04, 0x05)
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": accepted,
                "auth_enforced": denied,
                "body": f"MQTT_CONNACK: {raw[:8]!r}",
            }

        if mode == "tcp_ldap":
            # 匿名 BindRequest（version=3, name="", simple auth=""），只验证是否允许匿名绑定
            anon_bind = bytes.fromhex("300c020101600702010304008000")
            raw = _tcp_exchange(clean_host, eff_port, anon_bind, timeout=timeout)
            anon_ok = b"\x61" in raw and b"\x0a\x01\x00" in raw
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": anon_ok,
                "auth_enforced": not anon_ok and bool(raw),
                "body": f"LDAP_ANON_BIND: {raw[:60]!r}",
            }

        if mode == "tcp_zookeeper":
            raw = _tcp_exchange(clean_host, eff_port, b"ruok", timeout=timeout)
            text = raw.decode("utf-8", errors="replace").strip()
            unauth = "imok" in text.lower()
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": unauth,
                "auth_enforced": not unauth and bool(text),
                "body": f"ZOOKEEPER_RUOK: {text[:120]}",
            }

        if mode == "tcp_cassandra":
            # CQL native protocol v4 OPTIONS 帧（无副作用）
            raw = _tcp_exchange(clean_host, eff_port, b"\x04\x00\x00\x01\x05\x00\x00\x00\x00", timeout=timeout)
            replied = len(raw) >= 9 and raw[4] == 0x06
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": False,
                "cql_supported": replied,
                "body": f"CQL_OPTIONS_REPLY: {raw[:16]!r}",
            }

        if mode == "tcp_kafka":
            # Kafka ApiVersions v0 请求（只读版本协商）
            raw = _tcp_exchange(clean_host, eff_port, struct.pack(">hhih", 18, 0, 1, 0), timeout=timeout)
            replied = len(raw) >= 8
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": False,
                "kafka_responded": replied,
                "body": f"KAFKA_APIVERSIONS_RESP: {len(raw)} bytes {raw[:24]!r}",
            }

        if mode == "tcp_banner":
            raw = _tcp_exchange(clean_host, eff_port, b"", timeout=timeout)
            # MySQL 首包第 5 字节起为以 \x00 结尾的服务端版本号字符串
            if svc == "mysql" and len(raw) > 6:
                ver_end = raw.find(b"\x00", 5)
                banner = raw[5:ver_end].decode("utf-8", errors="replace") if ver_end > 5 else raw[:80].decode("latin-1", errors="replace")
            else:
                banner = raw.decode("utf-8", errors="replace").strip()
            return {
                "ok": True,
                "url": target_uri,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "unauthenticated_access": False,
                "banner": banner[:240],
                "body": f"{svc.upper()}_BANNER: {banner[:240]}",
            }

        # HTTP / REST 管理端口只读核验（Elasticsearch / Docker / Etcd / Nacos / Prometheus / MongoDB HTTP）
        scheme = "https" if eff_port in (443, 2380, 6443, 8443, 10250) else "http"
        http_url = f"{scheme}://{clean_host}:{eff_port}{spec.get('http_path', '/')}"
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=False) as client:
            r = client.get(http_url, headers=extra_hdrs)
            snippet = r.text[:800]
            unauth = (200 <= r.status_code < 300) and bool(snippet.strip())
            return {
                "ok": True,
                "url": http_url,
                "service": svc,
                "host": clean_host,
                "port": eff_port,
                "status_code": r.status_code,
                "unauthenticated_access": unauth,
                "auth_enforced": r.status_code in (401, 403),
                "body": snippet,
            }
    except Exception as exc:
        return {
            "ok": False,
            "url": target_uri,
            "service": svc,
            "host": clean_host,
            "port": eff_port,
            "error": f"连接或握手未响应: {exc}",
        }
