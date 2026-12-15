"""只读协议枚举客户端（比只读握手更深一层的结构化枚举）。

安全红线：只发送只读命令 / 只读请求（Redis INFO/SCAN、Memcached stats、ZooKeeper 4lw、
Kafka Metadata、MQTT CONNECT+SUBSCRIBE 读取、SOAP WSDL、ES _cat、Docker 只读列表），
严禁写入、修改配置、删除或任何命令执行。
"""
from __future__ import annotations

import json
import re
import socket
import struct
from typing import Any

import httpx

from app.fusion.scope_guard import normalize_host
from app.tools.program_profile import enforce_http_profile

SUPPORTED_ENUM_SERVICES: dict[str, dict[str, Any]] = {
    "redis": {"default_port": 6379},
    "memcached": {"default_port": 11211},
    "zookeeper": {"default_port": 2181},
    "kafka": {"default_port": 9092},
    "mqtt": {"default_port": 1883},
    "soap": {"default_port": 80},
    "elasticsearch": {"default_port": 9200},
    "docker_api": {"default_port": 2375},
}


def _guard(host: str, port: int, program_profile: dict[str, Any] | None, task_id: str) -> tuple[bool, str]:
    allowed, reason, _ = enforce_http_profile(
        program_profile, task_id=task_id, method="GET", url=f"http://{host}:{port}/", apply_throttle=True,
    )
    return allowed, reason


def _recv_until_quiet(sock: socket.socket, *, idle: float = 0.5, max_bytes: int = 16384, hard: float = 3.0) -> bytes:
    import time

    sock.settimeout(idle)
    chunks: list[bytes] = []
    total = 0
    deadline = time.time() + hard
    while total < max_bytes and time.time() < deadline:
        try:
            data = sock.recv(min(4096, max_bytes - total))
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


def _redis_cmd(sock: socket.socket, *args: str) -> bytes:
    parts = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = str(a).encode("utf-8", "replace")
        parts.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
    sock.sendall(b"".join(parts))
    return _recv_until_quiet(sock, idle=0.4, hard=2.5)


def redis_enumerate(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        pong = _redis_cmd(sock, "PING").decode("utf-8", "replace").strip()
        if "NOAUTH" in pong.upper() or "AUTHENTICATION" in pong.upper():
            return {"ok": True, "unauthenticated_access": False, "auth_enforced": True, "evidence": {"ping": pong[:120]}}
        info_raw = _redis_cmd(sock, "INFO").decode("utf-8", "replace")
        size_raw = _redis_cmd(sock, "DBSIZE").decode("utf-8", "replace").strip()
        scan_raw = _redis_cmd(sock, "SCAN", "0", "COUNT", "20").decode("utf-8", "replace")
        info_lines = [
            ln for ln in info_raw.splitlines()
            if any(ln.startswith(k) for k in ("redis_version", "os:", "tcp_port", "connected_clients", "role:", "db0:"))
        ]
        keys: list[str] = []
        for m in re.finditer(r"\$(\d+)\r\n(.+?)\r\n", scan_raw, flags=re.S):
            candidate = m.group(2).strip()
            if candidate and not candidate.isdigit():
                keys.append(candidate[:80])
        dbsize = int(size_raw.lstrip(":").strip()) if size_raw.lstrip(":").strip().isdigit() else None
        return {
            "ok": True,
            "unauthenticated_access": "+PONG" in pong.upper() or "OK" in pong.upper(),
            "info": info_lines[:12],
            "dbsize": dbsize,
            "keys_sample": keys[:20],
            "evidence": {"ping": pong[:80], "info": info_raw[:600], "scan": scan_raw[:300]},
        }


def memcached_enumerate(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(b"stats\r\n")
        raw = _recv_until_quiet(sock, idle=0.5, hard=2.5).decode("utf-8", "replace")
        stats: dict[str, str] = {}
        for ln in raw.splitlines():
            parts = ln.split()
            if len(parts) >= 3 and parts[0] == "STAT":
                stats[parts[1]] = parts[2]
        return {
            "ok": True,
            "unauthenticated_access": bool(stats),
            "stats": {k: stats.get(k) for k in ("version", "uptime", "curr_items", "total_items", "curr_connections", "cmd_get") if k in stats},
            "evidence": raw[:500],
        }


def zookeeper_enumerate(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": True, "unauthenticated_access": False, "commands": {}}
    with socket.create_connection((host, port), timeout=timeout) as sock:
        for cmd in ("ruok", "srvr", "mntr", "envi"):
            try:
                sock.sendall(cmd.encode())
                raw = sock.recv(8192).decode("utf-8", "replace").strip()
                out["commands"][cmd] = raw[:600]
                if cmd == "ruok" and "imok" in raw.lower():
                    out["unauthenticated_access"] = True
            except Exception:
                break
    out["evidence"] = json.dumps(out["commands"], ensure_ascii=False)[:600]
    return out


def _read_int16(buf: bytes, pos: int) -> tuple[int, int]:
    return struct.unpack_from(">h", buf, pos)[0], pos + 2


def _read_int32(buf: bytes, pos: int) -> tuple[int, int]:
    return struct.unpack_from(">i", buf, pos)[0], pos + 4


def _read_string(buf: bytes, pos: int) -> tuple[str, int]:
    ln, pos = _read_int16(buf, pos)
    if ln <= 0:
        return "", pos
    s = buf[pos:pos + ln].decode("utf-8", "replace")
    return s, pos + ln


def parse_kafka_metadata_response(payload: bytes) -> dict[str, Any]:
    """解析 Kafka MetadataResponse v0：brokers 与 topics 名称（只读）。"""
    out: dict[str, Any] = {"brokers": [], "topics": []}
    if len(payload) < 8:
        return out
    pos = 0
    _size, pos = _read_int32(payload, pos)  # 跳过 frame size 字段位置（payload 已含 size 前缀）
    _corr, pos = _read_int32(payload, pos)
    broker_count, pos = _read_int32(payload, pos)
    for _ in range(max(0, min(broker_count, 32))):
        if pos >= len(payload):
            break
        _node, pos = _read_int32(payload, pos)
        host_s, pos = _read_string(payload, pos)
        port_v, pos = _read_int32(payload, pos)
        out["brokers"].append(f"{host_s}:{port_v}")
    if pos + 4 <= len(payload):
        topic_count, pos = _read_int32(payload, pos)
        for _ in range(max(0, min(topic_count, 64))):
            if pos + 2 > len(payload):
                break
            _err, pos = _read_int16(payload, pos)
            name, pos = _read_string(payload, pos)
            out["topics"].append(name)
            if pos + 4 > len(payload):
                break
            part_count, pos = _read_int32(payload, pos)
            for _ in range(max(0, min(part_count, 128))):
                if pos + 10 > len(payload):
                    break
                pos += 2 + 4 + 4  # error_code + partition_id + leader
                rep_count, pos = _read_int32(payload, pos)
                pos += 4 * max(0, rep_count)
                isr_count, pos = _read_int32(payload, pos)
                pos += 4 * max(0, isr_count)
                if pos > len(payload):
                    pos = len(payload)
                    break
            if _err != 0:
                continue
    return out


def kafka_enumerate(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        req = struct.pack(">hhih", 3, 0, 1, 0) + struct.pack(">i", 0)
        sock.sendall(req)
        raw = _recv_until_quiet(sock, idle=0.6, hard=3.0)
    parsed = parse_kafka_metadata_response(raw) if len(raw) >= 8 else {"brokers": [], "topics": []}
    return {
        "ok": True,
        "unauthenticated_access": bool(parsed["brokers"]),
        "brokers": parsed["brokers"][:16],
        "topics": parsed["topics"][:50],
        "topics_count": len(parsed["topics"]),
        "evidence": f"brokers={parsed['brokers'][:8]} topics={parsed['topics'][:10]}",
    }


def mqtt_enumerate(host: str, port: int, timeout: float = 4.0) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        client_id = b"riddle-enum"
        var = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client_id)) + client_id
        sock.sendall(b"\x10" + bytes([len(var)]) + var)
        connack = sock.recv(64)
        accepted = len(connack) >= 4 and connack[0] == 0x20 and connack[3] == 0x00
        if not accepted:
            return {"ok": True, "unauthenticated_access": False, "auth_enforced": len(connack) >= 4 and connack[3] in (4, 5),
                    "evidence": f"CONNACK {connack[:8]!r}"}
        # SUBSCRIBE #（只读订阅）
        sub_payload = struct.pack(">HH", 1, 1) + b"#\x00"
        sock.sendall(b"\x82" + bytes([len(sub_payload)]) + sub_payload)
        raw = _recv_until_quiet(sock, idle=1.0, hard=2.5, max_bytes=8192)
    return {
        "ok": True,
        "unauthenticated_access": True,
        "messages_sample": raw[:600].decode("utf-8", "replace"),
        "messages_bytes": len(raw),
        "evidence": f"MQTT 匿名订阅 # 收到 {len(raw)} 字节：{raw[:120]!r}",
    }


def soap_enumerate(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    url = f"http://{host}:{port}/?wsdl"
    with httpx.Client(verify=False, timeout=timeout, follow_redirects=False, trust_env=False) as client:
        r = client.get(url)
    ops = sorted(set(re.findall(r'<(?:\w+:)?operation[^>]*name=["\']([A-Za-z0-9_.-]+)["\']', r.text[:200000])))
    return {
        "ok": True,
        "status_code": r.status_code,
        "unauthenticated_access": r.status_code == 200 and bool(ops),
        "operations": ops[:60],
        "operations_count": len(ops),
        "evidence": f"WSDL HTTP {r.status_code}, operations={ops[:10]}",
    }


def elasticsearch_enumerate(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    base = f"http://{host}:{port}"
    with httpx.Client(verify=False, timeout=timeout, follow_redirects=False, trust_env=False) as client:
        r_i = client.get(f"{base}/_cat/indices", params={"format": "json"})
        indices: list[dict[str, Any]] = []
        if r_i.status_code == 200:
            try:
                for it in (r_i.json() or [])[:50]:
                    indices.append({"index": it.get("index"), "docs": it.get("docs.count"), "size": it.get("store.size")})
            except Exception:
                indices = []
        r_n = client.get(f"{base}/_cat/nodes", params={"format": "json"})
        nodes = []
        if r_n.status_code == 200:
            try:
                nodes = [{"name": it.get("name"), "ip": it.get("ip"), "version": it.get("version")} for it in (r_n.json() or [])[:20]]
            except Exception:
                nodes = []
    return {
        "ok": True,
        "unauthenticated_access": bool(indices or nodes),
        "indices": indices,
        "indices_count": len(indices),
        "nodes": nodes,
        "evidence": f"indices={[i['index'] for i in indices[:8]]} nodes={[n['name'] for n in nodes[:5]]}",
    }


def docker_enumerate(host: str, port: int, timeout: float = 5.0) -> dict[str, Any]:
    base = f"http://{host}:{port}"
    with httpx.Client(verify=False, timeout=timeout, follow_redirects=False, trust_env=False) as client:
        r_v = client.get(f"{base}/version")
        version = {}
        if r_v.status_code == 200:
            try:
                vj = r_v.json()
                version = {k: vj.get(k) for k in ("Version", "ApiVersion", "Os", "Arch") if k in vj}
            except Exception:
                version = {}
        r_c = client.get(f"{base}/containers/json", params={"all": 1})
        containers: list[str] = []
        if r_c.status_code == 200:
            try:
                containers = [
                    str((c.get("Names") or [""])[0]).lstrip("/") + f" ({c.get('Image', '')})"
                    for c in (r_c.json() or [])[:50]
                ]
            except Exception:
                containers = []
    return {
        "ok": True,
        "unauthenticated_access": bool(version or containers),
        "version": version,
        "containers": containers,
        "containers_count": len(containers),
        "evidence": f"docker version={version} containers={containers[:8]}",
    }


_DISPATCH = {
    "redis": redis_enumerate,
    "memcached": memcached_enumerate,
    "zookeeper": zookeeper_enumerate,
    "kafka": kafka_enumerate,
    "mqtt": mqtt_enumerate,
    "soap": soap_enumerate,
    "elasticsearch": elasticsearch_enumerate,
    "docker_api": docker_enumerate,
}


def enumerate_service(
    service: str,
    host: str,
    *,
    port: int = 0,
    timeout: float = 4.0,
    program_profile: dict[str, Any] | None = None,
    task_id: str = "",
) -> dict[str, Any]:
    """按服务类型执行只读结构化枚举（Program Profile 黑名单先于建连生效）。"""
    svc = str(service or "").strip().lower()
    if svc not in _DISPATCH:
        return {"ok": False, "error": f"不支持的服务类型 `{service}`，可选：{sorted(_DISPATCH.keys())}"}
    clean_host = normalize_host(host) or str(host or "").strip()
    if not clean_host:
        return {"ok": False, "error": "host 不能为空"}
    eff_port = int(port or SUPPORTED_ENUM_SERVICES[svc]["default_port"])
    allowed, reason = _guard(clean_host, eff_port, program_profile, task_id)
    if not allowed:
        return {"ok": False, "blocked": True, "program_profile_blocked": True, "error": reason}
    try:
        out = _DISPATCH[svc](clean_host, eff_port, timeout=timeout)
        out.setdefault("service", svc)
        out.setdefault("host", clean_host)
        out.setdefault("port", eff_port)
        return out
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": svc, "host": clean_host, "port": eff_port, "error": f"枚举失败: {exc}"}
