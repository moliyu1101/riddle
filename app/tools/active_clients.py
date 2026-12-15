"""认证态 / 主动协议客户端（红队并行能力，依赖可选驱动，缺失时优雅降级）。

- redis（redis 库）：AUTH 后 INFO / DBSIZE / SCAN / GET 样本
- mysql（pymysql）：版本 / 库清单 / 表清单（只读）
- postgresql（psycopg2）：版本 / 库清单 / 表清单（只读）
- mongodb（pymongo）：库清单 / 集合清单（只读）
- ldap（ldap3）：绑定后 RootDSE namingContexts 与用户对象抽样（只读）
- ssh（paramiko）：口令/私钥登录执行指定命令（必须 confirm=True）

安全边界：Program Profile 判定先于建连；除 ssh_exec_command 外全部只读；
SQL 仅允许 SELECT/SHOW/DESCRIBE/EXPLAIN；凭据不回显在返回值中。
"""
from __future__ import annotations

import re
from typing import Any

from app.fusion.scope_guard import normalize_host
from app.tools.program_profile import enforce_http_profile

DEFAULT_PORTS = {"redis": 6379, "mysql": 3306, "postgresql": 5432, "mongodb": 27017, "ldap": 389, "ssh": 22}
PIP_PACKAGES = {"redis": "redis", "mysql": "pymysql", "postgresql": "psycopg2-binary",
                "mongodb": "pymongo", "ldap": "ldap3", "ssh": "paramiko"}
_READ_ONLY_SQL_RE = re.compile(r"^\s*(select|show|describe|desc|explain|with)\b", re.I)


def _load_driver(mod_name: str):
    try:
        return __import__(mod_name)
    except Exception:
        return None


def _driver_missing(service: str) -> dict[str, Any]:
    return {
        "ok": False,
        "driver_missing": True,
        "service": service,
        "error": f"缺少可选驱动：{service} 需要 pip 包 `{PIP_PACKAGES.get(service, service)}`（见 requirements-redteam.txt）",
    }


def is_read_only_sql(statement: str) -> bool:
    return bool(_READ_ONLY_SQL_RE.match(str(statement or "")))


def _guard(host: str, port: int, program_profile: dict[str, Any] | None, task_id: str) -> tuple[bool, str]:
    allowed, reason, _ = enforce_http_profile(
        program_profile, task_id=task_id, method="GET", url=f"http://{host}:{port}/", apply_throttle=True,
    )
    return allowed, reason


def redis_active_enum(host: str, port: int, *, username: str = "", password: str = "", database: str = "", timeout: float = 5.0) -> dict[str, Any]:
    rmod = _load_driver("redis")
    if rmod is None:
        return _driver_missing("redis")
    try:
        client = rmod.Redis(
            host=host, port=port, username=username or None, password=password or None,
            socket_timeout=timeout, socket_connect_timeout=timeout, decode_responses=True,
        )
        pong = bool(client.ping())
        info = client.info() or {}
        info_keep = {k: info.get(k) for k in ("redis_version", "os", "connected_clients", "role", "used_memory_human") if k in info}
        dbsize = int(client.dbsize() or 0)
        keys: list[str] = []
        try:
            for i, k in enumerate(client.scan_iter(count=20)):
                keys.append(str(k)[:120])
                if i >= 49:
                    break
        except Exception:
            pass
        samples: dict[str, str] = {}
        for k in keys[:5]:
            try:
                val = client.get(k)
                if val is not None:
                    samples[k] = str(val)[:200]
            except Exception:
                continue
        try:
            client.close()
        except Exception:
            pass
        return {
            "ok": True, "service": "redis", "host": host, "port": port, "authenticated": bool(pong),
            "info": info_keep, "dbsize": dbsize, "keys_sample": keys[:50], "values_sample": samples,
            "evidence": f"dbsize={dbsize} keys={keys[:8]} sample_keys={list(samples)[:5]}",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "redis", "error": f"Redis 连接/认证失败: {exc}"}


def mysql_active_enum(host: str, port: int, *, username: str = "", password: str = "", database: str = "", timeout: float = 5.0) -> dict[str, Any]:
    pymysql = _load_driver("pymysql")
    if pymysql is None:
        return _driver_missing("mysql")
    conn = None
    try:
        conn = pymysql.connect(
            host=host, port=port, user=username or "", password=password or "",
            database=database or None, connect_timeout=int(timeout), read_timeout=int(timeout),
        )
        cur = conn.cursor()
        cur.execute("SELECT VERSION()")
        version = str((cur.fetchone() or [""])[0])
        cur.execute("SHOW DATABASES")
        dbs = [str(r[0]) for r in cur.fetchall()][:40]
        tables: list[str] = []
        target_db = database or next((d for d in dbs if d not in ("information_schema", "mysql", "performance_schema", "sys")), "")
        if target_db:
            try:
                cur.execute(f"USE `{target_db.replace('`', '')}`")
                cur.execute("SHOW TABLES")
                tables = [str(r[0]) for r in cur.fetchall()][:50]
            except Exception:
                tables = []
        cur.close()
        return {
            "ok": True, "service": "mysql", "host": host, "port": port, "authenticated": True,
            "version": version[:100], "databases": dbs, "tables": tables,
            "evidence": f"version={version[:60]} databases={dbs[:8]} tables={tables[:10]}",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "mysql", "error": f"MySQL 连接/认证失败: {exc}"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def postgres_active_enum(host: str, port: int, *, username: str = "", password: str = "", database: str = "", timeout: float = 5.0) -> dict[str, Any]:
    psycopg2 = _load_driver("psycopg2")
    if psycopg2 is None:
        return _driver_missing("postgresql")
    conn = None
    try:
        conn = psycopg2.connect(
            host=host, port=port, user=username or "", password=password or "",
            dbname=database or "postgres", connect_timeout=int(timeout),
        )
        cur = conn.cursor()
        cur.execute("SELECT version()")
        version = str((cur.fetchone() or [""])[0])
        cur.execute("SELECT datname FROM pg_database WHERE datistemplate = false LIMIT 40")
        dbs = [str(r[0]) for r in cur.fetchall()]
        cur.execute(
            "SELECT schemaname, tablename FROM pg_tables "
            "WHERE schemaname NOT IN ('pg_catalog','information_schema') LIMIT 50"
        )
        tables = [f"{r[0]}.{r[1]}" for r in cur.fetchall()]
        cur.close()
        return {
            "ok": True, "service": "postgresql", "host": host, "port": port, "authenticated": True,
            "version": version[:120], "databases": dbs, "tables": tables,
            "evidence": f"version={version[:60]} databases={dbs[:8]} tables={tables[:10]}",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "postgresql", "error": f"PostgreSQL 连接/认证失败: {exc}"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def mongo_active_enum(host: str, port: int, *, username: str = "", password: str = "", database: str = "", timeout: float = 5.0) -> dict[str, Any]:
    pymongo = _load_driver("pymongo")
    if pymongo is None:
        return _driver_missing("mongodb")
    client = None
    try:
        client = pymongo.MongoClient(
            host=host, port=port, username=username or None, password=password or None,
            serverSelectionTimeoutMS=int(timeout * 1000),
        )
        client.admin.command("ping")
        dbs = list(client.list_database_names())[:40]
        collections: dict[str, list[str]] = {}
        for dbn in dbs[:5]:
            if dbn in ("admin", "local", "config"):
                continue
            try:
                collections[dbn] = list(client[dbn].list_collection_names())[:15]
            except Exception:
                continue
        return {
            "ok": True, "service": "mongodb", "host": host, "port": port, "authenticated": True,
            "databases": dbs, "collections": collections,
            "evidence": f"databases={dbs[:8]} collections={ {k: v[:5] for k, v in list(collections.items())[:3]} }",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "mongodb", "error": f"MongoDB 连接/认证失败: {exc}"}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def ldap_active_enum(host: str, port: int, *, username: str = "", password: str = "", database: str = "", timeout: float = 5.0) -> dict[str, Any]:
    ldap3 = _load_driver("ldap3")
    if ldap3 is None:
        return _driver_missing("ldap")
    conn = None
    try:
        server = ldap3.Server(host, port=port, connect_timeout=int(timeout), get_info=ldap3.ALL)
        conn = ldap3.Connection(
            server, user=username or None, password=password or None, auto_bind=True, receive_timeout=int(timeout),
        )
        info = getattr(server, "info", None)
        naming = list(getattr(info, "naming_contexts", None) or [])[:10]
        base_dn = database or (naming[0] if naming else "")
        entries: list[dict[str, Any]] = []
        if base_dn:
            try:
                conn.search(
                    search_base=base_dn,
                    search_filter="(objectClass=person)",
                    attributes=["cn", "sAMAccountName", "description", "mail"],
                    size_limit=20,
                    time_limit=int(timeout),
                )
                for e in (conn.entries or [])[:20]:
                    row = {}
                    for attr in ("cn", "sAMAccountName", "description", "mail"):
                        try:
                            v = getattr(e, attr, None)
                            if v:
                                row[attr] = str(v)[:160]
                        except Exception:
                            continue
                    entries.append(row)
            except Exception:
                entries = []
        return {
            "ok": True, "service": "ldap", "host": host, "port": port, "authenticated": True,
            "naming_contexts": naming, "base_dn": base_dn, "entries_sample": entries,
            "evidence": f"naming_contexts={naming[:4]} entries={len(entries)}",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "ldap", "error": f"LDAP 绑定/查询失败: {exc}"}
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:
                pass


def ssh_exec_command(
    host: str, *, port: int = 22, username: str = "", password: str = "", key_path: str = "",
    command: str = "id", confirm: bool = False, timeout: float = 10.0,
) -> dict[str, Any]:
    """SSH 登录并执行指定命令（必须 confirm=True 显式确认）。"""
    if not confirm:
        return {
            "ok": False,
            "approval_required": True,
            "error": "SSH 远程命令执行属于主动操作，必须显式 confirm=true 确认后执行",
        }
    cmd = str(command or "").strip()
    if not cmd:
        return {"ok": False, "error": "command 不能为空"}
    paramiko = _load_driver("paramiko")
    if paramiko is None:
        return _driver_missing("ssh")
    client = None
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=host, port=int(port or 22), username=username or "",
            password=password or None, key_filename=key_path or None,
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
        )
        _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", "replace")[:4000]
        err = stderr.read().decode("utf-8", "replace")[:1000]
        rc = stdout.channel.recv_exit_status()
        return {
            "ok": True, "service": "ssh", "host": host, "port": port, "command": cmd,
            "exit_code": rc, "stdout": out, "stderr": err,
            "evidence": f"exit={rc} stdout={out[:200]}",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": "ssh", "error": f"SSH 执行失败: {exc}"}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


_ACTIVE_DISPATCH = {
    "redis": redis_active_enum,
    "mysql": mysql_active_enum,
    "postgresql": postgres_active_enum,
    "mongodb": mongo_active_enum,
    "ldap": ldap_active_enum,
}


def active_protocol_enum(
    service: str,
    host: str,
    *,
    port: int = 0,
    username: str = "",
    password: str = "",
    database: str = "",
    timeout: float = 5.0,
    program_profile: dict[str, Any] | None = None,
    task_id: str = "",
) -> dict[str, Any]:
    """认证态只读枚举（Program Profile 先于建连；驱动缺失优雅返回）。"""
    svc = str(service or "").strip().lower()
    if svc not in _ACTIVE_DISPATCH:
        return {"ok": False, "error": f"不支持的 service `{service}`，可选：{sorted(_ACTIVE_DISPATCH.keys())}"}
    clean_host = normalize_host(host) or str(host or "").strip()
    if not clean_host:
        return {"ok": False, "error": "host 不能为空"}
    eff_port = int(port or DEFAULT_PORTS.get(svc, 0))
    allowed, reason = _guard(clean_host, eff_port, program_profile, task_id)
    if not allowed:
        return {"ok": False, "blocked": True, "program_profile_blocked": True, "error": reason}
    try:
        return _ACTIVE_DISPATCH[svc](
            clean_host, eff_port, username=username, password=password, database=database, timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "service": svc, "error": f"主动枚举失败: {exc}"}
