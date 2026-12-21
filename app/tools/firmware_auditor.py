"""固件与网络设备逆向指纹提取、公网测绘候选资产检索及人工范围确权模型。

核心流程：
1. `audit_firmware_bytes` / `audit_firmware_file`：对上传的固件或设备包（`.bin` / `.img` / `.trx` / `.fw` /
   `.tar.gz` / `.zip` / `.cpio` / `.squashfs`）执行逆向解包与字符串分析，提取嵌入式 Web 服务、管理端标题、
   CGI/管理接口路由、敏感凭据线索及静态风险汇点，并生成 6 大空间测绘引擎原生查询语法；
2. `synthesize_device_fingerprint`：结合设备类别、厂商、型号或协议头特征合成跨引擎测绘语法；
3. `query_cyberspace_candidates_sync`：仅调用测绘引擎 API 拉取候选资产列表（不在用户确认范围前主动触碰公网设备）；
4. `save_task_scope_candidates` / `confirm_task_scope_candidates`：将测绘出的候选资产持久化至待确认池，
   经用户勾选确认测试范围后，写入任务授权白名单（`allowed_hosts`）、双图资产库与复现验证意图队列，交由智能体执行完整漏洞复现验证。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import gzip
import io
import json
import re
import sqlite3
import tarfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.db.session import DB_PATH
from app.engines.translator import (
    fofa_to_censys,
    fofa_to_hunter,
    fofa_to_quake,
    fofa_to_shodan,
    fofa_to_zoomeye,
)
from app.fusion.scope_guard import normalize_host
from app.tools.graph_writeback import upsert_assets_sync
from app.tools.passive_scanner import scan_passive_sensitive

MAX_FIRMWARE_BYTES = 128 * 1024 * 1024
_MAX_UNPACK_TEXT_BYTES = 12 * 1024 * 1024

_MAGIC_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"\x27\x05\x19\x56", "uImage", "U-Boot 固件镜像头"),
    (b"HDR0", "TRX", "Broadcom TRX 固件容器"),
    (b"hsqs", "SquashFS_LE", "SquashFS 文件系统 (Little-Endian)"),
    (b"sqsh", "SquashFS_BE", "SquashFS 文件系统 (Big-Endian)"),
    (b"UBI#", "UBIFS", "UBI 闪存文件系统镜像"),
    (b"070701", "CPIO_NEWC", "CPIO initramfs 归档流"),
    (b"\x1f\x8b\x08", "GZIP", "GZIP 压缩数据流"),
    (b"\xfd7zXZ\x00", "XZ", "XZ 压缩数据流"),
    (b"PK\x03\x04", "ZIP", "ZIP 归档容器"),
)

_WEB_SERVER_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GoAhead", re.compile(r"\bGoAhead(?:-Webs|-http)?(?:/[0-9.]+)?\b", re.I)),
    ("Boa", re.compile(r"\bBoa/[0-9.a-zA-Z_-]+\b", re.I)),
    ("Lighttpd", re.compile(r"\blighttpd(?:/[0-9.]+)?\b", re.I)),
    ("uhttpd", re.compile(r"\buhttpd\b", re.I)),
    ("mini_httpd", re.compile(r"\bmini_httpd(?:/[0-9.]+)?\b", re.I)),
    ("Appweb", re.compile(r"\bAppweb(?:/[0-9.]+)?\b", re.I)),
    ("Nginx", re.compile(r"\bnginx/[0-9.]+\b", re.I)),
)

_PRINTABLE_STR_RE = re.compile(rb"[\x20-\x7e]{5,220}")
_HTML_TITLE_RE = re.compile(r"<title[^>]*>\s*([^<\r\n]{2,90}?)\s*</title>", re.I)
_REALM_RE = re.compile(r'Basic\s+realm=["\']?([^"\'\r\n;]{2,64})', re.I)
_VERSION_HINT_RE = re.compile(r"\b(?:V|ver|version|fw)[_:\s-]?([0-9]+\.[0-9]+(?:\.[0-9a-zA-Z_-]+)?)\b", re.I)
_FW_ROUTE_RE = re.compile(
    r"""(?:/cgi-bin/[a-zA-Z0-9_./-]+|/goform/[a-zA-Z0-9_./-]+|/boafrm/[a-zA-Z0-9_./-]+|/luci/[a-zA-Z0-9_./-]+|/HNAP1/?|/[a-zA-Z0-9_-]{2,40}\.(?:cgi|asp|aspx|php|lua))"""
)
_CODE_SINK_RE: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "command_exec_sink",
        "脚本或二进制中包含系统命令调用汇点（可结合关联 CGI/管理接口验证参数注入与复现）",
        re.compile(r"\b(?:doSystemCmd|popen|system|execve)\s*\("),
    ),
    (
        "config_auth_route",
        "存在配置备份、会话管理或诊断接口引用（可验证鉴权绕过、敏感配置获取与越权操作）",
        re.compile(r"(?:/config\.(?:bin|dat|xml|json)|/backup\.(?:cfg|bin|tar)|/syslog|/diag|/passwd)", re.I),
    ),
)

_TEXT_EXTS = (
    ".html", ".htm", ".asp", ".cgi", ".sh", ".lua", ".php", ".js",
    ".json", ".xml", ".conf", ".cfg", ".ini", ".txt", ".yaml", ".yml",
)

NETWORK_DEVICE_CATALOG: list[dict[str, Any]] = [
    {
        "id": "auto_firmware",
        "name": "按上传固件包自动逆向提取指纹",
        "default_fofa": "",
        "check_paths": ["/"],
        "description": "上传固件镜像后自动从文件系统提取标题、响应头与接口特征生成测绘语法。",
    },
    {
        "id": "router_gateway",
        "name": "路由器与边缘网关 (GoAhead / Boa / uhttpd)",
        "default_fofa": 'header="GoAhead" || header="Boa" || body="/goform/" || body="/boafrm/"',
        "check_paths": ["/", "/cgi-bin/"],
        "description": "面向无线路由器、CPE 与物联网网关管理面。",
    },
    {
        "id": "sslvpn_portal",
        "name": "SSLVPN / WebVPN 接入网关",
        "default_fofa": 'title="SSLVPN" || title="WebVPN" || body="/vpn/"',
        "check_paths": ["/"],
        "description": "面向远程接入 VPN 门户与认证网关。",
    },
    {
        "id": "firewall_utm",
        "name": "防火墙 / UTM 边界安全设备",
        "default_fofa": 'title="Firewall" || title="防火墙" || title="UTM"',
        "check_paths": ["/"],
        "description": "面向边界防火墙与安全网关管理控制台。",
    },
    {
        "id": "switch_wlan",
        "name": "交换机与无线 AC 控制器",
        "default_fofa": 'title="Switch" || title="WLAN" || header="mini_httpd"',
        "check_paths": ["/"],
        "description": "面向园区交换机与无线控制器管理面。",
    },
    {
        "id": "iot_nvr",
        "name": "视频网关 (NVR) 与专用联网设备",
        "default_fofa": 'title="Web Service" && (header="App-webs" || header="lighttpd")',
        "check_paths": ["/", "/doc/page/login.asp"],
        "description": "面向视频监控网关与行业终端设备。",
    },
]


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def build_multi_engine_queries(fofa_query: str) -> dict[str, str]:
    """基于标准 FOFA 查询条件生成全部 6 个空间测绘引擎的对应官网语法。"""
    base = (fofa_query or "").strip()
    if not base:
        return {k: "" for k in ("fofa", "quake", "hunter", "zoomeye", "shodan", "censys")}
    return {
        "fofa": base,
        "quake": fofa_to_quake(base),
        "hunter": fofa_to_hunter(base),
        "zoomeye": fofa_to_zoomeye(base),
        "shodan": fofa_to_shodan(base),
        "censys": fofa_to_censys(base),
    }


def _scan_magic_headers(data: bytes) -> tuple[list[dict[str, Any]], str]:
    found: list[dict[str, Any]] = []
    uimage_name = ""
    window = data[: min(len(data), 16 * 1024 * 1024)]
    for sig, kind, desc in _MAGIC_SIGNATURES:
        pos = window.find(sig)
        if pos != -1:
            detail = desc
            if kind == "uImage" and pos + 64 <= len(window):
                raw_name = window[pos + 32 : pos + 64].split(b"\x00", 1)[0]
                uimage_name = raw_name.decode("utf-8", errors="ignore").strip()
                if uimage_name:
                    detail = f"{desc} ({uimage_name})"
            found.append({"kind": kind, "offset": pos, "detail": detail})
    found.sort(key=lambda x: int(x["offset"]))
    return found[:20], uimage_name


def _unpack_cpio_newc(blob: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    pos = blob.find(b"070701")
    total = 0
    steps = 0
    while 0 <= pos <= len(blob) - 110 and steps < 400 and total < _MAX_UNPACK_TEXT_BYTES:
        steps += 1
        if blob[pos : pos + 6] not in (b"070701", b"070702"):
            break
        try:
            filesize = int(blob[pos + 54 : pos + 62].decode("ascii"), 16)
            namesize = int(blob[pos + 94 : pos + 102].decode("ascii"), 16)
        except Exception:
            break
        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > len(blob):
            break
        fname = blob[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
        if fname == "TRAILER!!!":
            break
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > len(blob):
            break
        if fname.lower().endswith(_TEXT_EXTS) and 0 < filesize <= 512_000:
            out[fname] = blob[data_start:data_end].decode("utf-8", errors="replace")
            total += filesize
        pos = (data_end + 3) & ~3
    return out


def _extract_embedded_text_files(data: bytes, filename: str) -> dict[str, str]:
    texts: dict[str, str] = {}
    collected = 0
    low = filename.lower()

    if data[:4] == b"PK\x03\x04" or low.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist()[:400]:
                    if info.is_dir() or info.file_size <= 0 or info.file_size > 1_000_000:
                        continue
                    if info.filename.lower().endswith(_TEXT_EXTS) and collected < _MAX_UNPACK_TEXT_BYTES:
                        texts[info.filename] = zf.read(info).decode("utf-8", errors="replace")
                        collected += info.file_size
        except Exception:
            pass

    if not texts and (low.endswith((".tar", ".tar.gz", ".tgz", ".gz")) or data[:3] == b"\x1f\x8b\x08"):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers()[:400]:
                    if not m.isfile() or m.size <= 0 or m.size > 1_000_000:
                        continue
                    if m.name.lower().endswith(_TEXT_EXTS) and collected < _MAX_UNPACK_TEXT_BYTES:
                        fobj = tf.extractfile(m)
                        if fobj is not None:
                            texts[m.name] = fobj.read().decode("utf-8", errors="replace")
                            collected += m.size
        except Exception:
            if data[:3] == b"\x1f\x8b\x08":
                try:
                    decomp = gzip.decompress(data[:16_000_000])[:_MAX_UNPACK_TEXT_BYTES]
                    cpio_map = _unpack_cpio_newc(decomp)
                    if cpio_map:
                        texts.update(cpio_map)
                    else:
                        texts["decompressed_stream.txt"] = decomp[:500_000].decode("utf-8", errors="replace")
                except Exception:
                    pass

    if not texts and b"070701" in data[:8_000_000]:
        texts.update(_unpack_cpio_newc(data[:16_000_000]))

    return texts


def audit_firmware_bytes(
    data: bytes,
    *,
    filename: str = "firmware.bin",
    vendor_hint: str = "",
    model_hint: str = "",
) -> dict[str, Any]:
    """对固件或网络设备包执行逆向结构解析、接口与风险汇点提取及跨引擎测绘指纹合成。"""
    if not data:
        return {"ok": False, "error": "上传文件为空"}
    if len(data) > MAX_FIRMWARE_BYTES:
        return {"ok": False, "error": "固件/设备包超过 128MB 上限"}

    headers_found, uimage_name = _scan_magic_headers(data)
    text_files = _extract_embedded_text_files(data, filename)

    raw_strings = [
        m.group(0).decode("ascii", errors="ignore")
        for m in _PRINTABLE_STR_RE.finditer(data[:24 * 1024 * 1024])
    ]
    joined_corpus = "\n".join(list(text_files.values())[:120] + raw_strings[:8000])

    web_servers: list[str] = []
    for srv_name, srv_re in _WEB_SERVER_MARKERS:
        if srv_re.search(joined_corpus) and srv_name not in web_servers:
            web_servers.append(srv_name)

    titles: list[str] = []
    for t in _HTML_TITLE_RE.findall(joined_corpus):
        clean_t = " ".join(t.split()).strip()
        if clean_t and len(clean_t) >= 3 and "{{" not in clean_t and "<%" not in clean_t and clean_t not in titles:
            titles.append(clean_t)

    realms: list[str] = []
    for r in _REALM_RE.findall(joined_corpus):
        clean_r = r.strip()
        if clean_r and clean_r not in realms:
            realms.append(clean_r)

    versions: list[str] = []
    if uimage_name:
        versions.append(uimage_name)
    for vh in _VERSION_HINT_RE.findall(joined_corpus[:300_000]):
        if vh not in versions:
            versions.append(vh)
        if len(versions) >= 8:
            break

    routes: list[str] = []
    for rt in _FW_ROUTE_RE.findall(joined_corpus):
        if rt not in routes:
            routes.append(rt)
        if len(routes) >= 80:
            break

    review_points: list[dict[str, Any]] = []
    for rk_id, rk_desc, rk_re in _CODE_SINK_RE:
        matches = rk_re.findall(joined_corpus[:600_000])
        if matches:
            review_points.append({
                "kind": rk_id,
                "severity": "high" if rk_id == "command_exec_sink" else "medium",
                "count": len(matches),
                "detail": rk_desc,
                "samples": list(dict.fromkeys(str(x) for x in matches))[:6],
            })

    passive_secrets = scan_passive_sensitive(joined_corpus[:250_000], url=filename)[:15]

    query_clauses: list[str] = []
    clean_model = (model_hint or "").strip()
    clean_vendor = (vendor_hint or "").strip()
    if titles:
        safe_title = titles[0].replace('"', "")[:48]
        query_clauses.append(f'title="{safe_title}"')
    elif clean_model:
        query_clauses.append(f'title="{clean_model}" || body="{clean_model}"')

    if realms:
        safe_realm = realms[0].replace('"', "")[:40]
        query_clauses.append(f'header="{safe_realm}"')
    elif web_servers:
        query_clauses.append(f'header="{web_servers[0]}"')

    if routes:
        distinctive = next(
            (r for r in routes if any(p in r for p in ("/goform/", "/boafrm/", "/HNAP1", "/cgi-bin/", ".cgi", ".asp"))),
            routes[0],
        )
        if len(query_clauses) < 2:
            query_clauses.append(f'body="{distinctive}"')

    if not query_clauses and clean_vendor:
        query_clauses.append(f'body="{clean_vendor}"')
    if not query_clauses:
        stem = Path(filename).stem[:32].replace('"', "")
        query_clauses.append(f'title="{stem}"')

    fofa_query = " && ".join(query_clauses[:2]) if len(query_clauses) > 1 and titles else " || ".join(query_clauses[:2])
    queries_by_engine = build_multi_engine_queries(fofa_query)
    verify_paths = ["/"] + [r for r in routes[:12] if r.startswith("/")]

    return {
        "ok": True,
        "filename": filename,
        "size_bytes": len(data),
        "embedded_headers": headers_found,
        "unpacked_text_files": len(text_files),
        "web_servers": web_servers,
        "version_hints": versions[:6],
        "fingerprints": {
            "titles": titles[:10],
            "realms": realms[:8],
            "sample_routes": routes[:25],
        },
        "routes_count": len(routes),
        "discovered_routes": routes[:60],
        "review_points": review_points,
        "passive_secrets": passive_secrets,
        "fofa_query": fofa_query,
        "queries_by_engine": queries_by_engine,
        "verify_paths": list(dict.fromkeys(verify_paths))[:12],
    }


def audit_firmware_file(
    firmware_path: str | Path,
    *,
    vendor_hint: str = "",
    model_hint: str = "",
) -> dict[str, Any]:
    p = Path(firmware_path).expanduser().resolve()
    if not p.is_file():
        return {"ok": False, "error": f"固件/设备文件不存在：{firmware_path}"}
    if p.stat().st_size > MAX_FIRMWARE_BYTES:
        return {"ok": False, "error": "文件超过 128MB 上限"}
    return audit_firmware_bytes(
        p.read_bytes(),
        filename=p.name,
        vendor_hint=vendor_hint,
        model_hint=model_hint,
    )


def synthesize_device_fingerprint(data: dict[str, Any]) -> dict[str, Any]:
    """根据网络设备类别、厂商、型号或 HTTP 特征合成 6 大测绘引擎查询语句。"""
    preset_id = str(data.get("preset_id") or "router_gateway").strip()
    vendor = str(data.get("vendor") or "").strip().replace('"', "")
    model = str(data.get("model") or "").strip().replace('"', "")
    title_kw = str(data.get("title") or "").strip().replace('"', "")
    body_kw = str(data.get("body") or "").strip().replace('"', "")
    header_kw = str(data.get("header") or "").strip().replace('"', "")
    port_kw = str(data.get("port") or "").strip().replace('"', "")

    preset = next((item for item in NETWORK_DEVICE_CATALOG if item["id"] == preset_id), NETWORK_DEVICE_CATALOG[1])
    clauses: list[str] = []
    if title_kw:
        clauses.append(f'title="{title_kw}"')
    if header_kw:
        clauses.append(f'header="{header_kw}"')
    if body_kw:
        clauses.append(f'body="{body_kw}"')
    if vendor and model:
        clauses.append(f'(title="{model}" || body="{vendor} {model}" || header="{model}")')
    elif model:
        clauses.append(f'(title="{model}" || body="{model}" || header="{model}")')
    elif vendor:
        clauses.append(f'(title="{vendor}" || header="{vendor}" || body="{vendor}")')
    if port_kw and port_kw.isdigit():
        clauses.append(f'port="{port_kw}"')

    fofa_query = " && ".join(clauses) if clauses else str(preset["default_fofa"])
    custom_paths = [
        str(p).strip()
        for p in (data.get("check_paths") or [])
        if str(p).strip().startswith("/")
    ]
    verify_paths = list(dict.fromkeys([*preset["check_paths"], *custom_paths]))[:12]

    return {
        "ok": True,
        "preset_id": preset["id"],
        "preset_name": preset["name"],
        "vendor": vendor,
        "model": model,
        "fofa_query": fofa_query,
        "queries_by_engine": build_multi_engine_queries(fofa_query),
        "verify_paths": verify_paths,
        "catalog": NETWORK_DEVICE_CATALOG,
    }


def _row_to_url(row: dict[str, str]) -> str:
    host = (row.get("host") or "").strip()
    ip = (row.get("ip") or "").strip()
    port = (row.get("port") or "").strip()
    proto = (row.get("protocol") or "").strip().lower()
    if host.startswith(("http://", "https://")):
        return host
    scheme = "https" if (proto == "https" or port in ("443", "8443", "4433")) else "http"
    target = host or ip
    if not target:
        return ""
    if ":" in target or not port or port in ("80", "443"):
        return f"{scheme}://{target}"
    return f"{scheme}://{target}:{port}"


def query_cyberspace_candidates_sync(
    query: str,
    *,
    engine_name: str = "",
    max_results: int = 30,
    api_key_override: str = "",
    base_url_override: str = "",
) -> dict[str, Any]:
    """仅调用测绘引擎查询匹配指纹的候选公网设备清单，在用户确认范围前不对任何设备发包。"""
    from app.engines.sync import engine_display_name, engine_search_sync, result_rows_to_dicts
    from app.settings_service import resolve_engine_base_url, resolve_engine_key, resolve_engine_name

    eng = (engine_name or resolve_engine_name(None) or "fofa").strip().lower()
    disp = engine_display_name(eng)
    api_key = (api_key_override or resolve_engine_key(eng, None) or "").strip()
    base_url = (base_url_override or resolve_engine_base_url(eng, None) or "").strip()

    clean_q = (query or "").strip()
    if not clean_q:
        return {"ok": False, "engine": eng, "error": "测绘查询语法不能为空"}
    if not api_key:
        return {
            "ok": False,
            "engine": eng,
            "query": clean_q,
            "key_missing": True,
            "error": f"尚未配置 {disp} API Key，请先在「系统与引擎配置」填入密钥后再检索测绘资产",
        }

    safe_limit = max(1, min(int(max_results or 30), 100))
    try:
        search_res = engine_search_sync(
            eng,
            api_key,
            clean_q,
            page=1,
            page_size=safe_limit,
            base_url=base_url or None,
        )
    except Exception as exc:
        return {
            "ok": False,
            "engine": eng,
            "query": clean_q,
            "error": f"{disp} 查询失败：{exc}",
        }

    rows = result_rows_to_dicts(search_res, limit=safe_limit)
    candidates: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for r in rows:
        u = _row_to_url(r)
        if not u or u in seen_urls:
            continue
        seen_urls.add(u)
        candidates.append({
            "url": u,
            "host": normalize_host(u) or r.get("ip", ""),
            "ip": r.get("ip", ""),
            "port": r.get("port", ""),
            "protocol": r.get("protocol", ""),
            "title": (r.get("title") or "")[:120],
            "domain": r.get("domain", ""),
            "org": r.get("org", ""),
        })

    return {
        "ok": True,
        "engine": eng,
        "engine_display": disp,
        "query": clean_q,
        "total_matched_in_engine": search_res.size,
        "count": len(candidates),
        "candidates": candidates,
    }


def ensure_scope_candidates_schema(db_path: str | Path | None = None) -> str:
    target_db = _resolve_db_path(db_path)
    Path(target_db).parent.mkdir(parents=True, exist_ok=True)
    conn = _gateway_connect(target_db, timeout=8.0)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS task_scope_candidates (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                url TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                port TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL DEFAULT '',
                org TEXT NOT NULL DEFAULT '',
                engine TEXT NOT NULL DEFAULT 'fofa',
                source_query TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_task_scope_candidates_task
                ON task_scope_candidates(task_id, status);
            """
        )
        conn.commit()
    finally:
        conn.close()
    return target_db


def save_task_scope_candidates(
    task_id: str,
    candidates: list[dict[str, Any]],
    *,
    engine: str = "fofa",
    query: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """将智能体或新建任务检索出的测绘资产存入待人工确认范围池（status='pending'），未确认前绝不启动发包。"""
    target_db = ensure_scope_candidates_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    added = 0
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        existing_urls = {
            str(r["url"])
            for r in conn.execute("SELECT url FROM task_scope_candidates WHERE task_id = ?", (task_id,)).fetchall()
        }
        for c in candidates[:100]:
            u = str(c.get("url") or "").strip()
            if not u or u in existing_urls:
                continue
            existing_urls.add(u)
            conn.execute(
                """
                INSERT INTO task_scope_candidates (
                    id, task_id, url, host, ip, port, title, domain, org, engine, source_query, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    uuid.uuid4().hex[:16],
                    task_id,
                    u[:500],
                    str(c.get("host") or normalize_host(u))[:255],
                    str(c.get("ip") or "")[:64],
                    str(c.get("port") or "")[:16],
                    str(c.get("title") or "")[:160],
                    str(c.get("domain") or "")[:200],
                    str(c.get("org") or "")[:200],
                    engine[:32],
                    query[:500],
                    now_iso,
                ),
            )
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "task_id": task_id, "added": added, "total_pending": len(existing_urls)}


def list_task_scope_candidates(
    task_id: str = "",
    *,
    status: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_scope_candidates_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        if not task_id:
            rows = conn.execute(
                "SELECT task_id, COUNT(*) AS cnt FROM task_scope_candidates WHERE status = 'pending' GROUP BY task_id"
            ).fetchall()
            return {
                "ok": True,
                "pending_by_task": {str(r["task_id"]): int(r["cnt"]) for r in rows},
            }

        if status:
            rows = conn.execute(
                "SELECT * FROM task_scope_candidates WHERE task_id = ? AND status = ? ORDER BY created_at ASC",
                (task_id, status),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM task_scope_candidates WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
        items = [dict(r) for r in rows]
        pending_cnt = sum(1 for it in items if it.get("status") == "pending")
        return {
            "ok": True,
            "task_id": task_id,
            "items": items,
            "count": len(items),
            "pending_count": pending_cnt,
        }
    finally:
        conn.close()


def confirm_task_scope_candidates(
    task_id: str,
    selected_urls: list[str],
    *,
    verify_paths: list[str] | None = None,
    reverse_summary: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """用户确认选中的测绘资产范围：写入任务授权域名白名单、入队 Targets/双图，并派发完整复现验证意图。"""
    clean_urls = list(dict.fromkeys(str(u).strip() for u in (selected_urls or []) if str(u).strip()))
    if not clean_urls:
        return {"ok": False, "error": "请至少勾选确认 1 个授权测试目标"}

    target_db = ensure_scope_candidates_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    confirmed_hosts = list(
        dict.fromkeys(normalize_host(u) for u in clean_urls if normalize_host(u))
    )

    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    seeded_intents = 0
    queued_targets = 0
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "tasks" not in tables:
            return {"ok": False, "error": "tasks 表不存在"}
        task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return {"ok": False, "error": f"任务不存在：{task_id}"}

        # 1. 更新候选表状态
        sel_set = set(clean_urls)
        cand_rows = conn.execute(
            "SELECT id, url, ip, org, title, status FROM task_scope_candidates WHERE task_id = ?",
            (task_id,),
        ).fetchall()
        cand_meta_by_url: dict[str, dict[str, str]] = {}
        for cr in cand_rows:
            c_url = str(cr["url"] or "")
            cand_meta_by_url[c_url] = {
                "ip": str(cr["ip"] or ""),
                "org": str(cr["org"] or ""),
                "title": str(cr["title"] or ""),
            }
            cur_st = str(cr["status"] or "")
            if c_url in sel_set:
                next_st = "confirmed"
            elif cur_st in ("confirmed", "rejected"):
                next_st = cur_st  # 保留既有结论：分批自动批准不得把已确认资产改回 rejected
            else:
                next_st = "rejected"
            if next_st != cur_st:
                conn.execute("UPDATE task_scope_candidates SET status = ? WHERE id = ?", (next_st, cr["id"]))

        # 2. 更新 tasks.manual_targets 与 program_profile.allowed_hosts（锁定测试范围，切换为已确认手动列表，不再无确认外扩）
        try:
            cur_manual = json.loads(task_row["manual_targets"] or "[]")
            if not isinstance(cur_manual, list):
                cur_manual = []
        except Exception:
            cur_manual = []
        merged_manual = list(dict.fromkeys([*(str(x) for x in cur_manual if str(x).strip()), *clean_urls]))

        task_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        prof_dict: dict[str, Any] = {}
        if "program_profile" in task_cols:
            try:
                raw_pp = task_row["program_profile"]
                prof_dict = json.loads(raw_pp) if isinstance(raw_pp, str) and raw_pp else (dict(raw_pp) if isinstance(raw_pp, dict) else {})
            except Exception:
                prof_dict = {}
            old_allowed = prof_dict.get("allowed_hosts") if isinstance(prof_dict.get("allowed_hosts"), list) else []
            prof_dict["allowed_hosts"] = list(dict.fromkeys([*old_allowed, *confirmed_hosts]))
            cat_meta = dict(prof_dict.get("category_meta") or {}) if isinstance(prof_dict.get("category_meta"), dict) else {}
            cat_meta["pipeline_stage"] = "ready"
            prof_dict["category_meta"] = cat_meta
            if not verify_paths:
                verify_paths = cat_meta.get("verify_paths") or ["/"]
            if not reverse_summary:
                reverse_summary = str(cat_meta.get("reverse_summary") or prof_dict.get("task_brief") or "")[:600]
            conn.execute(
                "UPDATE tasks SET manual_targets = ?, target_source = 'manual', program_profile = ? WHERE id = ?",
                (json.dumps(merged_manual, ensure_ascii=False), json.dumps(prof_dict, ensure_ascii=False), task_id),
            )
        else:
            conn.execute(
                "UPDATE tasks SET manual_targets = ?, target_source = 'manual' WHERE id = ?",
                (json.dumps(merged_manual, ensure_ascii=False), task_id),
            )

        # 3. 写入 targets 队列
        if "targets" in tables:
            t_cols = {r["name"] for r in conn.execute("PRAGMA table_info(targets)").fetchall()}
            existing_rows = conn.execute(
                "SELECT url, host, source FROM targets WHERE task_id = ?",
                (task_id,),
            ).fetchall()
            existing_t = {str(r["url"]) for r in existing_rows}
            existing_hs = {(str(r["host"] or ""), str(r["source"] or "")) for r in existing_rows}
            src_val = "confirmed_cyberspace"
            for u in clean_urls:
                host_val = (urlsplit(u).netloc or normalize_host(u) or u).lower()[:255]
                if u in existing_t or (host_val, src_val) in existing_hs:
                    continue
                existing_t.add(u)
                existing_hs.add((host_val, src_val))
                c_meta = cand_meta_by_url.get(u) or {}
                row_data = {
                    "id": uuid.uuid4().hex,
                    "task_id": task_id,
                    "url": u[:500],
                    "host": host_val,
                    "ip": (c_meta.get("ip") or "")[:64],
                    "org": (c_meta.get("org") or "")[:300],
                    "title": (c_meta.get("title") or "")[:500],
                    "source": src_val,
                    "school": "",
                    "priority_score": 95.0,
                    "priority_reason": "用户已确认授权测绘范围目标",
                    "status": "queued",
                    "verdict": "",
                    "retry_count": 0,
                    "dead_reason": "",
                    "last_error": "",
                    "deepen_count": 0,
                    "assigned_worker": "",
                    "created_at": now_iso,
                    "updated_at": now_iso,
                }
                valid_kv = {k: v for k, v in row_data.items() if k in t_cols}
                cols_sql = ", ".join(valid_kv.keys())
                ph_sql = ", ".join("?" for _ in valid_kv)
                conn.execute(f"INSERT INTO targets ({cols_sql}) VALUES ({ph_sql})", tuple(valid_kv.values()))
                queued_targets += 1

        # 4. 为已确认目标派发深度复现验证意图（完整复现验证，不止只读探测）
        if "exploration_intents" in tables:
            paths_hint = ", ".join((verify_paths or ["/"])[:10])
            for u in clean_urls[:25]:
                h = (normalize_host(u) or u)[:255]
                title = f"[固件/设备复现验证] 针对已确认资产 `{u}` 复现逆向接口与高危风险汇点"[:300]
                dup = conn.execute(
                    "SELECT id FROM exploration_intents WHERE task_id = ? AND title = ?",
                    (task_id, title),
                ).fetchone()
                if dup is not None:
                    continue
                hyp = (
                    f"用户已确认 `{u}` 纳入测试范围。结合固件/设备逆向提取的路由（`{paths_hint}`）与静态线索：{reverse_summary[:350]}"
                )
                direc = (
                    f"针对已确认范围目标 `{u}`，结合逆向解包出的接口路由 `{paths_hint}`、凭据线索及代码汇点，"
                    "调用 `http_request`、`access_boundary`、`session_login`、`injection_probe`、`path_probe`、"
                    "`oob_generate_token`/`oob_check` 与 `capture_evidence` 开展完整漏洞复现与实证取证（不局限于只读探活，但须遵守任务高危操作拦截护栏），确认可利用后提交 `submit_finding`。"
                )
                conn.execute(
                    """
                    INSERT INTO exploration_intents (
                        id, task_id, parent_intent_id, anchor_finding_id, target_url, host,
                        dimension, title, hypothesis, directive, priority, state,
                        assigned_worker, attempt_count, result_summary, facts, reflection,
                        created_at, updated_at
                    ) VALUES (?, ?, '', '', ?, ?, 'injection_rce', ?, ?, ?, 192.0, 'open', '', 0, '', '[]', '{}', ?, ?)
                    """,
                    (uuid.uuid4().hex, task_id, u[:500], h, title, hyp[:1000], direc[:1500], now_iso, now_iso),
                )
                seeded_intents += 1

        conn.commit()
    finally:
        conn.close()

    wb = upsert_assets_sync(
        [{"url": u, "method": "GET"} for u in clean_urls],
        task_id=task_id,
        source="confirmed_cyberspace_scope",
        db_path=target_db,
    )

    return {
        "ok": True,
        "task_id": task_id,
        "confirmed_count": len(clean_urls),
        "queued_targets": queued_targets,
        "seeded_intents": seeded_intents,
        "assets_written": int(wb.get("total_new") or 0),
    }
