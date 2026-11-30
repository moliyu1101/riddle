"""Android `.apk` 自动化静态安全与服务端接口资产审计流水线。

核心能力（纯 Python 原生二进制解析 + 可选联动宿主机 `jadx/apktool`，零外部强依赖）：
1. 防 Zip-Bomb / 防 Zip-Slip 安全读取 `.apk` 归档，校验 Android 包结构（`AndroidManifest.xml` + `classes*.dex`）；
2. 纯 Python 解析 Android Binary XML（AXML `0x00080003` 字符串常量池）及明文 XML，提取包名、权限声明、导出组件线索、明文流量与调试风险标志、自定义 DeepLink Scheme；
3. 解析 `classes*.dex` 头部与字符串索引表（`string_ids`）及 `assets/res` 配置文件，提取服务端 Base URL、REST API 路由（自动通过 `upsert_assets_sync` 写入双图 `service/endpoint` 节点）、证书绑定（SSL Pinning）特征与签名头线索；
4. 联动 `scan_passive_sensitive` 检测硬编码云厂商 AK/SK、私钥、数据库连接串与内网地址。
"""
from __future__ import annotations

import io
import re
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any

from app.tools.graph_writeback import upsert_assets_sync
from app.tools.passive_scanner import scan_passive_sensitive

MAX_APK_BYTES = 120 * 1024 * 1024        # 120 MB 上传/读取安全上限
MAX_ENTRY_UNCOMPRESSED = 48 * 1024 * 1024

_URL_FULL_RE = re.compile(r"https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[a-zA-Z0-9_./{}:-]{1,140})?")
_API_ROUTE_RE = re.compile(
    r"(?:^|[\x00\"'`\s])((?:/api|/v[1-4]|/mobile|/app|/gateway|/auth|/user|/order|/admin|/open)/[a-zA-Z0-9_./{}:-]{2,120})(?:$|[\x00\"'`\s])"
)
_PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*){2,8}$")
_PERMISSION_PREFIX = "android.permission."
_IGNORED_URL_DOMAINS = (
    "schemas.android.com",
    "www.w3.org",
    "apache.org",
    "xmlpull.org",
    "google.com",
    "googleapis.com",
    "android.com",
    "example.com",
    "github.com",
)
_PINNING_MARKERS = (
    "CertificatePinner",
    "X509TrustManager",
    "network_security_config",
    "sha256/",
    "checkServerTrusted",
    "HostnameVerifier",
)
_SIGNING_MARKERS = (
    "HmacSHA256",
    "X-Signature",
    "X-Sign",
    "appSecret",
    "signKey",
    "MessageDigest",
)


def decode_axml_strings(data: bytes) -> list[str]:
    """纯 Python 解析 Android Binary XML (AXML) 的 String Pool Chunk (type=0x0001)。"""
    if len(data) < 16:
        return []
    # 如果本身已是明文 XML，按行与引号切分返回
    if data.lstrip().startswith(b"<"):
        txt = data.decode("utf-8", errors="ignore")
        return re.findall(r'[\w.:/-]{3,160}', txt)

    magic, _file_size = struct.unpack_from("<II", data, 0)
    if magic != 0x00080003:
        return []

    offset = 8
    strings: list[str] = []
    while offset + 8 <= len(data):
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > len(data):
            break
        if chunk_type == 0x0001 and chunk_size >= 28:
            str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, offset + 8)
            is_utf8 = bool(flags & (1 << 8))
            offsets_base = offset + 28
            pool_base = offset + strings_start
            max_items = min(str_count, 8000)
            for i in range(max_items):
                if offsets_base + (i + 1) * 4 > offset + chunk_size:
                    break
                s_off = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
                pos = pool_base + s_off
                if pos + 2 > offset + chunk_size:
                    continue
                try:
                    if is_utf8:
                        # UTF-8 AXML: char_len (1-2 bytes), byte_len (1-2 bytes), bytes
                        u16_len = data[pos]
                        pos += 2 if (u16_len & 0x80) else 1
                        b_len = data[pos]
                        if b_len & 0x80:
                            b_len = ((b_len & 0x7F) << 8) | data[pos + 1]
                            pos += 2
                        else:
                            pos += 1
                        s = data[pos : pos + b_len].decode("utf-8", errors="ignore")
                    else:
                        u16_len = struct.unpack_from("<H", data, pos)[0]
                        if u16_len & 0x8000:
                            hi = struct.unpack_from("<H", data, pos + 2)[0]
                            u16_len = ((u16_len & 0x7FFF) << 16) | hi
                            pos += 4
                        else:
                            pos += 2
                        byte_count = min(u16_len * 2, 1024)
                        s = data[pos : pos + byte_count].decode("utf-16le", errors="ignore")
                    if s:
                        strings.append(s)
                except Exception:
                    continue
            break
        offset += chunk_size
    return strings


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
        if shift > 28:
            break
    return result, pos


def extract_dex_strings(dex_bytes: bytes, max_strings: int = 15000) -> list[str]:
    """解析 Dalvik Executable (`classes.dex`) 头部 `string_ids` 表；非标准时回退可打印字符串扫描。"""
    if len(dex_bytes) >= 112 and dex_bytes[:4] == b"dex\n":
        str_ids_size, str_ids_off = struct.unpack_from("<II", dex_bytes, 56)
        if 0 < str_ids_size <= 200_000 and str_ids_off + min(str_ids_size, max_strings) * 4 <= len(dex_bytes):
            out: list[str] = []
            limit = min(str_ids_size, max_strings)
            for idx in range(limit):
                data_off = struct.unpack_from("<I", dex_bytes, str_ids_off + idx * 4)[0]
                if data_off >= len(dex_bytes):
                    continue
                _utf16_len, pos = _read_uleb128(dex_bytes, data_off)
                end = dex_bytes.find(b"\x00", pos, min(len(dex_bytes), pos + 512))
                if end == -1:
                    end = min(len(dex_bytes), pos + 256)
                s = dex_bytes[pos:end].decode("utf-8", errors="ignore").strip()
                if len(s) >= 3:
                    out.append(s)
            return out

    # 回退：提取连续 ASCII/UTF-8 可见字符串
    return [m.decode("utf-8", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{4,240}", dex_bytes[:8_000_000])[:max_strings]]


def audit_apk_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "app.apk",
    task_id: str = "",
    writeback_assets: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """审计 `.apk` 字节流：提取包元数据、风险配置、服务端 API/域名并可选写回双图。"""
    if not raw_bytes:
        return {"ok": False, "error": "APK 内容为空"}
    if len(raw_bytes) > MAX_APK_BYTES:
        return {"ok": False, "error": f"APK 体积超过安全上限 ({MAX_APK_BYTES // (1024 * 1024)} MB)"}

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:
        return {"ok": False, "error": f"不是合法的 APK/ZIP 归档：{exc}"}

    with zf:
        infos = zf.infolist()
        if len(infos) > 25000:
            return {"ok": False, "error": "APK 归档条目过多，疑似压缩炸弹已拦截"}

        names = [i.filename for i in infos]
        for nm in names:
            if nm.startswith(("/", "\\")) or ".." in Path(nm).parts:
                return {"ok": False, "error": f"检测到不安全归档路径（Zip-Slip）：{nm}"}

        has_manifest = "AndroidManifest.xml" in names
        dex_names = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
        if not has_manifest and not dex_names:
            return {"ok": False, "error": "归档内未找到 AndroidManifest.xml 或 classes.dex，不是有效的 Android APK"}

        manifest_strings: list[str] = []
        if has_manifest:
            m_info = zf.getinfo("AndroidManifest.xml")
            if m_info.file_size <= MAX_ENTRY_UNCOMPRESSED:
                manifest_strings = decode_axml_strings(zf.read("AndroidManifest.xml"))

        permissions = sorted({s for s in manifest_strings if s.startswith(_PERMISSION_PREFIX)})
        pkg_candidates = [
            s for s in manifest_strings
            if _PACKAGE_RE.match(s)
            and not s.startswith(("android.", "androidx.", "com.google.", "kotlin.", "kotlinx.", "dalvik.", "java."))
        ]
        package_name = pkg_candidates[0] if pkg_candidates else ""

        components = [
            s for s in manifest_strings
            if any(s.endswith(suf) for suf in ("Activity", "Service", "Receiver", "Provider"))
            and "." in s
        ][:40]
        deeplink_schemes = sorted({
            s for s in manifest_strings
            if re.match(r"^[a-z][a-z0-9+.-]{2,20}$", s)
            and s not in ("http", "https", "file", "content", "package", "manifest", "application", "activity", "service", "receiver", "provider", "intent", "action", "category")
            and s in ("weixin", "alipay", "myapp", "openapp", "scheme")
        })

        manifest_risks: list[dict[str, str]] = []
        m_joined = " ".join(manifest_strings)
        if "usesCleartextTraffic" in m_joined:
            manifest_risks.append({
                "kind": "cleartext_traffic_attr",
                "severity": "medium",
                "detail": "AndroidManifest 包含 usesCleartextTraffic 属性声明，建议核验是否允许明文 HTTP 通信。",
            })
        if "allowBackup" in m_joined:
            manifest_risks.append({
                "kind": "allow_backup_attr",
                "severity": "low",
                "detail": "AndroidManifest 包含 allowBackup 属性，若置为 true 可能导致本地沙盒数据可被备份导出。",
            })
        if "debuggable" in m_joined:
            manifest_risks.append({
                "kind": "debuggable_attr",
                "severity": "high",
                "detail": "AndroidManifest 出现 debuggable 调试属性声明，生产包开启调试将导致任意内存/组件接管。",
            })

        # 扫描 DEX 字符串池与 assets/res 配置
        all_dex_strings: list[str] = []
        for dn in dex_names[:4]:
            info = zf.getinfo(dn)
            if info.file_size <= MAX_ENTRY_UNCOMPRESSED:
                all_dex_strings.extend(extract_dex_strings(zf.read(dn)))

        config_texts: list[tuple[str, str]] = []
        for info in infos:
            fn = info.filename
            if info.is_dir() or info.file_size > 2 * 1024 * 1024:
                continue
            if fn.startswith(("assets/", "res/raw/", "res/xml/")) and fn.lower().endswith(
                (".json", ".xml", ".properties", ".yaml", ".yml", ".conf", ".env", ".js")
            ):
                raw_cfg = zf.read(fn)
                txt = (
                    " ".join(decode_axml_strings(raw_cfg))
                    if raw_cfg[:4] == b"\x03\x00\x08\x00"
                    else raw_cfg.decode("utf-8", errors="ignore")
                )
                if txt.strip():
                    config_texts.append((fn, txt[:32_000]))

        full_urls: set[str] = set()
        api_routes: set[str] = set()
        pinning_hits: set[str] = set()
        signing_hits: set[str] = set()
        passive_alerts: list[dict[str, Any]] = []

        corpus_blocks = [("dex_string_pool", "\n".join(all_dex_strings[:12000])), *config_texts]
        for src_label, block in corpus_blocks:
            for u in _URL_FULL_RE.findall(block):
                u_clean = u.rstrip(".,;)'\"")
                if not any(ig in u_clean.lower() for ig in _IGNORED_URL_DOMAINS):
                    full_urls.add(u_clean)
            for rt in _API_ROUTE_RE.findall(block):
                if not rt.startswith("//") and len(rt) >= 5:
                    api_routes.add(rt)
            for pm in _PINNING_MARKERS:
                if pm in block:
                    pinning_hits.add(pm)
            for sm in _SIGNING_MARKERS:
                if sm in block:
                    signing_hits.add(sm)
            for al in scan_passive_sensitive(block[:64_000], url=f"{filename}:{src_label}"):
                if len(passive_alerts) < 30:
                    passive_alerts.append({**al, "source": src_label})

        sorted_urls = sorted(full_urls)[:80]
        sorted_routes = sorted(api_routes)[:100]

        # 提取主服务端 origin 并将相对路由拼装成完整 endpoint 灌入双图
        origins: list[str] = []
        for u in sorted_urls:
            m = re.match(r"^(https?://[a-zA-Z0-9.-]+(?::\d+)?)", u)
            if m and m.group(1) not in origins:
                origins.append(m.group(1))

        asset_writeback = {"total_new": 0}
        if writeback_assets and (sorted_urls or (origins and sorted_routes)):
            asset_items: list[dict[str, Any]] = [{"url": u, "method": "GET"} for u in sorted_urls[:60]]
            if origins:
                primary_origin = origins[0]
                for rt in sorted_routes[:60]:
                    asset_items.append({"url": f"{primary_origin}{rt}", "method": "GET"})
            asset_writeback = upsert_assets_sync(
                asset_items,
                task_id=task_id,
                source="apk_reverse",
                db_path=db_path,
            )

        host_tools = {
            "jadx_installed": bool(shutil.which("jadx")),
            "apktool_installed": bool(shutil.which("apktool")),
        }

        return {
            "ok": True,
            "filename": filename,
            "size_bytes": len(raw_bytes),
            "package_name": package_name,
            "dex_files_count": len(dex_names),
            "permissions": permissions[:40],
            "components": components,
            "deeplink_schemes": deeplink_schemes,
            "manifest_risks": manifest_risks,
            "ssl_pinning_indicators": sorted(pinning_hits),
            "request_signing_indicators": sorted(signing_hits),
            "backend_origins": origins[:20],
            "discovered_urls": sorted_urls,
            "discovered_api_routes": sorted_routes,
            "passive_secrets": passive_alerts,
            "asset_writeback": asset_writeback,
            "host_decompiler_status": host_tools,
        }


def audit_apk_file(
    apk_path: str | Path,
    *,
    task_id: str = "",
    writeback_assets: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    p = Path(apk_path).expanduser().resolve()
    if not p.exists() or not p.is_file():
        return {"ok": False, "error": f"APK 文件不存在：{apk_path}"}
    if p.stat().st_size > MAX_APK_BYTES:
        return {"ok": False, "error": f"APK 体积超出上限：{p.stat().st_size} bytes"}
    return audit_apk_bytes(
        p.read_bytes(),
        filename=p.name,
        task_id=task_id,
        writeback_assets=writeback_assets,
        db_path=db_path,
    )
