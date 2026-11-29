"""小程序代码包（.wxapkg / 解包目录）结构解析与静态接口、云函数及敏感配置审计器。

核心能力：
1. 原生解析标准 `.wxapkg` 二进制归档格式（0xBE 头标记 + 大端文件索引表 + 0xED 尾标记），内存安全提取文件树；
2. 静态提取 `app-config.json` 页面路由、后端 HTTPS API 域名与完整接口契约、`wx.cloud.callFunction` 云函数名；
3. 对包内脚本与配置执行被动敏感信息脱敏扫描（AppSecret / 云厂商 AK / 连接串 / JWT）；
4. 自动将提取出的后端服务端域名与 API 接口写入全局六类资产库与任务级双图。
"""
from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from app.tools.graph_writeback import upsert_assets_sync
from app.tools.passive_scanner import mask_sensitive_sample, scan_passive_sensitive

_HTTPS_URL_RE = re.compile(r"""https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[a-zA-Z0-9_./{}:?=&%-]{0,180})?""")
_CLOUD_FN_RE = re.compile(r"""callFunction\s*\(\s*\{\s*name\s*:\s*[`"']([a-zA-Z0-9_-]{2,80})[`"']""")
_WX_APPSECRET_RE = re.compile(
    r"""(?:appSecret|secret|app_secret)\s*[:=]\s*[`"']([0-9a-fA-F]{32})[`"']"""
)
_IGNORE_PUBLIC_DOMAINS = (
    "servicewechat.com",
    "qq.com",
    "weixin.qq.com",
    "qlogo.cn",
    "w3.org",
    "localhost",
)


def unpack_wxapkg_bytes(data: bytes, *, max_files: int = 400, max_total_text_bytes: int = 8_000_000) -> dict[str, Any]:
    """在内存中解析标准 `.wxapkg` 归档字节流，提取文本文件字典 `{name: content_str}`。"""
    if len(data) < 18:
        return {"ok": False, "error": "文件体积过小，不是合法的 .wxapkg 包"}

    if data[:6] == b"V1MMWX":
        return {
            "ok": False,
            "encrypted_container": True,
            "header_magic": "V1MMWX",
            "error": "检测到客户端本地加密容器头（V1MMWX），请提供已归档解包后的标准 .wxapkg 或源码目录进行授权审计。",
        }

    first_mark, info1, index_len, body_len, last_mark = struct.unpack(">BIIIB", data[:14])
    if first_mark != 0xBE or last_mark != 0xED:
        return {
            "ok": False,
            "error": f".wxapkg 魔数校验失败（first=0x{first_mark:02X}, last=0x{last_mark:02X}，期望 0xBE/0xED）",
        }

    pos = 14
    if pos + 4 > len(data):
        return {"ok": False, "error": ".wxapkg 索引区损坏"}
    (file_count,) = struct.unpack(">I", data[pos : pos + 4])
    pos += 4

    entries: list[dict[str, Any]] = []
    text_files: dict[str, str] = {}
    collected_bytes = 0
    text_exts = (".js", ".json", ".wxml", ".html", ".wxss", ".wxs")

    for _ in range(min(file_count, max_files)):
        if pos + 4 > len(data):
            break
        (name_len,) = struct.unpack(">I", data[pos : pos + 4])
        pos += 4
        if name_len <= 0 or name_len > 1024 or pos + name_len + 8 > len(data):
            break
        raw_name = data[pos : pos + name_len].decode("utf-8", errors="replace")
        pos += name_len
        offset, size = struct.unpack(">II", data[pos : pos + 8])
        pos += 8
        entries.append({"name": raw_name, "offset": offset, "size": size})

        if offset + size <= len(data) and raw_name.lower().endswith(text_exts) and collected_bytes < max_total_text_bytes:
            slice_bytes = data[offset : offset + min(size, 1_500_000)]
            text_files[raw_name] = slice_bytes.decode("utf-8", errors="replace")
            collected_bytes += len(slice_bytes)

    return {
        "ok": True,
        "info1": info1,
        "index_len": index_len,
        "body_len": body_len,
        "file_count": file_count,
        "entries": entries,
        "text_files": text_files,
    }


def _audit_text_bundle(
    text_files: dict[str, str],
    *,
    task_id: str = "",
    allowed_roots: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    pages: list[str] = []
    api_urls: list[str] = []
    cloud_functions: list[str] = []
    passive_alerts: list[dict[str, Any]] = []

    for fname, content in text_files.items():
        if fname.endswith("app-config.json") or fname.endswith("app.json"):
            try:
                cfg = json.loads(content)
                if isinstance(cfg, dict) and isinstance(cfg.get("pages"), list):
                    for pg in cfg["pages"][:100]:
                        if str(pg).strip() and str(pg) not in pages:
                            pages.append(str(pg))
            except Exception:
                pass

        for u in _HTTPS_URL_RE.findall(content):
            u_clean = u.rstrip(").,;'\"")
            if any(ig in u_clean.lower() for ig in _IGNORE_PUBLIC_DOMAINS):
                continue
            if u_clean not in api_urls:
                api_urls.append(u_clean)

        for fn in _CLOUD_FN_RE.findall(content):
            if fn not in cloud_functions:
                cloud_functions.append(fn)

        for secret_val in _WX_APPSECRET_RE.findall(content):
            passive_alerts.append({
                "kind": "miniprogram_appsecret",
                "label": "疑似硬编码小程序 AppSecret",
                "severity": "critical",
                "count": 1,
                "masked_samples": [mask_sensitive_sample(secret_val)],
                "source_file": fname,
            })

        for al in scan_passive_sensitive(content[:64_000], url=fname):
            if len(passive_alerts) < 30:
                passive_alerts.append({**al, "source_file": fname})

    assets_in = [{"url": u, "method": "GET"} for u in api_urls[:100]]
    writeback = {"total_new": 0}
    if assets_in:
        writeback = upsert_assets_sync(
            assets_in,
            task_id=task_id,
            source="miniprogram_audit",
            allowed_roots=allowed_roots,
            db_path=db_path,
        )

    return {
        "pages_count": len(pages),
        "pages": pages[:50],
        "api_urls_count": len(api_urls),
        "api_urls": api_urls[:80],
        "cloud_functions": cloud_functions[:40],
        "passive_alerts": passive_alerts[:30],
        "asset_writeback": writeback,
    }


def audit_miniprogram_bytes(
    data: bytes,
    *,
    filename: str = "package.wxapkg",
    task_id: str = "",
    allowed_roots: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """对上传或读取的 `.wxapkg` 字节流执行解包与静态契约/密钥审计。"""
    unpacked = unpack_wxapkg_bytes(data)
    if not unpacked.get("ok"):
        return unpacked
    audit = _audit_text_bundle(
        unpacked["text_files"],
        task_id=task_id,
        allowed_roots=allowed_roots,
        db_path=db_path,
    )
    return {
        "ok": True,
        "filename": filename,
        "file_count": unpacked["file_count"],
        "sample_files": [e["name"] for e in unpacked["entries"][:40]],
        **audit,
    }


def audit_miniprogram_path(
    target_path: str | Path,
    *,
    task_id: str = "",
    allowed_roots: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """对工作区内的 `.wxapkg` 文件或已解包源码目录执行静态接口与密钥审计。"""
    p = Path(target_path)
    if not p.exists():
        return {"ok": False, "error": f"路径不存在: {target_path}"}

    if p.is_file():
        data = p.read_bytes()
        return audit_miniprogram_bytes(
            data,
            filename=p.name,
            task_id=task_id,
            allowed_roots=allowed_roots,
            db_path=db_path,
        )

    text_exts = {".js", ".json", ".wxml", ".html", ".wxs"}
    text_files: dict[str, str] = {}
    for fp in sorted(p.rglob("*")):
        if len(text_files) >= 300:
            break
        if fp.is_file() and fp.suffix.lower() in text_exts and fp.stat().st_size <= 2_000_000:
            rel = str(fp.relative_to(p)).replace("\\", "/")
            text_files[rel] = fp.read_text(encoding="utf-8", errors="replace")

    if not text_files:
        return {"ok": False, "error": "目录中未找到可审计的小程序脚本或配置文件"}

    audit = _audit_text_bundle(
        text_files,
        task_id=task_id,
        allowed_roots=allowed_roots,
        db_path=db_path,
    )
    return {
        "ok": True,
        "filename": p.name,
        "file_count": len(text_files),
        "sample_files": list(text_files.keys())[:40],
        **audit,
    }
