"""新建任务草稿附件暂存与实时静态解包审计 + 任务模板管理 + 创建后双图/意图联动绑定。

核心能力：
1. `stage_task_attachment`：在新建任务抽屉上传 `.apk`、`.wxapkg`、源码 `.zip`、OpenAPI `.json`、
   SourceMap `.map` 或页面截图 `.png/.jpg/.webp` 时，将文件安全落盘至 `data/task_attachments/<draft_id>/`，
   并立即执行对应的纯静态/无害审计，返回提取出的后端域名/URL、接口数、敏感配置告警与绝对路径摘要；
2. `bind_draft_to_task`：任务创建落库后，将草稿附件提取的端点灌入该任务双图，将白盒源码汇点与客户端高价值接口
   自动转化为 `ExplorationIntent` 前沿探索意图，并支持合并关联企业资产范围（`company_ids`）与前序任务目标（`source_task_ids`）；
3. `list_task_templates` / `upsert_task_template` / `delete_task_template`：内置实用预设与用户自定义任务模板持久化。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.db.session import DB_PATH
from app.fusion.scope_guard import normalize_host
from app.tools.apk_auditor import MAX_APK_BYTES, audit_apk_bytes
from app.tools.contract_auditor import parse_openapi_spec, parse_sourcemap_text
from app.tools.firmware_auditor import (
    MAX_FIRMWARE_BYTES,
    audit_firmware_bytes,
    confirm_task_scope_candidates,
    query_cyberspace_candidates_sync,
    save_task_scope_candidates,
)
from app.tools.graph_writeback import upsert_assets_sync
from app.tools.miniprogram_auditor import audit_miniprogram_bytes
from app.tools.passive_scanner import scan_passive_sensitive
from app.tools.vision_inspector import (
    MAX_VISION_IMAGE_BYTES,
    check_vision_prompt_compliance,
    inspect_image_metadata,
    inspect_visual_evidence_sync,
)
from app.tools.whitebox_auditor import audit_whitebox_and_seed_intents, audit_whitebox_zip_bytes

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,64}$")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9_.\-\u4e00-\u9fff]+")
MAX_ATTACHMENT_BYTES = MAX_FIRMWARE_BYTES  # 128 MB
_FIRMWARE_EXTS = (".bin", ".img", ".trx", ".chk", ".fw", ".rom", ".squashfs", ".cpio", ".tar", ".tgz", ".gz", ".uimage")

from app.fusion.pojun_task_templates import POJUN_TASK_TEMPLATES

BUILTIN_TASK_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "tpl_builtin_web_api",
        "name": "Web 与 API 挖掘",
        "builtin": True,
        "description": "面向授权 Web 站点、API 契约与源码包开展多智能体双轨挖掘与深度越权验证。",
        "config": {
            "task_category": "web_src",
            "src_type": "enterprise",
            "track_mode": "hybrid",
            "target_source": "both",
            "engine": "fofa",
            "vuln_types": ["未授权访问", "逻辑越权", "SQL注入", "SSRF/XXE", "RCE"],
            "concurrency": 4,
            "deepen_cap": 3,
            "guard_ops": ["db_dump", "db_delete", "dos", "webshell"],
            "src_rules": "严禁脱库、删库、压测及落盘后门；复现验证保留完整请求与响应证据。",
        },
    },
    {
        "id": "tpl_builtin_mobile_app",
        "name": "移动 APP 逆向与服务端挖掘",
        "builtin": True,
        "description": "上传 .apk 安装包自动逆向提取后端域名、API 接口与硬编码凭据，交由智能体开展服务端漏洞复现。",
        "config": {
            "task_category": "mobile_app",
            "src_type": "enterprise",
            "track_mode": "hybrid",
            "target_source": "manual",
            "engine": "",
            "vuln_types": ["未授权访问", "逻辑越权", "信息泄露", "SQL注入"],
            "concurrency": 3,
            "deepen_cap": 3,
            "guard_ops": ["db_dump", "db_delete", "dos", "webshell"],
            "src_rules": "结合客户端逆向提取的接口路由与签名特征开展完整服务端鉴权与参数漏洞复现。",
        },
    },
    {
        "id": "tpl_builtin_miniprogram",
        "name": "微信小程序解包与接口挖掘",
        "builtin": True,
        "description": "上传 .wxapkg 代码包自动解包还原页面路由、云函数与后端接口，由智能体执行越权与未授权复现。",
        "config": {
            "task_category": "miniprogram",
            "src_type": "enterprise",
            "track_mode": "hybrid",
            "target_source": "manual",
            "engine": "",
            "vuln_types": ["未授权访问", "逻辑越权", "信息泄露"],
            "concurrency": 3,
            "deepen_cap": 3,
            "guard_ops": ["db_dump", "db_delete", "dos", "webshell"],
            "src_rules": "重点验证小程序接口身份冒用、未授权数据读写与云函数权限边界。",
        },
    },
    {
        "id": "tpl_builtin_firmware_device",
        "name": "固件与网络设备逆向复现",
        "builtin": True,
        "description": "上传固件/设备包逆向提取指纹与风险汇点，经测绘检索并由用户确认目标范围后开展完整漏洞复现验证。",
        "config": {
            "task_category": "firmware_device",
            "src_type": "enterprise",
            "track_mode": "hybrid",
            "target_source": "manual",
            "engine": "fofa",
            "vuln_types": ["未授权访问", "认证绕过/弱口令", "RCE", "任意文件读取", "信息泄露"],
            "concurrency": 3,
            "deepen_cap": 3,
            "guard_ops": ["db_dump", "db_delete", "dos", "webshell"],
            "src_rules": "仅对人工确认纳入测试范围的设备开展漏洞复现验证，禁止破坏设备可用性或篡改业务配置。",
        },
    },
    *POJUN_TASK_TEMPLATES,
]


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def _attachments_base_dir(db_path: str | Path | None = None) -> Path:
    base = Path(_resolve_db_path(db_path)).resolve().parent / "task_attachments"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _sanitize_draft_id(raw: str) -> str:
    cleaned = (raw or "").strip()
    if _SAFE_ID_RE.match(cleaned):
        return cleaned
    return f"draft_{uuid.uuid4().hex[:16]}"


def _sanitize_filename(raw: str) -> str:
    name = Path(raw or "attachment.bin").name
    cleaned = _SAFE_FILENAME_RE.sub("_", name).strip("._")
    return (cleaned or "attachment.bin")[:120]


def ensure_task_templates_schema(db_path: str | Path | None = None) -> str:
    target_db = _resolve_db_path(db_path)
    Path(target_db).parent.mkdir(parents=True, exist_ok=True)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS task_templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                config_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()
    return target_db


def list_task_templates(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    target_db = ensure_task_templates_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    custom: list[dict[str, Any]] = []
    try:
        rows = conn.execute("SELECT * FROM task_templates ORDER BY updated_at DESC LIMIT 100").fetchall()
        for r in rows:
            try:
                cfg = json.loads(r["config_json"] or "{}")
            except Exception:
                cfg = {}
            custom.append({
                "id": str(r["id"]),
                "name": str(r["name"]),
                "builtin": False,
                "description": str(r["description"] or ""),
                "config": cfg if isinstance(cfg, dict) else {},
                "updated_at": str(r["updated_at"]),
            })
    finally:
        conn.close()
    return [*BUILTIN_TASK_TEMPLATES, *custom]


def upsert_task_template(
    data: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    name = str(data.get("name") or "").strip()[:80]
    if not name:
        raise ValueError("模板名称不能为空")
    desc = str(data.get("description") or "").strip()[:300]
    cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    raw_id = str(data.get("id") or "").strip()
    if raw_id.startswith("tpl_builtin_"):
        raw_id = ""
    tpl_id = raw_id or f"tpl_{uuid.uuid4().hex[:14]}"
    now_iso = datetime.now(timezone.utc).isoformat()

    target_db = ensure_task_templates_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            INSERT INTO task_templates (id, name, description, config_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                config_json = excluded.config_json,
                updated_at = excluded.updated_at
            """,
            (tpl_id, name, desc, json.dumps(cfg, ensure_ascii=False), now_iso, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "id": tpl_id,
        "name": name,
        "builtin": False,
        "description": desc,
        "config": cfg,
        "updated_at": now_iso,
    }


def delete_task_template(template_id: str, *, db_path: str | Path | None = None) -> dict[str, Any]:
    if str(template_id).startswith("tpl_builtin_"):
        raise ValueError("系统内置预设模板不可删除")
    target_db = ensure_task_templates_schema(db_path)
    conn = _gateway_connect(target_db, timeout=6.0)
    try:
        cur = conn.execute("DELETE FROM task_templates WHERE id = ?", (template_id,))
        conn.commit()
        if cur.rowcount == 0:
            return {"ok": False, "error": "模板不存在"}
        return {"ok": True, "deleted": template_id}
    finally:
        conn.close()


def _extract_origin_urls(urls: list[str], limit: int = 30) -> list[str]:
    origins: list[str] = []
    for u in urls:
        s = str(u or "").strip()
        if not s.startswith(("http://", "https://")):
            continue
        p = urlsplit(s)
        if not p.netloc:
            continue
        orig = f"{p.scheme}://{p.netloc}"
        if orig not in origins:
            origins.append(orig)
        if len(origins) >= limit:
            break
    return origins


def stage_task_attachment(
    raw_bytes: bytes,
    *,
    filename: str,
    draft_id: str = "",
    base_url_hint: str = "",
    category_hint: str = "",
    vendor_hint: str = "",
    model_hint: str = "",
    defer_reverse: bool = False,
    run_vision: bool = False,
    vision_question: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """暂存新建任务上传的附件；当 defer_reverse=True 时仅快速保存文件，把逆向解包与测绘全权交给任务启动后的多智能体流水线执行。"""
    if not raw_bytes:
        return {"ok": False, "error": "上传附件为空"}
    if len(raw_bytes) > MAX_ATTACHMENT_BYTES:
        return {"ok": False, "error": "上传附件超出 128MB 安全体积上限"}

    safe_draft = _sanitize_draft_id(draft_id)
    safe_name = _sanitize_filename(filename)
    draft_dir = (_attachments_base_dir(db_path) / safe_draft).resolve()
    draft_dir.mkdir(parents=True, exist_ok=True)

    att_id = uuid.uuid4().hex[:12]
    stored_file = (draft_dir / f"{att_id[:6]}_{safe_name}").resolve()
    stored_file.write_bytes(raw_bytes)

    lower_name = safe_name.lower()
    suffix = Path(lower_name).suffix
    is_tar_gz = lower_name.endswith(".tar.gz")
    kind = "file"
    if suffix == ".apk":
        kind = "apk"
    elif suffix == ".wxapkg":
        kind = "wxapkg"
    elif is_tar_gz or suffix in _FIRMWARE_EXTS or (category_hint in ("firmware_device", "firmware") and suffix in (".zip", ".cfg", ".conf")):
        kind = "firmware"
    elif suffix == ".zip":
        kind = "source_zip"
    elif suffix in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        kind = "image"

    if defer_reverse:
        summary = f"已挂载 `{safe_name}`，任务启动后由逆向智能体自动解包并提取资产/指纹"
        markdown_bullet = f"- `{stored_file}` — {summary}"
        manifest_path = draft_dir / "manifest.json"
        existing_items: list[dict[str, Any]] = []
        if manifest_path.is_file():
            try:
                existing_items = json.loads(manifest_path.read_text(encoding="utf-8")).get("items", [])
            except Exception:
                existing_items = []
        rec = {
            "attachment_id": att_id,
            "draft_id": safe_draft,
            "filename": safe_name,
            "size_bytes": len(raw_bytes),
            "kind": kind,
            "staged_path": str(stored_file),
            "extract_dir": "",
            "extracted_targets": [],
            "extracted_endpoints": [],
            "synthesized_queries": {},
            "verify_paths": [],
            "routes_count": 0,
            "risks_count": 0,
            "summary": summary,
            "markdown_bullet": markdown_bullet,
            "deferred": True,
        }
        existing_items.append(rec)
        manifest_path.write_text(
            json.dumps({"draft_id": safe_draft, "items": existing_items}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return {"ok": True, **rec, "audit_detail": {}}
    extracted_targets: list[str] = []
    extracted_endpoints: list[dict[str, str]] = []
    synthesized_queries: dict[str, str] = {}
    verify_paths: list[str] = []
    routes_count = 0
    risks_count = 0
    summary = f"已暂存测试附件 {safe_name}（{len(raw_bytes)} 字节）"
    audit_detail: dict[str, Any] = {}
    extract_dir_str = ""

    if is_tar_gz or suffix in _FIRMWARE_EXTS or (category_hint in ("firmware_device", "firmware") and suffix in (".zip", ".cfg", ".conf")):
        kind = "firmware"
        fw_res = audit_firmware_bytes(
            raw_bytes,
            filename=safe_name,
            vendor_hint=vendor_hint,
            model_hint=model_hint,
        )
        if not fw_res.get("ok"):
            return {"ok": False, "error": fw_res.get("error") or "固件/设备包解析失败"}
        synthesized_queries = dict(fw_res.get("queries_by_engine") or {})
        verify_paths = list(fw_res.get("verify_paths") or [])
        routes_count = int(fw_res.get("routes_count") or 0)
        risks_count = len(fw_res.get("review_points") or []) + len(fw_res.get("passive_secrets") or [])
        srvs = ", ".join(fw_res.get("web_servers") or []) or "嵌入式 Web"
        summary = (
            f"固件/设备逆向（{srvs}）：识别容器头 {len(fw_res.get('embedded_headers') or [])} 处、"
            f"管理路由 {routes_count} 条、风险汇点 {risks_count} 项，已合成测绘指纹语法"
        )
        audit_detail = fw_res

    elif suffix == ".apk":
        kind = "apk"
        apk_res = audit_apk_bytes(
            raw_bytes,
            filename=safe_name,
            task_id="",
            writeback_assets=False,
            db_path=db_path,
        )
        if not apk_res.get("ok"):
            return {"ok": False, "error": apk_res.get("error") or "APK 静态解包失败"}
        origins = list(apk_res.get("backend_origins") or [])
        disc_urls = list(apk_res.get("discovered_urls") or [])
        api_routes = list(apk_res.get("discovered_api_routes") or [])
        extracted_targets = list(dict.fromkeys([*origins, *_extract_origin_urls(disc_urls)]))[:30]
        for u in disc_urls[:120]:
            extracted_endpoints.append({"url": u, "method": "GET"})
        if origins and api_routes:
            primary_orig = origins[0].rstrip("/")
            for rt in api_routes[:80]:
                if str(rt).startswith("/"):
                    extracted_endpoints.append({"url": f"{primary_orig}{rt}", "method": "GET"})
        routes_count = len(disc_urls) + len(api_routes)
        risks_count = len(apk_res.get("manifest_risks") or []) + len(apk_res.get("passive_secrets") or [])
        pkg = apk_res.get("package_name") or "未声明包名"
        summary = (
            f"Android APK ({pkg})：提取后端域名 {len(extracted_targets)} 个、"
            f"接口/路由 {routes_count} 条、安全配置与密钥告警 {risks_count} 项"
        )
        audit_detail = {
            "package_name": pkg,
            "dex_files_count": apk_res.get("dex_files_count", 0),
            "backend_origins": origins[:20],
            "discovered_urls": disc_urls[:40],
            "discovered_api_routes": api_routes[:40],
            "ssl_pinning_indicators": apk_res.get("ssl_pinning_indicators", []),
            "manifest_risks": apk_res.get("manifest_risks", [])[:15],
            "passive_secrets": apk_res.get("passive_secrets", [])[:15],
        }

    elif suffix == ".wxapkg":
        kind = "wxapkg"
        wx_res = audit_miniprogram_bytes(raw_bytes, filename=safe_name, task_id="", db_path=db_path)
        if not wx_res.get("ok"):
            return {"ok": False, "error": wx_res.get("error") or ".wxapkg 解包失败"}
        api_urls = list(wx_res.get("api_urls") or [])
        extracted_targets = _extract_origin_urls(api_urls, limit=30)
        for u in api_urls[:100]:
            extracted_endpoints.append({"url": u, "method": "GET"})
        routes_count = int(wx_res.get("api_urls_count") or 0) + int(wx_res.get("pages_count") or 0)
        risks_count = len(wx_res.get("passive_alerts") or [])
        summary = (
            f"小程序包 ({wx_res.get('file_count', 0)} 个文件)：提取后端域名 {len(extracted_targets)} 个、"
            f"API {wx_res.get('api_urls_count', 0)} 条、页面 {wx_res.get('pages_count', 0)} 个、"
            f"云函数 {len(wx_res.get('cloud_functions') or [])} 个、敏感告警 {risks_count} 项"
        )
        audit_detail = {
            "pages": (wx_res.get("pages") or [])[:30],
            "api_urls": api_urls[:40],
            "cloud_functions": (wx_res.get("cloud_functions") or [])[:25],
            "passive_alerts": (wx_res.get("passive_alerts") or [])[:15],
        }

    elif suffix == ".zip":
        kind = "source_zip"
        extract_dir = (draft_dir / f"src_{att_id}").resolve()
        extract_dir_str = str(extract_dir)
        wb_res = audit_whitebox_zip_bytes(
            raw_bytes,
            extract_dir,
            base_url=base_url_hint,
            task_id="",
            seed_intents=False,
            db_path=db_path,
        )
        if not wb_res.get("ok"):
            return {"ok": False, "error": wb_res.get("error") or "源码 ZIP 审计失败"}
        routes = list(wb_res.get("routes") or [])
        sinks = list(wb_res.get("sinks") or [])
        routes_count = len(routes)
        risks_count = len(sinks) + len(wb_res.get("passive_alerts") or [])
        if base_url_hint.strip():
            clean_b = base_url_hint.strip().rstrip("/")
            if not clean_b.startswith(("http://", "https://")):
                clean_b = f"https://{clean_b}"
            extracted_targets = [clean_b]
            for r in routes[:120]:
                extracted_endpoints.append({"url": f"{clean_b}{r['path']}", "method": r["method"]})
        summary = (
            f"白盒源码包（扫描 {wb_res.get('scanned_files', 0)} 个文件）：提取后端路由 {routes_count} 条、"
            f"风险代码汇点（Sink）{len(sinks)} 处"
        )
        audit_detail = {
            "scanned_files": wb_res.get("scanned_files", 0),
            "routes": routes[:40],
            "sinks": sinks[:25],
            "passive_alerts": (wb_res.get("passive_alerts") or [])[:15],
        }

    elif suffix in (".json", ".map"):
        text_content = raw_bytes[:8_000_000].decode("utf-8", errors="replace")
        parsed_json: Any = None
        try:
            parsed_json = json.loads(text_content)
        except Exception:
            parsed_json = None

        if isinstance(parsed_json, dict) and ("openapi" in parsed_json or "swagger" in parsed_json or "paths" in parsed_json):
            kind = "openapi"
            oa = parse_openapi_spec(parsed_json, base_url=base_url_hint)
            if oa.get("ok"):
                eps = list(oa.get("endpoints") or [])
                unauth = list(oa.get("unauth_endpoints") or [])
                routes_count = len(eps)
                risks_count = len(unauth)
                full_urls = [str(ep["url"]) for ep in eps if str(ep.get("url") or "").startswith(("http://", "https://"))]
                extracted_targets = _extract_origin_urls(full_urls, limit=15)
                for ep in eps[:150]:
                    if str(ep.get("url") or "").startswith(("http://", "https://")):
                        extracted_endpoints.append({"url": str(ep["url"]), "method": str(ep.get("method") or "GET")})
                summary = f"OpenAPI 契约（{oa.get('title', safe_name)}）：解析接口 {routes_count} 条（其中免鉴权开放接口 {len(unauth)} 条）"
                audit_detail = {
                    "version": oa.get("version"),
                    "title": oa.get("title"),
                    "endpoints_count": routes_count,
                    "unauth_count": len(unauth),
                    "sample_endpoints": eps[:30],
                }
        elif suffix == ".map" or (isinstance(parsed_json, dict) and "sourcesContent" in parsed_json):
            kind = "sourcemap"
            sm = parse_sourcemap_text(text_content, base_url=base_url_hint)
            if sm.get("ok"):
                eps = list(sm.get("endpoints") or [])
                routes_count = len(eps)
                risks_count = len(sm.get("passive_alerts") or [])
                for ep in eps[:120]:
                    u_val = str(ep.get("url") or "")
                    if u_val.startswith(("http://", "https://")):
                        extracted_endpoints.append({"url": u_val, "method": str(ep.get("method") or "GET")})
                extracted_targets = _extract_origin_urls([e["url"] for e in extracted_endpoints], limit=15)
                summary = f"前端 SourceMap：还原源码文件 {sm.get('sources_count', 0)} 个、提取前端隐藏路由/API {routes_count} 条"
                audit_detail = {
                    "sources_count": sm.get("sources_count", 0),
                    "endpoints": eps[:35],
                    "passive_alerts": (sm.get("passive_alerts") or [])[:15],
                }

    elif suffix in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        kind = "image"
        if len(raw_bytes) > MAX_VISION_IMAGE_BYTES:
            return {"ok": False, "error": "截图文件超过 5MB 上限"}
        meta = inspect_image_metadata(raw_bytes, filename=safe_name)
        summary = f"视觉证据截图（{meta.get('width', 0)}×{meta.get('height', 0)} {meta.get('mime', '')}）"
        audit_detail = {"metadata": meta}
        if run_vision:
            q = (vision_question or "请客观提取该页面截图中的可见导航菜单、接口路径线索、组件指纹或异常报错信息。").strip()
            ok_q, block_msg = check_vision_prompt_compliance(q)
            if not ok_q:
                return {"ok": False, "blocked": True, "error": block_msg}
            vis = inspect_visual_evidence_sync(stored_file, question=q, allowed_roots=[draft_dir])
            audit_detail["vision"] = vis
            if vis.get("analysis"):
                summary += f" · 已生成多模态分析摘要"
    else:
        text_sample = raw_bytes[:128_000].decode("utf-8", errors="replace")
        alerts = scan_passive_sensitive(text_sample, url=safe_name)
        risks_count = len(alerts)
        audit_detail = {"passive_alerts": alerts[:15]}
        if risks_count:
            summary += f" · 检测到 {risks_count} 项敏感配置线索"

    markdown_bullet = f"- `{stored_file}` — {summary}"

    manifest_path = draft_dir / "manifest.json"
    existing_items: list[dict[str, Any]] = []
    if manifest_path.is_file():
        try:
            existing_items = json.loads(manifest_path.read_text(encoding="utf-8")).get("items", [])
        except Exception:
            existing_items = []

    record = {
        "attachment_id": att_id,
        "draft_id": safe_draft,
        "filename": safe_name,
        "size_bytes": len(raw_bytes),
        "kind": kind,
        "staged_path": str(stored_file),
        "extract_dir": extract_dir_str,
        "extracted_targets": extracted_targets,
        "extracted_endpoints": extracted_endpoints[:150],
        "synthesized_queries": synthesized_queries,
        "verify_paths": verify_paths,
        "routes_count": routes_count,
        "risks_count": risks_count,
        "summary": summary,
        "markdown_bullet": markdown_bullet,
    }
    existing_items.append(record)
    manifest_path.write_text(
        json.dumps({"draft_id": safe_draft, "items": existing_items}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return {
        "ok": True,
        **record,
        "audit_detail": audit_detail,
    }


def bind_draft_to_task(
    task_id: str,
    *,
    draft_id: str = "",
    company_ids: list[str] | None = None,
    source_task_ids: list[str] | None = None,
    seed_first_intent: bool = False,
    first_intent_goal: str = "",
    task_category: str = "",
    confirmed_cyberspace_urls: list[str] | None = None,
    stage_cyberspace_candidates: bool = False,
    cyberspace_engine: str = "",
    cyberspace_query: str = "",
    verify_paths: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """在任务落库后，将草稿附件资产/意图、企业范围资产与前序任务目标一键绑定写入该任务。"""
    target_db = _resolve_db_path(db_path)
    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "tasks" not in tables:
            return {"ok": False, "error": "数据库尚未初始化 tasks 表"}
        task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return {"ok": False, "error": f"任务不存在：{task_id}"}
        try:
            current_manual = json.loads(task_row["manual_targets"] or "[]")
            if not isinstance(current_manual, list):
                current_manual = []
        except Exception:
            current_manual = []
        task_name = str(task_row["name"] or "")
    finally:
        conn.close()

    merged_targets: list[str] = [str(x).strip() for x in current_manual if str(x).strip()]
    seen_targets: set[str] = set(merged_targets)
    added_from_scope = 0

    # 1. 合并关联企业资产范围（company_ids）与前序任务目标（source_task_ids）
    clean_cids = [str(x).strip() for x in (company_ids or []) if str(x).strip()]
    clean_stids = [str(x).strip() for x in (source_task_ids or []) if str(x).strip() and str(x).strip() != task_id]

    if clean_cids or clean_stids:
        conn = _gateway_connect(target_db, timeout=8.0)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if clean_cids and "global_assets" in tables:
                ph = ",".join("?" for _ in clean_cids)
                rows = conn.execute(
                    f"""
                    SELECT value, asset_type FROM global_assets
                    WHERE company_id IN ({ph}) AND asset_type IN ('url', 'domain', 'ip')
                    ORDER BY updated_at DESC LIMIT 250
                    """,
                    clean_cids,
                ).fetchall()
                for r in rows:
                    val = str(r["value"] or "").strip()
                    if val and val not in seen_targets and len(merged_targets) < 500:
                        seen_targets.add(val)
                        merged_targets.append(val)
                        added_from_scope += 1

            if clean_stids and "targets" in tables:
                ph = ",".join("?" for _ in clean_stids)
                rows = conn.execute(
                    f"SELECT url FROM targets WHERE task_id IN ({ph}) ORDER BY created_at DESC LIMIT 250",
                    clean_stids,
                ).fetchall()
                for r in rows:
                    val = str(r["url"] or "").strip()
                    if val and val not in seen_targets and len(merged_targets) < 500:
                        seen_targets.add(val)
                        merged_targets.append(val)
                        added_from_scope += 1
        finally:
            conn.close()

    # 2. 绑定草稿附件提取的后端域名、端点双图及白盒/客户端探索意图
    assets_written = 0
    seeded_intents = 0
    bound_attachments = 0
    staged_file_refs: list[dict[str, Any]] = []

    if draft_id and _SAFE_ID_RE.match(draft_id.strip()):
        manifest_file = (_attachments_base_dir(target_db) / draft_id.strip() / "manifest.json").resolve()
        if manifest_file.is_file():
            try:
                items = json.loads(manifest_file.read_text(encoding="utf-8")).get("items", [])
            except Exception:
                items = []
            bound_attachments = len(items)
            all_eps: list[dict[str, Any]] = []

            for it in items:
                staged_file_refs.append({
                    "filename": str(it.get("filename") or ""),
                    "kind": str(it.get("kind") or "file"),
                    "staged_path": str(it.get("staged_path") or ""),
                    "size_bytes": int(it.get("size_bytes") or 0),
                    "deferred": bool(it.get("deferred", False)),
                })
                for tgt in it.get("extracted_targets") or []:
                    s_tgt = str(tgt).strip()
                    if s_tgt and s_tgt not in seen_targets and len(merged_targets) < 500:
                        seen_targets.add(s_tgt)
                        merged_targets.append(s_tgt)
                for ep in it.get("extracted_endpoints") or []:
                    if isinstance(ep, dict) and ep.get("url"):
                        all_eps.append(ep)

            primary_url = merged_targets[0] if merged_targets else ""
            if primary_url and not primary_url.startswith(("http://", "https://")):
                primary_url = f"https://{primary_url}"

            if all_eps:
                wb = upsert_assets_sync(
                    all_eps[:200],
                    task_id=task_id,
                    source="task_attachment",
                    db_path=target_db,
                )
                assets_written += int(wb.get("total_new") or 0)

            for it in items:
                k = str(it.get("kind") or "")
                ext_dir = str(it.get("extract_dir") or "")
                if k == "source_zip" and ext_dir and Path(ext_dir).is_dir() and primary_url:
                    wb_seed = audit_whitebox_and_seed_intents(
                        ext_dir,
                        base_url=primary_url,
                        task_id=task_id,
                        seed_intents=True,
                        db_path=target_db,
                    )
                    seeded_intents += int(wb_seed.get("seeded_intents_count") or 0)
                    assets_written += int((wb_seed.get("asset_writeback") or {}).get("total_new") or 0)
                elif k in ("apk", "wxapkg", "openapi", "sourcemap", "firmware") and primary_url:
                    seeded_intents += _seed_attachment_intent(
                        target_db,
                        task_id=task_id,
                        target_url=primary_url,
                        title=f"[逆向联动复现] 针对 `{it.get('filename', k)}` 提取的 {it.get('routes_count', 0)} 条接口开展漏洞复现验证",
                        hypothesis=str(it.get("summary") or ""),
                        directive=(
                            f"结合任务附件 `{it.get('staged_path', '')}` 逆向解包提取的接口路由、凭据线索与风险汇点，"
                            "调用智能体完整工具链（`http_request`、`session_login`、`access_boundary`、`injection_probe`、"
                            "`path_probe`、`oob_generate_token`/`oob_check`、`capture_evidence`）开展漏洞复现验证与取证。"
                        ),
                        dimension="auth_idor",
                        priority=188.0,
                    )

    # 2.5 固件与网络设备：已人工确认范围则直接入队复现；尚未确认则检索候选列表等待用户确认范围后再开始
    confirmed_count = 0
    pending_scope_candidates = 0
    clean_confirmed = [str(u).strip() for u in (confirmed_cyberspace_urls or []) if str(u).strip()]

    if clean_confirmed:
        conf_res = confirm_task_scope_candidates(
            task_id,
            clean_confirmed,
            verify_paths=verify_paths or ["/"],
            reverse_summary=first_intent_goal,
            db_path=target_db,
        )
        if conf_res.get("ok"):
            confirmed_count = int(conf_res.get("confirmed_count") or 0)
            assets_written += int(conf_res.get("assets_written") or 0)
            seeded_intents += int(conf_res.get("seeded_intents") or 0)
            for u in clean_confirmed:
                if u not in seen_targets and len(merged_targets) < 500:
                    seen_targets.add(u)
                    merged_targets.append(u)
    elif stage_cyberspace_candidates and cyberspace_query.strip():
        cy_res = query_cyberspace_candidates_sync(
            cyberspace_query.strip(),
            engine_name=cyberspace_engine.strip() or "fofa",
            max_results=30,
        )
        if cy_res.get("ok") and cy_res.get("candidates"):
            saved_cand = save_task_scope_candidates(
                task_id,
                cy_res["candidates"],
                engine=cyberspace_engine.strip() or "fofa",
                query=cyberspace_query.strip(),
                db_path=target_db,
            )
            pending_scope_candidates = int(saved_cand.get("total_pending") or 0)

    # 3. 回写挂载文件元数据（staged_files + pipeline_stage='init'）及新增 manual_targets
    if staged_file_refs or task_category in ("mobile_app", "miniprogram", "firmware_device") or len(merged_targets) > len(current_manual):
        conn = _gateway_connect(target_db, timeout=8.0)
        conn.row_factory = sqlite3.Row
        try:
            t_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if row is not None:
                cur_src = str(row["target_source"] or "manual")
                next_src = "both" if (cur_src == "fofa" and merged_targets) else cur_src
                if "program_profile" in t_cols:
                    try:
                        raw_pp = row["program_profile"]
                        pp = json.loads(raw_pp) if isinstance(raw_pp, str) and raw_pp else (dict(raw_pp) if isinstance(raw_pp, dict) else {})
                    except Exception:
                        pp = {}
                    if task_category:
                        pp["task_category"] = task_category
                    cmeta = dict(pp.get("category_meta") or {})
                    if staged_file_refs:
                        cmeta["staged_files"] = staged_file_refs
                    if not cmeta.get("pipeline_stage") and (staged_file_refs or task_category in ("mobile_app", "miniprogram", "firmware_device")):
                        cmeta["pipeline_stage"] = "ready" if clean_confirmed else "init"
                    pp["category_meta"] = cmeta
                    conn.execute(
                        "UPDATE tasks SET manual_targets = ?, target_source = ?, program_profile = ? WHERE id = ?",
                        (json.dumps(merged_targets, ensure_ascii=False), next_src, json.dumps(pp, ensure_ascii=False), task_id),
                    )
                else:
                    conn.execute(
                        "UPDATE tasks SET manual_targets = ?, target_source = ? WHERE id = ?",
                        (json.dumps(merged_targets, ensure_ascii=False), next_src, task_id),
                    )
                conn.commit()
        finally:
            conn.close()

    # 4. 可选：直接下发首个种子意图（Worker 免等首轮 Planner 直接开跑）
    if seed_first_intent and merged_targets:
        p_url = merged_targets[0]
        if not p_url.startswith(("http://", "https://")):
            p_url = f"https://{p_url}"
        goal_txt = (first_intent_goal or task_name or "执行首轮攻击面摸排与核心鉴权核验").strip()
        seeded_intents += _seed_attachment_intent(
            target_db,
            task_id=task_id,
            target_url=p_url,
            title=f"[首发种子意图] {goal_txt[:120]}",
            hypothesis=f"由新建任务「直接下发首个意图」创建的即时执行入口：{goal_txt[:300]}",
            directive=f"围绕目标 `{p_url}` 立即开展首轮入口盘点、契约探测与核心安全目标核验：{goal_txt[:600]}",
            dimension="recon",
            priority=196.0,
        )

    return {
        "ok": True,
        "task_id": task_id,
        "bound_attachments": bound_attachments,
        "added_scope_targets": added_from_scope,
        "confirmed_cyberspace_count": confirmed_count,
        "pending_scope_candidates": pending_scope_candidates,
        "total_manual_targets": len(merged_targets),
        "assets_written": assets_written,
        "seeded_intents": seeded_intents,
    }


def _seed_attachment_intent(
    target_db: str,
    *,
    task_id: str,
    target_url: str,
    title: str,
    hypothesis: str,
    directive: str,
    dimension: str = "auth_idor",
    priority: float = 185.0,
) -> int:
    host = normalize_host(target_url) or target_url[:120]
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "exploration_intents" not in tables:
            return 0
        dup = conn.execute(
            "SELECT id FROM exploration_intents WHERE task_id = ? AND title = ?",
            (task_id, title[:300]),
        ).fetchone()
        if dup is not None:
            return 0
        conn.execute(
            """
            INSERT INTO exploration_intents (
                id, task_id, parent_intent_id, anchor_finding_id, target_url, host,
                dimension, title, hypothesis, directive, priority, state,
                assigned_worker, attempt_count, result_summary, facts, reflection,
                created_at, updated_at
            ) VALUES (?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, 'open', '', 0, '', '[]', '{}', ?, ?)
            """,
            (
                uuid.uuid4().hex,
                task_id,
                target_url[:500],
                host[:255],
                dimension,
                title[:300],
                hypothesis[:1000],
                directive[:1500],
                priority,
                now_iso,
                now_iso,
            ),
        )
        conn.commit()
        return 1
    finally:
        conn.close()
