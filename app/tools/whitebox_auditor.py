"""白盒源码挂载混合审计引擎（静态路由与风险汇点扫描 → 双图入库 + 线上可达性意图派发）。

核心流程：
1. 安全扫描授权挂载的源码目录（或上传的源码 ZIP 包），识别 Java Spring / MyBatis、Python FastAPI / Flask、
   Node.js Express / Koa、Go Gin 等主流框架的后端路由表；
2. 静态定位需重点复核的代码汇点（Sink）：SQL 动态拼接（含 MyBatis `${}`）、外部 URL 直发（SSRF 候选）、
   文件路径拼接读写、不安全反序列化及动态命令调用，记录精确相对文件路径与行号；
3. 当绑定目标 `base_url` 与 `task_id` 时：
   - 将源码路由全量灌入全局六类资产库与任务级双图 `endpoint` 节点；
   - 自动将同文件关联路由的高优静态汇点转化为 `ExplorationIntent` 前沿探索意图，交由线上 Worker 验证真实鉴权与可达性。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import re
import sqlite3
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH
from app.fusion.scope_guard import normalize_host
from app.tools.graph_writeback import upsert_assets_sync
from app.tools.passive_scanner import scan_passive_sensitive

_SKIP_DIRS = frozenset({
    ".git", ".svn", ".hg", "node_modules", "venv", ".venv", "__pycache__",
    "dist", "build", "out", "target", ".next", "vendor", ".idea", ".vscode",
})
_CODE_EXTS = frozenset({
    ".py", ".java", ".xml", ".js", ".ts", ".jsx", ".tsx", ".go", ".php", ".rb", ".cs", ".yml", ".yaml", ".properties",
})

# ── 框架路由提取正则 ──────────────────────────────────────────
_SPRING_CLASS_MAP_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']"""
)
_SPRING_METHOD_MAP_RE = re.compile(
    r"""@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']*)["']"""
)
_PY_ROUTE_RE = re.compile(
    r"""@(?:app|router|bp|api)\s*\.\s*(get|post|put|delete|patch|route)\s*\(\s*["']([^"']+)["']""",
    re.I,
)
_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\s*\.\s*(get|post|put|delete|patch)\s*\(\s*[`"'](/[^`"']+)[`"']""",
    re.I,
)
_GO_ROUTE_RE = re.compile(
    r"""\.\s*(GET|POST|PUT|DELETE|PATCH|Any)\s*\(\s*"([^"]+)"\s*,"""
)

# ── 静态高关注代码汇点（Sink）规则（纯代码审计特征，不含任何攻击载荷） ──
_SINK_RULES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    (
        "sql_concat",
        "injection_rce",
        "high",
        "动态 SQL 字符串拼接 / MyBatis ${} 非预编译占位",
        re.compile(
            r"""(?:\$\{[a-zA-Z0-9_.]+\}|execute(?:Query|Update)?\s*\(\s*(?:f["']|["'][^"']*["']\s*\+)|\bSELECT\b.{0,60}(?:\+\s*[a-zA-Z_]|\{[a-zA-Z_]))""",
            re.I,
        ),
    ),
    (
        "ssrf_sink",
        "injection_rce",
        "high",
        "服务端外部 URL 请求汇点（需核验目标域名白名单与内网地址过滤）",
        re.compile(
            r"""(?:\brequests\.(?:get|post|request)\s*\(|\bhttpx\.(?:get|post|AsyncClient)\b|\bRestTemplate\b|\bHttpClient\b|\baxios\.(?:get|post)\s*\(\s*[a-zA-Z_])"""
        ),
    ),
    (
        "file_path_sink",
        "file_transfer",
        "medium",
        "动态文件路径读取/下载汇点（需核验路径穿越规范化校验）",
        re.compile(
            r"""(?:\bsend_file\s*\(|\bFileResponse\s*\(|\bnew\s+FileInputStream\s*\(|\bos\.path\.join\s*\([^)]*(?:req|param|path|file|name))""",
            re.I,
        ),
    ),
    (
        "unsafe_deserialization",
        "injection_rce",
        "critical",
        "高风险反序列化调用汇点（需核验输入可控性与类型白名单）",
        re.compile(
            r"""(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\([^,\n)]*\)|\bnew\s+ObjectInputStream\s*\(|\bJSON\.parseObject\s*\(|\bunserialize\s*\()"""
        ),
    ),
    (
        "command_exec_sink",
        "injection_rce",
        "critical",
        "系统命令执行调用汇点（需核验参数隔离与 shell=True 风险）",
        re.compile(
            r"""(?:\bsubprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bchild_process\.exec\s*\()"""
        ),
    ),
)


def _join_route(prefix: str, sub: str) -> str:
    p = ("/" + prefix.strip("/")) if prefix.strip("/") else ""
    s = ("/" + sub.strip("/")) if sub.strip("/") else ""
    out = f"{p}{s}" or "/"
    return re.sub(r"/{2,}", "/", out)


def _extract_routes_from_file(rel_path: str, text: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    if rel_path.endswith(".java"):
        cls_decl = re.search(r"\bclass\s+[A-Za-z0-9_]+", text)
        header_part = text[: cls_decl.start()] if cls_decl else text[:800]
        body_part = text[cls_decl.end() :] if cls_decl else text
        cls_m = _SPRING_CLASS_MAP_RE.search(header_part)
        prefix = cls_m.group(1) if cls_m else ""
        for m_kind, sub_path in _SPRING_METHOD_MAP_RE.findall(body_part):
            verb = "GET" if m_kind == "Request" else m_kind.upper()
            full_p = _join_route(prefix, sub_path)
            if (verb, full_p) not in seen:
                seen.add((verb, full_p))
                routes.append({"method": verb, "path": full_p, "file": rel_path})

    elif rel_path.endswith(".py"):
        for verb_raw, path in _PY_ROUTE_RE.findall(text):
            verb = "GET" if verb_raw.lower() == "route" else verb_raw.upper()
            full_p = _join_route("", path)
            if (verb, full_p) not in seen:
                seen.add((verb, full_p))
                routes.append({"method": verb, "path": full_p, "file": rel_path})

    elif rel_path.endswith((".js", ".ts")):
        for verb_raw, path in _JS_ROUTE_RE.findall(text):
            verb = verb_raw.upper()
            if (verb, path) not in seen:
                seen.add((verb, path))
                routes.append({"method": verb, "path": path, "file": rel_path})

    elif rel_path.endswith(".go"):
        for verb_raw, path in _GO_ROUTE_RE.findall(text):
            verb = "GET" if verb_raw == "Any" else verb_raw.upper()
            full_p = _join_route("", path)
            if (verb, full_p) not in seen:
                seen.add((verb, full_p))
                routes.append({"method": verb, "path": full_p, "file": rel_path})

    return routes


def scan_source_tree(
    root_dir: str | Path,
    *,
    max_files: int = 500,
    max_sinks: int = 100,
) -> dict[str, Any]:
    """扫描本地源码目录，返回结构化后端路由表、静态风险汇点清单与硬编码敏感配置告警。"""
    root = Path(root_dir).resolve()
    if not root.exists() or not root.is_dir():
        return {"ok": False, "error": f"源码目录不存在或不可读: {root_dir}"}

    scanned_files = 0
    routes: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    secrets_found: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in root.walk() if hasattr(root, "walk") else _compat_walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in sorted(filenames):
            if scanned_files >= max_files:
                break
            fp = Path(dirpath) / fn
            if fp.suffix.lower() not in _CODE_EXTS:
                continue
            try:
                if fp.stat().st_size > 1_500_000:
                    continue
                content = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            scanned_files += 1
            rel = str(fp.relative_to(root)).replace("\\", "/")
            file_routes = _extract_routes_from_file(rel, content)
            routes.extend(file_routes)

            if len(sinks) < max_sinks:
                lines = content.splitlines()
                for line_no, line_str in enumerate(lines, start=1):
                    if len(sinks) >= max_sinks:
                        break
                    stripped = line_str.strip()
                    if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                        continue
                    for sink_id, dim, sev, desc, pat in _SINK_RULES:
                        if pat.search(stripped):
                            linked_route = file_routes[0]["path"] if file_routes else ""
                            linked_method = file_routes[0]["method"] if file_routes else "GET"
                            sinks.append({
                                "sink_kind": sink_id,
                                "dimension": dim,
                                "severity": sev,
                                "description": desc,
                                "file": rel,
                                "line": line_no,
                                "snippet": stripped[:200],
                                "linked_route": linked_route,
                                "linked_method": linked_method,
                            })
                            break

            if len(secrets_found) < 25:
                for al in scan_passive_sensitive(content[:48_000], url=rel):
                    if len(secrets_found) < 25:
                        secrets_found.append({**al, "file": rel})

        if scanned_files >= max_files:
            break

    return {
        "ok": True,
        "scanned_files": scanned_files,
        "routes_count": len(routes),
        "routes": routes[:150],
        "sinks_count": len(sinks),
        "sinks": sinks,
        "passive_alerts": secrets_found,
    }


def _compat_walk(root: Path):
    import os
    return os.walk(root)


def audit_whitebox_and_seed_intents(
    source_dir: str | Path,
    *,
    base_url: str = "",
    task_id: str = "",
    seed_intents: bool = True,
    max_intents: int = 8,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """执行白盒源码扫描，并将路由灌入双图资产库、将静态风险汇点自动转化为线上可达性验证意图。"""
    scan_res = scan_source_tree(source_dir)
    if not scan_res.get("ok"):
        return scan_res

    clean_base = (base_url or "").strip().rstrip("/")
    if clean_base and not clean_base.startswith(("http://", "https://")):
        clean_base = f"https://{clean_base}"
    host = normalize_host(clean_base) if clean_base else ""

    asset_writeback = {"total_new": 0}
    if clean_base and scan_res["routes"]:
        ep_items = [
            {"url": f"{clean_base}{r['path']}", "method": r["method"]}
            for r in scan_res["routes"][:120]
        ]
        asset_writeback = upsert_assets_sync(
            ep_items,
            task_id=task_id,
            source="whitebox_sast",
            db_path=db_path,
        )

    seeded_intents: list[dict[str, Any]] = []
    if seed_intents and task_id and clean_base and host and scan_res["sinks"]:
        target_db = str(db_path or DB_PATH)
        now_str = datetime.now(timezone.utc).isoformat()
        conn = _gateway_connect(target_db, timeout=6.0)
        conn.row_factory = sqlite3.Row
        try:
            seen_keys: set[tuple[str, str]] = set()
            for sink in scan_res["sinks"]:
                if len(seeded_intents) >= max_intents:
                    break
                route_path = sink["linked_route"] or "/"
                dedup_k = (sink["sink_kind"], route_path if route_path != "/" else sink["file"])
                if dedup_k in seen_keys:
                    continue
                seen_keys.add(dedup_k)

                t_url = f"{clean_base}{route_path}"
                title = f"[白盒联动] 核验 `{sink['file']}:{sink['line']}` ({sink['sink_kind']}) 线上可达性"[:300]
                exists = conn.execute(
                    "SELECT id FROM exploration_intents WHERE task_id = ? AND title = ?",
                    (task_id, title),
                ).fetchone()
                if exists is not None:
                    continue

                iid = uuid.uuid4().hex
                hyp = (
                    f"白盒源码静态扫描在 `{sink['file']}:{sink['line']}` 识别到 {sink['description']}，"
                    f"关联路由 `{sink['linked_method']} {route_path}`，代码片段：`{sink['snippet'][:140]}`。"
                )
                direc = (
                    f"针对线上端点 `{t_url}`（方法 `{sink['linked_method']}`），在严格遵守任务只读/无害边界前提下，"
                    "核验该接口在生产/测试环境是否真实暴露、是否受鉴权拦截，以及输入参数是否可到达上述源码汇点。"
                )
                prio = 188.0 if sink["severity"] == "critical" else 176.0
                conn.execute(
                    """
                    INSERT INTO exploration_intents (
                        id, task_id, parent_intent_id, anchor_finding_id, target_url, host,
                        dimension, title, hypothesis, directive, priority, state,
                        assigned_worker, attempt_count, result_summary, facts, reflection,
                        created_at, updated_at
                    ) VALUES (?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, 'open', '', 0, '', '[]', '{}', ?, ?)
                    """,
                    (iid, task_id, t_url[:500], host[:255], sink["dimension"], title, hyp[:1000], direc[:1500], prio, now_str, now_str),
                )
                seeded_intents.append({
                    "id": iid,
                    "title": title,
                    "target_url": t_url,
                    "dimension": sink["dimension"],
                    "sink_kind": sink["sink_kind"],
                })
            conn.commit()
        finally:
            conn.close()

    scan_res["asset_writeback"] = asset_writeback
    scan_res["seeded_intents_count"] = len(seeded_intents)
    scan_res["seeded_intents"] = seeded_intents
    return scan_res


def audit_whitebox_zip_bytes(
    zip_bytes: bytes,
     work_extract_dir: str | Path,
    *,
    base_url: str = "",
    task_id: str = "",
    seed_intents: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """安全解压上传的源码 ZIP 包（带 Zip-Slip 路径穿越防护与体积限制）并执行白盒联动审计。"""
    import io

    dest = Path(work_extract_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    total_extracted = 0
    max_extract_bytes = 50 * 1024 * 1024

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for member in zf.infolist()[:800]:
                if member.is_dir():
                    continue
                target_path = (dest / member.filename).resolve()
                if not str(target_path).startswith(str(dest)):
                    return {"ok": False, "error": "检测到非法压缩包路径穿越条目（Zip-Slip），已拦截"}
                if total_extracted + member.file_size > max_extract_bytes:
                    break
                if target_path.suffix.lower() not in _CODE_EXTS:
                    continue
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_bytes(zf.read(member))
                total_extracted += member.file_size
    except Exception as exc:
        return {"ok": False, "error": f"源码 ZIP 解压失败: {exc}"}

    return audit_whitebox_and_seed_intents(
        dest,
        base_url=base_url,
        task_id=task_id,
        seed_intents=seed_intents,
        db_path=db_path,
    )
