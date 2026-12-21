"""多文件可执行技能包引擎（Skill Packages IDE + Progressive Disclosure + 调用遥测）。

核心能力：
1. 标准目录包结构（兼容主流 Agent Skill 目录规范）：
   每个技能包位于 `skills_packages/<skill_name>/`，支持：
   - `SKILL.md`（含 YAML Frontmatter: `name`, `title`, `description`, `tags` 及核心方法论）
   - `references/*.md`（分层专项参考手册，智能体按需读取，不一次性挤占主上下文）
   - `scripts/*`（随包辅助解析脚本或数据模板）
2. 安全文件树管理与 `.zip` 技能包导入导出：
   全路径强制 `resolve().relative_to(...)` 防穿越、防 Zip-Slip 与体积门禁；支持单技能包或多技能包合集 `.zip` 一键导入与导出。
3. 运行时按需渐进加载（`read_skill`）与调用遥测（`skill_usage_logs`）：
   智能体系统提示词仅注入已绑定技能包的精简目录，执行中调用 `read_skill(skill_name, file_path)` 按需读取正文或子文件，
   同时自动记录命中次数、最近调用时间及未命中缺失技能告警（`missing_skills`）。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import io
import json
import re
import shutil
import sqlite3
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH

_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,56}$")
_SAFE_REL_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.\-\u4e00-\u9fff]{1,80}$")
MAX_SKILL_FILE_BYTES = 512 * 1024          # 单文件最大 512 KB
MAX_SKILL_ZIP_BYTES = 20 * 1024 * 1024     # ZIP 包最大 20 MB
MAX_SKILL_ZIP_ENTRIES = 120

_DEFAULT_SKILLS_ROOT = Path(__file__).resolve().parents[2] / "skills_packages"
_LOCK = threading.Lock()
_SEEDED_ROOTS: set[str] = set()
_INIT_DBS: set[str] = set()


BUILTIN_SKILL_SEEDS: list[dict[str, Any]] = [
    {
        "name": "web-api-hunting",
        "title": "Web 与 REST/GraphQL 接口深挖",
        "description": "面向现代前后端分离站点、Swagger/OpenAPI 与微服务网关的鉴权绕过、越权与注入系统化打法。",
        "tags": ["web", "api", "idor", "auth"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: web-api-hunting\n"
                "title: Web 与 REST/GraphQL 接口深挖\n"
                "description: 面向现代前后端分离站点、Swagger/OpenAPI 与微服务网关的鉴权绕过、越权与注入系统化打法。\n"
                "tags: [web, api, idor, auth]\n"
                "---\n\n"
                "# Web 与 API 接口深挖执行手册\n\n"
                "## 1. 入口契约与路由还原\n"
                "- 优先盘点前端构建产物（JS Chunk / `.js.map`）与 `/v2/api-docs`、`/v3/api-docs`、`/swagger.json`、`/graphql`。\n"
                "- 发现新接口立即通过 `upsert_assets` 写入双图，再按鉴权层级分组核验。\n\n"
                "## 2. 深入参考子手册\n"
                "- 对象级与功能级越权核验细则：调用 `read_skill(skill_name='web-api-hunting', file_path='references/idor-checklist.md')`\n"
                "- 参数注入与网关绕过矩阵：调用 `read_skill(skill_name='web-api-hunting', file_path='references/gateway-bypass.md')`\n"
            ),
            "references/idor-checklist.md": (
                "# A/B 双角色与跨租户越权核验清单\n\n"
                "1. 使用 `session_login` 分别固化 `user_a` 与 `user_b` 会话。\n"
                "2. 定位含业务对象主键（`order_id`、`doc_id`、`org_id`、`uid`）的读写接口。\n"
                "3. 调用 `diff_http_responses` 对比原角色、平行角色与匿名态响应字段差异，确认返回真实他方私有数据后取证。\n"
            ),
            "references/gateway-bypass.md": (
                "# API 网关路由与鉴权差异核验\n\n"
                "- 对比 `/api/v1/admin/*` 与 `/api/v2/admin/*`、末尾斜杠、Content-Type 切换（JSON vs Form）的网关放行一致性。\n"
                "- 检查 `X-Original-URL`、`X-Rewrite-URL` 及路径分号参数在反向代理与后端框架间的解析差异。\n"
            ),
            "scripts/extract_openapi_summary.py": (
                "\"\"\"解析本地 OpenAPI JSON 并输出未声明 security 的接口摘要。\"\"\"\n"
                "import json, sys\n\n"
                "def summarize(path: str) -> None:\n"
                "    doc = json.loads(open(path, encoding='utf-8').read())\n"
                "    for route, methods in (doc.get('paths') or {}).items():\n"
                "        for m, spec in (methods or {}).items():\n"
                "            if isinstance(spec, dict) and not spec.get('security'):\n"
                "                print(f'{m.upper()} {route}')\n\n"
                "if __name__ == '__main__' and len(sys.argv) > 1:\n"
                "    summarize(sys.argv[1])\n"
            ),
        },
    },
    {
        "name": "mobile-apk-reverse",
        "title": "移动 APP 客户端解包与服务端联动",
        "description": "从 Android APK 逆向提取 BaseURL、隐藏网关、签名算法与硬编码凭据，联动服务端接口挖掘。",
        "tags": ["mobile", "apk", "reverse", "api"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: mobile-apk-reverse\n"
                "title: 移动 APP 客户端解包与服务端联动\n"
                "description: 从 Android APK 逆向提取 BaseURL、隐藏网关、签名算法与硬编码凭据，联动服务端接口挖掘。\n"
                "tags: [mobile, apk, reverse, api]\n"
                "---\n\n"
                "# 移动 APP 逆向联动服务端挖掘指南\n\n"
                "1. 逆向智能体已完成 `.apk` 字节级字符串池与 Manifest 提取，所有服务端域名已入队。\n"
                "2. 重点核查客户端专有网关（如 `app-api.*`、`mobile-gw.*`）是否缺少 Web 端同等级的会话与图形验证码校验。\n"
                "3. 若接口存在 `sign` / `timestamp` 校验，可查阅 `references/signing-analysis.md` 定位客户端摘要拼接规则。\n"
            ),
            "references/signing-analysis.md": (
                "# 客户端请求签名与防重放核验要点\n\n"
                "- 检查不带 `sign`、置空 `sign`、复用旧 `timestamp` 时服务端是否仍正常响应（防重放缺失或降级放行）。\n"
                "- 若逆向线索中含 `appSecret` / `HmacSHA256` 常量，按参数字典序拼接构造合法签名后再测试业务越权与注入。\n"
            ),
        },
    },
    {
        "name": "miniprogram-audit",
        "title": "微信小程序解包与后端鉴权审计",
        "description": "针对 `.wxapkg` 解包还原的页面路由、云函数、OpenID 换绑与泄漏密钥执行后端实证。",
        "tags": ["miniprogram", "wxapkg", "cloud", "idor"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: miniprogram-audit\n"
                "title: 微信小程序解包与后端鉴权审计\n"
                "description: 针对 .wxapkg 解包还原的页面路由、云函数、OpenID 换绑与泄漏密钥执行后端实证。\n"
                "tags: [miniprogram, wxapkg, cloud, idor]\n"
                "---\n\n"
                "# 微信小程序联动后端渗透指南\n\n"
                "1. 检查解包提取出的所有 `/wxapi/*`、`/miniapp/*` 接口是否允许仅凭前端可控 `openid`、`unionid` 或 `phone` 参数直接查询/修改用户资料。\n"
                "2. 检查前端包是否硬编码对象存储 STS/AKSK、地图或支付商户密钥（详见 `references/session-and-keys.md`）。\n"
            ),
            "references/session-and-keys.md": (
                "# 小程序身份态与敏感凭据核验\n\n"
                "- 重点排查自定义登录接口支持传任意 `openid` 直接签发业务 JWT 的认证绕过缺陷。\n"
                "- 针对云开发（CloudBase）环境 ID，核查集合读写权限是否误配为所有用户可读或可写。\n"
            ),
        },
    },
    {
        "name": "firmware-device-audit",
        "title": "固件与网络设备管理面复现验证",
        "description": "结合固件解包提取的嵌入式 Web 服务、CGI/Lua/GoAhead 路由与风险汇点，对已确认范围设备执行漏洞复现。",
        "tags": ["firmware", "iot", "network-device", "rce"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: firmware-device-audit\n"
                "title: 固件与网络设备管理面复现验证\n"
                "description: 结合固件解包提取的嵌入式 Web 服务、CGI/Lua/GoAhead 路由与风险汇点，对已确认范围设备执行漏洞复现。\n"
                "tags: [firmware, iot, network-device, rce]\n"
                "---\n\n"
                "# 固件与网络设备管理面验证指南\n\n"
                "1. 严格仅对用户已勾选确认纳入任务白名单（`allowed_hosts`）的设备地址发包。\n"
                "2. 优先验证逆向提取出的免鉴权诊断/导出路径（如 `/cgi-bin/*.cgi`、`/goform/*`、`/boafrm/*`、`/api/system/*`）。\n"
                "3. 对疑似无回显命令执行或 SSRF 汇点，调用 `oob_generate_token` 生成回连地址后发送无害回连探测并调用 `oob_check` 机械核验。\n"
                "4. 细分汇点模式见 `references/embedded-web-sinks.md`。\n"
            ),
            "references/embedded-web-sinks.md": (
                "# 嵌入式 Web 常见风险模式\n\n"
                "- **鉴权绕过**：静态资源后缀白名单（如 `?images/1.gif`、`/.css`）、Cookie 标志位伪造（如 `admin=1`）或路径大小写绕过。\n"
                "- **诊断接口注入**：`ping`、`traceroute`、`ntp_server`、`syslog_host` 等参数直接拼接进入 Shell 调用链。\n"
                "- **配置文件读取**：备份下载接口未校验会话直接返回含管理员口令摘要的配置文件。\n"
            ),
        },
    },
    {
        "name": "whitebox-code-review",
        "title": "白盒源码污点追踪与黑盒实证",
        "description": "从挂载源码包定位鉴权过滤器缺口与高危 Sink，构造最小无害请求在线验证可达性。",
        "tags": ["whitebox", "sast", "code-audit"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: whitebox-code-review\n"
                "title: 白盒源码污点追踪与黑盒实证\n"
                "description: 从挂载源码包定位鉴权过滤器缺口与高危 Sink，构造最小无害请求在线验证可达性。\n"
                "tags: [whitebox, sast, code-audit]\n"
                "---\n\n"
                "# 白盒线索驱动黑盒实证规范\n\n"
                "1. 先检查全局拦截器/Middleware 放行规则（`excludePathPatterns`、正则路径前缀匹配缺陷）。\n"
                "2. 静态源码命中仅作为高置信度假设，必须通过线上 HTTP/OOB 请求拿到真实执行回执才可提交漏洞。\n"
            ),
        },
    },
    {
        "name": "src-compliance-report",
        "title": "SRC 证据分级与高质量报告规范",
        "description": "严格对齐高校 EduSRC 与企业 SRC 收录标准，确保证据完整可复现、定级客观不夸大。",
        "tags": ["src", "report", "evidence"],
        "files": {
            "SKILL.md": (
                "---\n"
                "name: src-compliance-report\n"
                "title: SRC 证据分级与高质量报告规范\n"
                "description: 严格对齐高校 EduSRC 与企业 SRC 收录标准，确保证据完整可复现、定级客观不夸大。\n"
                "tags: [src, report, evidence]\n"
                "---\n\n"
                "# SRC 实证与报告准则\n\n"
                "- 所有高危/严重漏洞必须包含完整原始请求报文、真实状态码与关键响应片段，严禁凭版本号猜测提报。\n"
                "- 确认归属主体准确无误，遵守任务护栏（不执行删改业务数据与拒绝服务操作）。\n"
            ),
        },
    },
]

BUILTIN_SKILL_NAMES = frozenset(item["name"] for item in BUILTIN_SKILL_SEEDS)


def _skills_root(skills_dir: str | Path | None = None) -> Path:
    root = Path(skills_dir) if skills_dir else _DEFAULT_SKILLS_ROOT
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _ensure_usage_table(db_path: str | Path | None = None) -> str:
    target_db = str(db_path or DB_PATH)
    if target_db in _INIT_DBS:
        return target_db
    with _LOCK:
        if target_db in _INIT_DBS:
            return target_db
        Path(target_db).parent.mkdir(parents=True, exist_ok=True)
        conn = _gateway_connect(target_db, timeout=6.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS skill_usage_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    skill_name TEXT NOT NULL,
                    rel_path TEXT NOT NULL DEFAULT 'SKILL.md',
                    agent_key TEXT NOT NULL DEFAULT 'worker',
                    task_id TEXT NOT NULL DEFAULT '',
                    hit INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_skill_usage_name
                    ON skill_usage_logs(skill_name, hit, created_at);
                """
            )
            conn.commit()
            _INIT_DBS.add(target_db)
        finally:
            conn.close()
    return target_db


def ensure_builtin_skill_packages(skills_dir: str | Path | None = None) -> Path:
    root = _skills_root(skills_dir)
    key = str(root)
    if key in _SEEDED_ROOTS:
        return root
    with _LOCK:
        if key in _SEEDED_ROOTS:
            return root
        for seed in BUILTIN_SKILL_SEEDS:
            pkg_dir = root / seed["name"]
            marker = pkg_dir / ".seeded"
            if pkg_dir.exists() or marker.exists():
                continue
            pkg_dir.mkdir(parents=True, exist_ok=True)
            for rel, text in (seed.get("files") or {}).items():
                fp = (pkg_dir / rel).resolve()
                fp.relative_to(pkg_dir.resolve())
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(text, encoding="utf-8")
            marker.write_text("builtin\n", encoding="utf-8")
        # 以磁盘内置技能包目录为准补种：自定义 skills_dir 时也能拿到全部内置技能
        try:
            default_root = _DEFAULT_SKILLS_ROOT.resolve()
            if root != default_root and default_root.is_dir():
                for child in sorted(default_root.iterdir()):
                    if child.is_dir() and (child / "SKILL.md").is_file():
                        dst = root / child.name
                        if not dst.exists():
                            shutil.copytree(child, dst)
        except Exception:
            pass
        _SEEDED_ROOTS.add(key)
    return root


def parse_skill_frontmatter(md_text: str, fallback_name: str = "") -> dict[str, Any]:
    """解析 SKILL.md 顶部的 YAML Frontmatter（零第三方 YAML 强依赖，稳健支持行内数组与多行描述）。"""
    text = (md_text or "").lstrip("\ufeff")
    meta: dict[str, Any] = {
        "name": fallback_name,
        "title": fallback_name,
        "description": "",
        "tags": [],
    }
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            fm_raw, body = parts[1], parts[2]
            for raw_ln in fm_raw.splitlines():
                ln = raw_ln.strip()
                if not ln or ln.startswith("#") or ":" not in ln:
                    continue
                k, v = ln.split(":", 1)
                k = k.strip().lower()
                v = v.strip().strip("'\"")
                if k == "name" and v:
                    meta["name"] = v
                elif k == "title" and v:
                    meta["title"] = v
                elif k == "description" and v and v not in (">-", "|", ">"):
                    meta["description"] = v
                elif k == "tags":
                    raw_tags = v.strip("[]")
                    meta["tags"] = [t.strip().strip("'\"") for t in raw_tags.split(",") if t.strip()][:12]

    if not meta["description"]:
        for ln in body.splitlines():
            clean = ln.strip().lstrip("#").strip()
            if clean:
                meta["description"] = clean[:160]
                break
    if meta["title"] == fallback_name:
        for ln in body.splitlines():
            s = ln.strip()
            if s.startswith("# "):
                meta["title"] = s[2:].strip()[:80]
                break
    return meta


def _validate_skill_name(skill_name: str) -> str:
    clean = (skill_name or "").strip().lower()
    if not _SKILL_NAME_RE.match(clean):
        raise ValueError("技能包标识仅允许小写字母、数字、连字符与下划线（长度 2-57，如 web-api-hunting）")
    return clean


def _resolve_safe_pkg_path(root: Path, skill_name: str, rel_path: str = "") -> tuple[Path, Path]:
    clean_name = _validate_skill_name(skill_name)
    pkg_dir = (root / clean_name).resolve()
    pkg_dir.relative_to(root)
    if not rel_path:
        return pkg_dir, pkg_dir
    norm_rel = rel_path.replace("\\", "/").strip("/")
    parts = [p for p in norm_rel.split("/") if p]
    if not parts or any(p in (".", "..") or p.startswith(".seeded") or not _SAFE_REL_SEGMENT_RE.match(p) for p in parts):
        raise ValueError(f"非法技能包内文件路径：{rel_path!r}")
    target = (pkg_dir / "/".join(parts)).resolve()
    target.relative_to(pkg_dir)
    return pkg_dir, target


def _collect_usage_stats(db_path: str | Path | None = None) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    target_db = _ensure_usage_table(db_path)
    conn = _gateway_connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        hit_rows = conn.execute(
            """
            SELECT skill_name, COUNT(*) AS calls, MAX(created_at) AS last_used
              FROM skill_usage_logs
             WHERE hit = 1
             GROUP BY skill_name
            """
        ).fetchall()
        miss_rows = conn.execute(
            """
            SELECT skill_name, COUNT(*) AS calls, MAX(created_at) AS last_seen
              FROM skill_usage_logs
             WHERE hit = 0
             GROUP BY skill_name
             ORDER BY calls DESC
             LIMIT 20
            """
        ).fetchall()
    finally:
        conn.close()

    by_skill = {
        str(r["skill_name"]): {"calls": int(r["calls"] or 0), "last_used": str(r["last_used"] or "")}
        for r in hit_rows
    }
    missing = [
        {"skill_name": str(r["skill_name"]), "calls": int(r["calls"] or 0), "last_seen": str(r["last_seen"] or "")}
        for r in miss_rows
    ]
    return by_skill, missing


def record_skill_usage(
    skill_name: str,
    *,
    rel_path: str = "SKILL.md",
    agent_key: str = "worker",
    task_id: str = "",
    hit: bool = True,
    db_path: str | Path | None = None,
) -> None:
    target_db = _ensure_usage_table(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = _gateway_connect(target_db, timeout=5.0)
    try:
        conn.execute(
            """
            INSERT INTO skill_usage_logs (skill_name, rel_path, agent_key, task_id, hit, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                (skill_name or "").strip()[:80],
                (rel_path or "SKILL.md").strip()[:160],
                (agent_key or "worker").strip()[:40],
                (task_id or "").strip()[:40],
                1 if hit else 0,
                now_iso,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _scan_pkg_entries(pkg_dir: Path) -> list[str]:
    entries: list[str] = []
    for p in sorted(pkg_dir.rglob("*")):
        if p.name.startswith("."):
            continue
        rel = p.relative_to(pkg_dir).as_posix()
        if p.is_dir():
            entries.append(f"{rel}/")
        elif p.is_file():
            entries.append(rel)
    return entries


def list_skill_packages(
    *,
    skills_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    usage_map, missing_list = _collect_usage_stats(db_path)

    # 查询各 Agent 对技能包的绑定分布
    bound_by_skill: dict[str, list[str]] = {}
    try:
        from app.fusion.agent_assembly import list_agent_profiles

        for ag in list_agent_profiles(db_path=db_path):
            if not ag.get("enabled", True):
                continue
            b_skills = ag.get("bound_skills")
            if isinstance(b_skills, list):
                for s_name in b_skills:
                    bound_by_skill.setdefault(str(s_name), []).append(str(ag["key"]))
    except Exception:
        pass

    items: list[dict[str, Any]] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        if not _SKILL_NAME_RE.match(child.name):
            continue
        md_file = child / "SKILL.md"
        md_text = md_file.read_text(encoding="utf-8", errors="replace") if md_file.is_file() else ""
        meta = parse_skill_frontmatter(md_text, fallback_name=child.name)
        entries = _scan_pkg_entries(child)
        file_entries = [e for e in entries if not e.endswith("/")]
        u_stat = usage_map.get(child.name) or {"calls": 0, "last_used": ""}
        items.append({
            "name": child.name,
            "title": meta["title"] or child.name,
            "description": meta["description"],
            "tags": meta["tags"],
            "builtin": (child / ".seeded").is_file() or child.name in BUILTIN_SKILL_NAMES,
            "files_count": len(file_entries),
            "has_scripts": any(e.startswith("scripts/") for e in file_entries),
            "has_references": any(e.startswith("references/") for e in file_entries),
            "entries": entries,
            "calls": u_stat["calls"],
            "last_used": u_stat["last_used"],
            "bound_agents": bound_by_skill.get(child.name, []),
        })

    existing_names = {it["name"] for it in items}
    filtered_missing = [m for m in missing_list if m["skill_name"] not in existing_names]
    return {
        "items": items,
        "missing": filtered_missing,
        "total_calls": sum(it["calls"] for it in items),
    }


def get_skill_package_detail(
    skill_name: str,
    *,
    skills_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    pkg_dir, _ = _resolve_safe_pkg_path(root, skill_name)
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"技能包不存在：{skill_name}")
    md_file = pkg_dir / "SKILL.md"
    md_text = md_file.read_text(encoding="utf-8", errors="replace") if md_file.is_file() else ""
    meta = parse_skill_frontmatter(md_text, fallback_name=pkg_dir.name)
    entries = _scan_pkg_entries(pkg_dir)

    target_db = _ensure_usage_table(db_path)
    conn = _gateway_connect(target_db, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        recent_calls = [
            dict(r)
            for r in conn.execute(
                """
                SELECT rel_path, agent_key, task_id, created_at
                  FROM skill_usage_logs
                 WHERE skill_name = ? AND hit = 1
                 ORDER BY id DESC
                 LIMIT 20
                """,
                (pkg_dir.name,),
            ).fetchall()
        ]
    finally:
        conn.close()

    return {
        "name": pkg_dir.name,
        "title": meta["title"],
        "description": meta["description"],
        "tags": meta["tags"],
        "builtin": (pkg_dir / ".seeded").is_file() or pkg_dir.name in BUILTIN_SKILL_NAMES,
        "entries": entries,
        "skill_md": md_text,
        "recent_calls": recent_calls,
    }


def create_skill_package(
    *,
    name: str,
    title: str = "",
    description: str = "",
    tags: list[str] | None = None,
    content: str = "",
    skills_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    clean_name = _validate_skill_name(name)
    pkg_dir = (root / clean_name).resolve()
    if pkg_dir.exists():
        raise ValueError(f"技能包 `{clean_name}` 已存在")

    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "references").mkdir(exist_ok=True)
    (pkg_dir / "scripts").mkdir(exist_ok=True)

    eff_title = (title or clean_name).strip()[:80]
    eff_desc = (description or f"{eff_title} 专项方法论与执行手册").strip()[:200]
    clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()][:10]
    tags_str = ", ".join(clean_tags)
    md_body = (
        content.strip()
        if content.strip()
        else (
            f"---\nname: {clean_name}\ntitle: {eff_title}\n"
            f"description: {eff_desc}\ntags: [{tags_str}]\n---\n\n"
            f"# {eff_title}\n\n在此编写该技能包的核心执行步骤、判断准则与子文档索引。\n"
        )
    )
    (pkg_dir / "SKILL.md").write_text(md_body + "\n", encoding="utf-8")
    return get_skill_package_detail(clean_name, skills_dir=root)


def read_skill_file(
    skill_name: str,
    rel_path: str = "SKILL.md",
    *,
    record_telemetry: bool = False,
    agent_key: str = "worker",
    task_id: str = "",
    skills_dir: str | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    try:
        pkg_dir, target = _resolve_safe_pkg_path(root, skill_name, rel_path or "SKILL.md")
    except ValueError as exc:
        if record_telemetry:
            record_skill_usage(skill_name, rel_path=rel_path, agent_key=agent_key, task_id=task_id, hit=False, db_path=db_path)
        return {"ok": False, "error": str(exc)}

    if not pkg_dir.is_dir() or not target.is_file():
        if record_telemetry:
            record_skill_usage(skill_name, rel_path=rel_path, agent_key=agent_key, task_id=task_id, hit=False, db_path=db_path)
        return {
            "ok": False,
            "error": f"技能包或子文件不存在：{skill_name}/{rel_path or 'SKILL.md'}",
            "available_entries": _scan_pkg_entries(pkg_dir) if pkg_dir.is_dir() else [],
        }

    if record_telemetry:
        record_skill_usage(pkg_dir.name, rel_path=target.relative_to(pkg_dir).as_posix(), agent_key=agent_key, task_id=task_id, hit=True, db_path=db_path)

    content = target.read_text(encoding="utf-8", errors="replace")
    return {
        "ok": True,
        "skill_name": pkg_dir.name,
        "path": target.relative_to(pkg_dir).as_posix(),
        "size_bytes": target.stat().st_size,
        "content": content,
        "entries": _scan_pkg_entries(pkg_dir),
    }


def write_skill_file(
    skill_name: str,
    rel_path: str,
    content: str,
    *,
    skills_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    pkg_dir, target = _resolve_safe_pkg_path(root, skill_name, rel_path)
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"技能包不存在：{skill_name}")
    raw_bytes = (content or "").encode("utf-8")
    if len(raw_bytes) > MAX_SKILL_FILE_BYTES:
        raise ValueError(f"单文件体积超过上限（{MAX_SKILL_FILE_BYTES // 1024} KB）")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw_bytes)
    return {
        "ok": True,
        "skill_name": pkg_dir.name,
        "path": target.relative_to(pkg_dir).as_posix(),
        "size_bytes": len(raw_bytes),
        "entries": _scan_pkg_entries(pkg_dir),
    }


def create_skill_directory(
    skill_name: str,
    rel_dir: str,
    *,
    skills_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    pkg_dir, target = _resolve_safe_pkg_path(root, skill_name, rel_dir)
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"技能包不存在：{skill_name}")
    target.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "skill_name": pkg_dir.name, "entries": _scan_pkg_entries(pkg_dir)}


def delete_skill_path(
    skill_name: str,
    rel_path: str = "",
    *,
    skills_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = ensure_builtin_skill_packages(skills_dir)
    pkg_dir, target = _resolve_safe_pkg_path(root, skill_name, rel_path)
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"技能包不存在：{skill_name}")
    if not rel_path:
        shutil.rmtree(pkg_dir)
        return {"ok": True, "deleted_skill": pkg_dir.name}
    if target.name == "SKILL.md" and target.parent == pkg_dir:
        raise ValueError("根入口文件 SKILL.md 不可单独删除（如需移除整个技能包请删除技能包本身）")
    if target.is_dir():
        shutil.rmtree(target)
    elif target.is_file():
        target.unlink()
    else:
        raise FileNotFoundError(f"路径不存在：{rel_path}")
    return {"ok": True, "skill_name": pkg_dir.name, "entries": _scan_pkg_entries(pkg_dir)}


def export_skill_package_zip(skill_name: str, *, skills_dir: str | Path | None = None) -> bytes:
    root = ensure_builtin_skill_packages(skills_dir)
    pkg_dir, _ = _resolve_safe_pkg_path(root, skill_name)
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"技能包不存在：{skill_name}")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(pkg_dir.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                arcname = f"{pkg_dir.name}/{p.relative_to(pkg_dir).as_posix()}"
                zf.write(p, arcname=arcname)
    return buf.getvalue()


def import_skill_package_zip(
    zip_bytes: bytes,
    *,
    filename_hint: str = "",
    overwrite: bool = True,
    skills_dir: str | Path | None = None,
) -> dict[str, Any]:
    """安全导入单技能包或多技能包 `.zip` 压缩归档。"""
    if not zip_bytes or len(zip_bytes) > MAX_SKILL_ZIP_BYTES:
        raise ValueError("ZIP 文件为空或超过 20MB 体积上限")
    root = ensure_builtin_skill_packages(skills_dir)

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if not infos:
            raise ValueError("ZIP 压缩包内没有有效文件")
        if len(infos) > MAX_SKILL_ZIP_ENTRIES:
            raise ValueError(f"ZIP 条目数超过安全上限 ({MAX_SKILL_ZIP_ENTRIES})")

        # 判断结构：
        # Case 1: 根目录直接含 SKILL.md -> 用 filename_hint 或 frontmatter name 作为包名
        # Case 2: 顶层目录 <slug>/SKILL.md -> 支持一次导入 1..N 个技能目录包
        norm_names = [i.filename.replace("\\", "/").lstrip("/") for i in infos]
        has_root_skill_md = any(n == "SKILL.md" for n in norm_names)

        imported: list[str] = []
        if has_root_skill_md:
            md_raw = zf.read(next(i for i in infos if i.filename.replace("\\", "/").lstrip("/") == "SKILL.md")).decode("utf-8", errors="replace")
            stem = re.sub(r"[^a-z0-9_-]+", "-", Path(filename_hint or "custom-skill").stem.lower()).strip("-") or "custom-skill"
            fm = parse_skill_frontmatter(md_raw, fallback_name=stem)
            cand_slug = re.sub(r"[^a-z0-9_-]+", "-", str(fm.get("name") or stem).lower()).strip("-")
            pkg_slug = _validate_skill_name(cand_slug if len(cand_slug) >= 2 else f"skill-{stem[:20]}")
            pkg_dir = (root / pkg_slug).resolve()
            if pkg_dir.exists() and not overwrite:
                raise ValueError(f"技能包 `{pkg_slug}` 已存在")
            pkg_dir.mkdir(parents=True, exist_ok=True)
            for info in infos:
                if info.file_size > MAX_SKILL_FILE_BYTES:
                    continue
                rel = info.filename.replace("\\", "/").lstrip("/")
                if "/__MACOSX" in rel or rel.startswith("__MACOSX") or Path(rel).name.startswith("."):
                    continue
                _, dest = _resolve_safe_pkg_path(root, pkg_slug, rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(zf.read(info))
            imported.append(pkg_slug)
        else:
            top_dirs = sorted({n.split("/", 1)[0] for n in norm_names if "/" in n and not n.startswith("__MACOSX")})
            for td in top_dirs:
                cand_slug = re.sub(r"[^a-z0-9_-]+", "-", td.lower()).strip("-")
                if not _SKILL_NAME_RE.match(cand_slug):
                    continue
                sub_infos = [i for i in infos if i.filename.replace("\\", "/").lstrip("/").startswith(f"{td}/")]
                if not any(i.filename.replace("\\", "/").lstrip("/") == f"{td}/SKILL.md" for i in sub_infos):
                    continue
                pkg_dir = (root / cand_slug).resolve()
                if pkg_dir.exists() and not overwrite:
                    continue
                pkg_dir.mkdir(parents=True, exist_ok=True)
                for info in sub_infos:
                    if info.file_size > MAX_SKILL_FILE_BYTES:
                        continue
                    rel = info.filename.replace("\\", "/").lstrip("/")[len(td) + 1 :]
                    if not rel or Path(rel).name.startswith("."):
                        continue
                    _, dest = _resolve_safe_pkg_path(root, cand_slug, rel)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info))
                imported.append(cand_slug)

        if not imported:
            raise ValueError("未在 ZIP 中识别到包含 SKILL.md 的合法技能包目录")

    return {"ok": True, "imported": imported, "count": len(imported)}


def build_bound_skills_prompt_index(
    bound_skill_names: list[str] | None = None,
    *,
    skills_dir: str | Path | None = None,
) -> str:
    """为指定 Agent 生成绑定技能包的精简渐进式目录提示段（引导按需调用 `read_skill`）。"""
    catalog = list_skill_packages(skills_dir=skills_dir)["items"]
    if bound_skill_names is not None:
        allowed = {str(s).strip() for s in bound_skill_names if str(s).strip()}
        selected = [it for it in catalog if it["name"] in allowed]
    else:
        selected = catalog

    if not selected:
        return ""

    lines = [
        "# 已挂载专项技能包（按需调用 `read_skill` 渐进读取，勿无故全量加载）",
        "遇到匹配的业务/协议场景时，可调用工具 `read_skill(skill_name='<名称>', file_path='SKILL.md')` 查看完整战术步骤与 `references/` 子手册：",
    ]
    for it in selected[:20]:
        extras: list[str] = []
        if it.get("has_references"):
            extras.append("含 references 子手册")
        if it.get("has_scripts"):
            extras.append("含 scripts 脚本")
        ext_txt = f" [{' · '.join(extras)}]" if extras else ""
        lines.append(f"- `{it['name']}`（{it['title']}）：{it['description'][:110]}{ext_txt}")
    return "\n".join(lines)
