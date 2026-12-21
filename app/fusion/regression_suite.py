"""确定性漏洞回归重放库（`baseline + proof` 双包差分与特征断言重放）。

核心机制：
1. 漏洞入库/同步时自动从 `Finding`（`raw_request` / `poc_http` / `raw_response` / `evidence`）提取结构化请求与断言；
2. 断言优先级严格遵循 `token > diff > status`：
   - `token`：响应体命中高特异度实锤特征串（且存在 baseline 时 baseline 不命中）；
   - `diff`：`baseline`（无害/低权/匿名对照请求）与 `proof`（验证请求）的状态码或结构相似度产生显著预期分化；
   - `status`：状态码与响应体长度/哈希边界核验；
3. 零 LLM Token 成本一键单条/批量重放，判定 `reproduced / fixed / partial / error`，并自动回写 `Finding.evidence["retests"]` 联动报告导出。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import difflib
import hashlib
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from app.db.session import DB_PATH
from app.fusion.retest import STATUS_LABEL
from app.tools.netguard import assert_safe_outbound_url

_DB_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()

# 高置信漏洞响应实锤特征提取正则（用于自动构建 token 级回归断言）
_HIGH_SIGNAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"root:x:0:0:[a-zA-Z0-9_/-]*"),
    re.compile(r"\[extensions\]|\[fonts\]", re.I),
    re.compile(r"uid=\d+\([a-zA-Z0-9_-]+\)\s+gid=\d+"),
    re.compile(r"SQLSTATE\[[0-9A-Z]+\][^\r\n]{0,60}"),
    re.compile(r"(?:You have an error in your SQL syntax|ORA-\d{5}|PostgreSQL[^\r\n]{0,40}ERROR)", re.I),
    re.compile(r"spring\.datasource\.[a-zA-Z0-9_.-]+"),
    re.compile(r"(?:AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,20}|SecretKey|accessKeySecret)"),
    re.compile(r'"swagger"\s*:\s*"2\.0"|"openapi"\s*:\s*"3\.\d+\.\d+"'),
)

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

ReplayRequester = Callable[[dict[str, Any]], tuple[int, dict[str, str], str]]


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def ensure_regression_schema(db_path: str | Path | None = None) -> str:
    target = _resolve_db_path(db_path)
    if target in _INITIALIZED_DBS:
        return target
    with _DB_LOCK:
        if target in _INITIALIZED_DBS:
            return target
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        conn = _gateway_connect(target, timeout=8.0)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS finding_regressions (
                    id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL UNIQUE,
                    task_id TEXT NOT NULL DEFAULT '',
                    vuln_type TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT '',
                    target_url TEXT NOT NULL DEFAULT '',
                    baseline_request TEXT NOT NULL DEFAULT '{}',
                    proof_request TEXT NOT NULL DEFAULT '{}',
                    assertion_strategy TEXT NOT NULL DEFAULT 'status',
                    assertion_spec TEXT NOT NULL DEFAULT '{}',
                    last_status TEXT NOT NULL DEFAULT 'untested',
                    last_status_label TEXT NOT NULL DEFAULT '待重放',
                    last_replayed_at TEXT NOT NULL DEFAULT '',
                    replay_count INTEGER NOT NULL DEFAULT 0,
                    history_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_finding_regressions_task
                    ON finding_regressions(task_id, last_status, updated_at DESC);
                """
            )
            conn.commit()
            _INITIALIZED_DBS.add(target)
        finally:
            conn.close()
    return target


def parse_raw_http_to_spec(raw_http: str, fallback_url: str) -> dict[str, Any]:
    """将原始 HTTP 请求报文（如 GET /path HTTP/1.1）解析为可执行请求字典。"""
    base_url = (fallback_url or "").strip()
    text = (raw_http or "").strip()
    if not text:
        return {"method": "GET", "url": base_url, "headers": {}, "body": ""}

    lines = text.splitlines()
    first = lines[0].strip()
    m = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP/\d\.\d)?$", first, re.I)
    if not m:
        return {"method": "GET", "url": base_url, "headers": {}, "body": ""}

    method = m.group(1).upper()
    req_target = m.group(2).strip()
    headers: dict[str, str] = {}
    body_start = len(lines)
    host_hdr = ""

    for idx, line in enumerate(lines[1:], start=1):
        if line.strip() == "":
            body_start = idx + 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            ks = k.strip()
            vs = v.strip()
            if ks.lower() == "host":
                host_hdr = vs
                continue
            if ks.lower() in ("content-length", "transfer-encoding", "connection"):
                continue
            headers[ks] = vs

    body = "\n".join(lines[body_start:]) if body_start < len(lines) else ""
    if req_target.startswith(("http://", "https://")):
        full_url = req_target
    elif base_url:
        full_url = urljoin(base_url, req_target)
    elif host_hdr:
        scheme = "https" if ":443" in host_hdr else "http"
        full_url = f"{scheme}://{host_hdr}{req_target if req_target.startswith('/') else '/' + req_target}"
    else:
        full_url = req_target

    return {
        "method": method,
        "url": full_url[:1000],
        "headers": headers,
        "body": body[:8000],
    }


def _synthesize_baseline_request(proof_req: dict[str, Any], vuln_type: str, evidence: dict[str, Any]) -> dict[str, Any] | None:
    """当证据未显式附带 baseline 请求时，按漏洞类型自动派生安全的对照 baseline 请求。"""
    if isinstance(evidence.get("baseline_request"), dict) and evidence["baseline_request"].get("url"):
        br = evidence["baseline_request"]
        return {
            "method": str(br.get("method") or "GET").upper(),
            "url": str(br.get("url") or "")[:1000],
            "headers": dict(br.get("headers") or {}),
            "body": str(br.get("body") or "")[:4000],
        }

    url = str(proof_req.get("url") or "").strip()
    if not url:
        return None
    headers = dict(proof_req.get("headers") or {})
    method = str(proof_req.get("method") or "GET").upper()
    vlow = (vuln_type or "").lower()

    # 1. 越权 / 鉴权绕过：如果 proof 携带 Cookie 或 Authorization，派生无凭据匿名对照请求
    has_auth = any(k.lower() in ("cookie", "authorization", "x-auth-token", "token") for k in headers)
    if has_auth and any(k in vlow for k in ("越权", "idor", "鉴权", "权限", "broken", "privilege")):
        anon_headers = {
            k: v for k, v in headers.items()
            if k.lower() not in ("cookie", "authorization", "x-auth-token", "token")
        }
        return {"method": method, "url": url, "headers": anon_headers, "body": str(proof_req.get("body") or "")}

    # 2. 参数注入 / 路径穿越：将含特殊载荷的查询参数替换为普通良性标量以建立响应差分基线
    parsed = urlparse(url)
    if parsed.query:
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        changed = False
        benign_pairs: list[tuple[str, str]] = []
        for k, v in q_pairs:
            if any(sig in v for sig in ("../", "..\\", "'", '"', "union ", "select ", "${", "{{", "http://", "https://")):
                benign_pairs.append((k, "benign_baseline_check"))
                changed = True
            else:
                benign_pairs.append((k, v))
        if changed:
            benign_url = urlunparse(parsed._replace(query=urlencode(benign_pairs)))
            return {"method": method, "url": benign_url, "headers": headers, "body": str(proof_req.get("body") or "")}

    return None


def _extract_proof_tokens(raw_response: str, evidence: dict[str, Any]) -> list[str]:
    tokens: list[str] = []
    explicit = evidence.get("match_tokens") or evidence.get("proof_tokens")
    if isinstance(explicit, list):
        for t in explicit:
            s = str(t or "").strip()
            if len(s) >= 4 and s not in tokens:
                tokens.append(s[:120])
    elif isinstance(explicit, str) and len(explicit.strip()) >= 4:
        tokens.append(explicit.strip()[:120])

    resp_body = raw_response or ""
    if "\r\n\r\n" in resp_body:
        resp_body = resp_body.split("\r\n\r\n", 1)[1]
    elif "\n\n" in resp_body and resp_body.lstrip().startswith("HTTP/"):
        resp_body = resp_body.split("\n\n", 1)[1]

    for pat in _HIGH_SIGNAL_PATTERNS:
        m = pat.search(resp_body)
        if m:
            tok = m.group(0).strip()
            if tok and tok not in tokens:
                tokens.append(tok[:120])

    # JSON 关键非通用键值提取（例如泄露的特定字段对）
    stripped = resp_body.strip()
    if stripped.startswith("{") and len(tokens) < 2:
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    ks = str(k)
                    if ks.lower() in ("code", "status", "msg", "message", "ok", "success", "timestamp", "data"):
                        continue
                    if isinstance(v, (str, int)) and len(str(v)) >= 4:
                        cand = f'"{ks}"'
                        if cand in resp_body and cand not in tokens:
                            tokens.append(cand)
                            break
        except Exception:
            pass

    return tokens[:4]


def _extract_status_from_raw_response(raw_response: str) -> int:
    first = (raw_response or "").strip().splitlines()
    if first:
        m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", first[0].strip(), re.I)
        if m:
            return int(m.group(1))
    return 200


def build_regression_assertion(finding_data: dict[str, Any]) -> dict[str, Any]:
    """从单条漏洞数据构建 (baseline_request, proof_request, assertion_strategy, assertion_spec)。"""
    target_url = str(finding_data.get("target_url") or "").strip()
    raw_req = str(finding_data.get("raw_request") or finding_data.get("poc_http") or "").strip()
    raw_resp = str(finding_data.get("raw_response") or "").strip()
    vuln_type = str(finding_data.get("vuln_type") or "").strip()
    evidence = finding_data.get("evidence") if isinstance(finding_data.get("evidence"), dict) else {}

    proof_req = parse_raw_http_to_spec(raw_req, target_url)
    if isinstance(evidence.get("proof_request"), dict) and evidence["proof_request"].get("url"):
        pr = evidence["proof_request"]
        proof_req = {
            "method": str(pr.get("method") or "GET").upper(),
            "url": str(pr.get("url") or target_url)[:1000],
            "headers": dict(pr.get("headers") or {}),
            "body": str(pr.get("body") or "")[:8000],
        }

    baseline_req = _synthesize_baseline_request(proof_req, vuln_type, evidence)
    tokens = _extract_proof_tokens(raw_resp, evidence)
    expected_status = int(evidence.get("expected_status") or _extract_status_from_raw_response(raw_resp) or 200)

    body_only = raw_resp
    if "\r\n\r\n" in body_only:
        body_only = body_only.split("\r\n\r\n", 1)[1]
    elif "\n\n" in body_only and body_only.lstrip().startswith("HTTP/"):
        body_only = body_only.split("\n\n", 1)[1]

    # 严格按 token > diff > status 优先级选择确定性断言策略
    if tokens:
        strategy = "token"
        spec = {
            "tokens": tokens,
            "match_mode": "any",
            "expected_status_min": 200 if expected_status < 400 else expected_status,
            "expected_status_max": 599 if any("sql" in t.lower() or "ora-" in t.lower() for t in tokens) else 399,
            "require_absent_in_baseline": bool(baseline_req),
        }
    elif baseline_req is not None:
        strategy = "diff"
        spec = {
            "expected_proof_status": expected_status,
            "max_similarity_for_reproduced": float(evidence.get("max_similarity") or 0.90),
            "min_proof_length": max(8, min(len(body_only) // 2, 120)) if body_only else 8,
        }
    else:
        strategy = "status"
        spec = {
            "expected_status": expected_status,
            "original_sha256": hashlib.sha256(body_only.encode("utf-8", errors="replace")).hexdigest() if body_only else "",
            "original_length": len(body_only),
        }

    return {
        "baseline_request": baseline_req or {},
        "proof_request": proof_req,
        "assertion_strategy": strategy,
        "assertion_spec": spec,
    }


def extract_and_upsert_regression(
    finding_data: dict[str, Any],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """将单条 Finding 提取并幂等写入 `finding_regressions` 确定性回归库。"""
    fid = str(finding_data.get("id") or finding_data.get("finding_id") or "").strip()
    target_url = str(finding_data.get("target_url") or "").strip()
    if not fid or not target_url:
        return None

    built = build_regression_assertion(finding_data)
    proof_url = str((built["proof_request"] or {}).get("url") or target_url).strip()
    if not proof_url:
        return None

    target_db = ensure_regression_schema(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    reg_id = uuid.uuid4().hex[:16]

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        existing = conn.execute(
            "SELECT id, last_status, last_status_label, last_replayed_at, replay_count, history_json, created_at FROM finding_regressions WHERE finding_id = ?",
            (fid,),
        ).fetchone()
        if existing is not None:
            reg_id = str(existing["id"])
            conn.execute(
                """
                UPDATE finding_regressions
                SET task_id = ?, vuln_type = ?, title = ?, severity = ?, target_url = ?,
                    baseline_request = ?, proof_request = ?, assertion_strategy = ?, assertion_spec = ?, updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    str(finding_data.get("task_id") or ""),
                    str(finding_data.get("vuln_type") or "")[:80],
                    str(finding_data.get("title") or "")[:500],
                    str(finding_data.get("severity_claimed") or finding_data.get("severity") or "")[:20],
                    proof_url[:500],
                    json.dumps(built["baseline_request"], ensure_ascii=False),
                    json.dumps(built["proof_request"], ensure_ascii=False),
                    built["assertion_strategy"],
                    json.dumps(built["assertion_spec"], ensure_ascii=False),
                    now_iso,
                    fid,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO finding_regressions (
                    id, finding_id, task_id, vuln_type, title, severity, target_url,
                    baseline_request, proof_request, assertion_strategy, assertion_spec,
                    last_status, last_status_label, last_replayed_at, replay_count, history_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untested', '待重放', '', 0, '[]', ?, ?)
                """,
                (
                    reg_id,
                    fid,
                    str(finding_data.get("task_id") or ""),
                    str(finding_data.get("vuln_type") or "")[:80],
                    str(finding_data.get("title") or "")[:500],
                    str(finding_data.get("severity_claimed") or finding_data.get("severity") or "")[:20],
                    proof_url[:500],
                    json.dumps(built["baseline_request"], ensure_ascii=False),
                    json.dumps(built["proof_request"], ensure_ascii=False),
                    built["assertion_strategy"],
                    json.dumps(built["assertion_spec"], ensure_ascii=False),
                    now_iso,
                    now_iso,
                ),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM finding_regressions WHERE id = ?", (reg_id,)).fetchone()
        return _row_to_dto(row) if row else None
    finally:
        conn.close()


def sync_regressions_from_findings(
    *,
    task_id: str = "",
    finding_id: str = "",
    limit: int = 200,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """扫描 `findings` 表，批量将尚未入库或已更新的漏洞生成确定性回归用例。"""
    target_db = ensure_regression_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "findings" not in tables:
            return {"ok": True, "synced_count": 0, "items": []}

        clauses = ["status != 'superseded'"]
        params: list[Any] = []
        if finding_id:
            clauses.append("id = ?")
            params.append(finding_id)
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)

        rows = conn.execute(
            f"""
            SELECT id, task_id, vuln_type, title, severity_claimed, target_url,
                   poc_http, raw_request, raw_response, evidence
            FROM findings
            WHERE {' AND '.join(clauses)}
            ORDER BY created_at DESC
            LIMIT ?
            """,
            [*params, max(1, min(int(limit or 200), 500))],
        ).fetchall()
    finally:
        conn.close()

    synced: list[dict[str, Any]] = []
    for r in rows:
        ev = r["evidence"]
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except Exception:
                ev = {}
        item = extract_and_upsert_regression(
            {
                "id": str(r["id"]),
                "task_id": str(r["task_id"] or ""),
                "vuln_type": str(r["vuln_type"] or ""),
                "title": str(r["title"] or ""),
                "severity_claimed": str(r["severity_claimed"] or ""),
                "target_url": str(r["target_url"] or ""),
                "poc_http": str(r["poc_http"] or ""),
                "raw_request": str(r["raw_request"] or ""),
                "raw_response": str(r["raw_response"] or ""),
                "evidence": ev if isinstance(ev, dict) else {},
            },
            db_path=target_db,
        )
        if item is not None:
            synced.append(item)

    return {"ok": True, "synced_count": len(synced), "items": synced}


def _default_http_sender(req_spec: dict[str, Any], *, allow_loopback: bool = False) -> tuple[int, dict[str, str], str]:
    url = str(req_spec.get("url") or "").strip()
    if not allow_loopback:
        url = assert_safe_outbound_url(url)
    method = str(req_spec.get("method") or "GET").upper()
    if method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT"):
        raise ValueError(f"回归重放不允许高危方法：{method}")
    headers = {str(k): str(v) for k, v in (req_spec.get("headers") or {}).items() if str(k).strip()}
    body = str(req_spec.get("body") or "")
    content = body.encode("utf-8") if body and method in ("POST", "PUT") else None
    with httpx.Client(timeout=10.0, follow_redirects=False, verify=False) as client:
        resp = client.request(method, url, headers=headers, content=content)
        return int(resp.status_code), dict(resp.headers), resp.text or ""


def evaluate_replay_outcome(
    strategy: str,
    spec: dict[str, Any],
    *,
    proof_code: int,
    proof_body: str,
    baseline_code: int | None = None,
    baseline_body: str | None = None,
) -> tuple[str, str]:
    """根据 `token > diff > status` 规范判定当前重放结果：(status, detail_note)。"""
    if proof_code <= 0:
        return "error", "Proof 请求未收到有效 HTTP 状态码"

    if strategy == "token":
        tokens = [str(t) for t in (spec.get("tokens") or []) if str(t)]
        s_min = int(spec.get("expected_status_min") or 200)
        s_max = int(spec.get("expected_status_max") or 399)
        matched = [t for t in tokens if t in proof_body]
        if matched and s_min <= proof_code <= s_max:
            if spec.get("require_absent_in_baseline") and baseline_body is not None:
                if all(t in baseline_body for t in matched):
                    return "partial", f"HTTP {proof_code} 命中特征 `{matched[0][:40]}`，但对照基线亦出现相同内容，建议人工核验"
            return "reproduced", f"HTTP {proof_code} 命中确定性特征 `{matched[0][:48]}`，漏洞仍可复现"
        if matched:
            return "partial", f"命中特征 `{matched[0][:40]}` 但状态码变更为 HTTP {proof_code}"
        if 200 <= proof_code < 500:
            return "fixed", f"HTTP {proof_code} 未再出现特征串（{', '.join(t[:28] for t in tokens[:2])}），判定已修复"
        return "error", f"服务端异常状态码 HTTP {proof_code}"

    if strategy == "diff" and baseline_code is not None and baseline_body is not None:
        max_sim = float(spec.get("max_similarity_for_reproduced") or 0.90)
        min_len = int(spec.get("min_proof_length") or 8)
        sim = round(difflib.SequenceMatcher(None, baseline_body[:4000], proof_body[:4000]).ratio(), 4)
        if proof_code in (401, 403, 404, 410):
            return "fixed", f"Proof 请求已被鉴权/路由拦截（HTTP {proof_code}），漏洞已修复"
        if 200 <= proof_code < 300 and len(proof_body) >= min_len:
            if baseline_code in (401, 403, 404) or sim <= max_sim:
                return (
                    "reproduced",
                    f"Proof HTTP {proof_code} vs Baseline HTTP {baseline_code}（响应相似度 {sim:.2f} <= {max_sim:.2f}），差分断言仍成立",
                )
            return "fixed", f"Proof 与 Baseline 响应已趋同（相似度 {sim:.2f}），越权/注入差异消失"
        return "partial", f"Proof HTTP {proof_code} vs Baseline HTTP {baseline_code}（相似度 {sim:.2f}），表现为部分缓解"

    # fallback: status
    exp_code = int(spec.get("expected_status") or 200)
    if proof_code in (401, 403, 404, 410) and exp_code < 400:
        return "fixed", f"端点现返回 HTTP {proof_code}（原预期 {exp_code}），判定已修复"
    if proof_code == exp_code and 200 <= proof_code < 300:
        return "reproduced", f"端点仍返回 HTTP {proof_code}（响应长度 {len(proof_body)} bytes）"
    if 300 <= proof_code < 500:
        return "partial", f"端点状态码变更为 HTTP {proof_code}（原预期 {exp_code}）"
    return "error", f"探测异常状态码 HTTP {proof_code}"


def replay_finding_regression(
    regression_id: str,
    *,
    requester: ReplayRequester | None = None,
    allow_loopback: bool = False,
    allow_write: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """零 LLM 消耗重放单条回归用例，同时更新 `finding_regressions` 与 `findings.evidence["retests"]`。

    状态变更方法（POST/PUT/PATCH/DELETE）默认不发送请求：只有显式 ``allow_write=True`` 才回放，
    否则落 ``not_replayable``，避免误对真实目标重复触发写操作。
    """
    target_db = ensure_regression_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM finding_regressions WHERE id = ? OR finding_id = ? LIMIT 1",
            (regression_id, regression_id),
        ).fetchone()
        if row is None:
            return {"ok": False, "error": f"回归用例不存在：{regression_id}"}
        dto = _row_to_dto(row)
    finally:
        conn.close()

    send_fn = requester or (lambda spec: _default_http_sender(spec, allow_loopback=allow_loopback))
    base_spec = dto["baseline_request"]
    proof_spec = dto["proof_request"]
    strategy = dto["assertion_strategy"]
    assert_spec = dto["assertion_spec"]

    base_code: int | None = None
    base_body: str | None = None
    proof_code = 0
    proof_body = ""
    err_msg = ""

    proof_method = str((proof_spec or {}).get("method") or "GET").upper()
    base_method = str((base_spec or {}).get("method") or "GET").upper() if isinstance(base_spec, dict) else "GET"
    write_blocked = (proof_method in _WRITE_METHODS or base_method in _WRITE_METHODS) and not allow_write

    if not proof_spec.get("url"):
        verdict_status, notes = "not_replayable", "回归 spec 缺少 proof 请求 URL，无法回放"
    elif write_blocked:
        verdict_status = "not_replayable"
        notes = f"写方法 {proof_method or base_method} 需显式 allow_write=True 才回放，本次未发送请求"
    else:
        try:
            if isinstance(base_spec, dict) and base_spec.get("url"):
                base_code, _, base_body = send_fn(base_spec)
            proof_code, _, proof_body = send_fn(proof_spec)
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"

        if err_msg:
            verdict_status = "error"
            notes = f"重放请求失败：{err_msg}"[:400]
        else:
            verdict_status, notes = evaluate_replay_outcome(
                strategy,
                assert_spec,
                proof_code=proof_code,
                proof_body=proof_body,
                baseline_code=base_code,
                baseline_body=base_body,
            )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status_lbl = STATUS_LABEL.get(verdict_status, verdict_status)
    record = {
        "id": uuid.uuid4().hex[:12],
        "mode": f"regression_{strategy}",
        "assertion_strategy": strategy,
        "status": verdict_status,
        "status_label": status_lbl,
        "status_code": proof_code,
        "baseline_status_code": base_code,
        "method": str(proof_spec.get("method") or "GET"),
        "url": str(proof_spec.get("url") or "")[:500],
        "response_sha256": hashlib.sha256(proof_body.encode("utf-8", errors="replace")).hexdigest() if proof_body else "",
        "response_excerpt": proof_body[:300],
        "notes": notes[:500],
        "created_at": now_iso,
    }

    history = list(dto.get("history") or [])
    history.append(record)
    history = history[-30:]

    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            UPDATE finding_regressions
            SET last_status = ?, last_status_label = ?, last_replayed_at = ?,
                replay_count = replay_count + 1, history_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                verdict_status,
                status_lbl,
                now_iso,
                json.dumps(history, ensure_ascii=False),
                datetime.now(timezone.utc).isoformat(),
                dto["id"],
            ),
        )
        # 同步追加到 Finding.evidence["retests"]，保证导出报告第六章完整收录
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "findings" in tables and dto["finding_id"]:
            frow = conn.execute("SELECT evidence FROM findings WHERE id = ?", (dto["finding_id"],)).fetchone()
            if frow is not None:
                raw_ev = frow["evidence"]
                try:
                    ev_obj = json.loads(raw_ev) if isinstance(raw_ev, str) else (dict(raw_ev) if isinstance(raw_ev, dict) else {})
                except Exception:
                    ev_obj = {}
                retests = list(ev_obj.get("retests") or []) if isinstance(ev_obj.get("retests"), list) else []
                retests.append(record)
                ev_obj["retests"] = retests[-50:]
                conn.execute(
                    "UPDATE findings SET evidence = ? WHERE id = ?",
                    (json.dumps(ev_obj, ensure_ascii=False), dto["finding_id"]),
                )
        conn.commit()
        updated = conn.execute("SELECT * FROM finding_regressions WHERE id = ?", (dto["id"],)).fetchone()
        return {"ok": True, "replay": record, "regression": _row_to_dto(updated) if updated else dto}
    finally:
        conn.close()


def replay_batch_regressions(
    *,
    task_id: str = "",
    status_filter: str = "",
    limit: int = 30,
    requester: ReplayRequester | None = None,
    allow_loopback: bool = False,
    allow_write: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    rows = list_finding_regressions(task_id=task_id, status=status_filter, limit=limit, db_path=db_path)
    results: list[dict[str, Any]] = []
    counts = {"reproduced": 0, "fixed": 0, "partial": 0, "error": 0, "not_replayable": 0}
    for item in rows:
        res = replay_finding_regression(
            item["id"],
            requester=requester,
            allow_loopback=allow_loopback,
            allow_write=allow_write,
            db_path=db_path,
        )
        if res.get("ok") and isinstance(res.get("replay"), dict):
            st = str(res["replay"].get("status") or "error")
            counts[st] = counts.get(st, 0) + 1
            results.append(res["replay"])
    return {
        "ok": True,
        "replayed_count": len(results),
        "counts": counts,
        "results": results,
    }


def _row_to_dto(row: sqlite3.Row) -> dict[str, Any]:
    def _jdict(v: Any) -> dict[str, Any]:
        if isinstance(v, dict):
            return v
        if isinstance(v, str) and v.strip():
            try:
                p = json.loads(v)
                return p if isinstance(p, dict) else {}
            except Exception:
                return {}
        return {}

    def _jlist(v: Any) -> list[Any]:
        if isinstance(v, list):
            return v
        if isinstance(v, str) and v.strip():
            try:
                p = json.loads(v)
                return p if isinstance(p, list) else []
            except Exception:
                return []
        return []

    return {
        "id": str(row["id"]),
        "finding_id": str(row["finding_id"]),
        "task_id": str(row["task_id"] or ""),
        "vuln_type": str(row["vuln_type"] or ""),
        "title": str(row["title"] or ""),
        "severity": str(row["severity"] or ""),
        "target_url": str(row["target_url"] or ""),
        "baseline_request": _jdict(row["baseline_request"]),
        "proof_request": _jdict(row["proof_request"]),
        "assertion_strategy": str(row["assertion_strategy"] or "status"),
        "assertion_spec": _jdict(row["assertion_spec"]),
        "last_status": str(row["last_status"] or "untested"),
        "last_status_label": str(row["last_status_label"] or "待重放"),
        "last_replayed_at": str(row["last_replayed_at"] or ""),
        "replay_count": int(row["replay_count"] or 0),
        "history": _jlist(row["history_json"]),
        "created_at": str(row["created_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


def list_finding_regressions(
    *,
    task_id: str = "",
    status: str = "",
    limit: int = 100,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    target_db = ensure_regression_schema(db_path)
    clauses: list[str] = []
    params: list[Any] = []
    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id)
    if status:
        clauses.append("last_status = ?")
        params.append(status)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    lim = max(1, min(int(limit or 100), 300))

    conn = _gateway_connect(target_db, timeout=6.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            f"SELECT * FROM finding_regressions {where_sql} ORDER BY updated_at DESC LIMIT ?",
            [*params, lim],
        ).fetchall()
        return [_row_to_dto(r) for r in rows]
    finally:
        conn.close()
