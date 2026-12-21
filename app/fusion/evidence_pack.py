"""任务自动收尾与可验证证据包：报告 + 证据 blob + 复现脚本 + 清理报告 + HMAC 清单。

- ``finalize_task_bundle`` 读取 SQLite 中指定任务的 findings/reviews/traffic/goals，
  生成公文级 docx、JSON/Markdown 摘要、原始流量与证据 blob、复现脚本与清理报告，
  打包为 zip 并写入内容 sha256 清单与 HMAC-SHA256 签名；
- ``verify_evidence_pack`` 离线校验清单签名与每个文件哈希；
- 供 Autopilot 任务 idle/incomplete 后自动收尾与手动下载 API 复用。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import hmac
import io
import json
import os
import sqlite3
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.fusion import docx_report, goal_gate

_MAX_BLOB_FILES = 24
_MAX_BLOB_BYTES = 4 * 1024 * 1024


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.fusion import traffic_ledger

        p = str(getattr(traffic_ledger, "DB_PATH", "") or "")
        if p:
            return p
    except Exception:
        pass
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_load(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        val = json.loads(str(raw))
        return val if isinstance(val, type(default)) else default
    except Exception:
        return default


def _pack_key() -> bytes:
    env = str(os.environ.get("RIDDLE_EVIDENCE_PACK_KEY", "") or "").strip()
    if env:
        return hashlib.sha256(env.encode("utf-8")).digest()
    try:
        from app.vault import _vault_key_bytes

        return _vault_key_bytes()
    except Exception:
        return hashlib.sha256(b"riddle-evidence-pack-v1").digest()


def _cleanup_report(task_id: str, db_path: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {"task_id": task_id, "checked_at": _now_iso(), "listeners": [], "opsec": {}, "notes": []}
    try:
        from app.tools import c2_lab

        swept = c2_lab.sweep_expired_listeners()
        out["expired_listeners_swept"] = int(swept.get("stopped") or 0)
        out["listeners"] = [
            {
                "listener_id": r.get("listener_id"), "bind": r.get("bind"), "active": bool(r.get("active")),
                "expires_at": r.get("expires_at", ""), "remaining_seconds": r.get("remaining_seconds", 0),
            }
            for r in c2_lab.listener_status()
        ]
    except Exception:
        out["listeners"] = []
    try:
        from app.tools import opsec

        out["opsec"] = opsec.opsec_policy()
    except Exception:
        pass
    try:
        from app.fusion import intercept

        swept_i = intercept.sweep_expired_intercepts()
        out["expired_intercepts_swept"] = int(swept_i.get("swept") or 0)
        pending = intercept.list_intercepts(status="pending")
        out["pending_intercepts"] = len(pending)
    except Exception:
        pass
    try:
        from app.fusion import tlsmgr

        st = tlsmgr.ca_status()
        out["tls_ca"] = {"exists": bool(st.get("exists")), "not_after": st.get("not_after", "")}
    except Exception:
        pass
    active_listeners = [x for x in out.get("listeners", []) if x.get("active")]
    if active_listeners:
        out["notes"].append(f"仍有 {len(active_listeners)} 个活跃回连监听，请确认是否需要立即停止")
    if out.get("pending_intercepts"):
        out["notes"].append("仍有待审批命令记录，请核对 /system/intercept 台账")
    return out


def _read_task_data(task_id: str, db_path: str | None) -> dict[str, Any]:
    path = _resolve_db_path(db_path)
    if not path or not Path(path).exists() or not task_id:
        return {"task": {}, "findings": [], "traffic": [], "blobs": []}
    conn = _gateway_connect(path, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        task: dict[str, Any] = {}
        if "tasks" in tables:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if row is not None:
                task = dict(row)
        findings: list[dict[str, Any]] = []
        reviews: dict[str, dict[str, Any]] = {}
        if "reviews" in tables:
            for r in conn.execute("SELECT * FROM reviews WHERE task_id = ? OR finding_id IN (SELECT id FROM findings WHERE task_id = ?)", (task_id, task_id)).fetchall():
                d = dict(r)
                reviews[str(d.get("finding_id") or "")] = d
        if "findings" in tables:
            for r in conn.execute(
                "SELECT * FROM findings WHERE task_id = ? AND status != 'superseded' ORDER BY created_at ASC",
                (task_id,),
            ).fetchall():
                d = dict(r)
                rv = reviews.get(str(d.get("id") or "")) or {}
                d["steps"] = _json_load(d.get("steps"), [])
                d["evidence"] = _json_load(d.get("evidence"), {})
                d["kill_chain"] = _json_load(d.get("kill_chain"), [])
                d["self_check"] = _json_load(d.get("self_check"), {})
                d["review"] = rv
                d["severity_final"] = rv.get("severity_final") or d.get("severity_claimed") or ""
                d["status"] = d.get("status") or ""
                findings.append(d)
        traffic: list[dict[str, Any]] = []
        if "fusion_traffic" in tables:
            for r in conn.execute(
                "SELECT * FROM fusion_traffic WHERE task_id = ? ORDER BY created_at ASC LIMIT 500", (task_id,)
            ).fetchall():
                traffic.append(dict(r))
        goals_eval: dict[str, Any] = {}
        if "fusion_goals" in tables:
            gs = []
            for r in conn.execute("SELECT * FROM fusion_goals WHERE task_id = ?", (task_id,)).fetchall():
                d = dict(r)
                gs.append({
                    "id": d.get("goal_key") or d.get("id") or "",
                    "title": d.get("title") or "",
                    "criteria": d.get("criteria") or "",
                    "kind": d.get("kind") or "",
                    "match": _json_load(d.get("match_terms"), []),
                    "status": d.get("status") or "open",
                    "evidence_ref": d.get("evidence_ref") or "",
                })
            if gs:
                try:
                    goals_eval = goal_gate.evaluate(gs, findings)
                except Exception:
                    goals_eval = {}
        return {"task": task, "findings": findings, "traffic": traffic, "goals_eval": goals_eval}
    finally:
        conn.close()


def _build_summary_md(task: dict[str, Any], findings: list[dict[str, Any]], model: dict[str, Any]) -> str:
    lines = [
        f"# {task.get('name') or '任务证据包'}",
        "",
        f"- 任务 ID：{task.get('id') or ''}",
        f"- 状态：{task.get('status') or ''}",
        f"- 生成时间：{_now_iso()}",
        f"- 漏洞数量：{len(findings)}",
        f"- 严重度统计：{json.dumps(model.get('severity_counts') or {}, ensure_ascii=False)}",
        "",
        "## 漏洞清单",
    ]
    if not findings:
        lines.append("- 暂无已入库漏洞")
    for f in findings[:200]:
        lines.append(
            f"- [{f.get('severity_final') or f.get('severity_claimed') or '-'}] "
            f"{f.get('title') or '-'} @ {f.get('target_url') or '-'}（status={f.get('status') or ''}）"
        )
    return "\n".join(lines) + "\n"


def build_task_bundle_bytes(task_id: str, *, db_path: str | None = None) -> dict[str, Any]:
    """构建任务证据包 zip 内容（不写盘）；返回 zip_bytes 与校验信息。"""
    data = _read_task_data(task_id, db_path)
    task = data["task"]
    findings = data["findings"]
    traffic = data["traffic"]
    model = docx_report.build_task_report_model(
        {
            "name": task.get("name") or "渗透测试汇总报告",
            "status": task.get("status") or "",
            "owner": task.get("name") or "",
        },
        findings,
        data.get("goals_eval") or {},
        {"org": (task.get("name") or "—")[:60], "subtitle": "安全测试汇总报告"},
    )
    files: dict[str, bytes] = {}
    try:
        files["report/task_report.docx"] = docx_report.build_task_docx_bytes(model)
    except Exception as exc:
        files["report/task_report.error.txt"] = f"docx 生成失败：{type(exc).__name__}: {exc}".encode("utf-8")
    files["report/task_report_model.json"] = json.dumps(model, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    files["report/task_summary.md"] = _build_summary_md(task, findings, model).encode("utf-8")
    files["findings.json"] = json.dumps(findings, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    try:
        from app.fusion import src_draft

        drafts = [src_draft.build_src_draft(f, f.get("review") or {}) for f in findings]
        files["report/src_submission_drafts.json"] = json.dumps(
            {"task_id": task_id, "count": len(drafts), "items": drafts, "disclaimer": "草稿不自动提交，请人工确认"},
            ensure_ascii=False, indent=2, default=str,
        ).encode("utf-8")
        files["report/src_submission_drafts.md"] = (
            "\n\n---\n\n".join(str(d.get("markdown") or "") for d in drafts) or "（暂无漏洞草稿）\n"
        ).encode("utf-8")
    except Exception:
        pass
    files["traffic.json"] = json.dumps(traffic, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    cleanup = _cleanup_report(task_id, db_path)
    files["cleanup_report.json"] = json.dumps(cleanup, ensure_ascii=False, indent=2, default=str).encode("utf-8")

    # 复现请求包（每个漏洞一份原始请求/PoC，限制条目与大小）
    replay_lines = ["# 复现脚本索引（授权范围内使用）", ""]
    for idx, f in enumerate(findings[:50]):
        fid = str(f.get("id") or f"f{idx}")
        raw_req = str(f.get("raw_request") or f.get("poc_http") or "")
        poc = str(f.get("poc") or "")
        if raw_req:
            files[f"replay/{fid}.http"] = raw_req[:8192].encode("utf-8", errors="replace")
            replay_lines.append(f"## {fid} {f.get('title') or ''}")
            replay_lines.append(f"- 原始请求：replay/{fid}.http")
        if poc:
            replay_lines.append(f"- PoC 命令：```{poc[:1500]}```")
    files["replay/README.md"] = ("\n".join(replay_lines) + "\n").encode("utf-8")

    # 不可变证据 blob（按 traffic 引用读取，带数量/大小上限）
    try:
        from app.fusion import evidence_store

        seen: set[str] = set()
        for tr in traffic:
            sha = str(tr.get("body_blob_sha") or "").strip()
            if not sha or sha in seen or len(seen) >= _MAX_BLOB_FILES:
                continue
            seen.add(sha)
            content = evidence_store.read_blob(sha)
            if content is None:
                continue
            if len(content) > _MAX_BLOB_BYTES:
                content = content[:_MAX_BLOB_BYTES]
            files[f"evidence_blobs/{sha}"] = content
    except Exception:
        pass

    manifest_files = []
    for name in sorted(files):
        blob = files[name]
        manifest_files.append({
            "path": name,
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        })
    manifest = {
        "schema": "riddle-evidence-pack/v1",
        "task_id": task_id,
        "task_name": task.get("name") or "",
        "generated_at": _now_iso(),
        "finding_count": len(findings),
        "traffic_count": len(traffic),
        "files": manifest_files,
        "cleanup": {
            "active_listeners": len([x for x in cleanup.get("listeners", []) if x.get("active")]),
            "notes": cleanup.get("notes") or [],
        },
    }
    canonical = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest["signature_alg"] = "HMAC-SHA256"
    manifest["signature"] = hmac.new(_pack_key(), canonical, hashlib.sha256).hexdigest()
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        for name in sorted(files):
            zf.writestr(name, files[name])
    zip_bytes = buf.getvalue()
    return {
        "ok": True,
        "task_id": task_id,
        "zip_bytes": zip_bytes,
        "manifest": manifest,
        "bundle_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "file_count": len(files) + 1,
        "finding_count": len(findings),
        "traffic_count": len(traffic),
        "cleanup": cleanup,
    }


def verify_evidence_pack(source: bytes | str | Path, *, key: bytes | None = None) -> dict[str, Any]:
    """校验证据包：HMAC 签名与每个文件的大小/sha256。"""
    try:
        raw = Path(source).read_bytes() if isinstance(source, (str, Path)) else bytes(source)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = set(zf.namelist())
            if "manifest.json" not in names:
                return {"ok": False, "error": "缺少 manifest.json"}
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            sig = str(manifest.get("signature") or "")
            sig_alg = str(manifest.get("signature_alg") or "")
            check = {k: v for k, v in manifest.items() if k not in ("signature", "signature_alg")}
            canonical = json.dumps(check, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(key or _pack_key(), canonical, hashlib.sha256).hexdigest()
            if sig_alg != "HMAC-SHA256" or not hmac.compare_digest(sig, expected):
                return {"ok": False, "error": "manifest 签名校验失败"}
            mismatched: list[str] = []
            missing: list[str] = []
            for entry in manifest.get("files") or []:
                path = str((entry or {}).get("path") or "")
                if path not in names:
                    missing.append(path)
                    continue
                blob = zf.read(path)
                if len(blob) != int(entry.get("size") or -1) or hashlib.sha256(blob).hexdigest() != str(entry.get("sha256") or ""):
                    mismatched.append(path)
            return {
                "ok": not mismatched and not missing,
                "task_id": manifest.get("task_id") or "",
                "file_count": len(manifest.get("files") or []),
                "mismatched": mismatched,
                "missing": missing,
                "bundle_sha256": hashlib.sha256(raw).hexdigest(),
            }
    except Exception as exc:
        return {"ok": False, "error": f"证据包解析失败：{type(exc).__name__}: {exc}"}


def finalize_task_bundle(
    task_id: str,
    *,
    db_path: str | None = None,
    out_dir: str | Path | None = None,
    write: bool = True,
) -> dict[str, Any]:
    """自动收尾：生成并落盘任务证据包，返回路径与校验摘要。"""
    task_id = str(task_id or "").strip()
    if not task_id:
        return {"ok": False, "error": "缺少 task_id"}
    bundle = build_task_bundle_bytes(task_id, db_path=db_path)
    zip_bytes = bundle.pop("zip_bytes")
    manifest = bundle.pop("manifest")
    bundle["manifest_signature"] = manifest.get("signature", "")
    if write:
        base = Path(out_dir) if out_dir else Path(_resolve_db_path(db_path)).resolve().parent / "evidence_packs"
        base.mkdir(parents=True, exist_ok=True)
        path = base / f"riddle_evidence_pack_{task_id}.zip"
        tmp = path.with_suffix(".zip.tmp")
        tmp.write_bytes(zip_bytes)
        os.replace(tmp, path)
        bundle["zip_path"] = str(path)
    return bundle
