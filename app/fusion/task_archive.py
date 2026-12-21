"""单任务独立离线证据归档包导出与导入恢复（Portable Task Archive `.zip`）。

功能说明：
1. `export_task_archive_zip`：将指定任务的元配置、目标队列、探索意图（Frontier）、漏洞与人工复审结论、
   双图拓扑节点与边、冷图 Digest、确定性回归用例与实证流量样本打包为带 SHA-256 完整性清单的独立 `.zip` 包；
2. `import_task_archive_zip`：校验归档包 `manifest.json` 哈希完整性与路径安全，自动重映射新 `task_id`
   （绝不覆盖或破坏线上在跑任务），在单个 SQLite 事务内原子恢复全部任务资产、漏洞、双图与回归数据。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import io
import json
import sqlite3
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH

ARCHIVE_SCHEMA_VERSION = "1.0"
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 64 * 1024 * 1024


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    return str(db_path or DB_PATH)


def _fetch_table_rows(
    conn: sqlite3.Connection,
    table: str,
    existing_tables: set[str],
    where_sql: str,
    params: tuple[Any, ...],
    limit: int = 2000,
) -> list[dict[str, Any]]:
    if table not in existing_tables:
        return []
    rows = conn.execute(f"SELECT * FROM {table} WHERE {where_sql} LIMIT ?", (*params, limit)).fetchall()
    return [dict(r) for r in rows]


def export_task_archive_zip(
    task_id: str,
    *,
    db_path: str | Path | None = None,
) -> bytes:
    """将单任务的完整证据链、双图、意图与回归断言打包为可移植 `.zip` 字节流。"""
    if not task_id:
        raise ValueError("task_id 不能为空")
    target_db = _resolve_db_path(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "tasks" not in tables:
            raise ValueError("数据库尚未初始化 tasks 表")

        task_row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            raise ValueError(f"任务不存在：{task_id}")

        task_dict = dict(task_row)
        # 安全脱敏：不导出历史明文 auth_bindings 口令，托管保险库密文单独需要同一主密钥也不跨实例明文导出
        if "auth_bindings" in task_dict:
            task_dict["auth_bindings"] = "[]"

        targets = _fetch_table_rows(conn, "targets", tables, "task_id = ?", (task_id,), 1000)
        intents = _fetch_table_rows(conn, "exploration_intents", tables, "task_id = ?", (task_id,), 1000)
        findings = _fetch_table_rows(conn, "findings", tables, "task_id = ?", (task_id,), 500)
        reviews = _fetch_table_rows(conn, "reviews", tables, "task_id = ?", (task_id,), 500)
        graph_nodes = _fetch_table_rows(conn, "fusion_graph_nodes", tables, "task_id = ?", (task_id,), 2000)
        graph_edges = _fetch_table_rows(conn, "fusion_graph_edges", tables, "task_id = ?", (task_id,), 3000)
        digests = _fetch_table_rows(conn, "context_digests", tables, "task_id = ?", (task_id,), 200)
        regressions = _fetch_table_rows(conn, "finding_regressions", tables, "task_id = ?", (task_id,), 500)
        traffic = _fetch_table_rows(conn, "fusion_traffic", tables, "task_id = ?", (task_id,), 500)
    finally:
        conn.close()

    bundle = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "origin_task_id": task_id,
        "task": task_dict,
        "targets": targets,
        "exploration_intents": intents,
        "findings": findings,
        "reviews": reviews,
        "fusion_graph_nodes": graph_nodes,
        "fusion_graph_edges": graph_edges,
        "context_digests": digests,
        "finding_regressions": regressions,
        "fusion_traffic": traffic,
    }
    bundle_bytes = json.dumps(bundle, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()

    manifest = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "origin_task_id": task_id,
        "task_name": str(task_dict.get("name") or ""),
        "bundle_sha256": bundle_sha256,
        "counts": {
            "targets": len(targets),
            "exploration_intents": len(intents),
            "findings": len(findings),
            "fusion_graph_nodes": len(graph_nodes),
            "finding_regressions": len(regressions),
            "fusion_traffic": len(traffic),
        },
        "exported_at": bundle["exported_at"],
    }

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
        zf.writestr("task_bundle.json", bundle_bytes)
    return buf.getvalue()


def _insert_mapped_row(
    conn: sqlite3.Connection,
    table: str,
    table_cols: set[str],
    row: dict[str, Any],
) -> None:
    filtered = {k: v for k, v in row.items() if k in table_cols}
    if not filtered:
        return
    cols = list(filtered.keys())
    placeholders = ", ".join("?" for _ in cols)
    col_names = ", ".join(cols)
    vals = [
        json.dumps(filtered[c], ensure_ascii=False) if isinstance(filtered[c], (dict, list)) else filtered[c]
        for c in cols
    ]
    conn.execute(f"INSERT OR REPLACE INTO {table} ({col_names}) VALUES ({placeholders})", vals)


def import_task_archive_zip(
    zip_bytes: bytes,
    *,
    name_suffix: str = " [归档恢复]",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """校验并恢复单任务 `.zip` 归档包，自动分配全新 task_id 与主键映射以防冲突。"""
    if not zip_bytes:
        return {"ok": False, "error": "归档包字节为空"}

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except Exception as exc:
        return {"ok": False, "error": f"非法的 ZIP 归档文件：{exc}"}

    with zf:
        for info in zf.infolist():
            if info.filename.startswith(("/", "\\")) or ".." in Path(info.filename).parts:
                return {"ok": False, "error": f"检测到不安全归档路径：{info.filename}"}
            if info.file_size > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                return {"ok": False, "error": "归档内部文件超出安全体积上限"}

        names = set(zf.namelist())
        if "manifest.json" not in names or "task_bundle.json" not in names:
            return {"ok": False, "error": "归档包缺少 manifest.json 或 task_bundle.json"}

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        bundle_bytes = zf.read("task_bundle.json")
        calc_sha = hashlib.sha256(bundle_bytes).hexdigest()
        if calc_sha != manifest.get("bundle_sha256"):
            return {"ok": False, "error": "归档包 SHA-256 完整性校验失败，内容可能已被篡改或损坏"}

        bundle = json.loads(bundle_bytes.decode("utf-8"))

    # 确保扩展治理表存在
    from app.agents.context_budget import ensure_context_digest_schema
    from app.fusion.regression_suite import ensure_regression_schema

    target_db = _resolve_db_path(db_path)
    ensure_context_digest_schema(target_db)
    ensure_regression_schema(target_db)

    new_task_id = uuid.uuid4().hex
    now_iso = datetime.now(timezone.utc).isoformat()
    target_id_map: dict[str, str] = {}
    finding_id_map: dict[str, str] = {}
    node_id_map: dict[str, str] = {}

    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "tasks" not in tables:
            return {"ok": False, "error": "目标数据库尚未初始化核心表结构"}

        def _cols(tbl: str) -> set[str]:
            if tbl not in tables:
                return set()
            return {r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}

        task_data = dict(bundle.get("task") or {})
        orig_name = str(task_data.get("name") or "恢复任务")
        task_data["id"] = new_task_id
        task_data["name"] = f"{orig_name}{name_suffix}"[:200]
        task_data["status"] = "paused" if task_data.get("status") == "running" else (task_data.get("status") or "done")
        _insert_mapped_row(conn, "tasks", _cols("tasks"), task_data)

        t_cols = _cols("targets")
        for t in bundle.get("targets") or []:
            old_tid = str(t.get("id") or "")
            new_tid = uuid.uuid4().hex
            if old_tid:
                target_id_map[old_tid] = new_tid
            row = dict(t, id=new_tid, task_id=new_task_id)
            if row.get("status") in ("scanning", "assigned"):
                row["status"] = "queued"
            _insert_mapped_row(conn, "targets", t_cols, row)

        i_cols = _cols("exploration_intents")
        for it in bundle.get("exploration_intents") or []:
            row = dict(it, id=uuid.uuid4().hex, task_id=new_task_id)
            if row.get("state") == "running":
                row["state"] = "paused"
            _insert_mapped_row(conn, "exploration_intents", i_cols, row)

        f_cols = _cols("findings")
        for f in bundle.get("findings") or []:
            old_fid = str(f.get("id") or "")
            new_fid = uuid.uuid4().hex
            if old_fid:
                finding_id_map[old_fid] = new_fid
            old_tid = str(f.get("target_id") or "")
            row = dict(
                f,
                id=new_fid,
                task_id=new_task_id,
                target_id=target_id_map.get(old_tid, None),
            )
            _insert_mapped_row(conn, "findings", f_cols, row)

        r_cols = _cols("reviews")
        for rv in bundle.get("reviews") or []:
            old_fid = str(rv.get("finding_id") or "")
            mapped_fid = finding_id_map.get(old_fid)
            if not mapped_fid:
                continue
            row = dict(rv, id=uuid.uuid4().hex, finding_id=mapped_fid, task_id=new_task_id)
            _insert_mapped_row(conn, "reviews", r_cols, row)

        gn_cols = _cols("fusion_graph_nodes")
        for gn in bundle.get("fusion_graph_nodes") or []:
            old_nid = str(gn.get("id") or "")
            new_nid = f"{new_task_id[:10]}_{uuid.uuid4().hex[:14]}"
            if old_nid:
                node_id_map[old_nid] = new_nid
            row = dict(gn, id=new_nid, task_id=new_task_id)
            _insert_mapped_row(conn, "fusion_graph_nodes", gn_cols, row)

        ge_cols = _cols("fusion_graph_edges")
        for ge in bundle.get("fusion_graph_edges") or []:
            row = dict(
                ge,
                id=uuid.uuid4().hex,
                task_id=new_task_id,
                src=node_id_map.get(str(ge.get("src") or ""), str(ge.get("src") or "")),
                dst=node_id_map.get(str(ge.get("dst") or ""), str(ge.get("dst") or "")),
            )
            _insert_mapped_row(conn, "fusion_graph_edges", ge_cols, row)

        cd_cols = _cols("context_digests")
        for cd in bundle.get("context_digests") or []:
            row = dict(cd, id=uuid.uuid4().hex[:16], task_id=new_task_id)
            _insert_mapped_row(conn, "context_digests", cd_cols, row)

        reg_cols = _cols("finding_regressions")
        for reg in bundle.get("finding_regressions") or []:
            old_fid = str(reg.get("finding_id") or "")
            new_fid = finding_id_map.get(old_fid, f"restored_{uuid.uuid4().hex[:12]}")
            row = dict(reg, id=uuid.uuid4().hex[:16], finding_id=new_fid, task_id=new_task_id, updated_at=now_iso)
            _insert_mapped_row(conn, "finding_regressions", reg_cols, row)

        tf_cols = _cols("fusion_traffic")
        for tf in bundle.get("fusion_traffic") or []:
            old_fid = str(tf.get("finding_id") or "")
            row = dict(
                tf,
                id=uuid.uuid4().hex,
                task_id=new_task_id,
                finding_id=finding_id_map.get(old_fid, ""),
            )
            _insert_mapped_row(conn, "fusion_traffic", tf_cols, row)

        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "restored_task_id": new_task_id,
        "task_name": task_data["name"],
        "origin_task_id": manifest.get("origin_task_id", ""),
        "restored_counts": {
            "targets": len(bundle.get("targets") or []),
            "exploration_intents": len(bundle.get("exploration_intents") or []),
            "findings": len(bundle.get("findings") or []),
            "fusion_graph_nodes": len(bundle.get("fusion_graph_nodes") or []),
            "finding_regressions": len(bundle.get("finding_regressions") or []),
            "fusion_traffic": len(bundle.get("fusion_traffic") or []),
        },
    }


def _archives_dir(db_path: str | Path | None = None) -> Path:
    base = Path(_resolve_db_path(db_path)).resolve().parent / "task_archives"
    base.mkdir(parents=True, exist_ok=True)
    return base


def ensure_task_archives_schema(db_path: str | Path | None = None) -> str:
    target_db = _resolve_db_path(db_path)
    Path(target_db).parent.mkdir(parents=True, exist_ok=True)
    conn = _gateway_connect(target_db, timeout=8.0)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS task_archives (
                id TEXT PRIMARY KEY,
                origin_task_id TEXT NOT NULL,
                task_name TEXT NOT NULL DEFAULT '',
                src_type TEXT NOT NULL DEFAULT 'edusrc',
                track_mode TEXT NOT NULL DEFAULT 'src_sweep',
                orig_status TEXT NOT NULL DEFAULT 'stopped',
                zip_filename TEXT NOT NULL DEFAULT '',
                size_bytes INTEGER NOT NULL DEFAULT 0,
                bundle_sha256 TEXT NOT NULL DEFAULT '',
                counts_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_task_archives_created
                ON task_archives(created_at DESC);
            """
        )
        conn.commit()
    finally:
        conn.close()
    return target_db


def archive_task_to_store(
    task_id: str,
    *,
    remove_active: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """将指定任务打包落盘至服务端归档仓，可选将原任务从活跃任务列表移出（运行中任务禁止移出）。"""
    target_db = ensure_task_archives_schema(db_path)
    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            raise ValueError(f"任务不存在：{task_id}")
        orig_status = str(row["status"] or "created")
        if remove_active and orig_status == "running":
            raise ValueError("运行中的任务不可直接移出归档，请先暂停或停止任务")
        task_name = str(row["name"] or "未命名任务")
        src_type = str(row["src_type"] or "edusrc") if "src_type" in row.keys() else "edusrc"
        track_mode = str(row["track_mode"] or "src_sweep") if "track_mode" in row.keys() else "src_sweep"
    finally:
        conn.close()

    zip_bytes = export_task_archive_zip(task_id, db_path=target_db)
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))

    archive_id = uuid.uuid4().hex[:16]
    zip_filename = f"riddle_archive_{archive_id}.zip"
    zip_path = _archives_dir(target_db) / zip_filename
    zip_path.write_bytes(zip_bytes)

    now_iso = datetime.now(timezone.utc).isoformat()
    counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}

    conn = _gateway_connect(target_db, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            """
            INSERT INTO task_archives (
                id, origin_task_id, task_name, src_type, track_mode, orig_status,
                zip_filename, size_bytes, bundle_sha256, counts_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                archive_id,
                task_id,
                task_name,
                src_type,
                track_mode,
                orig_status,
                zip_filename,
                len(zip_bytes),
                str(manifest.get("bundle_sha256") or ""),
                json.dumps(counts, ensure_ascii=False),
                now_iso,
            ),
        )
        if remove_active:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            for child_tbl in (
                "targets",
                "exploration_intents",
                "reviews",
                "findings",
                "fusion_graph_edges",
                "fusion_graph_nodes",
                "context_digests",
                "finding_regressions",
                "fusion_traffic",
                "task_credentials",
            ):
                if child_tbl in tables:
                    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({child_tbl})").fetchall()}
                    if "task_id" in cols:
                        conn.execute(f"DELETE FROM {child_tbl} WHERE task_id = ?", (task_id,))
            conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "archive": {
            "id": archive_id,
            "origin_task_id": task_id,
            "task_name": task_name,
            "src_type": src_type,
            "track_mode": track_mode,
            "orig_status": orig_status,
            "size_bytes": len(zip_bytes),
            "bundle_sha256": str(manifest.get("bundle_sha256") or ""),
            "counts": counts,
            "removed_active": remove_active,
            "created_at": now_iso,
        },
    }


def list_stored_task_archives(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    target_db = ensure_task_archives_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM task_archives ORDER BY created_at DESC LIMIT 300").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                counts = json.loads(r["counts_json"] or "{}")
            except Exception:
                counts = {}
            out.append({
                "id": str(r["id"]),
                "origin_task_id": str(r["origin_task_id"]),
                "task_name": str(r["task_name"]),
                "src_type": str(r["src_type"]),
                "track_mode": str(r["track_mode"]),
                "orig_status": str(r["orig_status"]),
                "size_bytes": int(r["size_bytes"] or 0),
                "bundle_sha256": str(r["bundle_sha256"] or ""),
                "counts": counts if isinstance(counts, dict) else {},
                "created_at": str(r["created_at"]),
            })
        return out
    finally:
        conn.close()


def get_stored_task_archive_bytes(
    archive_id: str,
    *,
    db_path: str | Path | None = None,
) -> tuple[str, bytes]:
    target_db = ensure_task_archives_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM task_archives WHERE id = ?", (archive_id,)).fetchone()
        if row is None:
            raise ValueError(f"归档记录不存在：{archive_id}")
        zip_filename = str(row["zip_filename"] or "")
    finally:
        conn.close()

    zip_path = (_archives_dir(target_db) / Path(zip_filename).name).resolve()
    if not zip_path.exists():
        raise ValueError("归档 ZIP 文件在磁盘上不存在")
    return zip_filename, zip_path.read_bytes()


def restore_stored_task_archive(
    archive_id: str,
    *,
    delete_archive_after: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_task_archives_schema(db_path)
    _, zip_bytes = get_stored_task_archive_bytes(archive_id, db_path=target_db)
    res = import_task_archive_zip(zip_bytes, name_suffix=" [归档还原]", db_path=target_db)
    if res.get("ok") and delete_archive_after:
        delete_stored_task_archive(archive_id, db_path=target_db)
    return res


def delete_stored_task_archive(
    archive_id: str,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target_db = ensure_task_archives_schema(db_path)
    conn = _gateway_connect(target_db, timeout=8.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM task_archives WHERE id = ?", (archive_id,)).fetchone()
        if row is None:
            return {"ok": False, "error": f"归档记录不存在：{archive_id}"}
        zip_filename = str(row["zip_filename"] or "")
        conn.execute("DELETE FROM task_archives WHERE id = ?", (archive_id,))
        conn.commit()
    finally:
        conn.close()

    if zip_filename:
        zip_path = (_archives_dir(target_db) / Path(zip_filename).name).resolve()
        try:
            if zip_path.exists():
                zip_path.unlink()
        except Exception:
            pass
    return {"ok": True, "deleted": archive_id}
