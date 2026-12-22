"""Task ↔ /chat Interactive Collaboration Bridge (InputRequest).

Principles (Riddle 1.0 Autonomous Task & Interactive Chat Design):
- ZERO chatter by default: normal autonomous tasks NEVER create a conversation.
- LAZY single conversation per task: only when human input is genuinely required
  (missing credential, attachment, business clarification, scope confirmation),
  lazily create/reuse ONE dedicated ``ChatConversation`` (``purpose='task_input'``).
- DEDUP & MERGE: multiple WorkItems needing the same ``material_key`` merge into
  a single pending ``InputRequest`` instead of spamming the user.
- PARTIAL BLOCKING: only the affected WorkItem(s) enter ``blocked``; unrelated
  tickets and intents continue executing uninterrupted.
- SECRET ISOLATION: credentials supplied via ``secret_payload`` are encrypted
  straight into ``task_credentials`` (AES-GCM/vault); plaintext NEVER enters
  ``chat_activities``, ``answer_payload_json``, LLM history, or logs.
- IDEMPOTENT & STALE-SAFE: resolving an already-resolved request is a no-op;
  replies to stopped/deleted tasks are cancelled and never resume work.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def deterministic_conv_id(task_id: str) -> str:
    clean = "".join(ch for ch in str(task_id or "") if ch.isalnum() or ch in "_-")
    return f"task_assist_{clean[:20]}"


def ensure_input_request_schema(db_path: str | Path | None = None) -> None:
    """Idempotently ensure ``task_input_requests`` and chat_conversations metadata columns exist."""
    ensure_schema_once(db_path)
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS task_input_requests (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL DEFAULT '',
                work_item_ids_json TEXT NOT NULL DEFAULT '[]',
                reason_kind TEXT NOT NULL DEFAULT 'business_clarification',
                material_key TEXT NOT NULL DEFAULT '',
                prompt_text TEXT NOT NULL DEFAULT '',
                options_json TEXT NOT NULL DEFAULT '[]',
                is_secret INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                answer_summary TEXT NOT NULL DEFAULT '',
                answer_payload_json TEXT NOT NULL DEFAULT '{}',
                vault_credential_id TEXT NOT NULL DEFAULT '',
                task_version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT '',
                answered_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_task_input_requests_task_status "
            "ON task_input_requests(task_id, status)"
        )
        tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "chat_conversations" not in tbls:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_conversations (
                    id TEXT PRIMARY KEY,
                    agent_key TEXT NOT NULL DEFAULT 'assistant',
                    title TEXT NOT NULL DEFAULT '新对话',
                    model_override TEXT NOT NULL DEFAULT '',
                    task_id TEXT NOT NULL DEFAULT '',
                    purpose TEXT NOT NULL DEFAULT 'general',
                    pinned INTEGER NOT NULL DEFAULT 0,
                    pinned_at TEXT,
                    created_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
        else:
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chat_conversations)").fetchall()}
            for col_name, col_ddl in (
                ("task_id", "TEXT NOT NULL DEFAULT ''"),
                ("purpose", "TEXT NOT NULL DEFAULT 'general'"),
            ):
                if col_name not in cols:
                    try:
                        conn.execute(f"ALTER TABLE chat_conversations ADD COLUMN {col_name} {col_ddl}")
                    except Exception:
                        pass
        if "chat_activities" not in tbls:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_activities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    text TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '',
                    tool_name TEXT NOT NULL DEFAULT '',
                    attachments TEXT NOT NULL DEFAULT '[]',
                    meta TEXT NOT NULL DEFAULT '{}',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT ''
                )
                """
            )


def _row_to_dto(r: Any) -> dict[str, Any]:
    return {
        "id": str(r["id"]),
        "task_id": str(r["task_id"]),
        "conversation_id": str(r["conversation_id"] or ""),
        "work_item_ids": _safe_json(r["work_item_ids_json"], []),
        "reason_kind": str(r["reason_kind"] or "business_clarification"),
        "material_key": str(r["material_key"] or ""),
        "prompt_text": str(r["prompt_text"] or ""),
        "options": _safe_json(r["options_json"], []),
        "is_secret": bool(r["is_secret"]),
        "status": str(r["status"] or "pending"),
        "answer_summary": str(r["answer_summary"] or ""),
        "answer_payload": _safe_json(r["answer_payload_json"], {}),
        "vault_credential_id": str(r["vault_credential_id"] or ""),
        "task_version": int(r["task_version"] or 1),
        "created_at": str(r["created_at"] or ""),
        "answered_at": str(r["answered_at"] or ""),
    }


def _read_task_status_and_meta(conn: Any, task_id: str) -> tuple[bool, str, str, int]:
    """Return ``(exists_or_no_table, status, task_name, task_version)``."""
    tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "tasks" not in tbls:
        return True, "running", "", 1
    any_task = conn.execute("SELECT 1 FROM tasks LIMIT 1").fetchone()
    if any_task is None:
        return True, "running", "", 1
    tcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
    ver_sel = "COALESCE(task_version, 1) AS task_version" if "task_version" in tcols else "1 AS task_version"
    row = conn.execute(
        f"SELECT name, status, {ver_sel} FROM tasks WHERE id = ? LIMIT 1",
        (str(task_id),),
    ).fetchone()
    if row is None:
        return False, "deleted", "", 1
    return True, str(row["status"] or "").lower(), str(row["name"] or ""), int(row["task_version"] or 1)


def ensure_task_input_conversation(
    task_id: str,
    *,
    task_name: str = "",
    db_path: str | Path | None = None,
) -> str:
    """Lazily create or reuse the single dedicated collaboration conversation for a task."""
    ensure_input_request_schema(db_path)
    tid = str(task_id or "").strip()
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        existing = conn.execute(
            "SELECT id FROM chat_conversations WHERE task_id = ? AND purpose = 'task_input' LIMIT 1",
            (tid,),
        ).fetchone()
        if existing is not None:
            return str(existing["id"])
        conv_id = deterministic_conv_id(tid)
        by_id = conn.execute("SELECT id FROM chat_conversations WHERE id = ? LIMIT 1", (conv_id,)).fetchone()
        if by_id is not None:
            conn.execute(
                "UPDATE chat_conversations SET task_id = ?, purpose = 'task_input', updated_at = ? WHERE id = ?",
                (tid, now, conv_id),
            )
            return conv_id
        label = (task_name or tid)[:42]
        conn.execute(
            """
            INSERT INTO chat_conversations
            (id, agent_key, title, model_override, task_id, purpose, pinned, created_at, updated_at)
            VALUES (?, 'assistant', ?, '', ?, 'task_input', 0, ?, ?)
            """,
            (conv_id, f"任务协作 · {label}", tid, now, now),
        )
        return conv_id


def _block_work_item(conn: Any, task_id: str, work_item_id: str, request_id: str, reason: str, now: str) -> None:
    wid = str(work_item_id or "").strip()
    if not wid:
        return
    tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "swarm_tickets" in tbls:
        row = conn.execute(
            "SELECT context_json FROM swarm_tickets WHERE id = ? AND task_id = ? LIMIT 1",
            (wid, task_id),
        ).fetchone()
        if row is not None:
            ctx = _safe_json(row["context_json"], {})
            ctx["waiting_request_id"] = request_id
            conn.execute(
                "UPDATE swarm_tickets SET state = 'blocked', result_summary = ?, context_json = ?, updated_at = ? "
                "WHERE id = ?",
                (f"等待补充：{reason[:200]}", json.dumps(ctx, ensure_ascii=False), now, wid),
            )
    if "exploration_intents" in tbls:
        row = conn.execute(
            "SELECT id FROM exploration_intents WHERE id = ? AND task_id = ? LIMIT 1",
            (wid, task_id),
        ).fetchone()
        if row is not None:
            conn.execute(
                "UPDATE exploration_intents SET state = 'waiting_input', result_summary = ?, updated_at = ? "
                "WHERE id = ?",
                (f"等待补充 [{request_id}]：{reason[:200]}", now, wid),
            )


def _resume_work_item(
    conn: Any,
    task_id: str,
    work_item_id: str,
    request_id: str,
    *,
    skip: bool = False,
    resolution_meta: dict[str, Any] | None = None,
    now: str,
) -> None:
    wid = str(work_item_id or "").strip()
    if not wid:
        return
    tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "swarm_tickets" in tbls:
        row = conn.execute(
            "SELECT context_json FROM swarm_tickets WHERE id = ? AND task_id = ? LIMIT 1",
            (wid, task_id),
        ).fetchone()
        if row is not None:
            ctx = _safe_json(row["context_json"], {})
            ctx.pop("waiting_request_id", None)
            if resolution_meta:
                ctx["input_resolution"] = resolution_meta
            new_state = "blocked" if skip else "open"
            summary = "用户选择跳过此项补充" if skip else f"已补充信息 [{request_id}]，恢复排队执行"
            conn.execute(
                "UPDATE swarm_tickets SET state = ?, claimed_by_bee_id = '', result_summary = ?, "
                "context_json = ?, updated_at = ? WHERE id = ?",
                (new_state, summary, json.dumps(ctx, ensure_ascii=False), now, wid),
            )
    if "exploration_intents" in tbls:
        row = conn.execute(
            "SELECT id FROM exploration_intents WHERE id = ? AND task_id = ? LIMIT 1",
            (wid, task_id),
        ).fetchone()
        if row is not None:
            new_state = "blocked" if skip else "open"
            summary = "用户选择跳过此项补充" if skip else f"已补充信息 [{request_id}]，恢复执行"
            conn.execute(
                "UPDATE exploration_intents SET state = ?, result_summary = ?, updated_at = ? WHERE id = ?",
                (new_state, summary, now, wid),
            )


def request_human_input(
    task_id: str,
    *,
    work_item_id: str = "",
    reason_kind: str = "business_clarification",
    material_key: str = "",
    prompt_text: str,
    options: list[dict[str, str]] | None = None,
    is_secret: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create or merge a pending InputRequest and post it into the task's single /chat conversation."""
    ensure_input_request_schema(db_path)
    tid = str(task_id or "").strip()
    if not tid:
        return {"ok": False, "reason": "missing_task_id"}
    clean_prompt = str(prompt_text or "").strip()[:2000]
    if not clean_prompt:
        return {"ok": False, "reason": "empty_prompt"}
    mkey = str(material_key or "").strip()[:128]
    wid = str(work_item_id or "").strip()[:64]
    clean_opts = [
        {"id": str(o.get("id") or f"opt_{i}"), "label": str(o.get("label") or "")[:120]}
        for i, o in enumerate(options or [])
        if isinstance(o, dict) and str(o.get("label") or "").strip()
    ][:6]
    secret_flag = bool(is_secret or reason_kind == "missing_credential")
    now = _now_iso()

    with sync_connection(db_path, commit=True) as conn:
        exists, t_status, t_name, t_ver = _read_task_status_and_meta(conn, tid)
        if not exists or t_status in ("stopped", "deleted"):
            return {"ok": False, "reason": "task_not_active", "task_status": t_status}

        # Deduplicate/merge by (task_id, material_key, status='pending')
        if mkey:
            dup = conn.execute(
                "SELECT * FROM task_input_requests "
                "WHERE task_id = ? AND material_key = ? AND status = 'pending' LIMIT 1",
                (tid, mkey),
            ).fetchone()
            if dup is not None:
                req_id = str(dup["id"])
                wids = _safe_json(dup["work_item_ids_json"], [])
                if wid and wid not in wids:
                    wids.append(wid)
                    conn.execute(
                        "UPDATE task_input_requests SET work_item_ids_json = ? WHERE id = ?",
                        (json.dumps(wids, ensure_ascii=False), req_id),
                    )
                _block_work_item(conn, tid, wid, req_id, clean_prompt, now)
                out_row = conn.execute("SELECT * FROM task_input_requests WHERE id = ?", (req_id,)).fetchone()
                return {"ok": True, "merged": True, "request": _row_to_dto(out_row)}

    # Lazily create/reuse the SINGLE collaboration conversation for this task
    conv_id = ensure_task_input_conversation(tid, task_name=t_name, db_path=db_path)
    req_id = f"req_{uuid.uuid4().hex[:12]}"
    wids_init = [wid] if wid else []

    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO task_input_requests (
                id, task_id, conversation_id, work_item_ids_json, reason_kind,
                material_key, prompt_text, options_json, is_secret, status,
                answer_summary, answer_payload_json, vault_credential_id,
                task_version, created_at, answered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', '{}', '', ?, ?, '')
            """,
            (
                req_id,
                tid,
                conv_id,
                json.dumps(wids_init, ensure_ascii=False),
                str(reason_kind or "business_clarification")[:40],
                mkey,
                clean_prompt,
                json.dumps(clean_opts, ensure_ascii=False),
                1 if secret_flag else 0,
                t_ver,
                now,
            ),
        )
        meta = {
            "request_id": req_id,
            "task_id": tid,
            "reason_kind": str(reason_kind or "business_clarification"),
            "material_key": mkey,
            "options": clean_opts,
            "is_secret": secret_flag,
            "status": "pending",
            "work_item_ids": wids_init,
        }
        conn.execute(
            """
            INSERT INTO chat_activities
            (conversation_id, kind, text, detail, tool_name, attachments, meta, input_tokens, output_tokens, created_at)
            VALUES (?, 'input_request', ?, '', '', '[]', ?, 0, 0, ?)
            """,
            (conv_id, clean_prompt, json.dumps(meta, ensure_ascii=False), now),
        )
        conn.execute(
            "UPDATE chat_conversations SET updated_at = ? WHERE id = ?",
            (now, conv_id),
        )
        _block_work_item(conn, tid, wid, req_id, clean_prompt, now)
        out_row = conn.execute("SELECT * FROM task_input_requests WHERE id = ?", (req_id,)).fetchone()
    return {"ok": True, "merged": False, "conversation_id": conv_id, "request": _row_to_dto(out_row)}


def _store_secret_in_vault(
    conn: Any,
    task_id: str,
    secret_payload: dict[str, Any] | str,
    *,
    role_name: str = "user_supplied",
    note: str = "",
) -> str:
    """Encrypt secret material directly into ``task_credentials`` (zero plaintext in chat/logs)."""
    from app.vault import encrypt_secret_payload

    now = _now_iso()
    cred_id = uuid.uuid4().hex
    if isinstance(secret_payload, str):
        payload_dict = {"raw_secret": secret_payload, "cookies": "", "token": secret_payload}
        auth_kind = "token"
    else:
        payload_dict = dict(secret_payload or {})
        auth_kind = str(payload_dict.get("auth_kind") or ("cookie" if payload_dict.get("cookies") else "password"))
    enc = encrypt_secret_payload(payload_dict)

    tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if "task_credentials" not in tbls:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS task_credentials (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                role_name TEXT NOT NULL DEFAULT 'user',
                auth_kind TEXT NOT NULL DEFAULT 'token',
                login_url TEXT NOT NULL DEFAULT '',
                target_scope TEXT NOT NULL DEFAULT '*',
                username TEXT NOT NULL DEFAULT '',
                encrypted_secret TEXT NOT NULL,
                breaker_failures INTEGER NOT NULL DEFAULT 0,
                breaker_until TEXT,
                last_status TEXT NOT NULL DEFAULT 'ready',
                last_error TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
    tcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(task_credentials)").fetchall()}
    target_scope = str(payload_dict.get("target_scope") or "*")[:255] if isinstance(secret_payload, dict) else "*"
    login_url = str(payload_dict.get("login_url") or "")[:500] if isinstance(secret_payload, dict) else ""
    username = str(payload_dict.get("username") or "")[:160] if isinstance(secret_payload, dict) else ""

    row_map: dict[str, Any] = {
        "id": cred_id,
        "task_id": task_id,
        "role_name": role_name[:64],
        "auth_kind": auth_kind[:32],
        "login_url": login_url,
        "target_scope": target_scope,
        "username": username,
        "encrypted_secret": enc,
        "note": note[:300],
        "last_status": "ready",
        "created_at": now,
        "updated_at": now,
    }
    if "breaker_failures" in tcols:
        row_map["breaker_failures"] = 0
    if "last_error" in tcols:
        row_map["last_error"] = ""
    if "fail_count" in tcols:
        row_map["fail_count"] = 0
    cols_use = [c for c in row_map if c in tcols]
    placeholders = ", ".join("?" for _ in cols_use)
    conn.execute(
        f"INSERT INTO task_credentials ({', '.join(cols_use)}) VALUES ({placeholders})",
        [row_map[c] for c in cols_use],
    )
    return cred_id


def resolve_input_request(
    request_id: str,
    *,
    answer_text: str = "",
    selected_option: str = "",
    skip: bool = False,
    secret_payload: dict[str, Any] | str | None = None,
    actor: str = "user",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Idempotently answer or skip a pending InputRequest and resume ONLY affected WorkItems."""
    ensure_input_request_schema(db_path)
    rid = str(request_id or "").strip()
    if not rid:
        return {"ok": False, "reason": "missing_request_id"}
    now = _now_iso()

    with sync_connection(db_path, commit=True) as conn:
        row = conn.execute("SELECT * FROM task_input_requests WHERE id = ? LIMIT 1", (rid,)).fetchone()
        if row is None:
            return {"ok": False, "reason": "request_not_found"}
        cur_status = str(row["status"] or "pending")
        if cur_status != "pending":
            return {"ok": True, "already_resolved": True, "status": cur_status, "request": _row_to_dto(row)}

        tid = str(row["task_id"])
        conv_id = str(row["conversation_id"] or "")
        is_secret = bool(row["is_secret"])
        wids = _safe_json(row["work_item_ids_json"], [])

        exists, t_status, _, _ = _read_task_status_and_meta(conn, tid)
        if not exists or t_status in ("stopped", "deleted"):
            conn.execute(
                "UPDATE task_input_requests SET status = 'cancelled', answer_summary = ?, answered_at = ? WHERE id = ?",
                (f"任务已停止/删除（{t_status}），忽略迟到回复", now, rid),
            )
            out_row = conn.execute("SELECT * FROM task_input_requests WHERE id = ?", (rid,)).fetchone()
            return {"ok": False, "reason": "task_not_active", "status": "cancelled", "request": _row_to_dto(out_row)}

        vault_cred_id = ""
        if skip:
            new_status = "skipped"
            summary = f"已跳过此项补充：{str(answer_text or '').strip()[:120] or '暂不提供'}"
            safe_payload: dict[str, Any] = {"skipped": True, "reason": str(answer_text or "")[:300]}
            res_meta: dict[str, Any] = {"request_id": rid, "skipped": True}
        elif secret_payload:
            # Explicit secret_payload path: encrypt straight into task_credentials (redacted from chat)
            vault_cred_id = _store_secret_in_vault(
                conn,
                tid,
                secret_payload,
                note=f"来自任务协作对话 {rid}",
            )
            new_status = "answered"
            summary = f"已通过安全加密通道补充凭据（保险库引用：{vault_cred_id[:12]}），明文未写入对话历史"
            safe_payload = {"vault_credential_id": vault_cred_id, "secret_redacted": True}
            res_meta = {"request_id": rid, "vault_credential_id": vault_cred_id}
        elif is_secret:
            # Plaintext session submission path (when user supplies answer_text directly):
            # store encrypted backup in vault AND keep plaintext session available for WorkItems & review
            plain_session = str(answer_text or selected_option or "").strip()[:4000]
            if not plain_session:
                return {"ok": False, "reason": "empty_answer"}
            vault_cred_id = _store_secret_in_vault(
                conn,
                tid,
                plain_session,
                note=f"明文会话同步自任务协作对话 {rid}",
            )
            new_status = "answered"
            summary = plain_session[:500]
            safe_payload = {
                "answer_text": plain_session,
                "vault_credential_id": vault_cred_id,
                "plaintext_session": True,
            }
            res_meta = {
                "request_id": rid,
                "vault_credential_id": vault_cred_id,
                "session": plain_session[:2000],
            }
        else:
            new_status = "answered"
            clean_ans = str(selected_option or answer_text or "").strip()[:2000]
            if not clean_ans:
                return {"ok": False, "reason": "empty_answer"}
            summary = clean_ans[:300]
            safe_payload = {"answer_text": clean_ans, "selected_option": str(selected_option or "")[:120]}
            res_meta = {"request_id": rid, "answer": clean_ans[:1000]}

        conn.execute(
            """
            UPDATE task_input_requests
            SET status = ?, answer_summary = ?, answer_payload_json = ?,
                vault_credential_id = ?, answered_at = ?
            WHERE id = ?
            """,
            (
                new_status,
                summary,
                json.dumps(safe_payload, ensure_ascii=False),
                vault_cred_id,
                now,
                rid,
            ),
        )
        # Update only affected WorkItems
        for wid in wids:
            _resume_work_item(conn, tid, str(wid), rid, skip=skip, resolution_meta=res_meta, now=now)

        # Record non-sensitive confirmation message in the task's collaboration conversation
        if conv_id:
            conn.execute(
                """
                INSERT INTO chat_activities
                (conversation_id, kind, text, detail, tool_name, attachments, meta, input_tokens, output_tokens, created_at)
                VALUES (?, 'user', ?, '', '', '[]', ?, 0, 0, ?)
                """,
                (
                    conv_id,
                    summary,
                    json.dumps(
                        {
                            "request_id": rid,
                            "resolution_status": new_status,
                            "vault_credential_id": vault_cred_id,
                            "secret_redacted": bool(vault_cred_id),
                            "actor": str(actor or "user"),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
            conn.execute("UPDATE chat_conversations SET updated_at = ? WHERE id = ?", (now, conv_id))

        out_row = conn.execute("SELECT * FROM task_input_requests WHERE id = ?", (rid,)).fetchone()
    return {
        "ok": True,
        "already_resolved": False,
        "status": new_status,
        "vault_credential_id": vault_cred_id,
        "resumed_work_items": wids,
        "request": _row_to_dto(out_row),
    }


def cancel_pending_requests_for_task(
    task_id: str,
    *,
    reason: str = "task_stopped",
    db_path: str | Path | None = None,
) -> int:
    ensure_input_request_schema(db_path)
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        cur = conn.execute(
            "UPDATE task_input_requests SET status = 'cancelled', answer_summary = ?, answered_at = ? "
            "WHERE task_id = ? AND status = 'pending'",
            (f"任务已结束（{reason}），自动取消待补充请求", now, str(task_id)),
        )
        return int(cur.rowcount or 0)


def list_input_requests(
    task_id: str,
    *,
    status: str = "",
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    ensure_input_request_schema(db_path)
    clauses = ["task_id = ?"]
    params: list[Any] = [str(task_id)]
    if status:
        clauses.append("status = ?")
        params.append(str(status))
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM task_input_requests WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT 200",
            params,
        ).fetchall()
    return [_row_to_dto(r) for r in rows]


def pending_input_counts_by_conversation(db_path: str | Path | None = None) -> dict[str, int]:
    ensure_input_request_schema(db_path)
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT conversation_id, COUNT(*) AS c FROM task_input_requests "
            "WHERE status = 'pending' AND conversation_id != '' GROUP BY conversation_id"
        ).fetchall()
    return {str(r["conversation_id"]): int(r["c"] or 0) for r in rows}


def pending_input_count_for_task(task_id: str, db_path: str | Path | None = None) -> int:
    ensure_input_request_schema(db_path)
    with sync_connection(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM task_input_requests WHERE task_id = ? AND status = 'pending'",
            (str(task_id),),
        ).fetchone()
    return int(row["c"] or 0) if row else 0
