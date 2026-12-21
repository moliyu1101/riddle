"""Dual-mode self-evolving vector experience store with Gatyusha precondition checks.

Works out-of-the-box on SQLite via a deterministic hashed ngram/token cosine
embedding + lexical overlap hybrid (zero external API keys required), and
optionally blends an external embedding vector when ``RIDDLE_EMBEDDING_MODEL`` is
configured. Supports three polarities:
- ``positive`` : verified exploit / technique playbooks
- ``negative`` : anti-patterns / false-positive / soft-404 traps to avoid
- ``evasion``  : WAF bypass / throttle-recovery transforms

Includes idempotent SQLite ``ALTER TABLE`` migration for existing databases,
Darwinian low-reliability pruning (respecting ``locked=1`` entries), distinct-host
tracking for cross-target skill promotion, and an ``evolution_events`` audit log.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection

_EMBED_DIM = 128
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_./:-]+|[\u4e00-\u9fff]{1,2}")

_MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
    ("polarity", "TEXT NOT NULL DEFAULT 'positive'"),
    ("status", "TEXT NOT NULL DEFAULT 'active'"),
    ("origin", "TEXT NOT NULL DEFAULT 'distilled'"),
    ("source_task_id", "TEXT NOT NULL DEFAULT ''"),
    ("distinct_hosts_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("promoted_skill", "TEXT NOT NULL DEFAULT ''"),
    ("locked", "INTEGER NOT NULL DEFAULT 0"),
    ("probe_spec_json", "TEXT NOT NULL DEFAULT '{}'"),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _compute_local_embedding(text: str, dim: int = _EMBED_DIM) -> list[float]:
    vec = [0.0] * dim
    low = str(text or "").lower()
    tokens = _TOKEN_RE.findall(low)
    grams = list(tokens)
    grams.extend(f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1))
    if not grams and low:
        grams = [low[i : i + 3] for i in range(max(1, len(low) - 2))]
    for g in grams:
        h = hashlib.blake2b(g.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "little") % dim
        sign = 1.0 if (h[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0:
        vec = [round(x / norm, 6) for x in vec]
    return vec


def _compute_embedding(text: str, dim: int = _EMBED_DIM) -> list[float]:
    """Local deterministic vector, with optional external embedding hook."""
    ext_model = os.environ.get("RIDDLE_EMBEDDING_MODEL", "").strip()
    if ext_model:
        try:
            ext_vec = _try_external_embedding(text, ext_model)
            if ext_vec:
                return ext_vec
        except Exception:
            pass
    return _compute_local_embedding(text, dim=dim)


def _try_external_embedding(text: str, model: str) -> list[float] | None:
    base_url = os.environ.get("RIDDLE_EMBEDDING_BASE_URL", "").strip()
    api_key = os.environ.get("RIDDLE_EMBEDDING_API_KEY", "").strip()
    if not base_url or not api_key:
        return None
    import httpx

    url = f"{base_url.rstrip('/')}/embeddings"
    with httpx.Client(timeout=6.0) as client:
        resp = client.post(
            url,
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model, "input": str(text or "")[:2000]},
        )
        if resp.status_code != 200:
            return None
        data = resp.json().get("data") or []
        if data and isinstance(data[0].get("embedding"), list):
            return [round(float(x), 6) for x in data[0]["embedding"][:512]]
    return None


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


def _lexical_overlap(query: str, doc_text: str) -> float:
    qt = set(_TOKEN_RE.findall(str(query or "").lower()))
    dt = set(_TOKEN_RE.findall(str(doc_text or "").lower()))
    if not qt or not dt:
        return 0.0
    return len(qt & dt) / max(1, len(qt))


def _preconditions_satisfied(preconditions: dict[str, Any], target_context: dict[str, Any]) -> tuple[bool, list[str]]:
    if not preconditions:
        return True, []
    unmet: list[str] = []
    for k, expected in preconditions.items():
        actual = target_context.get(k)
        if actual is None:
            unmet.append(f"missing:{k}")
            continue
        if isinstance(expected, list):
            if str(actual).lower() not in {str(x).lower() for x in expected}:
                unmet.append(f"mismatch:{k}")
        elif str(actual).lower() != str(expected).lower():
            unmet.append(f"mismatch:{k}")
    return len(unmet) == 0, unmet


def _safe_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def _row_to_dto(r: Any) -> dict[str, Any]:
    sc = int(r["success_count"] or 0)
    fc = int(r["fail_count"] or 0)
    reliability = (sc + 1) / (sc + fc + 2)
    keys = set(r.keys()) if hasattr(r, "keys") else set()
    polarity = str(r["polarity"] or "positive") if "polarity" in keys else "positive"
    status = str(r["status"] or "active") if "status" in keys else "active"
    origin = str(r["origin"] or "distilled") if "origin" in keys else "distilled"
    source_task_id = str(r["source_task_id"] or "") if "source_task_id" in keys else ""
    distinct_hosts = _safe_json(r["distinct_hosts_json"], []) if "distinct_hosts_json" in keys else []
    promoted_skill = str(r["promoted_skill"] or "") if "promoted_skill" in keys else ""
    locked = bool(r["locked"]) if "locked" in keys else False
    probe_spec = _safe_json(r["probe_spec_json"], {}) if "probe_spec_json" in keys else {}
    return {
        "id": str(r["id"]),
        "kind": str(r["kind"]),
        "polarity": polarity,
        "status": status,
        "origin": origin,
        "fingerprint": str(r["fingerprint"] or ""),
        "preconditions": _safe_json(r["preconditions_json"], {}),
        "method_summary": str(r["method_summary"] or ""),
        "payload_template": str(r["payload_template"] or ""),
        "success_criteria": str(r["success_criteria"] or ""),
        "failure_criteria": str(r["failure_criteria"] or ""),
        "success_count": sc,
        "fail_count": fc,
        "reliability": round(reliability, 4),
        "source_task_id": source_task_id,
        "distinct_hosts": distinct_hosts,
        "promoted_skill": promoted_skill,
        "locked": locked,
        "probe_spec": probe_spec,
        "updated_at": str(r["updated_at"] or ""),
    }


def ensure_evolution_schema(db_path: str | Path | None = None) -> None:
    """Ensure ``knowledge_experiences`` has all Phase 2 columns on existing SQLite DBs."""
    ensure_schema_once(db_path)
    with sync_connection(db_path, commit=True) as conn:
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(knowledge_experiences)").fetchall()}
        for col_name, col_ddl in _MIGRATION_COLUMNS:
            if col_name not in cols:
                try:
                    conn.execute(f"ALTER TABLE knowledge_experiences ADD COLUMN {col_name} {col_ddl}")
                except Exception:
                    pass
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evolution_events (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                source_task_id TEXT NOT NULL DEFAULT '',
                experience_id TEXT NOT NULL DEFAULT '',
                target_ref TEXT NOT NULL DEFAULT '',
                detail_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL DEFAULT ''
            )
            """
        )


def log_evolution_event(
    kind: str,
    summary: str,
    *,
    source_task_id: str = "",
    experience_id: str = "",
    target_ref: str = "",
    detail: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> str:
    ensure_evolution_schema(db_path)
    eid = f"evo_{uuid.uuid4().hex[:12]}"
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO evolution_events (
                id, kind, summary, source_task_id, experience_id, target_ref, detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                str(kind or "distill")[:64],
                str(summary or "")[:1000],
                str(source_task_id or "")[:64],
                str(experience_id or "")[:64],
                str(target_ref or "")[:255],
                json.dumps(detail or {}, ensure_ascii=False),
                _now_iso(),
            ),
        )
    return eid


def list_evolution_events(*, limit: int = 80, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    ensure_evolution_schema(db_path)
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM evolution_events ORDER BY created_at DESC LIMIT ?",
            (max(1, min(int(limit or 80), 300)),),
        ).fetchall()
    return [
        {
            "id": str(r["id"]),
            "kind": str(r["kind"]),
            "summary": str(r["summary"] or ""),
            "source_task_id": str(r["source_task_id"] or ""),
            "experience_id": str(r["experience_id"] or ""),
            "target_ref": str(r["target_ref"] or ""),
            "detail": _safe_json(r["detail_json"], {}),
            "created_at": str(r["created_at"] or ""),
        }
        for r in rows
    ]


class VectorExperienceStore:
    """Persistent condition-checked self-evolving experience store."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_evolution_schema(db_path)

    def store_experience(
        self,
        *,
        kind: str = "technique",
        fingerprint: str = "",
        preconditions: dict[str, Any] | None = None,
        method_summary: str,
        payload_template: str = "",
        success_criteria: str = "",
        failure_criteria: str = "",
        polarity: str = "positive",
        origin: str = "distilled",
        source_task_id: str = "",
        host: str = "",
        probe_spec: dict[str, Any] | None = None,
        locked: bool = False,
    ) -> dict[str, Any]:
        pol = str(polarity or "positive").lower()
        if pol not in ("positive", "negative", "evasion"):
            pol = "positive"
        eid = f"exp_{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        pre = dict(preconditions or {})
        hosts = [str(host).strip().lower()] if str(host or "").strip() else []
        embed_text = (
            f"{kind} {pol} {fingerprint} {method_summary} {payload_template} "
            f"{' '.join(f'{k}:{v}' for k, v in pre.items())}"
        )
        emb = _compute_embedding(embed_text)
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO knowledge_experiences (
                    id, kind, fingerprint, preconditions_json, method_summary,
                    payload_template, success_criteria, failure_criteria,
                    embedding_json, success_count, fail_count,
                    polarity, status, origin, source_task_id,
                    distinct_hosts_json, promoted_skill, locked, probe_spec_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, 'active', ?, ?, ?, '', ?, ?, ?)
                """,
                (
                    eid,
                    str(kind or "technique")[:64],
                    str(fingerprint or "")[:255],
                    json.dumps(pre, ensure_ascii=False),
                    str(method_summary or "")[:2000],
                    str(payload_template or "")[:2000],
                    str(success_criteria or "")[:1000],
                    str(failure_criteria or "")[:1000],
                    json.dumps(emb),
                    pol,
                    str(origin or "distilled")[:32],
                    str(source_task_id or "")[:64],
                    json.dumps(hosts, ensure_ascii=False),
                    1 if locked else 0,
                    json.dumps(dict(probe_spec or {}), ensure_ascii=False),
                    now,
                ),
            )
        return {
            "ok": True,
            "id": eid,
            "kind": kind,
            "polarity": pol,
            "origin": origin,
            "fingerprint": fingerprint,
            "preconditions": pre,
        }

    def get_experience(self, exp_id: str) -> dict[str, Any] | None:
        with sync_connection(self.db_path) as conn:
            r = conn.execute("SELECT * FROM knowledge_experiences WHERE id = ? LIMIT 1", (str(exp_id),)).fetchone()
        return _row_to_dto(r) if r is not None else None

    def record_outcome(self, exp_id: str, *, succeeded: bool, host: str = "") -> None:
        col = "success_count" if succeeded else "fail_count"
        norm_host = str(host or "").strip().lower()
        with sync_connection(self.db_path, commit=True) as conn:
            row = conn.execute(
                "SELECT distinct_hosts_json FROM knowledge_experiences WHERE id = ? LIMIT 1",
                (str(exp_id),),
            ).fetchone()
            if row is None:
                return
            hosts = _safe_json(row["distinct_hosts_json"], [])
            if succeeded and norm_host and norm_host not in hosts:
                hosts.append(norm_host)
            conn.execute(
                f"UPDATE knowledge_experiences SET {col} = COALESCE({col}, 0) + 1, "
                "distinct_hosts_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(hosts[:50], ensure_ascii=False), _now_iso(), str(exp_id)),
            )

    def set_experience_lock(self, exp_id: str, locked: bool) -> bool:
        with sync_connection(self.db_path, commit=True) as conn:
            cur = conn.execute(
                "UPDATE knowledge_experiences SET locked = ?, updated_at = ? WHERE id = ?",
                (1 if locked else 0, _now_iso(), str(exp_id)),
            )
            return cur.rowcount > 0

    def archive_experience(self, exp_id: str, *, reason: str = "") -> bool:
        with sync_connection(self.db_path, commit=True) as conn:
            row = conn.execute(
                "SELECT locked, fingerprint FROM knowledge_experiences WHERE id = ? LIMIT 1",
                (str(exp_id),),
            ).fetchone()
            if row is None or bool(row["locked"]):
                return False
            conn.execute(
                "UPDATE knowledge_experiences SET status = 'archived', updated_at = ? WHERE id = ?",
                (_now_iso(), str(exp_id)),
            )
        log_evolution_event(
            "pruned",
            f"自动淘汰低可靠性经验：{reason or str(row['fingerprint'] or exp_id)}",
            experience_id=exp_id,
            target_ref=str(row["fingerprint"] or ""),
            detail={"reason": reason},
            db_path=self.db_path,
        )
        return True

    def mark_promoted(self, exp_id: str, skill_name: str) -> None:
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                "UPDATE knowledge_experiences SET status = 'promoted', promoted_skill = ?, updated_at = ? WHERE id = ?",
                (str(skill_name), _now_iso(), str(exp_id)),
            )

    def prune_low_reliability(self, *, min_trials: int = 4, min_reliability: float = 0.30) -> int:
        """Archive unlocked active experiences whose reliability fell below threshold."""
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, success_count, fail_count, fingerprint FROM knowledge_experiences "
                "WHERE status = 'active' AND COALESCE(locked, 0) = 0"
            ).fetchall()
        pruned = 0
        for r in rows:
            sc = int(r["success_count"] or 0)
            fc = int(r["fail_count"] or 0)
            trials = sc + fc
            if trials < min_trials:
                continue
            rel = (sc + 1) / (trials + 2)
            if rel < min_reliability:
                if self.archive_experience(str(r["id"]), reason=f"reliability={rel:.2f} over {trials} trials"):
                    pruned += 1
        return pruned

    def list_experiences(
        self,
        *,
        polarity: str = "",
        status: str = "",
        origin: str = "",
        q: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if polarity:
            clauses.append("polarity = ?")
            params.append(polarity.strip().lower())
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if origin:
            clauses.append("origin = ?")
            params.append(origin.strip().lower())
        if q:
            like = f"%{q.strip()}%"
            clauses.append("(fingerprint LIKE ? OR method_summary LIKE ? OR payload_template LIKE ? OR kind LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM knowledge_experiences {where} ORDER BY updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit or 100), 500)))
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_row_to_dto(r) for r in rows]

    def list_dynamic_probes(self, name_hint: str = "") -> list[dict[str, Any]]:
        """Return active/promoted experiences carrying a structured read-only probe_spec."""
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, fingerprint, kind, probe_spec_json FROM knowledge_experiences "
                "WHERE status IN ('active', 'promoted') AND probe_spec_json NOT IN ('', '{}') "
                "ORDER BY success_count DESC LIMIT 200"
            ).fetchall()
        q = str(name_hint or "").strip().lower()
        out: list[dict[str, Any]] = []
        for r in rows:
            spec = _safe_json(r["probe_spec_json"], {})
            if not spec or not spec.get("path"):
                continue
            fp = str(r["fingerprint"] or "").lower()
            kind = str(r["kind"] or "").lower()
            if q and q not in fp and fp not in q and q not in kind:
                continue
            out.append(
                {
                    "label": str(spec.get("label") or r["fingerprint"] or "经验探针"),
                    "method": str(spec.get("method") or "GET").upper(),
                    "path": str(spec["path"]),
                    "expect": list(spec.get("expect") or []),
                    "origin": "experience_store",
                    "experience_id": str(r["id"]),
                }
            )
        return out

    def overview_counts(self) -> dict[str, int]:
        with sync_connection(self.db_path) as conn:
            rows = conn.execute("SELECT polarity, status FROM knowledge_experiences").fetchall()
        counts = {"total": 0, "positive": 0, "negative": 0, "evasion": 0, "promoted_skills": 0, "archived": 0}
        for r in rows:
            counts["total"] += 1
            pol = str(r["polarity"] or "positive")
            st = str(r["status"] or "active")
            if st == "archived":
                counts["archived"] += 1
                continue
            if pol in ("positive", "negative", "evasion"):
                counts[pol] += 1
            if st == "promoted":
                counts["promoted_skills"] += 1
        return counts

    def recall_verified_experiences(
        self,
        query: str,
        target_context: dict[str, Any] | None = None,
        *,
        top_k: int = 5,
        require_preconditions: bool = True,
        min_similarity: float = 0.05,
        polarity: str = "",
        include_archived: bool = False,
    ) -> list[dict[str, Any]]:
        q_emb = _compute_embedding(query)
        ctx = dict(target_context or {})
        clauses: list[str] = []
        params: list[Any] = []
        if not include_archived:
            clauses.append("COALESCE(status, 'active') != 'archived'")
        if polarity:
            clauses.append("COALESCE(polarity, 'positive') = ?")
            params.append(polarity.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT * FROM knowledge_experiences {where} ORDER BY updated_at DESC LIMIT 500",
                params,
            ).fetchall()

        scored: list[dict[str, Any]] = []
        q_low = str(query or "").lower()
        for r in rows:
            dto = _row_to_dto(r)
            pre = dto["preconditions"]
            pre_ok, unmet = _preconditions_satisfied(pre, ctx)
            if require_preconditions and not pre_ok:
                continue
            emb = _safe_json(r["embedding_json"], [])
            vec_sim = _cosine(q_emb, emb)
            doc_text = f"{dto['kind']} {dto['fingerprint']} {dto['method_summary']} {dto['payload_template']}"
            lex_sim = _lexical_overlap(query, doc_text)
            sim = max(vec_sim, vec_sim * 0.65 + lex_sim * 0.35)
            fp = dto["fingerprint"].lower()
            if fp and fp in q_low:
                sim = max(sim, 0.35)
            if sim < min_similarity:
                continue
            reliability = dto["reliability"]
            dto["preconditions_met"] = pre_ok
            dto["unmet_preconditions"] = unmet
            dto["similarity"] = round(sim, 4)
            dto["score"] = round(sim * 0.65 + reliability * 0.35, 4)
            scored.append(dto)
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[: max(1, min(int(top_k or 5), 50))]
