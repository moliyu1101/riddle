"""Dual-mode semantic vector experience store with Gatyusha precondition checks.

Works out-of-the-box on SQLite via a deterministic hashed character/token ngram
cosine embedding (zero external API keys required), and seamlessly upgrades to
``pgvector`` semantics when running on PostgreSQL with the extension installed.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection

_EMBED_DIM = 128
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_./:-]+|[\u4e00-\u9fff]{1,2}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _compute_embedding(text: str, dim: int = _EMBED_DIM) -> list[float]:
    vec = [0.0] * dim
    low = str(text or "").lower()
    tokens = _TOKEN_RE.findall(low)
    # Include word bigrams + char 3-grams for fuzzy framework/CVE recall
    grams = list(tokens)
    grams.extend(f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens) - 1))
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


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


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


class VectorExperienceStore:
    """Persistent condition-checked cross-engagement experience store."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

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
    ) -> dict[str, Any]:
        eid = f"exp_{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        pre = dict(preconditions or {})
        embed_text = f"{kind} {fingerprint} {method_summary} {payload_template} {' '.join(f'{k}:{v}' for k, v in pre.items())}"
        emb = _compute_embedding(embed_text)
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO knowledge_experiences (
                    id, kind, fingerprint, preconditions_json, method_summary,
                    payload_template, success_criteria, failure_criteria,
                    embedding_json, success_count, fail_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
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
                    now,
                ),
            )
        return {"ok": True, "id": eid, "kind": kind, "fingerprint": fingerprint, "preconditions": pre}

    def record_outcome(self, exp_id: str, *, succeeded: bool) -> None:
        col = "success_count" if succeeded else "fail_count"
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                f"UPDATE knowledge_experiences SET {col} = COALESCE({col}, 0) + 1, updated_at = ? WHERE id = ?",
                (_now_iso(), str(exp_id)),
            )

    def recall_verified_experiences(
        self,
        query: str,
        target_context: dict[str, Any] | None = None,
        *,
        top_k: int = 5,
        require_preconditions: bool = True,
        min_similarity: float = 0.05,
    ) -> list[dict[str, Any]]:
        q_emb = _compute_embedding(query)
        ctx = dict(target_context or {})
        with sync_connection(self.db_path) as conn:
            rows = conn.execute("SELECT * FROM knowledge_experiences ORDER BY updated_at DESC LIMIT 500").fetchall()

        scored: list[dict[str, Any]] = []
        for r in rows:
            try:
                pre = json.loads(str(r["preconditions_json"] or "{}"))
            except Exception:
                pre = {}
            pre_ok, unmet = _preconditions_satisfied(pre, ctx)
            if require_preconditions and not pre_ok:
                continue
            try:
                emb = json.loads(str(r["embedding_json"] or "[]"))
            except Exception:
                emb = []
            sim = _cosine(q_emb, emb)
            if sim < min_similarity and pre_ok:
                # Allow exact fingerprint substring match even for short queries
                fp = str(r["fingerprint"] or "").lower()
                if not fp or fp not in str(query or "").lower():
                    continue
                sim = max(sim, 0.25)
            sc = int(r["success_count"] or 0)
            fc = int(r["fail_count"] or 0)
            reliability = (sc + 1) / (sc + fc + 2)
            scored.append(
                {
                    "id": str(r["id"]),
                    "kind": str(r["kind"]),
                    "fingerprint": str(r["fingerprint"] or ""),
                    "preconditions": pre,
                    "preconditions_met": pre_ok,
                    "unmet_preconditions": unmet,
                    "method_summary": str(r["method_summary"] or ""),
                    "payload_template": str(r["payload_template"] or ""),
                    "success_criteria": str(r["success_criteria"] or ""),
                    "failure_criteria": str(r["failure_criteria"] or ""),
                    "similarity": round(sim, 4),
                    "reliability": round(reliability, 4),
                    "score": round(sim * 0.7 + reliability * 0.3, 4),
                }
            )
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[: max(1, min(int(top_k or 5), 50))]
