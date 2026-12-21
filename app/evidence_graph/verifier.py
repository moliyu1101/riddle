"""PeerBlindVerifier — hard 'No Verified PoC, No Report' Swarm quorum gate.

Rules:
1. A discovering Bee is STRICTLY FORBIDDEN from verifying its own finding.
2. Verification runs inside a fresh zero-shared-context verifier invocation
   checking BOTH positive PoC reproduction AND negative control baseline.
3. Critical/High findings can require `quorum=2` independent verifications.
4. When a candidate is falsified, EvidenceGraph automatically revises the
   underlying fact so the Swarm stops repeating false positives.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from app.evidence_graph.graph import EvidenceGraph


@dataclass
class PeerVerificationVerdict:
    verdict: str  # confirmed | falsified | inconclusive | self_verify_rejected
    reproduced: bool
    negative_control_passed: bool
    quorum_required: int
    quorum_met: int
    peer_bee_ids: list[str] = field(default_factory=list)
    evidence_digest: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PeerBlindVerifier:
    """Stateless independent verifier enforcing positive + negative PoC proof."""

    def __init__(self, *, db_path: str | None = None) -> None:
        self.db_path = db_path
        self.graph = EvidenceGraph(db_path=db_path)

    def verify_candidate(
        self,
        *,
        task_id: str,
        discovering_bee_id: str,
        candidate: dict[str, Any],
        runner_fn: Callable[[dict[str, Any], str], dict[str, Any]],
        peer_bee_ids: list[str] | None = None,
        quorum: int = 1,
        related_fact_id: str = "",
    ) -> PeerVerificationVerdict:
        required = max(1, min(int(quorum or 1), 3))
        peers = list(peer_bee_ids or [f"peer_{uuid.uuid4().hex[:8]}" for _ in range(required)])
        # Hard guard: reject self-verification
        if discovering_bee_id and discovering_bee_id in peers:
            return PeerVerificationVerdict(
                verdict="self_verify_rejected",
                reproduced=False,
                negative_control_passed=False,
                quorum_required=required,
                quorum_met=0,
                peer_bee_ids=peers,
                reason="发现工蜂严禁自证（Peer Blind Verification 规则拦截）",
            )

        pos_ok_count = 0
        neg_ok_count = 0
        digests: list[str] = []
        notes: list[str] = []
        for pid in peers[:required]:
            res = runner_fn(candidate, pid) or {}
            pos_ok = bool(res.get("reproduced"))
            neg_ok = bool(res.get("negative_control_passed"))
            if pos_ok:
                pos_ok_count += 1
            if neg_ok:
                neg_ok_count += 1
            raw_sig = f"{pid}|{pos_ok}|{neg_ok}|{res.get('evidence', '')}"
            digests.append(hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:16])
            if res.get("reason"):
                notes.append(str(res["reason"])[:160])

        confirmed = pos_ok_count >= required and neg_ok_count >= required
        falsified = pos_ok_count == 0 or (neg_ok_count == 0 and pos_ok_count > 0)
        digest = hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest()[:24]

        if confirmed:
            return PeerVerificationVerdict(
                verdict="confirmed",
                reproduced=True,
                negative_control_passed=True,
                quorum_required=required,
                quorum_met=min(pos_ok_count, neg_ok_count),
                peer_bee_ids=peers[:required],
                evidence_digest=digest,
                reason="独立盲测正例 PoC 与负对照基线全部通过",
            )

        if falsified:
            if related_fact_id:
                self.graph.revise_fact(
                    related_fact_id,
                    {"falsified": True, "digest": digest},
                    reason="peer_blind_verification_failed",
                    source_bee_id=peers[0] if peers else "peer_verifier",
                    validity="falsified",
                )
            return PeerVerificationVerdict(
                verdict="falsified",
                reproduced=pos_ok_count > 0,
                negative_control_passed=neg_ok_count >= required,
                quorum_required=required,
                quorum_met=min(pos_ok_count, neg_ok_count),
                peer_bee_ids=peers[:required],
                evidence_digest=digest,
                reason="; ".join(notes) or "未通过独立正例复现或负对照校验，已拒收",
            )

        return PeerVerificationVerdict(
            verdict="inconclusive",
            reproduced=pos_ok_count > 0,
            negative_control_passed=neg_ok_count > 0,
            quorum_required=required,
            quorum_met=min(pos_ok_count, neg_ok_count),
            peer_bee_ids=peers[:required],
            evidence_digest=digest,
            reason="; ".join(notes) or "盲测共识不足，保持未确认状态",
        )
