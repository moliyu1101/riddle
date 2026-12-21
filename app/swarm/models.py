"""Data models for the Riddle 1.0 Swarm engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SIGNAL_KINDS = (
    "CapabilityPheromone",
    "SurfaceDiscovery",
    "WafThrottleAlert",
    "PeerVerifyRequest",
    "FalsificationRevision",
    "DirectiveBroadcast",
)


@dataclass
class SwarmBeeState:
    id: str
    task_id: str
    parent_bee_id: str = ""
    ticket_id: str = ""
    depth: int = 0
    state: str = "idle"  # idle | running | completed | stalled | terminated
    focus: str = ""
    rounds_used: int = 0
    tokens_used: int = 0
    last_tool_sig: str = ""
    repeat_tool_count: int = 0
    worker_host: str = "local"
    heartbeat_at: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SwarmSignal:
    id: str
    task_id: str
    kind: str
    host: str = ""
    source_bee_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    ttl_seconds: int = 300
    expires_at: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SwarmTicket:
    id: str
    task_id: str
    parent_ticket_id: str = ""
    spawned_by_bee_id: str = ""
    claimed_by_bee_id: str = ""
    kind: str = "explore"  # explore | capability_exploit | verify_peer | whitebox_dynamic | recheck
    target_url: str = ""
    host: str = ""
    surface_hash: str = ""
    title: str = ""
    objective: str = ""
    depth: int = 0
    priority: float = 100.0
    pheromone_boost: float = 0.0
    attempt_count: int = 0
    max_attempts: int = 3
    elapsed_ms: int = 0
    state: str = "open"  # open | running | done | blocked | failed | exhausted
    result_summary: str = ""
    result: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    @property
    def dynamic_score(self) -> float:
        retry_penalty = self.attempt_count * 18.0
        cost_penalty = min(40.0, self.elapsed_ms / 15000.0)
        return float(self.priority) + float(self.pheromone_boost) - retry_penalty - cost_penalty

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["dynamic_score"] = round(self.dynamic_score, 2)
        return data


@dataclass
class SwarmBudgetSnapshot:
    task_id: str
    max_active_bees: int
    active_bees: int
    max_fission_depth: int
    max_token_budget: int
    budget_used_tokens: int

    @property
    def utilization_ratio(self) -> float:
        if self.max_token_budget <= 0:
            return 0.0
        return round(min(1.0, self.budget_used_tokens / self.max_token_budget), 4)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["utilization_ratio"] = self.utilization_ratio
        return data
