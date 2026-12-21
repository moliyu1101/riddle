"""Structured cognition card & working notes state extracted from ToolExecutor."""
from __future__ import annotations

from typing import Any

SLOTS = ("confirmed", "excluded", "leads")
LIMITS = {"confirmed": 12, "excluded": 12, "leads": 10, "plan": 2000}


class CognitionState:
    """Lightweight cross-round working memory resilient to history compaction."""

    def __init__(self) -> None:
        self.notes: str = ""
        self.slots: dict[str, list[str]] = {s: [] for s in SLOTS}
        self.plan: str = ""

    def update_notes(self, notes: str) -> dict[str, Any]:
        self.notes = (notes or "").strip()[:4000]
        return {"ok": True, "notes_len": len(self.notes)}

    def update_slot(self, slot: str, text: str) -> dict[str, Any]:
        s = str(slot or "").strip().lower()
        t = str(text or "").strip()
        if s == "plan":
            self.plan = t[: LIMITS["plan"]]
            return {"ok": True, "slot": "plan", "len": len(self.plan)}
        if s not in SLOTS:
            return {"ok": False, "error": f"无效认知槽位: {slot!r}，允许 confirmed/excluded/leads/plan"}
        if t and t not in self.slots[s]:
            self.slots[s].append(t[:300])
            self.slots[s] = self.slots[s][-LIMITS[s] :]
        return {"ok": True, "slot": s, "count": len(self.slots[s])}

    def render_summary(self) -> str:
        parts: list[str] = []
        for s in SLOTS:
            if self.slots[s]:
                parts.append(f"[{s}] " + " | ".join(self.slots[s][-5:]))
        if self.plan:
            parts.append(f"[plan] {self.plan[:400]}")
        if self.notes:
            parts.append(f"[notes] {self.notes[:600]}")
        return "\n".join(parts)
