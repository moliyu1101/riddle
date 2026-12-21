"""Short-horizon focused Specialist Micro-Agent (v3.0).

Design principles:
- Bound to a SINGLE ``HypothesisNode`` with a short round budget (default 10).
- Prompt-Cache-stable framing: static system prompt + deterministically sorted
  tool schemas are always emitted FIRST; dynamic hypothesis context goes last.
- Returns structured verdict (``verified`` / ``refuted`` / ``inconclusive``) and
  extracted facts for the Strategist to update the HypothesisTree.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.agents.strategist import HypothesisNode
from app.tools.registry import ToolContext, ToolRegistry, default_registry

STATIC_SPECIALIST_SYSTEM_PROMPT = (
    "你是 Riddle v3 专项验证微智能体（Specialist）。"
    "你的唯一职责是在限定轮次内验证给定的单一安全假设（Hypothesis），"
    "必须通过真实工具返回取证，拒绝猜测或臆造响应。"
    "完成验证后返回严格 JSON：{verdict: verified|refuted|inconclusive, confidence: 0..1, facts: [...], summary: '...'}。"
)


@dataclass
class SpecialistResult:
    hypothesis_id: str
    verdict: str  # verified | refuted | inconclusive | error
    confidence: float
    facts: list[str] = field(default_factory=list)
    summary: str = ""
    rounds_used: int = 0
    tool_calls_made: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "facts": self.facts,
            "summary": self.summary,
            "rounds_used": self.rounds_used,
            "tool_calls_made": self.tool_calls_made,
        }


def build_cache_stable_messages(
    hypothesis: HypothesisNode,
    *,
    extra_context: str = "",
) -> list[dict[str, Any]]:
    """Construct messages with an invariant static prefix for maximum Prompt Cache hits."""
    dynamic_payload = {
        "hypothesis_id": hypothesis.id,
        "target_url": hypothesis.target_url,
        "dimension": hypothesis.dimension,
        "title": hypothesis.title,
        "rationale": hypothesis.rationale,
        "success_criteria": hypothesis.success_criteria,
        "failure_criteria": hypothesis.failure_criteria,
    }
    user_text = json.dumps(dynamic_payload, ensure_ascii=False, sort_keys=True)
    if extra_context:
        user_text += f"\n\n[context]\n{extra_context[:3000]}"
    return [
        {"role": "system", "content": STATIC_SPECIALIST_SYSTEM_PROMPT},
        {"role": "user", "content": user_text},
    ]


class SpecialistAgent:
    """Short-horizon micro-agent verifying a single HypothesisNode."""

    def __init__(
        self,
        llm: Any,
        *,
        registry: ToolRegistry | None = None,
        max_rounds: int = 10,
        executor: Any = None,
        task_id: str = "",
    ) -> None:
        self.llm = llm
        self.registry = registry or default_registry
        self.max_rounds = max(1, min(int(max_rounds or 10), 20))
        self.executor = executor
        self.task_id = task_id

    def run(self, hypothesis: HypothesisNode, *, extra_context: str = "") -> SpecialistResult:
        messages = build_cache_stable_messages(hypothesis, extra_context=extra_context)
        tools = self.registry.export_schemas()
        tool_calls_made = 0
        rounds_used = 0

        for rnd in range(1, self.max_rounds + 1):
            rounds_used = rnd
            try:
                reply = self.llm.chat(messages=messages, tools=tools)
            except Exception as exc:
                return SpecialistResult(
                    hypothesis_id=hypothesis.id,
                    verdict="error",
                    confidence=0.0,
                    summary=f"LLM error: {type(exc).__name__}: {exc}",
                    rounds_used=rounds_used,
                    tool_calls_made=tool_calls_made,
                )

            tcalls = getattr(reply, "tool_calls", None) or (reply.get("tool_calls") if isinstance(reply, dict) else None) or []
            content = getattr(reply, "content", None) if not isinstance(reply, dict) else reply.get("content")
            if tcalls:
                messages.append({"role": "assistant", "content": content or "", "tool_calls": tcalls})
                for tc in tcalls:
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    tname = str(fn.get("name") or "")
                    raw_args = fn.get("arguments") or "{}"
                    try:
                        args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except Exception:
                        args = {}
                    ctx = ToolContext(
                        tool_name=tname,
                        task_id=self.task_id,
                        worker_id=f"spec_{hypothesis.id}",
                        round_num=rnd,
                        executor=self.executor,
                    )
                    res = self.registry.dispatch(tname, ctx, args)
                    tool_calls_made += 1
                    messages.append({
                        "role": "tool",
                        "tool_call_id": str(tc.get("id") or f"tc_{rnd}_{tool_calls_made}"),
                        "content": json.dumps(res, ensure_ascii=False)[:8000],
                    })
                continue

            # Final structured response
            text = str(content or "").strip()
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = {"verdict": "inconclusive", "confidence": 0.4, "facts": [], "summary": text[:500]}
            verdict = str(parsed.get("verdict") or "inconclusive").lower()
            if verdict not in ("verified", "refuted", "inconclusive"):
                verdict = "inconclusive"
            return SpecialistResult(
                hypothesis_id=hypothesis.id,
                verdict=verdict,
                confidence=max(0.0, min(1.0, float(parsed.get("confidence", 0.5)))),
                facts=[str(x)[:300] for x in (parsed.get("facts") or []) if x],
                summary=str(parsed.get("summary") or "")[:600],
                rounds_used=rounds_used,
                tool_calls_made=tool_calls_made,
            )

        return SpecialistResult(
            hypothesis_id=hypothesis.id,
            verdict="inconclusive",
            confidence=0.3,
            summary="Reached max specialist rounds without terminal verdict.",
            rounds_used=rounds_used,
            tool_calls_made=tool_calls_made,
        )
