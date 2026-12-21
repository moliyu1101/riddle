"""Dataclasses for Durable Workflow Engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class WorkflowState(str, Enum):
    pending = "pending"
    running = "running"
    awaiting_approval = "awaiting_approval"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


@dataclass
class WorkflowStep:
    id: str
    run_id: str
    step_index: int
    step_key: str
    title: str = ""
    step_type: str = "action"  # action | approval | verify
    state: str = WorkflowState.pending.value
    input_data: dict[str, Any] = field(default_factory=dict)
    output_data: dict[str, Any] = field(default_factory=dict)
    checkpoint: dict[str, Any] = field(default_factory=dict)
    approval_note: str = ""
    approved_by: str = ""
    error: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "run_id": self.run_id,
            "step_index": self.step_index,
            "step_key": self.step_key,
            "title": self.title,
            "step_type": self.step_type,
            "state": self.state,
            "input": self.input_data,
            "output": self.output_data,
            "checkpoint": self.checkpoint,
            "approval_note": self.approval_note,
            "approved_by": self.approved_by,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class WorkflowRun:
    id: str
    task_id: str
    name: str
    state: str = WorkflowState.pending.value
    current_step_index: int = 0
    context: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    steps: list[WorkflowStep] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "name": self.name,
            "state": self.state,
            "current_step_index": self.current_step_index,
            "context": self.context,
            "error": self.error,
            "steps": [s.to_dict() for s in self.steps],
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
