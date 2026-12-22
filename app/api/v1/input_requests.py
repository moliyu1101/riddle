"""Task InputRequest Collaboration API (/api/v1/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.superagent.task_chat_bridge import (
    list_input_requests,
    request_human_input,
    resolve_input_request,
)

router = APIRouter(tags=["task-chat-collab-1.0"])


class CreateInputRequestBody(BaseModel):
    work_item_id: str = ""
    reason_kind: str = "business_clarification"
    material_key: str = ""
    prompt_text: str
    options: list[dict[str, str]] = Field(default_factory=list)
    is_secret: bool = False


class AnswerInputRequestBody(BaseModel):
    answer_text: str = ""
    selected_option: str = ""
    secret_payload: dict[str, Any] | str | None = None


class SkipInputRequestBody(BaseModel):
    reason: str = ""


@router.get("/tasks/{task_id}/input-requests")
def get_task_input_requests(task_id: str, status: str = "") -> dict[str, Any]:
    items = list_input_requests(task_id, status=status)
    pending_count = sum(1 for x in items if x.get("status") == "pending")
    conv_id = next((x.get("conversation_id") for x in items if x.get("conversation_id")), "")
    return {
        "task_id": task_id,
        "conversation_id": conv_id,
        "pending_count": pending_count,
        "items": items,
    }


@router.post("/tasks/{task_id}/input-requests")
def create_task_input_request(task_id: str, body: CreateInputRequestBody) -> dict[str, Any]:
    res = request_human_input(
        task_id,
        work_item_id=body.work_item_id,
        reason_kind=body.reason_kind,
        material_key=body.material_key,
        prompt_text=body.prompt_text,
        options=body.options,
        is_secret=body.is_secret,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("reason") or "create_input_request_failed"))
    return res


@router.post("/input-requests/{request_id}/answer")
def answer_input_request(request_id: str, body: AnswerInputRequestBody) -> dict[str, Any]:
    res = resolve_input_request(
        request_id,
        answer_text=body.answer_text,
        selected_option=body.selected_option,
        skip=False,
        secret_payload=body.secret_payload,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("reason") or "answer_input_request_failed"))
    return res


@router.post("/input-requests/{request_id}/skip")
def skip_input_request(request_id: str, body: SkipInputRequestBody | None = None) -> dict[str, Any]:
    res = resolve_input_request(
        request_id,
        answer_text=(body.reason if body else ""),
        skip=True,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("reason") or "skip_input_request_failed"))
    return res
