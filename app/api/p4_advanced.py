"""Phase P4 进阶全能力接口（/api/p4）：
1. 漏洞按类别确定性证据复验与一键导出只读无害 Python/curl 复核脚本包；
2. Android `.apk` 上传/本地路径静态逆向审计（AXML/DEX 提取 API 入双图 + 敏感配置扫描）；
3. Web 零代码自定义工具动态注册、启停、删除与在线沙盒实测（实时注入 Worker `custom_*` 工具集）；
4. 多模态视觉取证分析（UI 截图与架构图分析，内置反验证码滥用合规护栏）；
5. Autopilot 任务进展熵停滞看门狗查询与单任务独立 `.zip` 离线归档包导出/导入恢复。
"""
from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.db.models import Finding
from app.db.session import SessionLocal
from app.fusion.deterministic_validators import (
    generate_readonly_verification_bundle,
    run_deterministic_finding_audit,
)
from app.fusion.task_archive import export_task_archive_zip, import_task_archive_zip
from app.orchestrator.autopilot import evaluate_autopilot_watchdog
from app.security import resolve_role, token_from_headers
from app.tools.apk_auditor import MAX_APK_BYTES, audit_apk_bytes, audit_apk_file
from app.tools.custom_tools import (
    delete_or_toggle_custom_tool,
    execute_custom_tool_sync,
    list_custom_tools,
    upsert_custom_tool,
)
from app.tools.vision_inspector import (
    MAX_VISION_IMAGE_BYTES,
    check_vision_prompt_compliance,
    inspect_visual_evidence_sync,
)

router = APIRouter(prefix="/api/p4", tags=["p4-advanced"])


def _require_non_observer(request: Request) -> None:
    if resolve_role(token_from_headers(request.headers)) == "observer":
        raise HTTPException(status_code=403, detail="观察者只读令牌无权执行此操作")


class ApkPathAuditBody(BaseModel):
    apk_path: str
    task_id: str = ""
    writeback_assets: bool = True


class CustomToolUpsertBody(BaseModel):
    id: str = ""
    name: str
    description: str
    exec_kind: str = Field(default="http_template")
    parameters_schema: dict[str, Any] | None = None
    template_spec: dict[str, Any]
    enabled: bool = True


class CustomToolExecuteBody(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)
    task_id: str = ""


# ---------- 1. 确定性漏洞复验与只读核验脚本导出 ----------

@router.get("/findings/{finding_id}/verification-bundle")
async def get_finding_verification_bundle_api(finding_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    async with SessionLocal() as session:
        f = await session.get(Finding, finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="漏洞记录不存在")
        f_data = {
            "id": f.id,
            "task_id": f.task_id or "",
            "vuln_type": f.vuln_type or "",
            "title": f.title or "",
            "severity_claimed": f.severity_claimed or "",
            "target_url": f.target_url or "",
            "poc": f.poc or "",
            "poc_http": f.poc_http or "",
            "raw_request": f.raw_request or "",
            "raw_response": f.raw_response or "",
            "evidence": dict(f.evidence or {}),
        }

    det_audit = await asyncio.to_thread(run_deterministic_finding_audit, f_data)
    bundle = await asyncio.to_thread(generate_readonly_verification_bundle, f_data)
    return {
        "ok": True,
        "finding_id": finding_id,
        "deterministic_audit": det_audit,
        "bundle": bundle,
    }


# ---------- 2. Android APK 静态安全与接口资产审计 ----------

@router.post("/apk/upload")
async def upload_and_audit_apk_api(
    request: Request,
    file: UploadFile = File(...),
    task_id: str = Form(default=""),
    writeback_assets: bool = Form(default=True),
) -> dict[str, Any]:
    _require_non_observer(request)
    raw = await file.read(MAX_APK_BYTES + 1)
    if len(raw) > MAX_APK_BYTES:
        raise HTTPException(status_code=413, detail="APK 文件超过 120MB 安全上限")
    res = await asyncio.to_thread(
        audit_apk_bytes,
        raw,
        filename=file.filename or "uploaded.apk",
        task_id=task_id.strip(),
        writeback_assets=writeback_assets,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "APK 审计失败")
    return res


@router.post("/apk/audit-path")
async def audit_apk_by_path_api(body: ApkPathAuditBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(
        audit_apk_file,
        body.apk_path,
        task_id=body.task_id.strip(),
        writeback_assets=body.writeback_assets,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "APK 路径审计失败")
    return res


# ---------- 3. Web 零代码自定义工具注册台 ----------

@router.get("/custom-tools")
async def list_custom_tools_api(
    request: Request,
    enabled_only: bool = Query(default=False),
) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(list_custom_tools, enabled_only=enabled_only)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/custom-tools")
async def upsert_custom_tool_api(body: CustomToolUpsertBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        item = await asyncio.to_thread(upsert_custom_tool, body.model_dump())
        return {"ok": True, "tool": item}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/custom-tools/{tool_id}/toggle")
async def toggle_custom_tool_api(tool_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(delete_or_toggle_custom_tool, tool_id, action="toggle")
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "工具不存在")
    return res


@router.delete("/custom-tools/{tool_id}")
async def delete_custom_tool_api(tool_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(delete_or_toggle_custom_tool, tool_id, action="delete")
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "工具不存在")
    return res


@router.post("/custom-tools/{tool_id}/execute")
async def execute_custom_tool_api(
    tool_id: str,
    body: CustomToolExecuteBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(
        execute_custom_tool_sync,
        tool_id,
        arguments=body.arguments,
        task_id=body.task_id,
    )


# ---------- 4. 多模态视觉取证分析（带合规红线护栏） ----------

@router.post("/vision/inspect-upload")
async def inspect_uploaded_image_api(
    request: Request,
    file: UploadFile = File(...),
    question: str = Form(default="请客观概括该页面截图中的核心功能模块、可见接口路径、组件版本或异常报错信息。"),
) -> dict[str, Any]:
    _require_non_observer(request)
    ok_q, block_msg = check_vision_prompt_compliance(question)
    if not ok_q:
        raise HTTPException(status_code=400, detail=block_msg)

    raw = await file.read(MAX_VISION_IMAGE_BYTES + 1)
    if len(raw) > MAX_VISION_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="上传图像超过 5MB 安全上限")

    suffix = Path(file.filename or "capture.png").suffix.lower() or ".png"
    if suffix not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        raise HTTPException(status_code=400, detail=f"不支持的图像类型：{suffix}")

    def _run_tmp() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="riddle_vision_") as tmp_dir:
            tmp_p = Path(tmp_dir)
            img_file = tmp_p / f"evidence{suffix}"
            img_file.write_bytes(raw)
            return inspect_visual_evidence_sync(img_file, question=question, allowed_roots=[tmp_p])

    res = await asyncio.to_thread(_run_tmp)
    if res.get("blocked"):
        raise HTTPException(status_code=400, detail=res.get("error") or "视觉请求被安全策略拦截")
    return res


# ---------- 5. Autopilot 进展看门狗 & 单任务离线归档包 (.zip) ----------

@router.get("/tasks/{task_id}/autopilot")
async def get_task_autopilot_status_api(task_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(evaluate_autopilot_watchdog, task_id, auto_apply=False)


@router.get("/tasks/{task_id}/archive/export")
async def export_task_archive_api(task_id: str, request: Request) -> Response:
    _require_non_observer(request)
    try:
        zip_bytes = await asyncio.to_thread(export_task_archive_zip, task_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    filename = f"riddle_task_{task_id[:10]}_archive.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/tasks/archive/import")
async def import_task_archive_api(
    request: Request,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    _require_non_observer(request)
    raw = await file.read(64 * 1024 * 1024)
    res = await asyncio.to_thread(import_task_archive_zip, raw)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "任务归档导入失败")
    return res
