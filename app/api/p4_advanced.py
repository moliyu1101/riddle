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

from app.db.models import Finding, Task, TaskEvent
from app.db.session import SessionLocal
from app.events import bus
from app.orchestrator.manager import manager
from app.fusion.deterministic_validators import (
    generate_readonly_verification_bundle,
    run_deterministic_finding_audit,
)
from app.fusion.task_archive import (
    archive_task_to_store,
    delete_stored_task_archive,
    export_task_archive_zip,
    get_stored_task_archive_bytes,
    import_task_archive_zip,
    list_stored_task_archives,
    restore_stored_task_archive,
)
from app.fusion.task_drafts import (
    MAX_ATTACHMENT_BYTES,
    bind_draft_to_task,
    delete_task_template,
    list_task_templates,
    stage_task_attachment,
    upsert_task_template,
)
from app.orchestrator.autopilot import evaluate_autopilot_controller, evaluate_autopilot_watchdog, list_effects
from app.security import resolve_role, token_from_headers
from app.tools.apk_auditor import MAX_APK_BYTES, audit_apk_bytes, audit_apk_file
from app.tools.firmware_auditor import (
    NETWORK_DEVICE_CATALOG,
    audit_firmware_bytes,
    confirm_task_scope_candidates,
    list_task_scope_candidates,
    query_cyberspace_candidates_sync,
    save_task_scope_candidates,
    synthesize_device_fingerprint,
)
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
    out = await asyncio.to_thread(evaluate_autopilot_watchdog, task_id, auto_apply=False)
    try:
        ctl = await asyncio.to_thread(evaluate_autopilot_controller, task_id, auto_apply=False)
        out["controller"] = ctl.get("stage") or {}
        out["effects"] = await asyncio.to_thread(list_effects, status="pending", limit=20)
    except Exception:
        pass
    return out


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


# ---------- 6. 服务端任务归档仓（归档移出 / 列表 / 还原 / 下载 / 删除） ----------

class ArchiveTaskBody(BaseModel):
    remove_active: bool = False


class RestoreArchiveBody(BaseModel):
    delete_archive_after: bool = False


@router.get("/task-archives")
async def list_task_archives_api(request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(list_stored_task_archives)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/tasks/{task_id}/archive")
async def archive_task_to_store_api(
    task_id: str,
    body: ArchiveTaskBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        return await asyncio.to_thread(
            archive_task_to_store,
            task_id,
            remove_active=body.remove_active,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/task-archives/{archive_id}/download")
async def download_stored_task_archive_api(archive_id: str, request: Request) -> Response:
    _require_non_observer(request)
    try:
        filename, zip_bytes = await asyncio.to_thread(get_stored_task_archive_bytes, archive_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/task-archives/{archive_id}/restore")
async def restore_stored_task_archive_api(
    archive_id: str,
    body: RestoreArchiveBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        res = await asyncio.to_thread(
            restore_stored_task_archive,
            archive_id,
            delete_archive_after=body.delete_archive_after,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "归档还原失败")
    return res


@router.delete("/task-archives/{archive_id}")
async def delete_stored_task_archive_api(archive_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(delete_stored_task_archive, archive_id)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "归档不存在")
    return res


# ---------- 7. 新建任务模板 & 多类型附件实时解包审计与创建后联动绑定 ----------

class TaskTemplateBody(BaseModel):
    id: str = ""
    name: str
    description: str = ""
    config: dict[str, Any] = Field(default_factory=dict)


class BindTaskDraftBody(BaseModel):
    draft_id: str = ""
    company_ids: list[str] = Field(default_factory=list)
    source_task_ids: list[str] = Field(default_factory=list)
    seed_first_intent: bool = False
    first_intent_goal: str = ""
    task_category: str = ""
    confirmed_cyberspace_urls: list[str] = Field(default_factory=list)
    stage_cyberspace_candidates: bool = False
    cyberspace_engine: str = ""
    cyberspace_query: str = ""
    verify_paths: list[str] = Field(default_factory=list)


class NetDeviceSynthesizeBody(BaseModel):
    preset_id: str = "router_gateway"
    vendor: str = ""
    model: str = ""
    title: str = ""
    body: str = ""
    header: str = ""
    port: str = ""
    check_paths: list[str] = Field(default_factory=list)


class CyberspaceCandidateQueryBody(BaseModel):
    query: str
    engine: str = "fofa"
    max_results: int = 30


class ConfirmTaskScopeBody(BaseModel):
    selected_urls: list[str]
    verify_paths: list[str] = Field(default_factory=list)
    start_task: bool = True


@router.get("/task-templates")
async def list_task_templates_api(request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    items = await asyncio.to_thread(list_task_templates)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/task-templates")
async def upsert_task_template_api(body: TaskTemplateBody, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        tpl = await asyncio.to_thread(upsert_task_template, body.model_dump())
        return {"ok": True, "template": tpl}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/task-templates/{template_id}")
async def delete_task_template_api(template_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    try:
        res = await asyncio.to_thread(delete_task_template, template_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res.get("error") or "模板不存在")
    return res


@router.post("/tasks/stage-attachment")
async def stage_task_attachment_api(
    request: Request,
    file: UploadFile = File(...),
    draft_id: str = Form(default=""),
    base_url_hint: str = Form(default=""),
    category_hint: str = Form(default=""),
    vendor_hint: str = Form(default=""),
    model_hint: str = Form(default=""),
    defer_reverse: bool = Form(default=False),
    run_vision: bool = Form(default=False),
    vision_question: str = Form(default=""),
) -> dict[str, Any]:
    _require_non_observer(request)
    raw = await file.read(MAX_ATTACHMENT_BYTES + 1)
    if len(raw) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(status_code=413, detail="上传附件超过 128MB 安全体积上限")
    res = await asyncio.to_thread(
        stage_task_attachment,
        raw,
        filename=file.filename or "attachment.bin",
        draft_id=draft_id,
        base_url_hint=base_url_hint,
        category_hint=category_hint,
        vendor_hint=vendor_hint,
        model_hint=model_hint,
        defer_reverse=defer_reverse,
        run_vision=run_vision,
        vision_question=vision_question,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "附件解析失败")
    return res


@router.post("/tasks/{task_id}/bind-draft")
async def bind_draft_to_task_api(
    task_id: str,
    body: BindTaskDraftBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(
        bind_draft_to_task,
        task_id,
        draft_id=body.draft_id,
        company_ids=body.company_ids,
        source_task_ids=body.source_task_ids,
        seed_first_intent=body.seed_first_intent,
        first_intent_goal=body.first_intent_goal,
        task_category=body.task_category,
        confirmed_cyberspace_urls=body.confirmed_cyberspace_urls,
        stage_cyberspace_candidates=body.stage_cyberspace_candidates,
        cyberspace_engine=body.cyberspace_engine,
        cyberspace_query=body.cyberspace_query,
        verify_paths=body.verify_paths,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "草稿绑定失败")
    return res


# ---------- 8. 固件与网络设备逆向指纹合成、测绘候选检索与人工范围确认 ----------

@router.get("/net-device/catalog")
async def get_net_device_catalog_api(request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return {"ok": True, "items": NETWORK_DEVICE_CATALOG}


@router.post("/net-device/synthesize")
async def synthesize_net_device_fingerprint_api(
    body: NetDeviceSynthesizeBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(synthesize_device_fingerprint, body.model_dump())


@router.post("/firmware/upload")
async def upload_and_audit_firmware_api(
    request: Request,
    file: UploadFile = File(...),
    vendor: str = Form(default=""),
    model: str = Form(default=""),
) -> dict[str, Any]:
    _require_non_observer(request)
    raw = await file.read(MAX_ATTACHMENT_BYTES + 1)
    if len(raw) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(status_code=413, detail="固件文件超过 128MB 安全体积上限")
    res = await asyncio.to_thread(
        audit_firmware_bytes,
        raw,
        filename=file.filename or "firmware.bin",
        vendor_hint=vendor,
        model_hint=model,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "固件解析失败")
    return res


@router.post("/cyberspace/query-candidates")
async def query_cyberspace_candidates_api(
    body: CyberspaceCandidateQueryBody,
    request: Request,
) -> dict[str, Any]:
    """仅调用空间测绘引擎返回候选设备列表供用户勾选确认范围，未确认前不对任何公网设备发包。"""
    _require_non_observer(request)
    return await asyncio.to_thread(
        query_cyberspace_candidates_sync,
        body.query,
        engine_name=body.engine,
        max_results=body.max_results,
    )


@router.get("/tasks/scope-candidates/summary")
async def get_scope_candidates_summary_api(request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(list_task_scope_candidates, "")


@router.get("/tasks/{task_id}/scope-candidates")
async def list_task_scope_candidates_api(task_id: str, request: Request) -> dict[str, Any]:
    _require_non_observer(request)
    return await asyncio.to_thread(list_task_scope_candidates, task_id)


@router.post("/tasks/{task_id}/scope-candidates/confirm")
async def confirm_task_scope_candidates_api(
    task_id: str,
    body: ConfirmTaskScopeBody,
    request: Request,
) -> dict[str, Any]:
    _require_non_observer(request)
    res = await asyncio.to_thread(
        confirm_task_scope_candidates,
        task_id,
        body.selected_urls,
        verify_paths=body.verify_paths,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error") or "范围确认失败")
    if body.start_task:
        msg = f"人工已确认 {res.get('confirmed_count', 0)} 台目标设备测试范围，渗透验证智能体开始结合逆向结果执行漏洞复现"
        async with SessionLocal() as session:
            t = await session.get(Task, task_id)
            if t is not None:
                t.status = "running"
            session.add(TaskEvent(task_id=task_id, agent="orchestrator", kind="scope_confirmed", message=msg))
            await session.commit()
        await bus.publish(task_id, {"agent": "orchestrator", "kind": "scope_confirmed", "message": msg})
        await manager.ensure_running(task_id)
        res["started"] = True
    return res


@router.post("/tasks/{task_id}/scope-candidates/re-scout")
async def rescout_task_scope_candidates_api(
    task_id: str,
    body: CyberspaceCandidateQueryBody,
    request: Request,
) -> dict[str, Any]:
    """在任务详情内调整测绘语句或补充 Key 后重新触发空间测绘智能体检索候选设备。"""
    _require_non_observer(request)
    cy = await asyncio.to_thread(
        query_cyberspace_candidates_sync,
        body.query,
        engine_name=body.engine,
        max_results=body.max_results,
    )
    if not cy.get("ok"):
        return cy
    cands = list(cy.get("candidates") or [])
    if cands:
        await asyncio.to_thread(
            save_task_scope_candidates,
            task_id,
            cands,
            engine=body.engine,
            query=body.query,
        )
    async with SessionLocal() as session:
        t = await session.get(Task, task_id)
        if t is not None:
            prof = dict(t.program_profile or {})
            meta = dict(prof.get("category_meta") or {})
            meta["cyberspace_engine"] = body.engine
            meta["cyberspace_query"] = body.query
            meta["cyberspace_matched_total"] = int(cy.get("total_matched_in_engine") or 0)
            meta["cyberspace_candidates_count"] = len(cands)
            meta["cyberspace_error"] = ""
            prof["category_meta"] = meta
            t.program_profile = prof
            t.engine = body.engine
            t.fofa_query = body.query
            await session.commit()
    return cy


# ---------------------------------------------------------------------------
# 6. 回连监听（三形态）与 Payload Lab（仅授权目标；start 必须 confirm=true）
# ---------------------------------------------------------------------------

class C2ListenerStartBody(BaseModel):
    task_id: str = ""
    mode: str = "direct"          # direct / ssh / manual
    port: int = 0
    bind_host: str = "127.0.0.1"
    manual_endpoint: str = ""
    advertise_host: str = ""
    confirm: bool = False
    ttl_seconds: int = 0          # >0 时监听租约到期自动停止（上限 86400s）


class C2FirewallPlanBody(BaseModel):
    bind_host: str = "0.0.0.0"
    port: int = 0
    ttl_seconds: int = 0


class C2PayloadBody(BaseModel):
    kind: str = "bash"
    host: str
    port: int
    encode: str = "raw"           # raw / base64 / url


@router.post("/c2/listener/start")
async def c2_listener_start(body: C2ListenerStartBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    return await asyncio.to_thread(
        c2_lab.start_listener,
        task_id=body.task_id, mode=body.mode, port=body.port, bind_host=body.bind_host,
        manual_endpoint=body.manual_endpoint, advertise_host=body.advertise_host, confirm=body.confirm,
        ttl_seconds=body.ttl_seconds,
    )


@router.post("/c2/listener/stop")
async def c2_listener_stop(body: dict[str, Any], request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    lid = str((body or {}).get("listener_id") or "").strip()
    if not lid:
        raise HTTPException(status_code=400, detail="缺少 listener_id")
    return await asyncio.to_thread(c2_lab.stop_listener, lid)


@router.get("/c2/listener/status")
async def c2_listener_status(request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    items = c2_lab.listener_status()
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/c2/listener/sweep")
async def c2_listener_sweep(request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    res = await asyncio.to_thread(c2_lab.sweep_expired_listeners)
    return {"ok": True, **res}


@router.post("/c2/listener/firewall-plan")
async def c2_listener_firewall_plan(body: C2FirewallPlanBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    return {"ok": True, **c2_lab.firewall_lease_plan(body.bind_host, body.port, body.ttl_seconds)}


@router.get("/c2/sessions")
async def c2_list_sessions(
    request: Request,
    listener_id: str = "",
    task_id: str = "",
    limit: int = Query(default=30, ge=1, le=200),
):
    _require_non_observer(request)
    from app.tools import c2_lab

    items = await asyncio.to_thread(c2_lab.list_sessions, listener_id=listener_id, task_id=task_id, limit=limit)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/c2/sessions/{session_id}/approve")
async def c2_approve_session(session_id: str, body: dict[str, Any], request: Request):
    """人工审批回连会话（植入体注册审批）：通过后才允许下发命令。"""
    _require_non_observer(request)
    from app.tools import c2_lab

    approved = bool((body or {}).get("approved", True))
    return await asyncio.to_thread(c2_lab.approve_session, session_id, approved)


@router.post("/c2/sessions/{session_id}/command")
async def c2_session_command(session_id: str, body: dict[str, Any], request: Request):
    """向已审批且在线的回连会话下发命令并回读输出。"""
    _require_non_observer(request)
    from app.tools import c2_lab

    command = str((body or {}).get("command") or "")
    try:
        wait = float((body or {}).get("wait") or 1.5)
    except (TypeError, ValueError):
        wait = 1.5
    return await asyncio.to_thread(c2_lab.send_command, session_id, command, wait=wait)


@router.post("/c2/payload")
async def c2_payload_lab(body: C2PayloadBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_lab

    return c2_lab.generate_payload(kind=body.kind, host=body.host, port=body.port, encode=body.encode)


# ---------------------------------------------------------------------------
# 7. Webshell 台账与受控执行（口令加密落库；执行需 confirm=true）
# ---------------------------------------------------------------------------

class WebshellRegisterBody(BaseModel):
    url: str
    task_id: str = ""
    kind: str = "php"
    method: str = "POST"
    param_name: str = "cmd"
    password: str = ""
    password_param: str = ""
    extra_params: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    note: str = ""


@router.post("/webshell")
async def register_webshell_api(body: WebshellRegisterBody, request: Request):
    _require_non_observer(request)
    from app.tools import webshell_manager as wm

    return await asyncio.to_thread(
        wm.register_webshell, body.url, task_id=body.task_id, kind=body.kind, method=body.method,
        param_name=body.param_name, password=body.password, password_param=body.password_param,
        extra_params=body.extra_params, headers=body.headers, note=body.note,
    )


@router.get("/webshell")
async def list_webshell_api(request: Request, task_id: str = "", limit: int = Query(default=50, ge=1, le=200)):
    _require_non_observer(request)
    from app.tools import webshell_manager as wm

    items = await asyncio.to_thread(wm.list_webshells, task_id=task_id, limit=limit)
    return {"ok": True, "items": items, "count": len(items)}


@router.delete("/webshell/{ws_id}")
async def delete_webshell_api(ws_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import webshell_manager as wm

    ok = await asyncio.to_thread(wm.delete_webshell, ws_id)
    return {"ok": ok}


@router.post("/webshell/{ws_id}/test")
async def test_webshell_api(ws_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import webshell_manager as wm

    return await asyncio.to_thread(wm.test_webshell, ws_id)


@router.post("/webshell/{ws_id}/exec")
async def exec_webshell_api(ws_id: str, body: dict[str, Any], request: Request):
    _require_non_observer(request)
    from app.tools import webshell_manager as wm

    command = str((body or {}).get("command") or "")
    confirm = bool((body or {}).get("confirm"))
    return await asyncio.to_thread(wm.exec_webshell_command, ws_id, command, confirm=confirm)


# ---------------------------------------------------------------------------
# 8. 原生 C2 加密信道：植入体密钥 / HMAC 注册审批 / AES-GCM 信封
# ---------------------------------------------------------------------------

class ImplantCreateBody(BaseModel):
    task_id: str = ""
    listener_id: str = ""
    note: str = ""


@router.post("/c2/implants")
async def c2_create_implant(body: ImplantCreateBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    return await asyncio.to_thread(
        c2_protocol.create_implant, task_id=body.task_id, listener_id=body.listener_id, note=body.note,
    )


@router.get("/c2/implants")
async def c2_list_implants(request: Request, task_id: str = "", limit: int = Query(default=50, ge=1, le=200)):
    _require_non_observer(request)
    from app.tools import c2_protocol

    items = await asyncio.to_thread(c2_protocol.list_implants, task_id=task_id, limit=limit)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/c2/implants/{implant_id}/verify")
async def c2_verify_implant(implant_id: str, body: dict[str, Any], request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    nonce = str((body or {}).get("nonce") or "")
    sig = str((body or {}).get("sig") or "")
    return await asyncio.to_thread(c2_protocol.verify_registration, implant_id, nonce, sig)


@router.post("/c2/implants/{implant_id}/approve")
async def c2_approve_implant(implant_id: str, body: dict[str, Any], request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    approved = bool((body or {}).get("approved", True))
    return await asyncio.to_thread(c2_protocol.approve_implant, implant_id, approved)


# ---------------------------------------------------------------------------
# 9. 范围自主扩面三档策略（off / covered / all，危险范围一律拒绝）
# ---------------------------------------------------------------------------

class ScopeAutoApproveBody(BaseModel):
    mode: str = ""


@router.get("/scope/auto-approve/policy")
async def get_scope_auto_approve_policy(request: Request):
    _require_non_observer(request)
    from app.fusion.scope_auto_approve import scope_auto_approve_policy

    return {"ok": True, **scope_auto_approve_policy()}


@router.post("/tasks/{task_id}/scope-candidates/auto-approve")
async def auto_approve_scope_candidates_api(task_id: str, body: ScopeAutoApproveBody, request: Request):
    _require_non_observer(request)
    from app.fusion.scope_auto_approve import auto_approve_scope_candidates

    return await asyncio.to_thread(auto_approve_scope_candidates, task_id, mode=body.mode or None)


# ---------------------------------------------------------------------------
# 10. C2 HTTP beacon 任务闭环（poll 拉任务 / report 回结果 / sweep 心跳离线）
# ---------------------------------------------------------------------------

class BeaconTaskBody(BaseModel):
    command: str = ""


@router.post("/c2/implants/{implant_id}/tasks")
async def c2_enqueue_beacon_task(implant_id: str, body: BeaconTaskBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    return await asyncio.to_thread(c2_protocol.enqueue_beacon_task, implant_id, body.command)


@router.get("/c2/implants/{implant_id}/tasks")
async def c2_list_beacon_tasks(implant_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    items = await asyncio.to_thread(c2_protocol.list_beacon_tasks, implant_id)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/c2/implants/{implant_id}/sweep")
async def c2_sweep_beacon(implant_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_protocol

    return await asyncio.to_thread(c2_protocol.beacon_sweep, implant_id)


@router.post("/c2/beacon/poll")
async def c2_beacon_poll(body: dict[str, Any]):
    """植入体轮询入口（HMAC 鉴权，不走用户令牌）：未审批返回空任务表。"""
    from app.tools import c2_protocol

    return await asyncio.to_thread(
        c2_protocol.beacon_poll,
        str((body or {}).get("implant_id") or ""),
        str((body or {}).get("nonce") or ""),
        str((body or {}).get("sig") or ""),
    )


@router.post("/c2/beacon/report")
async def c2_beacon_report(body: dict[str, Any]):
    """植入体结果回传入口（HMAC + AES-GCM 信封鉴权）。"""
    from app.tools import c2_protocol

    env = (body or {}).get("envelope") if isinstance((body or {}).get("envelope"), dict) else {}
    return await asyncio.to_thread(
        c2_protocol.beacon_report,
        str((body or {}).get("implant_id") or ""),
        str((body or {}).get("nonce") or ""),
        str((body or {}).get("sig") or ""),
        str((body or {}).get("task_id") or ""),
        env,
    )


# ---------------------------------------------------------------------------
# 11. C2 文件分块传输与端口转发租约
# ---------------------------------------------------------------------------

class C2FilePushBody(BaseModel):
    filename: str = "file.bin"
    data_b64: str = ""
    chunk_size: int = 4096


class C2FilePullBody(BaseModel):
    filename: str = "file.bin"
    chunk_size: int = 4096
    expected_sha256: str = ""
    expected_size: int = 0


class C2FileChunkBody(BaseModel):
    transfer_id: str
    index: int = 0
    data_b64: str = ""
    total_chunks: int = 0


class C2ForwardBody(BaseModel):
    remote_host: str = "127.0.0.1"
    remote_port: int = 80
    listen_port: int = 0
    ttl_seconds: int = 1800
    confirm: bool = False


@router.post("/c2/implants/{implant_id}/files/push")
async def c2_file_push(implant_id: str, body: C2FilePushBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(
        c2_transfer.push_file, implant_id, body.filename, body.data_b64, chunk_size=body.chunk_size,
    )


@router.post("/c2/implants/{implant_id}/files/pull")
async def c2_file_pull(implant_id: str, body: C2FilePullBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(
        c2_transfer.request_pull, implant_id, body.filename, chunk_size=body.chunk_size,
        expected_sha256=body.expected_sha256, expected_size=body.expected_size,
    )


@router.post("/c2/files/chunks")
async def c2_file_chunk(body: C2FileChunkBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(
        c2_transfer.submit_chunk, body.transfer_id, body.index, body.data_b64,
        total_chunks=body.total_chunks or None,
    )


@router.get("/c2/implants/{implant_id}/files")
async def c2_file_list(implant_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    items = await asyncio.to_thread(c2_transfer.list_transfers, implant_id)
    return {"ok": True, "items": items, "count": len(items)}


@router.get("/c2/files/{transfer_id}")
async def c2_file_get(transfer_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    item = await asyncio.to_thread(c2_transfer.get_transfer, transfer_id)
    if item is None:
        raise HTTPException(status_code=404, detail="传输任务不存在")
    return {"ok": True, "transfer": item}


@router.post("/c2/implants/{implant_id}/forwards")
async def c2_forward_create(implant_id: str, body: C2ForwardBody, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(
        c2_transfer.create_port_forward, implant_id, body.remote_host, body.remote_port,
        listen_port=body.listen_port, ttl_seconds=body.ttl_seconds, confirm=body.confirm,
    )


@router.get("/c2/implants/{implant_id}/forwards")
async def c2_forward_list(implant_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    items = await asyncio.to_thread(c2_transfer.list_port_forwards, implant_id)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/c2/forwards/{forward_id}/stop")
async def c2_forward_stop(forward_id: str, request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(c2_transfer.stop_port_forward, forward_id, reason="manual")


@router.post("/c2/forwards/sweep")
async def c2_forward_sweep(request: Request):
    _require_non_observer(request)
    from app.tools import c2_transfer

    return await asyncio.to_thread(c2_transfer.sweep_expired_forwards)


# ---------------------------------------------------------------------------
# 12. 内网侦察人工审批与审批后执行
# ---------------------------------------------------------------------------

class InternalReconRequestBody(BaseModel):
    host: str
    task_id: str = ""
    ports: list[int] = Field(default_factory=list)
    ad_result: dict[str, Any] | None = None
    credentials_roles: list[str] = Field(default_factory=list)
    ttl_seconds: int = 3600


class InternalReconDecisionBody(BaseModel):
    approve: bool = False
    note: str = ""
    ttl_seconds: int | None = None


class InternalReconExecuteBody(BaseModel):
    step_ids: list[str] = Field(default_factory=list)
    credentials: dict[str, Any] = Field(default_factory=dict)


@router.post("/internal-recon/request")
async def internal_recon_request(body: InternalReconRequestBody, request: Request):
    _require_non_observer(request)
    from app.tools import internal_recon

    return await asyncio.to_thread(
        internal_recon.request_internal_recon_approval,
        body.host, task_id=body.task_id, ports=body.ports, ad_result=body.ad_result,
        credentials_roles=body.credentials_roles, ttl_seconds=body.ttl_seconds,
    )


@router.get("/internal-recon/approvals")
async def internal_recon_approvals(request: Request, status: str = ""):
    _require_non_observer(request)
    from app.tools import internal_recon

    items = await asyncio.to_thread(internal_recon.list_internal_recon_approvals, status=status)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/internal-recon/approvals/{approval_id}/decide")
async def internal_recon_decide(approval_id: str, body: InternalReconDecisionBody, request: Request):
    _require_non_observer(request)
    from app.tools import internal_recon

    return await asyncio.to_thread(
        internal_recon.decide_internal_recon_approval, approval_id,
        approve=body.approve, note=body.note, ttl_seconds=body.ttl_seconds,
    )


@router.post("/internal-recon/approvals/{approval_id}/execute")
async def internal_recon_execute(approval_id: str, body: InternalReconExecuteBody, request: Request):
    _require_non_observer(request)
    from app.tools import internal_recon

    return await asyncio.to_thread(
        internal_recon.execute_internal_recon, approval_id,
        step_ids=body.step_ids or None, credentials=body.credentials or None,
    )


@router.post("/autonomy/sweep")
async def autonomy_sweep(request: Request):
    """执行一次持续自治巡检（失联意图回收/空闲自动收尾入队/过期租约与审批清理/错误目标重排）。"""
    _require_non_observer(request)
    from app.orchestrator.autonomy_watch import run_autonomy_sweep

    return await asyncio.to_thread(run_autonomy_sweep)
