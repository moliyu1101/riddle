"""Phase P1 专项接口：
1. 公开只读带外回调接收器（/oob/{token}，不托管任何可执行内容，仅对合法注册 token 记账）；
2. 异步后台作业池管理（/api/p1/jobs）；
3. 带外回连验证台账管理（/api/p1/oob/*）；
4. OpenAPI/Swagger 与 SourceMap 契约在线/离线审计（/api/p1/contracts/audit）；
5. 小程序代码包（.wxapkg）上传解包与静态契约/敏感配置审计（/api/p1/miniprogram/audit）。
"""
from __future__ import annotations

import os
from typing import Any

import httpx
from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel

from app.security import resolve_role, token_from_headers
from app.tools.contract_auditor import audit_api_contracts
from app.tools.job_manager import job_pool
from app.tools.miniprogram_auditor import audit_miniprogram_bytes, audit_miniprogram_path
from app.tools.oob_verifier import (
    check_oob_interactions,
    generate_oob_token,
    record_oob_interaction,
)

oob_public_router = APIRouter(tags=["oob-callback"])
router = APIRouter(prefix="/api/p1", tags=["p1-surfaces"])


def _is_observer(request: Request) -> bool:
    return resolve_role(token_from_headers(request.headers)) == "observer"


@oob_public_router.api_route("/oob/{token}", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
@oob_public_router.api_route("/oob/{token}/{subpath:path}", methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"])
async def receive_oob_callback(token: str, request: Request, subpath: str = "") -> dict[str, Any]:
    """接收外部目标发起的带外验证回调并写入机械取证台账。"""
    raw_body = await request.body()
    body_preview = raw_body[:500].decode("utf-8", errors="replace") if raw_body else ""
    remote_ip = request.client.host if request.client else ""
    full_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    record_oob_interaction(
        token,
        protocol=request.url.scheme or "http",
        remote_ip=remote_ip,
        method=request.method,
        path=full_path,
        headers=dict(request.headers),
        body_preview=body_preview,
    )
    return {"ok": True}


# ── 异步后台作业池控制面 ──────────────────────────────────────

@router.get("/jobs")
async def list_background_jobs(request: Request, task_id: str = Query("")):
    if _is_observer(request):
        return {"items": [], "count": 0}
    items = job_pool.list_jobs(task_id=task_id.strip())
    return {"items": items, "count": len(items)}


@router.get("/jobs/{job_id}/output")
async def read_background_job_output(
    job_id: str,
    request: Request,
    offset: int = Query(0, ge=0),
    max_chars: int = Query(8000, ge=256, le=32000),
):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止读取后台作业输出")
    res = job_pool.get_output(job_id, offset=offset, max_chars=max_chars)
    if not res.get("ok"):
        raise HTTPException(404, res.get("error") or "后台作业不存在")
    return res


@router.post("/jobs/{job_id}/stop")
async def stop_background_job(job_id: str, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止终止后台作业")
    res = job_pool.stop_job(job_id)
    if not res.get("ok"):
        raise HTTPException(404, res.get("error") or "后台作业不存在")
    return res


# ── OOB 带外回连验证器管理面 ──────────────────────────────────

class _GenerateOOBReq(BaseModel):
    task_id: str = ""
    label: str = ""
    base_url: str = ""


@router.post("/oob/tokens")
async def create_oob_token_endpoint(req: _GenerateOOBReq, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止创建 OOB Token")
    inferred_base = req.base_url.strip()
    if not inferred_base and not os.environ.get("RIDDLE_OOB_BASE_URL", "").strip():
        inferred_base = f"{request.url.scheme}://{request.url.netloc}"
    return generate_oob_token(task_id=req.task_id.strip(), label=req.label.strip(), base_url=inferred_base)


@router.get("/oob/interactions")
async def list_oob_interactions_endpoint(
    request: Request,
    token: str = Query(""),
    task_id: str = Query(""),
    limit: int = Query(50, ge=1, le=200),
):
    if _is_observer(request):
        return {"ok": True, "hit": False, "interaction_count": 0, "interactions": [], "tokens": []}
    return check_oob_interactions(token=token.strip(), task_id=task_id.strip(), limit=limit)


@router.post("/oob/ingest")
async def ingest_oob_callback_event(request: Request):
    """Receive HMAC-signed OOB events forwarded from standalone callback_service."""
    import hashlib
    import hmac
    import json

    secret = os.environ.get("RIDDLE_CALLBACK_SECRET", "").strip()
    raw = await request.body()
    try:
        event = json.loads(raw.decode("utf-8"))
    except Exception:
        raise HTTPException(400, "Invalid JSON payload")
    if secret:
        sig = request.headers.get("x-riddle-callback-sig", "").strip()
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(sig, expected):
            raise HTTPException(403, "Invalid callback signature")
    rec = record_oob_interaction(
        str(event.get("token") or ""),
        protocol=str(event.get("protocol") or "http"),
        remote_ip=str(event.get("remote_ip") or ""),
        method=str(event.get("method") or "GET"),
        path=str(event.get("path") or ""),
        headers=dict(event.get("headers") or {}),
        body_preview=str(event.get("body_preview") or ""),
    )
    return {"ok": True, "recorded": bool(rec)}


# ── OpenAPI / SourceMap 契约解析与入图 ─────────────────────────

class _ContractAuditReq(BaseModel):
    url: str = ""
    spec_text: str = ""
    task_id: str = ""


@router.post("/contracts/audit")
async def audit_contracts_endpoint(req: _ContractAuditReq, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止执行契约审计")
    if not req.url.strip() and not req.spec_text.strip():
        raise HTTPException(400, "请填写目标 URL 或粘贴 OpenAPI / SourceMap JSON 内容")

    def _sync_fetch(target_url: str) -> dict[str, Any]:
        try:
            with httpx.Client(verify=False, timeout=12.0, follow_redirects=True) as client:
                r = client.get(target_url)
                return {"ok": r.status_code < 400, "status_code": r.status_code, "body": r.text[:2_000_000]}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "body": ""}

    res = audit_api_contracts(
        url=req.url.strip(),
        spec_text=req.spec_text,
        http_fetcher=_sync_fetch,
        task_id=req.task_id.strip(),
    )
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "未能提取有效接口契约")
    return res


# ── 小程序包（.wxapkg）上传解包与静态契约审计 ─────────────────

@router.post("/miniprogram/audit")
async def audit_miniprogram_endpoint(
    request: Request,
    file: UploadFile | None = File(default=None),
    path: str = Form(default=""),
    task_id: str = Form(default=""),
):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止执行小程序包审计")
    if file is not None:
        raw_bytes = await file.read()
        if len(raw_bytes) > 60 * 1024 * 1024:
            raise HTTPException(413, "上传包体超过 60MB 上限")
        res = audit_miniprogram_bytes(
            raw_bytes,
            filename=file.filename or "uploaded.wxapkg",
            task_id=task_id.strip(),
        )
    elif path.strip():
        res = audit_miniprogram_path(path.strip(), task_id=task_id.strip())
    else:
        raise HTTPException(400, "请上传标准 .wxapkg 文件或指定本地工作区路径")

    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "小程序包解析失败")
    return res
