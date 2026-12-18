"""Phase P2 基础设施与混合审计接口（/api/p2）：
1. 多出口代理池（批量/Base64 订阅导入、策略配置、连通探活、熔断复位）与任务出口回执；
2. 白盒源码挂载混合审计（本地目录或上传 ZIP -> 路由入双图 + 静态汇点自动派生线上验证意图）；
3. MCP Server 注册、JSON-RPC 握手同步工具列表与在线工具调用；
4. 宿主机工具链与运行环境体检（Toolchain Doctor）及只读中间件鉴权核验。
"""
from __future__ import annotations

import asyncio
import shutil
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.orchestrator import manager
from app.security import resolve_role, token_from_headers
from app.tools.mcp_client import (
    call_mcp_tool_sync,
    create_mcp_server,
    delete_mcp_server,
    list_mcp_servers,
    probe_and_sync_mcp_server,
)
from app.tools.protocol_probes import SUPPORTED_SERVICES, check_service_auth
from app.tools.proxy_pool import (
    delete_or_toggle_proxy,
    get_pool_settings,
    import_proxies,
    list_proxies,
    list_task_egress_receipts,
    probe_proxy_health,
    update_pool_settings,
)
from app.tools.toolchain_doctor import run_toolchain_doctor
from app.tools.whitebox_auditor import audit_whitebox_and_seed_intents, audit_whitebox_zip_bytes

router = APIRouter(prefix="/api/p2", tags=["p2-infra"])


def _is_observer(request: Request) -> bool:
    return resolve_role(token_from_headers(request.headers)) == "observer"


# ── 1. 多出口代理池与出口回执 ──────────────────────────────────

class _ProxySettingsBody(BaseModel):
    global_enabled: bool | None = None
    strategy: str | None = None
    fallback_direct: bool | None = None


class _ProxyImportBody(BaseModel):
    raw_text: str
    default_scheme: str = "http"
    label_prefix: str = ""


class _ProxyActionBody(BaseModel):
    action: str  # enable | disable | reset_breaker | delete


@router.get("/proxies")
async def get_proxies_overview(request: Request):
    if _is_observer(request):
        return {"settings": {"global_enabled": False, "strategy": "round_robin", "fallback_direct": True}, "items": []}
    return {
        "settings": get_pool_settings(),
        "items": list_proxies(),
    }


@router.put("/proxies/settings")
async def save_proxy_pool_settings(body: _ProxySettingsBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止修改代理池配置")
    saved = update_pool_settings(
        global_enabled=body.global_enabled,
        strategy=body.strategy,
        fallback_direct=body.fallback_direct,
    )
    return {"ok": True, "settings": saved}


@router.post("/proxies/import")
async def import_proxy_nodes(body: _ProxyImportBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止导入代理节点")
    res = import_proxies(
        body.raw_text,
        default_scheme=body.default_scheme,
        label_prefix=body.label_prefix,
    )
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "导入失败")
    return res


@router.post("/proxies/{proxy_id}/probe")
async def probe_single_proxy(proxy_id: str, request: Request, probe_url: str = Query("https://httpbin.org/ip")):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止探测代理节点")
    return probe_proxy_health(proxy_id, probe_url=probe_url)


@router.post("/proxies/{proxy_id}/action")
async def manage_single_proxy(proxy_id: str, body: _ProxyActionBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止管理代理节点")
    res = delete_or_toggle_proxy(proxy_id, action=body.action)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "操作失败")
    return res


@router.get("/egress/{task_id}")
async def get_task_egress_receipts(task_id: str, request: Request):
    if _is_observer(request):
        return {"task_id": task_id, "items": []}
    return {"task_id": task_id, "items": list_task_egress_receipts(task_id)}


# ── 2. 白盒源码挂载混合审计联动 ────────────────────────────────

@router.post("/whitebox/audit")
async def run_whitebox_hybrid_audit(
    request: Request,
    file: UploadFile | None = File(default=None),
    source_dir: str = Form(default=""),
    base_url: str = Form(default=""),
    task_id: str = Form(default=""),
    seed_intents: bool = Form(default=True),
):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止执行白盒源码审计")

    if file is not None:
        raw_zip = await file.read()
        if len(raw_zip) > 60 * 1024 * 1024:
            raise HTTPException(413, "源码压缩包体积超过 60MB 上限")
        tmp_dir = Path(tempfile.mkdtemp(prefix="riddle_wb_"))
        try:
            res = audit_whitebox_zip_bytes(
                raw_zip,
                tmp_dir,
                base_url=base_url.strip(),
                task_id=task_id.strip(),
                seed_intents=seed_intents,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    elif source_dir.strip():
        res = audit_whitebox_and_seed_intents(
            source_dir.strip(),
            base_url=base_url.strip(),
            task_id=task_id.strip(),
            seed_intents=seed_intents,
        )
    else:
        raise HTTPException(400, "请上传源码 ZIP 压缩包或填写本地授权源码目录路径")

    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "白盒源码扫描失败")
    if task_id.strip() and res.get("seeded_intents_count", 0) > 0:
        manager.trigger_planner_wakeup(task_id.strip())
    return res


# ── 3. MCP Server 协议扩展管理 ────────────────────────────────

class _CreateMCPBody(BaseModel):
    name: str
    transport: str = "http"
    endpoint: str
    args: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)


class _CallMCPBody(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


@router.get("/mcp/servers")
async def get_mcp_servers(request: Request):
    if _is_observer(request):
        return {"items": []}
    return {"items": list_mcp_servers()}


@router.post("/mcp/servers")
async def register_mcp_server(body: _CreateMCPBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止注册 MCP 服务")
    res = create_mcp_server(
        name=body.name,
        transport=body.transport,
        endpoint=body.endpoint,
        args=body.args,
        headers=body.headers,
    )
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "注册 MCP 服务失败")
    return res


@router.post("/mcp/servers/{server_id}/probe")
async def probe_mcp_server_endpoint(server_id: str, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止探测 MCP 服务")
    return probe_and_sync_mcp_server(server_id)


@router.post("/mcp/servers/{server_id}/call")
async def invoke_mcp_server_tool(server_id: str, body: _CallMCPBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止调用 MCP 工具")
    return call_mcp_tool_sync(server_id, body.tool_name, arguments=body.arguments)


@router.delete("/mcp/servers/{server_id}", status_code=204)
async def remove_mcp_server(server_id: str, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止删除 MCP 服务")
    if not delete_mcp_server(server_id):
        raise HTTPException(404, "MCP 服务不存在")
    return None


# ── 4. 宿主工具链体检与只读协议核验 ───────────────────────────

class _ServiceProbeBody(BaseModel):
    host: str
    service: str
    port: int = 0


@router.get("/toolchain/doctor")
async def get_toolchain_health(request: Request, refresh: bool = Query(False)):
    report = run_toolchain_doctor(force_refresh=refresh)
    if _is_observer(request):
        masked_items = [{**it, "path": ""} for it in report["items"]]
        return {**report, "items": masked_items}
    return report


@router.get("/protocols/supported")
async def get_supported_protocol_services():
    return {
        "services": [
            {"service": k, "default_port": v["default_port"], "mode": v["mode"]}
            for k, v in SUPPORTED_SERVICES.items()
        ]
    }


@router.post("/protocols/check")
async def run_readonly_protocol_check(body: _ServiceProbeBody, request: Request):
    if _is_observer(request):
        raise HTTPException(403, "观摩令牌禁止发起协议核验")
    return check_service_auth(body.host, body.service, port=body.port)


@router.get("/opsec/policy")
async def get_opsec_policy(request: Request):
    from app.tools.opsec import opsec_policy

    return {"ok": True, **opsec_policy()}


@router.get("/opsec/cleanup/{task_id}")
async def get_opsec_cleanup(task_id: str, request: Request):
    from app.tools.opsec import cleanup_checklist

    return {"ok": True, **cleanup_checklist(task_id=task_id)}


@router.get("/egress/guard")
async def get_egress_guard_status(request: Request):
    from app.tools.egress_guard import egress_guard_status

    return {"ok": True, **egress_guard_status({})}


class ToolInstallBody(BaseModel):
    item_id: str
    confirm: bool = False


@router.get("/toolchain/install-plan/{item_id}")
async def get_toolchain_install_plan(item_id: str, request: Request):
    from app.tools.tool_installer import install_plan

    return await asyncio.to_thread(install_plan, item_id)


@router.post("/toolchain/install")
async def post_toolchain_install(body: ToolInstallBody, request: Request):
    from app.tools.tool_installer import install_tool

    return await asyncio.to_thread(install_tool, body.item_id, confirm=body.confirm)


class LlmQuotaBody(BaseModel):
    id: str = ""
    profile: str = ""
    provider: str = "*"
    model: str = "*"
    window_hours: float = 24.0
    max_tokens: int = 0
    max_calls: int = 0
    enabled: bool = True
    note: str = ""


@router.get("/llm/quotas")
async def get_llm_quotas(request: Request):
    from app.llm import quota as llm_quota

    items = await asyncio.to_thread(llm_quota.list_quotas)
    return {"ok": True, "items": items, "count": len(items)}


@router.post("/llm/quotas")
async def post_llm_quota(body: LlmQuotaBody, request: Request):
    from app.llm import quota as llm_quota

    return await asyncio.to_thread(
        llm_quota.upsert_quota, quota_id=body.id, profile=body.profile, provider=body.provider, model=body.model,
        window_hours=body.window_hours, max_tokens=body.max_tokens, max_calls=body.max_calls,
        enabled=body.enabled, note=body.note,
    )


@router.delete("/llm/quotas/{quota_id}")
async def delete_llm_quota(quota_id: str, request: Request):
    from app.llm import quota as llm_quota

    ok = await asyncio.to_thread(llm_quota.delete_quota, quota_id)
    return {"ok": ok}


@router.get("/llm/records")
async def get_llm_records(
    request: Request, task_id: str = "", provider: str = "", model: str = "", profile: str = "",
    limit: int = Query(default=50, ge=1, le=500),
):
    from app.llm import quota as llm_quota

    items = await asyncio.to_thread(
        llm_quota.list_records, task_id=task_id, provider=provider, model=model, profile=profile, limit=limit,
    )
    return {"ok": True, "items": items, "count": len(items)}


class AssetSyncBody(BaseModel):
    base_url: str
    token: str = ""
    endpoint: str = "/api/assets"
    task_id: str = ""
    company: str = ""


@router.post("/asset-sync/scopesentry")
async def post_scopesentry_sync(body: AssetSyncBody, request: Request):
    from app.tools.asset_sync import sync_external_assets

    return await asyncio.to_thread(
        sync_external_assets, body.base_url, token=body.token, endpoint=body.endpoint,
        task_id=body.task_id, company=body.company,
    )


@router.get("/resource")
async def get_resource_snapshot(request: Request):
    from app.tools.resource_monitor import resource_snapshot

    return await asyncio.to_thread(resource_snapshot)


@router.get("/traffic/idscan")
async def get_traffic_idscan(request: Request, limit: int = Query(default=500, ge=1, le=5000)):
    from app.fusion.traffic_idscan import scan_traffic_identities

    return await asyncio.to_thread(scan_traffic_identities, None, limit=limit)


@router.get("/evidence/blob/{sha256}")
async def get_evidence_blob_info(sha256: str, request: Request):
    from app.fusion.evidence_store import blob_info

    return await asyncio.to_thread(blob_info, sha256)


class TlsSelfSignedBody(BaseModel):
    hostname: str = "localhost"
    days: int = 365


class TlsRotateBody(BaseModel):
    confirm: bool = False
    days: int = 3650


@router.get("/tls/ca")
async def get_tls_ca(request: Request, include_pem: bool = Query(default=True)):
    from app.fusion import tlsmgr

    info = await asyncio.to_thread(tlsmgr.ensure_ca)
    out = {"ok": True, **info}
    if include_pem:
        out["pem"] = await asyncio.to_thread(tlsmgr.ca_cert_pem)
    return out


@router.get("/tls/ca.pem")
async def download_tls_ca_pem(request: Request):
    from app.fusion import tlsmgr

    pem = await asyncio.to_thread(tlsmgr.ca_cert_pem)
    return PlainTextResponse(
        pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="riddle-mitm-ca.pem"'},
    )


@router.post("/tls/ca/rotate")
async def post_tls_ca_rotate(body: TlsRotateBody, request: Request):
    from app.fusion import tlsmgr

    if not body.confirm:
        raise HTTPException(status_code=400, detail="轮换 CA 需传 confirm=true 确认")
    res = await asyncio.to_thread(tlsmgr.rotate_ca, days=max(1, int(body.days or 3650)))
    return {"ok": True, **res}


@router.post("/tls/self-signed")
async def post_tls_self_signed(body: TlsSelfSignedBody, request: Request):
    from app.fusion import tlsmgr

    try:
        res = await asyncio.to_thread(tlsmgr.self_signed_cert, body.hostname, days=max(1, int(body.days or 365)))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, **res}


class EgressSelectBody(BaseModel):
    task_id: str = ""
    force_pool: bool | None = None
    ssh_jump: dict[str, Any] | None = None


@router.post("/egress/auto-select")
async def post_egress_auto_select(body: EgressSelectBody, request: Request):
    """自动选择任务出口（代理池 > SSH 跳板 SOCKS5 > 直连）并记录出口回执。"""
    from app.tools.egress_auto import auto_select_task_egress

    return await asyncio.to_thread(
        auto_select_task_egress, body.task_id, force_pool=body.force_pool, ssh_jump=body.ssh_jump,
    )
