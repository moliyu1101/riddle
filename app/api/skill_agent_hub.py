"""技能包 IDE、Agent 四维装配中心与外接连接器增强 API（/api/hub）。

覆盖两大核心体验模块：
1. Upgrade 1：
   - 多文件可执行技能包管理（目录树读取/编辑/新建文件与文件夹、`.zip` 一键导入导出、调用遥测与缺失告警）
   - Agent 四维自由装配中心（内置+自定义 Agent CRUD、提示词 prepend/append/replace + 版本回滚、思考强度 `reasoning_effort`、Skill/MCP/工具勾选绑定、全链路 Gate-Flow 装配透视）
2. Upgrade 2：
   - 外接 MCP 10 大预设目录、`SSE/HTTP/STDIO` + `ENV` 注册、启停切换、连通探测与远端工具 Schema 预览
   - 全量工具目录（内置工具开关/描述/默认参数微调 + 自定义 `http_template / command_template / python_script` 工具 + 在线传参 Play 试跑）
   - 代理池远程 Clash/Base64 订阅链接导入与一键全池并发测速
   - 公网 OOB 回连中继与 SSH 反向隧道托管配置及回环自检
"""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.fusion.agent_assembly import (
    create_custom_agent,
    delete_custom_agent,
    get_agent_profile_detail,
    inspect_agent_assembly_chain,
    list_agent_profiles,
    rollback_agent_prompt_version,
    update_agent_profile,
)
from app.fusion.skill_packages import (
    create_skill_directory,
    create_skill_package,
    delete_skill_path,
    export_skill_package_zip,
    get_skill_package_detail,
    import_skill_package_zip,
    list_skill_packages,
    read_skill_file,
    write_skill_file,
)
from app.security import resolve_role, token_from_headers
from app.tools.custom_tools import (
    list_unified_tool_catalog,
    save_builtin_tool_override,
    test_run_custom_tool,
)
from app.tools.mcp_client import (
    create_mcp_server,
    list_mcp_presets,
    toggle_mcp_server,
)
from app.tools.oob_verifier import (
    get_oob_relay_settings,
    manage_ssh_oob_tunnel,
    save_oob_relay_settings,
    self_test_oob_callback,
)
from app.tools.proxy_pool import (
    import_proxies_from_subscription_url,
    probe_all_proxies,
)

router = APIRouter(prefix="/api/hub", tags=["skill-agent-hub"])


def _require_writable(request: Request) -> None:
    if resolve_role(token_from_headers(request.headers)) == "observer":
        raise HTTPException(403, "观摩令牌不允许执行写操作")


# ── 1. 多文件技能包工作台 API ─────────────────────────────────

class _CreateSkillPackageBody(BaseModel):
    name: str
    title: str = ""
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    content: str = ""


class _WriteSkillFileBody(BaseModel):
    path: str
    content: str = ""


class _CreateSkillDirBody(BaseModel):
    path: str


@router.get("/skills")
async def api_list_skill_packages():
    return list_skill_packages()


@router.post("/skills")
async def api_create_skill_package(body: _CreateSkillPackageBody, request: Request):
    _require_writable(request)
    try:
        return {"ok": True, "skill": create_skill_package(**body.model_dump())}
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/skills/import-zip")
async def api_import_skill_zip(request: Request, file: UploadFile = File(...), overwrite: bool = Query(True)):
    _require_writable(request)
    raw = await file.read()
    try:
        return import_skill_package_zip(raw, filename_hint=file.filename or "", overwrite=overwrite)
    except Exception as exc:
        raise HTTPException(400, f"导入技能包失败：{exc}")


@router.get("/skills/{skill_name}")
async def api_get_skill_detail(skill_name: str):
    try:
        return get_skill_package_detail(skill_name)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc))


@router.get("/skills/{skill_name}/file")
async def api_read_skill_file(skill_name: str, path: str = Query("SKILL.md")):
    res = read_skill_file(skill_name, path, record_telemetry=False)
    if not res.get("ok"):
        raise HTTPException(404, res.get("error") or "文件不存在")
    return res


@router.put("/skills/{skill_name}/file")
async def api_write_skill_file(skill_name: str, body: _WriteSkillFileBody, request: Request):
    _require_writable(request)
    try:
        return write_skill_file(skill_name, body.path, body.content)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(400, str(exc))


@router.post("/skills/{skill_name}/mkdir")
async def api_mkdir_skill_dir(skill_name: str, body: _CreateSkillDirBody, request: Request):
    _require_writable(request)
    try:
        return create_skill_directory(skill_name, body.path)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(400, str(exc))


@router.delete("/skills/{skill_name}")
async def api_delete_skill_or_entry(skill_name: str, request: Request, path: str = Query("")):
    _require_writable(request)
    try:
        return delete_skill_path(skill_name, path)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(400, str(exc))


@router.get("/skills/{skill_name}/export-zip")
async def api_export_skill_zip(skill_name: str):
    try:
        raw_zip = export_skill_package_zip(skill_name)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc))
    fname = f"skill_{skill_name}.zip"
    return Response(
        content=raw_zip,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"},
    )


# ── 2. Agent 四维装配中心与全链路透视 API ─────────────────────

class _CreateAgentBody(BaseModel):
    key: str
    name: str
    description: str = ""
    custom_prompt: str = ""
    reasoning_effort: str = "medium"
    bound_skills: list[str] = Field(default_factory=list)


@router.get("/agents")
async def api_list_agents():
    return {"items": list_agent_profiles()}


@router.post("/agents")
async def api_create_agent(body: _CreateAgentBody, request: Request):
    _require_writable(request)
    try:
        return {"ok": True, "agent": create_custom_agent(body.model_dump())}
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/agents/{agent_key}")
async def api_get_agent_detail(agent_key: str):
    try:
        return get_agent_profile_detail(agent_key)
    except KeyError as exc:
        raise HTTPException(404, str(exc))


@router.put("/agents/{agent_key}")
async def api_update_agent_profile(agent_key: str, patch: dict[str, Any], request: Request):
    _require_writable(request)
    try:
        return {"ok": True, "agent": update_agent_profile(agent_key, patch)}
    except (KeyError, ValueError) as exc:
        raise HTTPException(400, str(exc))


@router.post("/agents/{agent_key}/rollback/{version_id}")
async def api_rollback_agent_version(agent_key: str, version_id: int, request: Request):
    _require_writable(request)
    try:
        return {"ok": True, "agent": rollback_agent_prompt_version(agent_key, version_id)}
    except KeyError as exc:
        raise HTTPException(404, str(exc))


@router.delete("/agents/{agent_key}")
async def api_delete_custom_agent(agent_key: str, request: Request):
    _require_writable(request)
    try:
        ok = delete_custom_agent(agent_key)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not ok:
        raise HTTPException(404, "Agent 不存在")
    return {"ok": True, "deleted": agent_key}


@router.get("/agents/{agent_key}/chain")
async def api_get_agent_assembly_chain(agent_key: str):
    try:
        return inspect_agent_assembly_chain(agent_key)
    except KeyError as exc:
        raise HTTPException(404, str(exc))


# ── 3. MCP 预设目录与增强注册（SSE / ENV / 启停）────────────────

class _CreateMCPFullBody(BaseModel):
    id: str | None = None
    name: str
    transport: str = "stdio"
    endpoint: str
    args: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    env: dict[str, str] = Field(default_factory=dict)
    insecure_tls: bool = True


@router.get("/mcp/presets")
async def api_list_mcp_presets():
    return {"items": list_mcp_presets()}


@router.post("/mcp/servers")
async def api_create_mcp_full(body: _CreateMCPFullBody, request: Request):
    _require_writable(request)
    res = create_mcp_server(
        server_id=body.id,
        name=body.name,
        transport=body.transport,
        endpoint=body.endpoint,
        args=body.args,
        headers=body.headers,
        env=body.env,
        insecure_tls=body.insecure_tls,
    )
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "创建 MCP 服务失败")
    return res


@router.post("/mcp/servers/{server_id}/toggle")
async def api_toggle_mcp(server_id: str, request: Request):
    _require_writable(request)
    res = toggle_mcp_server(server_id)
    if not res.get("ok"):
        raise HTTPException(404, res.get("error") or "MCP 服务不存在")
    return res


# ── 4. 全量工具目录、内置工具微调与在线传参试跑 ────────────────

class _BuiltinToolOverrideBody(BaseModel):
    enabled: bool | None = None
    custom_description: str | None = None
    param_defaults: dict[str, Any] | None = None
    reset: bool = False


class _TestRunToolBody(BaseModel):
    tool_id_or_name: str = ""
    exec_kind: str = ""
    template_spec: dict[str, Any] = Field(default_factory=dict)
    arguments: dict[str, Any] = Field(default_factory=dict)


@router.get("/tools/catalog")
async def api_get_unified_tool_catalog():
    items = list_unified_tool_catalog()
    return {
        "items": items,
        "builtin_count": sum(1 for x in items if x["source"] == "builtin"),
        "custom_count": sum(1 for x in items if x["source"] == "custom"),
    }


@router.put("/tools/builtin/{tool_name}")
async def api_save_builtin_tool_override(tool_name: str, body: _BuiltinToolOverrideBody, request: Request):
    _require_writable(request)
    try:
        return save_builtin_tool_override(
            tool_name,
            enabled=body.enabled,
            custom_description=body.custom_description,
            param_defaults=body.param_defaults,
            reset=body.reset,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/tools/test-run")
async def api_test_run_tool(body: _TestRunToolBody, request: Request):
    _require_writable(request)
    return test_run_custom_tool(
        tool_id_or_name=body.tool_id_or_name,
        exec_kind=body.exec_kind,
        template_spec=body.template_spec,
        arguments=body.arguments,
        allow_loopback=True,
    )


# ── 5. 代理池远程订阅导入、全池并发测速与公网 OOB/SSH 隧道 ──────

class _ProxySubscriptionBody(BaseModel):
    subscription_url: str
    label_prefix: str = "clash"


class _OOBRelayBody(BaseModel):
    mode: str = "local"
    public_base_url: str = ""
    ssh_host: str = ""
    ssh_port: int = 22
    ssh_user: str = "root"
    ssh_key_path: str = ""
    remote_bind_port: int = 18899


class _TunnelActionBody(BaseModel):
    action: str  # start | stop


@router.post("/proxies/import-subscription")
async def api_import_proxy_subscription(body: _ProxySubscriptionBody, request: Request):
    _require_writable(request)
    res = import_proxies_from_subscription_url(body.subscription_url, label_prefix=body.label_prefix)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "拉取订阅失败")
    return res


@router.post("/proxies/probe-all")
async def api_probe_all_proxies(request: Request):
    _require_writable(request)
    return probe_all_proxies()


@router.get("/oob/relay")
async def api_get_oob_relay(request: Request):
    if resolve_role(token_from_headers(request.headers)) == "observer":
        return {"mode": "local", "effective_base_url": "", "tunnel_running": False}
    return get_oob_relay_settings()


@router.put("/oob/relay")
async def api_save_oob_relay(body: _OOBRelayBody, request: Request):
    _require_writable(request)
    return {"ok": True, "settings": save_oob_relay_settings(body.model_dump())}


@router.post("/oob/relay/tunnel")
async def api_manage_oob_tunnel(body: _TunnelActionBody, request: Request):
    _require_writable(request)
    return manage_ssh_oob_tunnel(body.action)


@router.post("/oob/relay/self-test")
async def api_self_test_oob(request: Request):
    _require_writable(request)
    return self_test_oob_callback()
