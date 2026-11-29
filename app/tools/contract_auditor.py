"""前端 SourceMap 源码映射还原 + OpenAPI/Swagger 接口鉴权契约解析器。

核心能力：
1. 自动探测并解析 Swagger 2.0 / OpenAPI 3.x JSON 规范，提取全部接口方法、路径、参数名，
   并依据全局/接口级 security 定义精准区分「免鉴权开放接口（auth_required=false）」与「受保护接口」；
2. 解析前端 `.js.map` SourceMap v3 文件（或从 JS bundle 追踪 `sourceMappingURL`），遍历 `sourcesContent`
   提取前端隐藏路由、API 请求契约与被动敏感配置；
3. 解析结果自动通过 `upsert_assets_sync` 批量灌入全局六类资产库与任务级双图 `endpoint` 节点。
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from app.tools.graph_writeback import upsert_assets_sync
from app.tools.passive_scanner import scan_passive_sensitive

STANDARD_OPENAPI_PATHS = (
    "/v3/api-docs",
    "/v2/api-docs",
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/v2/api-docs",
    "/swagger/v1/swagger.json",
)

_HTTP_METHODS = ("get", "post", "put", "delete", "patch", "options", "head")
_SOURCEMAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s\r\n]+)")
_AXIOS_ROUTE_RE = re.compile(
    r"""\b(?:axios|http|request|service|api)\s*\.\s*(get|post|put|delete|patch)\s*\(\s*[`"']([^`"'\s]{2,180})[`"']""",
    re.I,
)
_OBJ_URL_METHOD_RE = re.compile(
    r"""url\s*:\s*[`"'](/[A-Za-z0-9_./{}:-]{2,180})[`"'][\s\S]{0,120}?method\s*:\s*[`"'](get|post|put|delete|patch)[`"']""",
    re.I,
)
_GENERIC_API_PATH_RE = re.compile(
    r"""[`"']((?:/api|/admin|/v[1-4]|/open|/internal|/manage|/gateway)/[A-Za-z0-9_./{}:-]{2,160})[`"']"""
)


def parse_openapi_spec(spec: dict[str, Any], base_url: str = "") -> dict[str, Any]:
    """解析 Swagger 2.0 或 OpenAPI 3.x 字典，返回结构化端点契约清单。"""
    if not isinstance(spec, dict) or ("paths" not in spec and "openapi" not in spec and "swagger" not in spec):
        return {"ok": False, "error": "不是有效的 OpenAPI / Swagger JSON 文档"}

    version = str(spec.get("openapi") or spec.get("swagger") or "unknown")
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    doc_title = str(info.get("title") or "OpenAPI Contract")[:160]

    # 解析基础路径前缀
    base_prefix = ""
    if spec.get("swagger") and spec.get("basePath"):
        base_prefix = str(spec.get("basePath") or "").rstrip("/")
    elif isinstance(spec.get("servers"), list) and spec["servers"]:
        srv0 = spec["servers"][0]
        if isinstance(srv0, dict) and srv0.get("url"):
            s_url = str(srv0["url"]).strip()
            if s_url.startswith(("http://", "https://")):
                base_url = s_url.rstrip("/")
            elif s_url.startswith("/"):
                base_prefix = s_url.rstrip("/")

    origin = ""
    if base_url:
        p = urlsplit(base_url if "://" in base_url else f"https://{base_url}")
        origin = f"{p.scheme}://{p.netloc}" if p.netloc else ""

    global_security = spec.get("security")
    has_global_auth = isinstance(global_security, list) and len(global_security) > 0

    endpoints: list[dict[str, Any]] = []
    unauth_endpoints: list[dict[str, Any]] = []
    paths_obj = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}

    for raw_path, path_item in paths_obj.items():
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for m in _HTTP_METHODS:
            op = path_item.get(m)
            if not isinstance(op, dict):
                continue
            op_sec = op.get("security")
            if op_sec is None:
                auth_req = has_global_auth
            elif isinstance(op_sec, list):
                auth_req = len(op_sec) > 0 and any(bool(x) for x in op_sec)
            else:
                auth_req = has_global_auth

            params: list[str] = []
            for p_item in [*shared_params, *(op.get("parameters") or [])]:
                if isinstance(p_item, dict) and p_item.get("name"):
                    params.append(str(p_item["name"]))
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content") if isinstance(req_body.get("content"), dict) else {}
                for media_obj in content.values():
                    if isinstance(media_obj, dict):
                        schema = media_obj.get("schema") if isinstance(media_obj.get("schema"), dict) else {}
                        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
                        params.extend(str(k) for k in list(props.keys())[:20])

            norm_path = f"{base_prefix}/{str(raw_path).lstrip('/')}" if base_prefix else str(raw_path)
            full_url = f"{origin}{norm_path}" if origin else norm_path
            rec = {
                "method": m.upper(),
                "path": norm_path,
                "url": full_url,
                "summary": str(op.get("summary") or op.get("operationId") or "")[:140],
                "params": list(dict.fromkeys(params))[:25],
                "auth_required": auth_req,
            }
            endpoints.append(rec)
            if not auth_req:
                unauth_endpoints.append(rec)

    return {
        "ok": True,
        "contract_type": "openapi",
        "spec_version": version,
        "title": doc_title,
        "total_endpoints": len(endpoints),
        "unauth_count": len(unauth_endpoints),
        "unauth_endpoints": unauth_endpoints[:40],
        "endpoints": endpoints[:120],
    }


def parse_sourcemap_text(raw_text: str, base_url: str = "") -> dict[str, Any]:
    """解析 `.js.map` SourceMap JSON 内容，还原前端源码目录结构、API 契约与被动敏感项。"""
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        return {"ok": False, "error": f"SourceMap JSON 解析失败: {exc}"}

    if not isinstance(data, dict) or "sources" not in data:
        return {"ok": False, "error": "不是有效的 SourceMap v3 结构（缺少 sources 字段）"}

    sources = [str(s) for s in (data.get("sources") or []) if s]
    contents = data.get("sourcesContent") or []
    origin = ""
    if base_url:
        p = urlsplit(base_url if "://" in base_url else f"https://{base_url}")
        origin = f"{p.scheme}://{p.netloc}" if p.netloc else ""

    route_map: dict[tuple[str, str], dict[str, Any]] = {}
    passive_hits: list[dict[str, Any]] = []

    for idx, src_code in enumerate(contents[:300]):
        if not isinstance(src_code, str) or not src_code:
            continue
        src_file = sources[idx] if idx < len(sources) else f"chunk_{idx}.js"
        for m_verb, path in _AXIOS_ROUTE_RE.findall(src_code):
            verb = m_verb.upper()
            full = path if path.startswith(("http://", "https://")) else (f"{origin}{path}" if (origin and path.startswith("/")) else path)
            route_map.setdefault((verb, path), {"method": verb, "path": path, "url": full, "source_file": src_file[:120]})

        for path, m_verb in _OBJ_URL_METHOD_RE.findall(src_code):
            verb = m_verb.upper()
            full = f"{origin}{path}" if origin else path
            route_map.setdefault((verb, path), {"method": verb, "path": path, "url": full, "source_file": src_file[:120]})

        for path in _GENERIC_API_PATH_RE.findall(src_code):
            full = f"{origin}{path}" if origin else path
            route_map.setdefault(("GET", path), {"method": "GET", "path": path, "url": full, "source_file": src_file[:120]})

        alerts = scan_passive_sensitive(src_code[:32_000], url=src_file)
        for al in alerts:
            if len(passive_hits) < 20:
                passive_hits.append({**al, "source_file": src_file[:120]})

    endpoints = list(route_map.values())
    return {
        "ok": True,
        "contract_type": "sourcemap",
        "sources_count": len(sources),
        "sample_sources": sources[:35],
        "total_endpoints": len(endpoints),
        "endpoints": endpoints[:120],
        "passive_alerts": passive_hits,
    }


def audit_api_contracts(
    *,
    url: str = "",
    spec_text: str = "",
    http_fetcher: Callable[[str], dict[str, Any]] | None = None,
    task_id: str = "",
    allowed_roots: list[str] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """统一接口契约与 SourceMap 审计入口：自动探测解析并实时灌入双图 endpoint 节点。"""
    parsed_res: dict[str, Any] | None = None
    source_url = (url or "").strip()

    if spec_text.strip():
        raw = spec_text.strip()
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict) and "sources" in obj and "mappings" in obj:
                parsed_res = parse_sourcemap_text(raw, base_url=source_url)
            elif isinstance(obj, dict):
                parsed_res = parse_openapi_spec(obj, base_url=source_url)
        except Exception as exc:
            return {"ok": False, "error": f"传入文本不是合法的 OpenAPI 或 SourceMap JSON: {exc}"}

    elif source_url and callable(http_fetcher):
        resp = http_fetcher(source_url)
        body = str(resp.get("body") or "")
        if source_url.endswith(".map") or ("\"sources\"" in body[:1000] and "\"mappings\"" in body):
            parsed_res = parse_sourcemap_text(body, base_url=source_url)
        elif "\"openapi\"" in body[:1000] or "\"swagger\"" in body[:1000]:
            try:
                parsed_res = parse_openapi_spec(json.loads(body), base_url=source_url)
            except Exception:
                parsed_res = None
        else:
            # 检查是否为带 sourceMappingURL 的 JS 文件
            sm_match = _SOURCEMAP_URL_RE.search(body[-2000:])
            if sm_match and not sm_match.group(1).startswith("data:"):
                map_url = urljoin(source_url, sm_match.group(1).strip())
                map_resp = http_fetcher(map_url)
                if map_resp.get("ok") and map_resp.get("body"):
                    parsed_res = parse_sourcemap_text(str(map_resp["body"]), base_url=map_url)
                    if parsed_res.get("ok"):
                        parsed_res["discovered_map_url"] = map_url

            # 若为站点根地址，自动探测常见 OpenAPI 文档路径
            if parsed_res is None or not parsed_res.get("ok"):
                p = urlsplit(source_url if "://" in source_url else f"https://{source_url}")
                origin = f"{p.scheme}://{p.netloc}"
                for doc_path in STANDARD_OPENAPI_PATHS:
                    cand = f"{origin}{doc_path}"
                    d_resp = http_fetcher(cand)
                    d_body = str(d_resp.get("body") or "")
                    if d_resp.get("ok") and ("\"openapi\"" in d_body[:800] or "\"swagger\"" in d_body[:800]):
                        try:
                            cand_parsed = parse_openapi_spec(json.loads(d_body), base_url=origin)
                            if cand_parsed.get("ok"):
                                cand_parsed["discovered_spec_url"] = cand
                                parsed_res = cand_parsed
                                break
                        except Exception:
                            continue

    if not parsed_res or not parsed_res.get("ok"):
        return parsed_res or {"ok": False, "error": "未能发现或解析有效的 OpenAPI 契约或 SourceMap 映射文件"}

    # 将解析出的契约端点实时灌入全局资产库与任务双图
    ep_assets = [
        {
            "url": ep.get("url") or "",
            "method": ep.get("method") or "GET",
            "params": ep.get("params") or [],
            "auth_required": ep.get("auth_required"),
            "summary": ep.get("summary") or "",
        }
        for ep in (parsed_res.get("endpoints") or [])
        if str(ep.get("url") or "").startswith(("http://", "https://"))
    ]
    writeback = {"total_new": 0}
    if ep_assets:
        writeback = upsert_assets_sync(
            ep_assets,
            task_id=task_id,
            source=f"contract_{parsed_res.get('contract_type', 'api')}",
            allowed_roots=allowed_roots,
            db_path=db_path,
        )
    parsed_res["asset_writeback"] = writeback
    return parsed_res
