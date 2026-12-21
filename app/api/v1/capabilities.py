"""v1 High-Value Capabilities & Reproducible Verification Spec API."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.capabilities import (
    analyze_static_to_dynamic,
    audit_graphql_endpoint,
    audit_spa_runtime,
    audit_websocket_origin,
    run_authz_matrix,
    run_concurrency_check,
)
from app.eval.benchmark_harness import run_v3_capabilities_benchmark
from app.verification import VerificationSpec, run_verification_spec_in_sandbox

router = APIRouter(prefix="/capabilities", tags=["v1-capabilities"])


class AuthzMatrixBody(BaseModel):
    endpoints: list[dict[str, Any]]
    role_headers: dict[str, dict[str, str]]
    owner_role: str = "owner"


class ConcurrencyBody(BaseModel):
    url: str
    method: str = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    concurrency: int = 8


class StaticBridgeBody(BaseModel):
    source_text: str
    base_url: str = ""
    filename: str = ""


class GraphQLBody(BaseModel):
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    sample_query: str = ""


class VerifySpecBody(BaseModel):
    finding_id: str = "manual"
    title: str = "Manual Verification"
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    expected_status: int | None = 200
    must_contain: list[str] = Field(default_factory=list)
    must_not_contain: list[str] = Field(default_factory=list)


@router.post("/authz-matrix")
def api_authz_matrix(body: AuthzMatrixBody):
    return run_authz_matrix(body.endpoints, body.role_headers, owner_role=body.owner_role)


@router.post("/concurrency-check")
def api_concurrency_check(body: ConcurrencyBody):
    return run_concurrency_check(
        body.url,
        method=body.method,
        headers=body.headers,
        json_body=body.json_body,
        concurrency=body.concurrency,
    )


@router.post("/static-to-dynamic")
def api_static_to_dynamic(body: StaticBridgeBody):
    return analyze_static_to_dynamic(body.source_text, base_url=body.base_url, filename=body.filename)


@router.post("/graphql-audit")
def api_graphql_audit(body: GraphQLBody):
    return audit_graphql_endpoint(body.url, headers=body.headers, sample_query=body.sample_query)


@router.post("/websocket-origin")
def api_ws_origin(ws_url: str, evil_origin: str = "https://evil-attacker.example"):
    return audit_websocket_origin(ws_url, evil_origin=evil_origin)


@router.post("/browser-runtime")
def api_browser_runtime(url: str):
    return audit_spa_runtime(url)


@router.post("/verify-spec")
def api_verify_spec(body: VerifySpecBody):
    spec = VerificationSpec(
        finding_id=body.finding_id,
        title=body.title,
        method=body.method,
        url=body.url,
        headers=body.headers,
        body=body.body,
        expected_status=body.expected_status,
        must_contain=body.must_contain,
        must_not_contain=body.must_not_contain,
    )
    return run_verification_spec_in_sandbox(spec)


@router.post("/benchmark-v3")
def api_benchmark_v3():
    return run_v3_capabilities_benchmark()
