"""Phase 5 high-value security verification capability engines."""
from app.capabilities.authz_matrix import run_authz_matrix
from app.capabilities.browser_runtime import audit_spa_runtime
from app.capabilities.chain_analyzer import synthesize_risk_chains
from app.capabilities.concurrency_check import run_concurrency_check
from app.capabilities.modern_protocols import audit_graphql_endpoint, audit_grpc_reflection, audit_websocket_origin
from app.capabilities.static_to_dynamic import analyze_static_to_dynamic

__all__ = [
    "analyze_static_to_dynamic",
    "audit_graphql_endpoint",
    "audit_grpc_reflection",
    "audit_spa_runtime",
    "audit_websocket_origin",
    "run_authz_matrix",
    "run_concurrency_check",
    "synthesize_risk_chains",
]
