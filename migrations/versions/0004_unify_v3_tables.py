"""Consolidate ad-hoc runtime tables & add v3 workflow/hypothesis/RBAC/audit tables.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-21
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

from app.db import extra_models

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

_CONSOLIDATED_TABLES = (
    extra_models.agent_profiles,
    extra_models.agent_prompt_versions,
    extra_models.autopilot_effects,
    extra_models.benchmark_runs,
    extra_models.budget_policies,
    extra_models.budget_usage_ledger,
    extra_models.reflection_entries,
    extra_models.c2_sessions,
    extra_models.c2_implants,
    extra_models.c2_beacon_tasks,
    extra_models.c2_file_transfers,
    extra_models.c2_file_chunks,
    extra_models.c2_port_forwards,
    extra_models.context_digests,
    extra_models.custom_tools,
    extra_models.builtin_tool_overrides,
    extra_models.task_scope_candidates,
    extra_models.intercept_pending,
    extra_models.internal_recon_approvals,
    extra_models.mcp_servers,
    extra_models.notify_queue,
    extra_models.oob_tokens,
    extra_models.oob_interactions,
    extra_models.oob_relay_settings,
    extra_models.proxy_nodes,
    extra_models.proxy_pool_settings,
    extra_models.task_egress_receipts,
    extra_models.llm_call_records,
    extra_models.llm_quotas,
    extra_models.finding_regressions,
    extra_models.skill_usage_logs,
    extra_models.task_archives,
    extra_models.task_templates,
    extra_models.fusion_fts_meta,
    extra_models.webshell_ledger,
    extra_models.workflow_runs,
    extra_models.workflow_steps,
    extra_models.hypothesis_nodes,
    extra_models.rbac_principals,
    extra_models.audit_events,
)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table in _CONSOLIDATED_TABLES:
        if not inspector.has_table(table.name):
            table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table in reversed(_CONSOLIDATED_TABLES[-5:]):
        if inspector.has_table(table.name):
            op.drop_table(table.name)
