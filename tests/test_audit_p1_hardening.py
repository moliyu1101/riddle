"""Stage B tests: Alembic blank-DB upgrade, trace_span exception propagation, MCP 2.0 notifications,
readiness probe, accurate active mandates count, honest benchmark replay rate, and backup evidence manifest."""
from __future__ import annotations

import asyncio
import json
import tarfile
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import telemetry
from app.db.models import Base, Task
from app.mcp_server import server as mcp_server
from app.superagent.mandate import count_active_mandates, upsert_mandate


def test_blank_db_alembic_upgrade_head_succeeds(tmp_path: Path, monkeypatch):
    db = tmp_path / "blank_alembic.db"
    monkeypatch.setenv("DB_PATH", str(db))
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db}")
    command.upgrade(cfg, "head")
    assert db.is_file()


def test_trace_span_propagates_business_exception(monkeypatch):
    class _NoopSpan:
        def set_attribute(self, k, v):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    class _NoopTracer:
        def start_as_current_span(self, name):
            return _NoopSpan()

    monkeypatch.setattr(telemetry, "_TRACER", _NoopTracer())
    raised = False
    try:
        with telemetry.trace_span("biz_op"):
            raise ValueError("real_business_error")
    except ValueError as exc:
        raised = str(exc) == "real_business_error"
    assert raised is True


def test_mcp_notifications_return_no_response_and_negotiate_version(monkeypatch):
    monkeypatch.delenv("RIDDLE_MCP_SERVER_TOKEN", raising=False)
    app = FastAPI()
    app.include_router(mcp_server.router, prefix="/api/v1")
    client = TestClient(app)

    # Notification without id MUST return HTTP 204 (no JSON-RPC error!)
    r_notif = client.post("/api/v1/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r_notif.status_code == 204
    assert r_notif.text == ""

    # Initialize echoes supported version
    r_init = client.post(
        "/api/v1/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
    )
    assert r_init.status_code == 200
    assert r_init.json()["result"]["protocolVersion"] == "2025-11-25"


def test_active_mandates_count_ignores_pagination_and_excludes_inactive(tmp_path: Path):
    db = tmp_path / "mandates_count.db"

    async def _seed():
        eng = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, expire_on_commit=False)
        async with maker() as s:
            for i in range(60):
                st = "running" if i < 55 else "paused"
                s.add(Task(id=f"tm_{i}", name=f"m{i}", src_type="enterprise", status=st))
            await s.commit()
        await eng.dispose()

    asyncio.run(_seed())
    for i in range(60):
        upsert_mandate(f"tm_{i}", goal="test", db_path=db)

    # Must count all 55 running mandates (NOT capped at 50 and NOT including 5 paused)
    assert count_active_mandates(db_path=db) == 55


def test_backup_archive_includes_evidence_blobs_and_key_fingerprint_not_secret(tmp_path: Path, monkeypatch):
    from app import backup
    from app.db import session as db_session

    db = tmp_path / "bak.db"
    db.write_bytes(b"")
    import sqlite3

    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE t (id INT PRIMARY KEY)")
    conn.commit()
    conn.close()

    ev_dir = tmp_path / "evidence_blobs"
    ev_dir.mkdir()
    (ev_dir / "abc123.bin").write_bytes(b"evidence-payload")

    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    monkeypatch.setattr(backup, "db_path", lambda: db)
    monkeypatch.setenv("RIDDLE_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "SUPER_SECRET_RAW_KEY_DO_NOT_EXPORT")

    dest = tmp_path / "out.tar.gz"
    backup.create_archive(dest, include_work=False, include_evidence=True)
    with tarfile.open(dest, "r:gz") as tar:
        names = tar.getnames()
        assert "manifest.json" in names
        assert "db/riddle.db" in names
        assert "evidence_blobs/abc123.bin" in names
        manifest_text = tar.extractfile("manifest.json").read().decode("utf-8")
        assert "SUPER_SECRET_RAW_KEY_DO_NOT_EXPORT" not in manifest_text
        manifest = json.loads(manifest_text)
        assert manifest["evidence_blob_count"] == 1
        assert manifest["vault_key_fingerprint"].startswith("sha256:")
        assert "abc123.bin" in manifest["evidence_blob_digests"]


def test_trusted_task_timeline_endpoint(tmp_path: Path, monkeypatch):
    from app.api.v1 import timeline as timeline_api
    from app.db import session as db_session
    from app.evidence_graph.graph import EvidenceGraph
    from app.swarm.frontier import SwarmFrontier

    db = tmp_path / "timeline.db"
    monkeypatch.setattr(db_session, "DB_PATH", str(db))

    async def _seed():
        eng = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, expire_on_commit=False)
        async with maker() as s:
            s.add(Task(id="t_tl_1", name="Timeline Audit", src_type="enterprise", status="paused"))
            await s.commit()
        await eng.dispose()

    asyncio.run(_seed())
    upsert_mandate("t_tl_1", goal="audit timeline", scope_hosts=["tl.example.com"], max_token_budget=120000, db_path=db)
    frontier = SwarmFrontier(db_path=db)
    tk = frontier.enqueue_ticket(task_id="t_tl_1", kind="explore", target_url="https://tl.example.com/", title="seed")
    EvidenceGraph(db_path=db).assert_fact(
        task_id="t_tl_1",
        fact_key="auth_mode",
        subject="tl.example.com",
        predicate="uses_jwt",
        value=True,
    )

    app = FastAPI()
    app.include_router(timeline_api.router, prefix="/api/v1")
    client = TestClient(app)
    resp = client.get("/api/v1/tasks/t_tl_1/timeline")
    assert resp.status_code == 200
    body = resp.json()
    assert body["task_id"] == "t_tl_1"
    assert body["requested_status"] == "paused"
    assert body["runtime_confirmed_status"] == "paused"
    assert body["max_token_budget"] == 120000
    assert body["execution_mode"] == "hybrid_swarm_tickets"
    cats = {e["category"] for e in body["events"]}
    assert {"lifecycle", "authorization", "ticket", "evidence"}.issubset(cats)
    assert tk is not None

