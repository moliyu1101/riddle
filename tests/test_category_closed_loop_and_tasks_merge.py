"""四大分类（Web/API · 移动APP · 微信小程序 · 固件与网络设备）逆向、测绘范围人工确权与智能体复现集成测试。"""
from __future__ import annotations

import io
import json
import sqlite3
import tarfile
from pathlib import Path
from unittest.mock import patch

from app.engines.base import EngineResult
from app.fusion.task_archive import (
    archive_task_to_store,
    list_stored_task_archives,
    restore_stored_task_archive,
)
from app.fusion.task_drafts import (
    bind_draft_to_task,
    delete_task_template,
    list_task_templates,
    stage_task_attachment,
    upsert_task_template,
)
from app.tools.custom_tools import build_custom_tool_schemas, upsert_custom_tool
from app.tools.firmware_auditor import (
    audit_firmware_bytes,
    confirm_task_scope_candidates,
    list_task_scope_candidates,
    query_cyberspace_candidates_sync,
    synthesize_device_fingerprint,
)
from app.tools.program_profile import normalize_program_profile


def _init_minimal_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY,
                name TEXT,
                status TEXT,
                src_type TEXT,
                track_mode TEXT,
                target_source TEXT,
                manual_targets TEXT,
                program_profile TEXT
            );
            CREATE TABLE targets (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                url TEXT,
                host TEXT,
                source TEXT,
                priority_score REAL,
                priority_reason TEXT,
                status TEXT,
                verdict TEXT,
                retry_count INTEGER,
                created_at TEXT
            );
            CREATE TABLE exploration_intents (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                parent_intent_id TEXT,
                anchor_finding_id TEXT,
                target_url TEXT,
                host TEXT,
                dimension TEXT,
                title TEXT,
                hypothesis TEXT,
                directive TEXT,
                priority REAL,
                state TEXT,
                assigned_worker TEXT,
                attempt_count INTEGER,
                result_summary TEXT,
                facts TEXT,
                reflection TEXT,
                created_at TEXT,
                updated_at TEXT
            );
            CREATE TABLE findings (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                target_id TEXT,
                title TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _build_synthetic_firmware_tar_gz() -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        html = (
            b"<html><head><title>AC1200 Smart Gateway Console</title></head>"
            b"<body>Server: GoAhead-Webs/2.5.0 <a href='/goform/getSysStatus'>Status</a></body></html>"
        )
        ti = tarfile.TarInfo("www/index.asp")
        ti.size = len(html)
        tf.addfile(ti, io.BytesIO(html))

        cgi_sh = b"#!/bin/sh\n# route /cgi-bin/diag_info.cgi\ndoSystemCmd($1)\n"
        ti2 = tarfile.TarInfo("www/cgi-bin/diag_info.cgi")
        ti2.size = len(cgi_sh)
        tf.addfile(ti2, io.BytesIO(cgi_sh))
    return tar_buf.getvalue()


def test_firmware_device_unified_category_and_multi_engine_queries() -> None:
    # legacy firmware / net_device values normalize cleanly to firmware_device, dry_run defaults to False
    prof = normalize_program_profile({"task_category": "firmware"})
    assert prof["task_category"] == "firmware_device"
    assert prof["dry_run"] is False

    fw_bytes = _build_synthetic_firmware_tar_gz()
    res = audit_firmware_bytes(fw_bytes, filename="ac1200_v2.1.tar.gz", vendor_hint="DemoNet")
    assert res["ok"] is True
    assert "GoAhead" in res["web_servers"]
    assert "AC1200 Smart Gateway Console" in res["fingerprints"]["titles"]
    assert "/goform/getSysStatus" in res["discovered_routes"]
    assert any(rp["kind"] == "command_exec_sink" for rp in res["review_points"])

    queries = res["queries_by_engine"]
    assert 'title="AC1200 Smart Gateway Console"' in queries["fofa"]
    assert "AC1200 Smart Gateway Console" in queries["quake"]
    assert "web.title" in queries["hunter"]
    assert "http.title" in queries["shodan"]

    syn = synthesize_device_fingerprint({
        "preset_id": "sslvpn_portal",
        "vendor": "AcmeSec",
        "model": "SSL-GW500",
        "port": "8443",
    })
    assert syn["ok"] is True
    assert "SSL-GW500" in syn["fofa_query"]


def test_firmware_reverse_scope_confirmation_gate_and_reproduction_intents(tmp_path: Path) -> None:
    """验证：逆向提取指纹 -> 测绘检索候选列表（未确认前不入队不测试） -> 用户勾选确认范围 -> 锁定白名单并派发完整复现验证意图。"""
    db_file = tmp_path / "scope_gate.db"
    _init_minimal_db(db_file)

    conn = sqlite3.connect(str(db_file))
    conn.execute(
        "INSERT INTO tasks (id, name, status, src_type, track_mode, target_source, manual_targets, program_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("tk_fw_1", "固件与设备逆向挖掘", "created", "enterprise", "hybrid", "manual", "[]", '{"task_category":"firmware_device"}'),
    )
    conn.commit()
    conn.close()

    staged = stage_task_attachment(
        _build_synthetic_firmware_tar_gz(),
        filename="router_fw.tar.gz",
        draft_id="draft_fw_gate",
        category_hint="firmware_device",
        db_path=db_file,
    )
    assert staged["ok"] is True
    assert staged["kind"] == "firmware"

    fake_engine_res = EngineResult(
        size=2,
        fields=["host", "ip", "port", "title", "domain", "org", "protocol"],
        results=[
            ["http://203.0.113.10:8080", "203.0.113.10", "8080", "AC1200 Smart Gateway Console", "gw1.example.com", "AuthorizedOrg", "http"],
            ["http://198.51.100.22:8080", "198.51.100.22", "8080", "AC1200 Smart Gateway Console", "other.org", "OutOfScopeOrg", "http"],
        ],
    )

    with (
        patch("app.engines.sync.engine_search_sync", return_value=fake_engine_res),
        patch("app.settings_service.resolve_engine_key", return_value="test_fofa_key"),
    ):
        cand_res = query_cyberspace_candidates_sync(staged["synthesized_queries"]["fofa"], engine_name="fofa")
        assert cand_res["ok"] is True
        assert cand_res["count"] == 2

        # 尚未人工勾选范围时：暂存进待确认池，绝不直接入队 targets
        bind_res = bind_draft_to_task(
            "tk_fw_1",
            draft_id="draft_fw_gate",
            task_category="firmware_device",
            stage_cyberspace_candidates=True,
            cyberspace_engine="fofa",
            cyberspace_query=staged["synthesized_queries"]["fofa"],
            verify_paths=staged["verify_paths"],
            db_path=db_file,
        )
        assert bind_res["ok"] is True
        assert bind_res["pending_scope_candidates"] == 2

        conn = sqlite3.connect(str(db_file))
        queued_before = conn.execute("SELECT COUNT(*) FROM targets WHERE task_id = 'tk_fw_1'").fetchone()[0]
        conn.close()
        assert queued_before == 0

        summary = list_task_scope_candidates("", db_path=db_file)
        assert summary["pending_by_task"]["tk_fw_1"] == 2

        # 用户仅勾选确认第 1 台授权设备（排除第 2 台域外资产）
        conf = confirm_task_scope_candidates(
            "tk_fw_1",
            ["http://203.0.113.10:8080"],
            verify_paths=staged["verify_paths"],
            reverse_summary=staged["summary"],
            db_path=db_file,
        )
        assert conf["ok"] is True
        assert conf["confirmed_count"] == 1
        assert conf["queued_targets"] == 1
        assert conf["seeded_intents"] == 1

        conn = sqlite3.connect(str(db_file))
        conn.row_factory = sqlite3.Row
        t_rows = conn.execute("SELECT url, status FROM targets WHERE task_id = 'tk_fw_1'").fetchall()
        assert len(t_rows) == 1
        assert t_rows[0]["url"] == "http://203.0.113.10:8080"
        assert t_rows[0]["status"] == "queued"

        tk_row = conn.execute("SELECT program_profile FROM tasks WHERE id = 'tk_fw_1'").fetchone()
        prof_after = json.loads(tk_row["program_profile"])
        assert prof_after["allowed_hosts"] == ["203.0.113.10"]

        intent_row = conn.execute("SELECT dimension, directive FROM exploration_intents WHERE task_id = 'tk_fw_1'").fetchone()
        assert intent_row["dimension"] == "injection_rce"
        assert "不局限于只读探活" in intent_row["directive"]
        conn.close()


def test_task_archive_store_templates_and_scoped_custom_tools(tmp_path: Path) -> None:
    db_file = tmp_path / "store.db"
    _init_minimal_db(db_file)
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        "INSERT INTO tasks (id, name, status, src_type, track_mode, target_source, manual_targets, program_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("tk_arch_1", "待归档任务", "stopped", "enterprise", "hybrid", "manual", '["https://example.com"]', "{}"),
    )
    conn.commit()
    conn.close()

    arch = archive_task_to_store("tk_arch_1", remove_active=True, db_path=db_file)
    assert arch["ok"] is True
    arch_id = arch["archive"]["id"]
    assert len(list_stored_task_archives(db_path=db_file)) == 1

    restored = restore_stored_task_archive(arch_id, delete_archive_after=True, db_path=db_file)
    assert restored["ok"] is True
    assert list_stored_task_archives(db_path=db_file) == []

    tpl = upsert_task_template(
        {"name": "测试固件设备模板", "config": {"task_category": "firmware_device"}},
        db_path=db_file,
    )
    all_tpls = list_task_templates(db_path=db_file)
    assert all("闭环" not in t["name"] for t in all_tpls)
    assert delete_task_template(tpl["id"], db_path=db_file)["ok"] is True

    upsert_custom_tool(
        {
            "name": "probe_a",
            "description": "探测 A",
            "exec_kind": "http_template",
            "template_spec": {"method": "GET", "url": "{{base}}/a"},
        },
        db_path=db_file,
    )
    scoped = build_custom_tool_schemas(only_names=["probe_a"], db_path=db_file)
    assert len(scoped) == 1
    assert scoped[0]["function"]["name"] == "custom_probe_a"


def test_autonomous_multi_agent_reverse_and_cyberspace_pipeline(tmp_path: Path) -> None:
    """端到端验证：
    1) 移动 APP 任务不填资产清单、仅挂载延迟解包 APK -> reverse_agent 自动解包并将服务端加入 Target 清单 -> 直接进入 ready；
    2) 固件与网络设备任务挂载延迟解包固件 -> reverse_agent 逆向提取指纹 -> cyberspace_scout 自动测绘 -> 任务暂停汇报候选列表 -> 用户确认范围后进入 ready 继续验证。
    """
    import asyncio
    import zipfile
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.db.models import Base, ExplorationIntent, Target, Task
    from app.orchestrator.category_pipeline import run_autonomous_category_stage

    db_file = tmp_path / "auto_pipeline.db"

    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.demo.shop" android:debuggable="true"/>')
        zf.writestr(
            "classes.dex",
            "https://api.shop-demo.corp.local/api/v2/orders\n/api/v2/user/profile\n",
        )
    apk_bytes = apk_buf.getvalue()

    class _DummyRunner:
        def __init__(self) -> None:
            self.logs: list[tuple[str, str, str]] = []
            self.paused_reasons: list[str] = []

        async def _log(self, _session: object, agent: str, kind: str, message: str, **_kw: object) -> None:
            self.logs.append((agent, kind, message))

        async def pause(self, reason: str = "") -> None:
            self.paused_reasons.append(reason)

    async def _run() -> None:
        eng = create_async_engine(f"sqlite+aiosqlite:///{db_file}", future=True)
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)

        try:
            # --- Case A: 移动 APP 自动逆向入队 ---
            staged_apk = stage_task_attachment(
                apk_bytes,
                filename="shop_client.apk",
                draft_id="draft_auto_apk",
                category_hint="mobile_app",
                defer_reverse=True,
                db_path=db_file,
            )
            assert staged_apk["ok"] is True
            assert staged_apk["deferred"] is True
            assert staged_apk["extracted_targets"] == []

            async with maker() as session:
                app_task = Task(
                    id="tk_auto_apk",
                    name="商城APP自动化测试",
                    status="running",
                    src_type="enterprise",
                    track_mode="hybrid",
                    target_source="manual",
                    manual_targets=[],
                    program_profile={"task_category": "mobile_app", "category_meta": {"pipeline_stage": "init"}},
                )
                session.add(app_task)
                await session.commit()

            bind_draft_to_task("tk_auto_apk", draft_id="draft_auto_apk", task_category="mobile_app", db_path=db_file)

            runner_a = _DummyRunner()
            async with maker() as session:
                tk_a = await session.get(Task, "tk_auto_apk")
                assert tk_a is not None
                paused = await run_autonomous_category_stage(runner_a, session, tk_a, db_path=db_file)
                assert paused is False
                assert tk_a.program_profile["category_meta"]["pipeline_stage"] == "ready"
                assert "https://api.shop-demo.corp.local" in (tk_a.manual_targets or [])

                q_targets = (
                    await session.execute(select(Target).where(Target.task_id == "tk_auto_apk"))
                ).scalars().all()
                assert any(t.url == "https://api.shop-demo.corp.local" and t.status == "queued" for t in q_targets)

                q_intents = (
                    await session.execute(select(ExplorationIntent).where(ExplorationIntent.task_id == "tk_auto_apk"))
                ).scalars().all()
                assert len(q_intents) >= 1
                assert any(ag == "reverse_agent" and kd == "reverse_done" for ag, kd, _ in runner_a.logs)

            # --- Case B: 固件与网络设备 -> 先逆向 -> 再自动测绘 -> 任务内汇报暂停 -> 确认范围后继续 ---
            staged_fw = stage_task_attachment(
                _build_synthetic_firmware_tar_gz(),
                filename="gw_fw_v2.tar.gz",
                draft_id="draft_auto_fw",
                category_hint="firmware_device",
                defer_reverse=True,
                db_path=db_file,
            )
            assert staged_fw["ok"] is True
            assert staged_fw["deferred"] is True

            async with maker() as session:
                fw_task = Task(
                    id="tk_auto_fw",
                    name="网关固件自动化挖掘",
                    status="running",
                    src_type="enterprise",
                    track_mode="hybrid",
                    target_source="manual",
                    engine="fofa",
                    manual_targets=[],
                    program_profile={"task_category": "firmware_device", "category_meta": {"pipeline_stage": "init"}},
                )
                session.add(fw_task)
                await session.commit()

            bind_draft_to_task("tk_auto_fw", draft_id="draft_auto_fw", task_category="firmware_device", db_path=db_file)

            fake_cy = EngineResult(
                size=2,
                fields=["host", "ip", "port", "title", "domain", "org", "protocol"],
                results=[
                    ["http://203.0.113.55:8080", "203.0.113.55", "8080", "AC1200 Smart Gateway Console", "", "LabNet", "http"],
                    ["http://198.51.100.88:8080", "198.51.100.88", "8080", "AC1200 Smart Gateway Console", "", "OtherNet", "http"],
                ],
            )
            runner_b = _DummyRunner()
            with (
                patch("app.engines.sync.engine_search_sync", return_value=fake_cy),
                patch("app.settings_service.resolve_engine_key", return_value="test_fofa_key"),
            ):
                async with maker() as session:
                    tk_b = await session.get(Task, "tk_auto_fw")
                    assert tk_b is not None
                    paused_fw = await run_autonomous_category_stage(runner_b, session, tk_b, db_path=db_file)
                    assert paused_fw is True
                    assert tk_b.status == "paused"
                    assert tk_b.program_profile["category_meta"]["pipeline_stage"] == "awaiting_scope_confirm"
                    assert "AC1200 Smart Gateway Console" in tk_b.fofa_query

                    pre_targets = (
                        await session.execute(select(Target).where(Target.task_id == "tk_auto_fw"))
                    ).scalars().all()
                    assert len(pre_targets) == 0

            cands = list_task_scope_candidates("tk_auto_fw", db_path=db_file)
            assert len(cands["items"]) == 2
            assert any(ag == "cyberspace_scout" and kd == "awaiting_scope_confirm" for ag, kd, _ in runner_b.logs)

            # 用户在任务中确认第 1 台设备范围
            conf = confirm_task_scope_candidates("tk_auto_fw", ["http://203.0.113.55:8080"], db_path=db_file)
            assert conf["ok"] is True
            assert conf["confirmed_count"] == 1

            async with maker() as session:
                tk_b2 = await session.get(Task, "tk_auto_fw")
                assert tk_b2 is not None
                tk_b2.status = "running"
                await session.commit()
                paused_after = await run_autonomous_category_stage(runner_b, session, tk_b2, db_path=db_file)
                assert paused_after is False
                post_targets = (
                    await session.execute(select(Target).where(Target.task_id == "tk_auto_fw"))
                ).scalars().all()
                assert len(post_targets) == 1
                assert post_targets[0].url == "http://203.0.113.55:8080"
        finally:
            await eng.dispose()

    asyncio.run(_run())
