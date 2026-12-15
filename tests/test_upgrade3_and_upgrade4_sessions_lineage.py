from __future__ import annotations

import io
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.db.models import ExplorationIntent, Finding, Review, Target, Task, TaskEvent
from app.db.session import SessionLocal
from app.llm import health as llm_health
from app.main import app


def test_llm_presets_and_cooldown_countdown_reset():
    with TestClient(app) as client:
        presets_resp = client.get("/api/settings/llm-presets")
        assert presets_resp.status_code == 200
        preset_ids = {p["id"] for p in presets_resp.json()["presets"]}
        for expected in ("deepseek", "anthropic", "openai", "openrouter", "siliconflow", "dashscope", "ollama"):
            assert expected in preset_ids

        # Trigger cooldown on a synthetic provider and verify cooldown_remaining_sec > 0
        test_url = "https://mock-cooldown.example/v1"
        test_model = "mock-v1"
        ref = llm_health.provider_ref(test_url, test_model, "sk-test", "openai_chat")
        for _ in range(6):
            llm_health.mark_provider_failed(test_url, test_model, "rate limited", "sk-test", "openai_chat")

        snap = llm_health.snapshot()
        assert ref in snap
        assert snap[ref]["status"] == "cooldown"
        assert snap[ref]["cooldown_remaining_sec"] > 0

        reset_resp = client.post("/api/settings/provider-health-reset", json={"health_ref": ref})
        assert reset_resp.status_code == 200
        assert reset_resp.json()["cleared"] == 1
        assert ref not in llm_health.snapshot()


def test_task_sessions_workspace_model_switch_and_finding_lineage(tmp_path: Path):
    # Create a synthetic APK/ZIP sample to attach to the task
    sample_apk = tmp_path / "demo_client.apk"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='com.demo.app'/>")
        zf.writestr("assets/config.json", '{"api_base": "https://api.demo.example"}')
    sample_apk.write_bytes(buf.getvalue())

    task_id = f"t_up34_{uuid.uuid4().hex[:10]}"
    target_id = f"tg_{uuid.uuid4().hex[:10]}"
    finding_id = f"fd_{uuid.uuid4().hex[:10]}"
    intent_id = f"it_{uuid.uuid4().hex[:10]}"

    with TestClient(app) as client:
        # Seed Task + Target + Intent + TaskEvents + Finding
        import asyncio

        async def _seed():
            now = datetime.now(timezone.utc)
            async with SessionLocal() as s:
                s.add(
                    Task(
                        id=task_id,
                        name="升级三四联调任务",
                        status="paused",
                        src_type="enterprise",
                        track_mode="hybrid",
                        target_source="manual",
                        manual_targets=["https://api.demo.example"],
                        program_profile={
                            "task_category": "mobile_app",
                            "task_brief": "验证客户端解包与接口越权",
                            "category_meta": {
                                "pipeline_stage": "ready",
                                "staged_files": [
                                    {
                                        "attachment_id": "att_1",
                                        "filename": "demo_client.apk",
                                        "kind": "apk",
                                        "size_bytes": sample_apk.stat().st_size,
                                        "staged_path": str(sample_apk),
                                        "summary": "提取到 https://api.demo.example",
                                        "discovered_urls": ["https://api.demo.example/v1/users"],
                                    }
                                ],
                            },
                        },
                        created_at=now,
                    )
                )
                await s.flush()
                s.add(
                    Target(
                        id=target_id,
                        task_id=task_id,
                        url="https://api.demo.example",
                        host="api.demo.example",
                        title="Demo API Gateway",
                        org="Demo Corp",
                        status="done",
                        priority_score=88.0,
                        created_at=now,
                    )
                )
                await s.flush()
                s.add(
                    ExplorationIntent(
                        id=intent_id,
                        task_id=task_id,
                        host="api.demo.example",
                        target_url="https://api.demo.example/v1/users",
                        dimension="authz_idor",
                        title="验证 /v1/users 未授权与越权访问",
                        hypothesis="客户端未校验角色即可读取用户列表",
                        directive="测试 GET/PUT /v1/users 未授权与越权访问",
                        priority=90,
                        state="done",
                        facts=[],
                        reflection={},
                        created_at=now,
                        updated_at=now,
                    )
                )
                s.add(
                    TaskEvent(
                        task_id=task_id,
                        agent="worker",
                        kind="worker_thought",
                        level="info",
                        message="准备请求 /v1/users 验证未授权读取",
                        payload={"target_id": target_id, "round": 1, "text": "先发送无凭证基线请求核对响应"},
                        ts=now,
                    )
                )
                s.add(
                    TaskEvent(
                        task_id=task_id,
                        agent="worker",
                        kind="tool_http",
                        level="info",
                        message="GET https://api.demo.example/v1/users -> 200",
                        payload={
                            "target_id": target_id,
                            "tool": "http_request",
                            "method": "GET",
                            "url": "https://api.demo.example/v1/users",
                            "round": 1,
                        },
                        ts=now,
                    )
                )
                s.add(
                    Finding(
                        id=finding_id,
                        task_id=task_id,
                        target_id=target_id,
                        vuln_type="未授权访问",
                        title="用户列表接口未授权访问",
                        severity_claimed="高危",
                        target_url="https://api.demo.example/v1/users",
                        description="无需鉴权即可读取用户敏感列表。",
                        steps=["请求 GET /v1/users", "返回 HTTP 200 与用户记录"],
                        poc="curl -i https://api.demo.example/v1/users",
                        raw_request="GET /v1/users HTTP/1.1\r\nHost: api.demo.example\r\n\r\n",
                        raw_response='HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"users":[{"id":1}]}',
                        status="reviewed",
                        created_at=now,
                    )
                )
                await s.flush()
                s.add(
                    Review(
                        id=f"rv_{uuid.uuid4().hex[:10]}",
                        finding_id=finding_id,
                        task_id=task_id,
                        verdict="accepted",
                        confidence="confirmed",
                        severity_final="高危",
                        score=85.0,
                        in_scope=True,
                        is_duplicate=False,
                        reproduced=True,
                        reviewed_at=now,
                    )
                )
                await s.commit()

        try:
            asyncio.run(_seed())

            # 1. Multi-Agent Sessions Overview (including concurrent first-load safety) & Worker Stream Detail
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(client.get, f"/api/hub/tasks/{task_id}/sessions")
                f2 = pool.submit(client.get, f"/api/hub/tasks/{task_id}/sessions")
                r1, r2 = f1.result(), f2.result()
            assert r1.status_code == 200 and r2.status_code == 200
            ov = r1.json()
            assert ov["ok"] is True
            session_keys = {x["key"] for x in ov["sessions"]}
            assert {"lead", "planner", "reverse", "audit"}.issubset(session_keys)
            assert len(ov["workers"]) == 1
            assert ov["workers"][0]["key"] == f"worker:{target_id}"
            assert ov["workers"][0]["findings_count"] == 1

            w_detail = client.get(f"/api/hub/tasks/{task_id}/sessions/worker:{target_id}/detail")
            assert w_detail.status_code == 200
            step_types = {st["step_type"] for st in w_detail.json()["steps"]}
            assert {"thought", "tool_use", "finding"}.issubset(step_types)

            # 2. Steer Worker Session -> queues high-priority intent + directive event
            steer_resp = client.post(
                f"/api/hub/tasks/{task_id}/sessions/steer",
                json={"session_key": f"worker:{target_id}", "message": "继续测试 PUT /v1/users/1 越权修改"},
            )
            assert steer_resp.status_code == 200
            assert steer_resp.json()["ok"] is True

            # 3. Live Task Model Hot-Switch
            sw_resp = client.put(
                f"/api/hub/tasks/{task_id}/model",
                json={"inherit_global": False, "model": "claude-sonnet-4-5", "protocol": "anthropic_messages"},
            )
            assert sw_resp.status_code == 200
            assert sw_resp.json()["model_info"]["current_model"] == "claude-sonnet-4-5"
            assert sw_resp.json()["model_info"]["inherit_global"] is False

            # 4. Task Workspace Tree & Unpacked APK File Preview + Traversal Guard
            ws_resp = client.get(f"/api/hub/tasks/{task_id}/workspace")
            assert ws_resp.status_code == 200
            ws_paths = {e["path"] for e in ws_resp.json()["entries"]}
            assert "task_manifest.json" in ws_paths
            assert "attachments/demo_client/assets/config.json" in ws_paths

            f_resp = client.get(
                f"/api/hub/tasks/{task_id}/workspace/file",
                params={"path": "attachments/demo_client/assets/config.json"},
            )
            assert f_resp.status_code == 200
            assert "api.demo.example" in f_resp.json()["content"]

            bad_resp = client.get(
                f"/api/hub/tasks/{task_id}/workspace/file",
                params={"path": "../../etc/passwd"},
            )
            assert bad_resp.status_code == 403

            # 5. Finding 4-Stage Lineage Chain
            lin_resp = client.get(f"/api/hub/findings/{finding_id}/lineage")
            assert lin_resp.status_code == 200
            lin = lin_resp.json()
            assert lin["asset"]["host"] == "api.demo.example"
            assert lin["intent_session"]["dimension"] == "authz_idor"
            assert lin["intent_session"]["session_key"] == f"worker:{target_id}"
            assert len(lin["tool_calls"]) >= 1
            assert lin["traffic"]["proof"] is not None
        finally:
            import shutil
            from sqlalchemy import delete
            from app.db.models import ChatConversation

            async def _cleanup():
                async with SessionLocal() as s:
                    await s.execute(delete(Review).where(Review.task_id == task_id))
                    await s.execute(delete(Finding).where(Finding.task_id == task_id))
                    await s.execute(delete(TaskEvent).where(TaskEvent.task_id == task_id))
                    await s.execute(delete(ExplorationIntent).where(ExplorationIntent.task_id == task_id))
                    await s.execute(delete(Target).where(Target.task_id == task_id))
                    await s.execute(delete(Task).where(Task.id == task_id))
                    await s.execute(delete(ChatConversation).where(ChatConversation.id == f"task_lead_{task_id[:24]}"))
                    await s.commit()

            asyncio.run(_cleanup())
            ws_dir = Path("data") / "workspaces" / task_id
            if ws_dir.exists():
                shutil.rmtree(ws_dir, ignore_errors=True)
        assert lin["regression"] is not None
