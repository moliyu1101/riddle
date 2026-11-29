"""Phase P1 双图实时读写闭环、异步后台作业池、被动敏感扫描、契约/小程序审计与 OOB 验证器全链路测试。"""
from __future__ import annotations

import io
import json
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agents.planner import plan_next_intents
from app.db.models import Base, ExplorationIntent, FusionGraphEdge, FusionGraphNode, FusionTraffic, GlobalAsset, Task
from app.main import app
from app.tools.contract_auditor import audit_api_contracts
from app.tools.executor import ToolExecutor
from app.tools.miniprogram_auditor import audit_miniprogram_bytes
from app.tools.oob_verifier import check_oob_interactions, generate_oob_token, record_oob_interaction
from app.tools.output_guard import ToolOutputLedger
from app.tools.passive_scanner import scan_passive_sensitive
from app.schemas import Finding as FindingSchema


def _build_synthetic_wxapkg(files: dict[str, bytes]) -> bytes:
    """按标准 .wxapkg 大端二进制格式打包测试文件树。"""
    index_parts: list[bytes] = []
    encoded_items: list[tuple[bytes, bytes]] = []
    for name, content in files.items():
        nb = name.encode("utf-8")
        encoded_items.append((nb, content))

    # 计算索引区总长度：4字节文件数 + 每项(4字节名长 + 名 + 4字节offset + 4字节size)
    index_len = 4 + sum(4 + len(nb) + 8 for nb, _ in encoded_items)
    body_offset_start = 14 + index_len
    body_parts: list[bytes] = []
    cur_offset = body_offset_start

    index_parts.append(struct.pack(">I", len(encoded_items)))
    for nb, content in encoded_items:
        index_parts.append(struct.pack(">I", len(nb)))
        index_parts.append(nb)
        index_parts.append(struct.pack(">II", cur_offset, len(content)))
        body_parts.append(content)
        cur_offset += len(content)

    index_blob = b"".join(index_parts)
    body_blob = b"".join(body_parts)
    header = struct.pack(">BIIIB", 0xBE, 0, len(index_blob), len(body_blob), 0xED)
    return header + index_blob + body_blob


@pytest.mark.asyncio
async def test_dual_graph_realtime_writeback_and_2d_asset_dimension_planner(tmp_path):
    db_file = tmp_path / "p1_graph.db"
    sync_eng = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_eng)
    sync_eng.dispose()

    async_eng = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    factory = async_sessionmaker(async_eng, expire_on_commit=False)

    async with factory() as session:
        task = Task(
            name="P1 双图实时闭环验收",
            src_type="enterprise",
            track_mode="deep_pentest",
            target_source="manual",
            manual_targets=["https://portal.alpha.example.com"],
            status="running",
        )
        session.add(task)
        await session.commit()
        await session.refresh(task)
        task_id = task.id

        # 初始第 1 轮规划：仅包含根资产 portal.alpha.example.com，把意图全部标为 done
        res1 = await plan_next_intents(session, task, llm=None)
        await session.commit()
        assert res1["added"] >= 2
        intents = (await session.execute(select(ExplorationIntent).where(ExplorationIntent.task_id == task_id))).scalars().all()
        first_intent_id = intents[0].id
        for it in intents:
            it.state = "done"
        await session.commit()

    # Worker 执行期实时调用 upsert_assets 写入新发现的子域 api-gw.alpha.example.com（并自动拦截域外第三方）
    ex = ToolExecutor("https://portal.alpha.example.com", work_dir=str(tmp_path / "work"), task_id=task_id)
    ex.db_path_override = str(db_file)
    ex.intent_id = first_intent_id

    up_res = ex.upsert_assets(
        [
            {
                "url": "https://api-gw.alpha.example.com/v2/org/tree?deptId=1",
                "method": "GET",
                "technologies": ["Spring/Java"],
                "auth_required": False,
            },
            {
                "url": "https://analytics.foreign-tracker.org/collect.js",
                "method": "GET",
            },
        ]
    )
    assert up_res["ok"] is True
    assert up_res["skipped_foreign"] == 1
    assert up_res["inserted"]["subdomain"] >= 1
    assert up_res["inserted"]["endpoint"] >= 1

    # Worker 实时调用 record_fact 写入已证实事实节点与关联边
    fact_res = ex.record_fact(
        "网关 /v2/org/* 未开启鉴权过滤器，可直接枚举部门编号",
        category="auth_rule",
        target_url="https://api-gw.alpha.example.com/v2/org/tree",
        dimension="unauth_exposure",
        evidence="HTTP 200 返回完整部门树 JSON",
    )
    assert fact_res["ok"] is True
    assert fact_res["persisted_to_graph"] is True
    assert any("auth_rule" in c for c in ex._cognition["confirmed"])

    async with factory() as session:
        ga_hosts = (await session.execute(select(GlobalAsset.host).where(GlobalAsset.asset_type == "subdomain"))).scalars().all()
        assert "api-gw.alpha.example.com" in ga_hosts
        assert "analytics.foreign-tracker.org" not in ga_hosts

        fnodes = (await session.execute(select(FusionGraphNode).where(FusionGraphNode.task_id == task_id))).scalars().all()
        fedges = (await session.execute(select(FusionGraphEdge).where(FusionGraphEdge.task_id == task_id))).scalars().all()
        assert any(n.kind == "fact" for n in fnodes)
        assert any(e.kind == "covers" for e in fedges)
        assert any(e.kind == "yields" for e in fedges)

        # 第 2 轮唤醒 Planner：自动识别新入图子域 api-gw.alpha.example.com 的未覆盖单元格并补单！
        task_reloaded = await session.get(Task, task_id)
        res2 = await plan_next_intents(session, task_reloaded, llm=None)
        await session.commit()
        am = res2["coverage_matrix"]["asset_matrix"]
        assert "api-gw.alpha.example.com" in am["hosts"]
        assert len(am["rows"]) >= 2
        assert res2["added"] >= 1

    await async_eng.dispose()


def test_async_background_job_lifecycle_and_safety_guard(tmp_path):
    ex = ToolExecutor(
        "https://demo.example.com",
        work_dir=str(tmp_path),
        task_id="task_jobs_01",
        guard_ops=["db_delete", "dos"],
    )

    # 破坏性命令必须被后台作业池同样硬拦截
    blocked = ex.job_start("sqlmap -u https://demo.example.com --os-shell && rm -rf /")
    assert blocked["ok"] is False and blocked.get("blocked") is True

    # 正常后台作业增量输出与完成收敛
    py_exe = sys.executable.replace("\\", "/")
    started = ex.job_start(
        f'"{py_exe}" -c "import time; print(\'STEP_ONE_READY\', flush=True); time.sleep(0.2); print(\'STEP_TWO_DONE\', flush=True)"',
        label="async_probe",
        timeout=30,
    )
    assert started["ok"] is True
    jid = started["job_id"]

    deadline = time.time() + 8.0
    while time.time() < deadline:
        st = ex.job_status(jid)
        if st["state"] != "running":
            break
        time.sleep(0.1)

    out1 = ex.job_output(jid, offset=0, max_chars=12)
    assert out1["ok"] is True
    assert len(out1["stdout"]) <= 12
    out2 = ex.job_output(jid, offset=out1["next_offset"], max_chars=4000)
    combined = out1["stdout"] + out2["stdout"]
    assert "STEP_ONE_READY" in combined and "STEP_TWO_DONE" in combined
    assert out2["eof"] is True

    # 长耗时后台作业主动终止
    long_job = ex.job_start(f'"{py_exe}" -c "import time; time.sleep(30)"', label="sleeper")
    assert long_job["ok"] is True
    stopped = ex.job_stop(long_job["job_id"])
    assert stopped["ok"] is True and stopped["state"] == "stopped"


def test_passive_sensitive_scanner_and_realtime_traffic_capture(tmp_path):
    raw_leak_body = json.dumps(
        {
            "aliyun_ak": "LTAI5t8x9ABCDEFGH123456",
            "db": "jdbc:mysql://10.20.30.40:3306/prod_users?user=root",
            "internal_gw": "http://192.168.10.25:8080/actuator/env",
            "phones": ["13800138001", "13912345678", "18688889999"],
            "idcards": ["11010119900307123X", "310104199208154321"],
        }
    )
    alerts = scan_passive_sensitive(raw_leak_body, url="https://oa.example.com/api/debug/env")
    kinds = {a["kind"] for a in alerts}
    assert {"cloud_access_key", "connection_uri", "pii_mobile_bulk", "pii_idcard_bulk", "internal_endpoint"} <= kinds
    # 严禁暴露完整明文 AK 或完整身份证
    dumped = json.dumps(alerts, ensure_ascii=False)
    assert "LTAI5t8x9ABCDEFGH123456" not in dumped
    assert "11010119900307123X" not in dumped

    # 验证 http_request 命中敏感泄露时自动落入 SQLite fusion_traffic
    db_file = tmp_path / "traffic_p1.db"
    sync_eng = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_eng)

    class _LeakHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw_leak_body.encode("utf-8"))

    srv = HTTPServer(("127.0.0.1", 0), _LeakHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ex = ToolExecutor(f"http://127.0.0.1:{port}", work_dir=str(tmp_path / "w"), task_id="task_tr_01")
        ex.db_path_override = str(db_file)
        resp = ex.http_request(f"http://127.0.0.1:{port}/api/debug/env")
        assert resp["ok"] is True
        assert len(resp.get("passive_alerts") or []) >= 4

        from sqlalchemy.orm import Session

        with Session(sync_eng) as s:
            rows = s.scalars(select(FusionTraffic).where(FusionTraffic.task_id == "task_tr_01")).all()
            assert len(rows) == 1
            assert "被动敏感命中" in (rows[0].notes or "")
    finally:
        srv.shutdown()
        sync_eng.dispose()


def test_openapi_sourcemap_and_wxapkg_auditors_with_graph_writeback(tmp_path):
    db_file = tmp_path / "contracts.db"
    sync_eng = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_eng)
    sync_eng.dispose()

    # 1. OpenAPI 3.0 契约审计（全局鉴权 + 局部免鉴权接口识别）
    openapi_doc = {
        "openapi": "3.0.1",
        "info": {"title": "Payment Gateway API", "version": "1.0"},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/v1/orders": {
                "get": {
                    "summary": "List orders",
                    "parameters": [{"name": "tenantId", "in": "query"}],
                }
            },
            "/api/v1/public/exportUsers": {
                "post": {
                    "summary": "Export user CSV without auth",
                    "security": [],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"properties": {"dept": {"type": "string"}, "format": {"type": "string"}}}
                            }
                        }
                    },
                }
            },
        },
    }
    oa_res = audit_api_contracts(
        url="https://gw.corp.example.com",
        spec_text=json.dumps(openapi_doc),
        task_id="task_c1",
        db_path=db_file,
    )
    assert oa_res["ok"] is True
    assert oa_res["total_endpoints"] == 2
    assert oa_res["unauth_count"] == 1
    assert oa_res["unauth_endpoints"][0]["path"] == "/api/v1/public/exportUsers"
    assert "dept" in oa_res["unauth_endpoints"][0]["params"]
    assert oa_res["asset_writeback"]["total_new"] >= 3

    # 2. SourceMap (.js.map) 审计
    smap_doc = {
        "version": 3,
        "sources": ["webpack:///src/api/admin.ts"],
        "mappings": "AAAA",
        "sourcesContent": [
            """
            import axios from 'axios';
            const ossKey = "LTAI5t9988776655443322";
            export const syncBilling = (id) => axios.post('/api/internal/billing/reconcile', { id });
            """
        ],
    }
    sm_res = audit_api_contracts(
        url="https://fe.corp.example.com/static/js/app.js.map",
        spec_text=json.dumps(smap_doc),
        task_id="task_c1",
        db_path=db_file,
    )
    assert sm_res["ok"] is True
    assert sm_res["contract_type"] == "sourcemap"
    assert any(ep["path"] == "/api/internal/billing/reconcile" for ep in sm_res["endpoints"])
    assert len(sm_res["passive_alerts"]) >= 1

    # 3. 微信小程序 .wxapkg 二进制归档解包与静态审计
    wx_blob = _build_synthetic_wxapkg(
        {
            "/app-config.json": json.dumps({"pages": ["pages/index/index", "pages/admin/audit"]}).encode("utf-8"),
            "/app-service.js": (
                "const cfg = { appSecret: '0123456789abcdef0123456789abcdef' };\n"
                "wx.request({ url: 'https://mp-api.corp.example.com/v2/member/detail?uid=1' });\n"
                "wx.cloud.callFunction({ name: 'getAdminToken', data: {} });\n"
            ).encode("utf-8"),
        }
    )
    wx_res = audit_miniprogram_bytes(wx_blob, filename="corp_mini.wxapkg", task_id="task_c1", db_path=db_file)
    assert wx_res["ok"] is True
    assert wx_res["pages_count"] == 2
    assert "getAdminToken" in wx_res["cloud_functions"]
    assert any("mp-api.corp.example.com" in u for u in wx_res["api_urls"])
    assert any(a["kind"] == "miniprogram_appsecret" for a in wx_res["passive_alerts"])
    assert wx_res["asset_writeback"]["total_new"] >= 2

    # V1MMWX 加密容器头清晰报错诊断
    enc_res = audit_miniprogram_bytes(b"V1MMWX" + b"\x00" * 32)
    assert enc_res["ok"] is False and enc_res.get("encrypted_container") is True


def test_oob_callback_verifier_auth_exemption_and_ledger_provenance(monkeypatch, tmp_path):
    db_file = tmp_path / "oob_test.db"
    monkeypatch.setattr("app.tools.oob_verifier.DB_PATH", db_file)

    # 开启平台访问令牌鉴权：验证 /api/p1/* 受保护，而公开回调 /oob/{token} 免鉴权可接收目标回连！
    monkeypatch.setenv("RIDDLE_API_TOKEN", "riddle-admin-secret-token")

    with TestClient(app) as client:
        # 未带 Token 调用管理接口必须 401
        unauth_create = client.post("/api/p1/oob/tokens", json={"task_id": "t_oob", "label": "ssrf_pdf"})
        assert unauth_create.status_code == 401

        auth_hdr = {"Authorization": "Bearer riddle-admin-secret-token"}
        tok_resp = client.post("/api/p1/oob/tokens", json={"task_id": "t_oob", "label": "ssrf_pdf"}, headers=auth_hdr)
        assert tok_resp.status_code == 200
        tok = tok_resp.json()["token"]

        # 模拟被测目标服务器（无任何平台鉴权头）发起带外 HTTP 回调
        cb_hit = client.get(f"/oob/{tok}/webhook-ping?source=internal-renderer")
        assert cb_hit.status_code == 200 and cb_hit.json() == {"ok": True}

        # 带鉴权查询命中台账
        check_resp = client.get(f"/api/p1/oob/interactions?token={tok}", headers=auth_hdr)
        assert check_resp.status_code == 200
        data = check_resp.json()
        assert data["hit"] is True
        assert data["interaction_count"] == 1
        proof_sha = data["interactions"][0]["proof_sha256"]

        # 验证小程序上传审计端点同样真实可用
        wx_blob = _build_synthetic_wxapkg(
            {"/app-service.js": b"wx.request({ url: 'https://mini.example.com/api/v1/profile' });"}
        )
        mp_resp = client.post(
            "/api/p1/miniprogram/audit",
            files={"file": ("demo.wxapkg", io.BytesIO(wx_blob), "application/octet-stream")},
            data={"task_id": "t_oob"},
            headers=auth_hdr,
        )
        assert mp_resp.status_code == 200
        assert mp_resp.json()["api_urls_count"] == 1

    # ToolOutputLedger 机械回验：引用真实 oob_check 的 proof_sha256 即可通过高危盲 SSRF 出处校验！
    ledger = ToolOutputLedger()
    oob_tool_res = check_oob_interactions(tok, db_path=db_file)
    ledger.record("oob_check", oob_tool_res)

    blind_ssrf = FindingSchema(
        vuln_type="SSRF",
        title="PDF 渲染服务无回显 SSRF 外发内网请求",
        severity_claimed="高危",
        target_url="https://doc.example.com/api/render",
        description="传入回调 URL 后收到目标内网渲染节点真实 HTTP 回连",
        steps=["生成 OOB Token", "调用 /api/render", "oob_check 命中回连"],
        poc=f"curl -X POST https://doc.example.com/api/render -d 'url=http://127.0.0.1/oob/{tok}'",
        raw_request="POST /api/render HTTP/1.1\nHost: doc.example.com",
        raw_response=oob_tool_res["body"],
        evidence={"oob_proof": f"sha256={proof_sha}"},
    )
    chk = ledger.verify_finding_evidence(blind_ssrf, mode="block_high")
    assert chk["verified"] is True
