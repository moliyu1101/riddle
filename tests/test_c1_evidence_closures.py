"""C1 证据链闭环回归：流量正文入库 / 绑定版本与报告 stale / 回归写方法守卫 / 任务级汇总报告。"""
from __future__ import annotations

import io
import json
import sqlite3
import uuid
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine as sync_create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.models import Base, Finding, FusionTraffic, ReportVersion, Task
from app.fusion import docx_report, regression_suite, traffic_ledger


def _now() -> datetime:
    return datetime.now(timezone.utc)


def test_traffic_encode_body_len_and_persist_body(tmp_path: Path):
    db_file = tmp_path / "c1_traffic.db"
    sync_engine = sync_create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()

    encoded = traffic_ledger.encode_exchange(
        {"ok": True, "url": "https://a.example.edu.cn/admin", "status_code": 200,
         "body": "X" * 5000, "raw_request": "GET /admin HTTP/1.1"},
        "https://a.example.edu.cn/admin", "GET", "example.edu.cn",
    )
    assert encoded["body_len"] == 5000
    assert len(encoded["body"]) == traffic_ledger._MAX_HEAD_CHARS
    assert traffic_ledger.persist_traffic_row_sync("T-1", encoded, db_path=db_file) is True
    # 幂等：二次写入返回 False
    assert traffic_ledger.persist_traffic_row_sync("T-1", encoded, db_path=db_file) is False

    conn = sqlite3.connect(str(db_file))
    try:
        body, body_len, ev = conn.execute(
            "SELECT body, body_len, evidence_version FROM fusion_traffic WHERE task_id='T-1'"
        ).fetchone()
    finally:
        conn.close()
    assert body.startswith("XXX") and len(body) == traffic_ledger._MAX_HEAD_CHARS
    assert body_len == 5000 and ev == 0

    # 老 schema（无 body/body_len/evidence_version 列）也能写入，不抛异常
    legacy_db = tmp_path / "c1_legacy.db"
    conn = sqlite3.connect(str(legacy_db))
    try:
        conn.executescript(
            """
            CREATE TABLE fusion_traffic (
                id TEXT PRIMARY KEY, task_id TEXT, finding_id TEXT DEFAULT '', role TEXT,
                method TEXT, url TEXT, status_code INTEGER, request_head TEXT,
                response_head TEXT, body_sha256 TEXT, notes TEXT, created_at TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()
    assert traffic_ledger.persist_traffic_row_sync("T-OLD", encoded, db_path=legacy_db) is True
    conn = sqlite3.connect(str(legacy_db))
    try:
        cnt = conn.execute("SELECT COUNT(*) FROM fusion_traffic WHERE task_id='T-OLD'").fetchone()[0]
    finally:
        conn.close()
    assert cnt == 1


def test_regression_write_method_requires_allow_write(tmp_path: Path):
    db_file = tmp_path / "c1_reg.db"
    finding = {
        "id": "f_post_1",
        "task_id": "t_reg",
        "vuln_type": "文件上传",
        "title": "任意文件上传",
        "severity_claimed": "高危",
        "target_url": "https://up.example.com/api/upload",
        "raw_request": "POST /api/upload HTTP/1.1\r\nHost: up.example.com\r\nContent-Type: multipart/form-data\r\n\r\nfield=x",
        "raw_response": "HTTP/1.1 200 OK\r\n\r\nupload-ok",
        "evidence": {},
    }
    reg = regression_suite.extract_and_upsert_regression(finding, db_path=db_file)
    assert reg is not None

    called: list[str] = []

    def _requester(spec):
        called.append(str(spec.get("method")))
        return 200, {}, "upload-ok"

    # 默认不发送写方法请求：落 not_replayable 且 requester 不被调用
    res = regression_suite.replay_finding_regression(reg["id"], requester=_requester, db_path=db_file)
    assert res["ok"] is True
    assert res["replay"]["status"] == "not_replayable"
    assert called == []

    # 显式 allow_write=True 才真正回放
    res2 = regression_suite.replay_finding_regression(
        reg["id"], requester=_requester, allow_write=True, db_path=db_file,
    )
    assert res2["ok"] is True
    assert called == ["POST"]
    assert res2["replay"]["status"] in ("reproduced", "partial")

    # proof 缺少 URL：not_replayable
    regression_suite.ensure_regression_schema(db_file)
    conn = sqlite3.connect(str(db_file))
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO finding_regressions (id, finding_id, task_id, proof_request, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("reg_nourl", "f_nourl", "t_reg", "{}", now, now),
        )
        conn.commit()
    finally:
        conn.close()
    res3 = regression_suite.replay_finding_regression("reg_nourl", requester=_requester, db_path=db_file)
    assert res3["replay"]["status"] == "not_replayable"


def test_task_report_docx_builds_and_contains_sections():
    findings = [
        {
            "id": "f1", "title": "用户列表接口未授权访问", "vuln_type": "未授权访问",
            "severity": "high", "severity_claimed": "高危", "status": "reviewed",
            "target_url": "https://api.example.com/v1/users", "owner": "示例大学",
            "description": "匿名可读用户列表", "poc": "curl https://api.example.com/v1/users",
            "review_verdict": "accepted",
            "evidence": {"retests": [{"created_at": "2026-12-01", "status": "reproduced",
                                       "status_label": "仍可复现（未修复）", "method": "GET",
                                       "url": "https://api.example.com/v1/users", "notes": "复查仍 200"}]},
            "traffic": [
                {"role": "proof", "method": "GET", "url": "https://api.example.com/v1/users",
                 "status_code": 200, "body_sha256": "a" * 64, "body": '{"users":[{"id":1}]}'},
            ],
        },
        {
            "id": "f2", "title": "管理后台弱口令", "vuln_type": "弱口令", "severity": "critical",
            "severity_claimed": "严重", "status": "pending_review",
            "target_url": "https://admin.example.com/login", "owner": "示例大学",
            "description": "admin/admin123", "poc": "curl -d ...", "review_verdict": "待复审",
            "evidence": {}, "traffic": [],
        },
    ]
    goals_eval = {
        "summary": "1/2 目标达成", "met": [{"title": "未授权读取", "criteria": "200 响应含字段"}],
        "unmet": [{"title": "取得 RCE", "reason": "尚无高危实证"}],
    }
    model = docx_report.build_task_report_model(
        {"name": "示例任务汇总", "status": "idle"}, findings, goals_eval, {"org": "示例大学"},
    )
    assert model["severity_counts"]["high"] == 1 and model["severity_counts"]["critical"] == 1
    assert model["traffic_totals"]["proof"] == 1
    assert len(model["retests_total"]) == 1

    data = docx_report.build_task_docx_bytes(model)
    assert data[:2] == b"PK"
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        root = ET.fromstring(zf.read("word/document.xml"))
        text = "".join(root.itertext())
    for expected in ("安全测试汇总报告", "示例任务汇总", "一、执行摘要", "二、目标达成情况",
                     "三、漏洞发现清单", "四、漏洞详情与证据链", "五、流量证据与复测汇总",
                     "用户列表接口未授权访问", "1/2 目标达成", "未达成", "仍可复现（未修复）"):
        assert expected in text, expected

    # 无漏洞任务也要能生成合法文档
    empty_model = docx_report.build_task_report_model({"name": "空任务"}, [], {}, {})
    empty_data = docx_report.build_task_docx_bytes(empty_model)
    assert empty_data[:2] == b"PK"


@pytest.mark.asyncio
async def test_finding_evidence_meta_report_stale():
    from app.api import console_compat

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    Session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with Session() as session:
            t = Task(id="t_stale_1", name="stale 测试")
            f = Finding(
                id="f_stale_1", task_id="t_stale_1", target_id=None,
                vuln_type="未授权访问", title="未授权",
                severity_claimed="高危", target_url="https://x.example.com/a",
            )
            f2 = Finding(
                id="f_stale_2", task_id="t_stale_1", target_id=None,
                vuln_type="未授权访问", title="无报告",
                severity_claimed="高危", target_url="https://x.example.com/b",
            )
            tf = FusionTraffic(
                id="tf_1", task_id="t_stale_1", finding_id="f_stale_1", role="proof",
                method="GET", url="https://x.example.com/a", status_code=200,
                body="abc", body_len=3, body_sha256="b" * 64, evidence_version=2,
                created_at=_now(),
            )
            rv = ReportVersion(
                finding_id="f_stale_1", version=1,
                snapshot={"title": "未授权", "evidence_version": 1},
                source="user_edit", note="",
            )
            session.add_all([t, f, f2, tf, rv])
            await session.commit()

            meta = await console_compat._finding_evidence_meta(session)
            assert meta["f_stale_1"]["evidence_version"] == 2
            assert meta["f_stale_1"]["report_evidence_version"] == 1
            assert meta["f_stale_1"]["report_stale"] is True
            # 无流量无报告记录的 finding 不在 meta 中，调用方按默认值展示为非 stale
            assert meta.get("f_stale_2", {}).get("report_stale", False) is False
    finally:
        await engine.dispose()
