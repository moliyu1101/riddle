"""C59 内网侦察人工审批后执行与 SRC 提交草稿（脱敏/不自动外发）回归。"""
from __future__ import annotations

import json
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.models import Base, Finding, Review, Task
from app.fusion import evidence_pack, src_draft
from app.tools import internal_recon
from app.tools.schemas import TOOL_SCHEMAS


class _FakeExec:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def protocol_enumerate(self, host, service, port=0):
        self.calls.append(("protocol_enumerate", {"host": host, "service": service, "port": port}))
        return {"ok": True, "service": service, "data": "ok"}

    def service_auth_check(self, service, host="", port=0):
        self.calls.append(("service_auth_check", {"host": host, "service": service, "port": port}))
        return {"ok": True, "service": service, "status": "open"}

    def active_protocol_enum(self, host, service, username="", password="", database="", port=0):
        self.calls.append(("active_protocol_enum", {
            "host": host, "service": service, "username": username, "port": port,
        }))
        return {"ok": True, "service": service, "username": username}

    def ssh_exec(self, host, username, password="", key_path="", command="id", port=22, confirm=False):
        self.calls.append(("ssh_exec", {"host": host, "username": username, "command": command, "confirm": confirm}))
        return {"ok": True, "output": "uid=0(root)"}


def test_internal_recon_request_approve_then_execute(tmp_path: Path) -> None:
    db = str(tmp_path / "recon.db")
    ad = {"ok": True, "is_likely_dc": True, "ldap_anonymous_bind": True, "open_ports": [88, 389, 445]}
    req = internal_recon.request_internal_recon_approval(
        "10.0.0.9", task_id="T-RECON", ports=[22, 389, 6379, 445], ad_result=ad,
        credentials_roles=["user_a"], db_path=db,
    )
    assert req["ok"] and req["status"] == "pending"
    aid = req["approval_id"]
    plan = req["plan"]
    step_by_port = {st["port"]: st for st in plan["steps"]}
    assert any(a["tool"] == "protocol_enumerate" for a in step_by_port[389]["actions"])
    assert any(a["tool"] == "ssh_exec" for a in step_by_port[22]["actions"])
    assert any(a["tool"] == "service_auth_check" for a in step_by_port[6379]["actions"])
    assert plan["ad_suggestions"]

    # 未审批禁止执行
    ex = _FakeExec()
    denied = internal_recon.execute_internal_recon_plan(ex, aid, db_path=db)
    assert denied["ok"] is False and denied.get("approval_required") is True
    assert ex.calls == []

    # 人工审批通过
    dec = internal_recon.decide_internal_recon_approval(aid, approve=True, note="授权测试内网主机", db_path=db)
    assert dec["ok"] and dec["approval"]["status"] == "approved" and dec["approval"]["expires_at"]

    res = internal_recon.execute_internal_recon_plan(
        ex, aid, credentials={"username": "ops", "password": "pw", "command": "id"}, db_path=db,
    )
    assert res["ok"] is True and res["executed_count"] >= 4
    tools_called = [c[0] for c in ex.calls]
    assert "protocol_enumerate" in tools_called and "service_auth_check" in tools_called
    assert "active_protocol_enum" in tools_called and "ssh_exec" in tools_called
    ssh_call = next(c[1] for c in ex.calls if c[0] == "ssh_exec")
    assert ssh_call["username"] == "ops" and ssh_call["command"] == "id" and ssh_call["confirm"] is True
    act_call = next(c[1] for c in ex.calls if c[0] == "active_protocol_enum")
    assert act_call["username"] == "ops"

    # 凭据不落台账
    conn = sqlite3.connect(db)
    try:
        plan_json = conn.execute("SELECT plan_json FROM internal_recon_approvals WHERE id = ?", (aid,)).fetchone()[0]
    finally:
        conn.close()
    assert "pw" not in plan_json and "ops" not in plan_json

    # 过期审批禁止执行
    conn = sqlite3.connect(db)
    try:
        past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        conn.execute("UPDATE internal_recon_approvals SET expires_at = ? WHERE id = ?", (past, aid))
        conn.commit()
    finally:
        conn.close()
    expired = internal_recon.execute_internal_recon_plan(ex, aid, db_path=db)
    assert expired["ok"] is False and expired.get("expired") is True

    # 拒绝审批同样禁止执行
    req2 = internal_recon.request_internal_recon_approval("10.0.0.10", ports=[6379], db_path=db)
    internal_recon.decide_internal_recon_approval(req2["approval_id"], approve=False, note="不在范围", db_path=db)
    rej = internal_recon.execute_internal_recon_plan(_FakeExec(), req2["approval_id"], db_path=db)
    assert rej["ok"] is False and rej.get("approval_required") is True

    names = set()
    for s in TOOL_SCHEMAS:
        fn = s.get("function") if isinstance(s.get("function"), dict) else s
        names.add(str(fn.get("name") or ""))
    assert {"internal_recon_plan", "internal_recon_request", "internal_recon_execute"} <= names


def test_src_draft_generation_redaction_and_bundle(tmp_path: Path) -> None:
    finding = {
        "id": "F-SRC", "title": "学生信息越权读取", "vuln_type": "idor",
        "severity_claimed": "high", "target_url": "https://app.example.edu.cn/api/student?id=2",
        "owner": "示例大学", "description": "任意登录用户可读取他人学号与手机号。",
        "raw_request": "GET /api/student?id=2 HTTP/1.1\nHost: app.example.edu.cn\n\n",
        "raw_response": '{"phone":"13812345678","ak":"LTAI5tAbCdEfGhIjKlMnOpQrSt"}',
        "poc": "curl 'https://app.example.edu.cn/api/student?id=2'",
        "evidence": {"level": "L2"},
    }
    review = {"verdict": "accepted", "severity_final": "high", "user_severity": "high"}
    draft = src_draft.build_src_draft(finding, review)
    assert draft["ok"] and draft["status"] == "draft_ready" and draft["requires_human_confirm"] is True
    assert draft["title"].startswith("[app.example.edu.cn] idor - ")
    assert draft["severity"] == "高危"
    assert "138****5678" in draft["markdown"] and "13812345678" not in draft["markdown"]
    assert "LTAI5tAb********" in draft["markdown"] and "LTAI5tAbCdEfGhIjKlMnOpQrSt" not in draft["markdown"]
    assert "## 复现步骤" in draft["markdown"] and "## 提交前自检" in draft["markdown"]
    assert "未自动提交" in draft["markdown"]
    assert draft["fix_suggestions"] and any("归属校验" in x for x in draft["fix_suggestions"])

    # 任务级草稿：默认仅 accepted 且非 rejected
    db = str(tmp_path / "draft.db")
    eng = create_engine(f"sqlite:///{db}")
    Base.metadata.create_all(eng)
    with Session(eng) as s:
        s.add(Task(id="T-DRAFT", name="草稿任务", status="idle", src_type="edusrc"))
        s.add(Finding(id="F1", task_id="T-DRAFT", vuln_type="idor", title="越权一", severity_claimed="high",
                      target_url="https://a.edu.cn/api/1", status="reviewed"))
        s.add(Review(id="R1", finding_id="F1", task_id="T-DRAFT", verdict="accepted", confidence="confirmed",
                     severity_final="high", user_status="passed"))
        s.add(Finding(id="F2", task_id="T-DRAFT", vuln_type="xss", title="被忽略", severity_claimed="low",
                      target_url="https://a.edu.cn/x", status="reviewed"))
        s.add(Review(id="R2", finding_id="F2", task_id="T-DRAFT", verdict="ignored", confidence="likely",
                     severity_final="low", user_status="pending"))
        s.commit()
    out = src_draft.build_task_src_drafts("T-DRAFT", db_path=db)
    assert out["ok"] and out["count"] == 1 and out["items"][0]["finding_id"] == "F1"
    out_all = src_draft.build_task_src_drafts("T-DRAFT", db_path=db, include_pending=True)
    assert out_all["count"] == 2

    # 收尾证据包自动包含 SRC 草稿
    res = evidence_pack.finalize_task_bundle("T-DRAFT", db_path=db, out_dir=tmp_path / "packs")
    assert res["ok"] is True
    with zipfile.ZipFile(res["zip_path"]) as zf:
        names = set(zf.namelist())
        assert "report/src_submission_drafts.json" in names and "report/src_submission_drafts.md" in names
        drafts = json.loads(zf.read("report/src_submission_drafts.json").decode("utf-8"))
        assert drafts["count"] == 2 and "不自动提交" in drafts["disclaimer"]
    assert evidence_pack.verify_evidence_pack(res["zip_path"])["ok"] is True
