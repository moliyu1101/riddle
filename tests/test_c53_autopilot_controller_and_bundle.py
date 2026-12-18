"""C53 Autopilot 总控（持久化副作用队列/失联回收/阶段判定）与自动收尾证据包回归。"""
from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.models import Base, ExplorationIntent, Finding, FusionTraffic, Review, Target, Task
from app.fusion import evidence_pack, evidence_store
from app.orchestrator import autopilot


def _new_db(tmp_path: Path, name: str = "auto.db") -> tuple[str, object]:
    db = str(tmp_path / name)
    eng = create_engine(f"sqlite:///{db}")
    Base.metadata.create_all(eng)
    return db, eng


def test_effect_queue_idempotency_retry_backoff_and_defer(tmp_path: Path) -> None:
    db, _ = _new_db(tmp_path)
    e1 = autopilot.enqueue_effect("wake_planner", "task-1", {"task_id": "task-1"}, db_path=db)
    assert e1["ok"] and e1["deduped"] is False
    e2 = autopilot.enqueue_effect("wake_planner", "task-1", {"task_id": "task-1"}, db_path=db)
    assert e2["ok"] and e2["deduped"] is True and e2["id"] == e1["id"]
    assert len(autopilot.list_effects(db_path=db, status="pending")) == 1

    res = autopilot.run_due_effects({"wake_planner": lambda p: {"ok": True}}, db_path=db)
    assert res["processed"] == 1 and res["succeeded"] == 1
    assert autopilot.list_effects(db_path=db, status="done")[0]["effect_key"] == "task-1"
    assert autopilot.run_due_effects({"wake_planner": lambda p: {"ok": True}}, db_path=db)["processed"] == 0

    # 失败指数退避，达到 max_attempts 标记 failed
    autopilot.enqueue_effect("flaky", "k1", {}, db_path=db, max_attempts=3, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
    t0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    def boom(p):
        raise RuntimeError("boom")

    r1 = autopilot.run_due_effects({"flaky": boom}, db_path=db, now=t0 + timedelta(seconds=1))
    assert r1["failed"] == 1
    row = autopilot.list_effects(db_path=db, kind="flaky")[0]
    assert row["status"] == "pending" and row["attempts"] == 1 and "boom" in row["last_error"]
    assert autopilot.run_due_effects({"flaky": boom}, db_path=db, now=t0 + timedelta(seconds=2))["processed"] == 0
    r2 = autopilot.run_due_effects({"flaky": boom}, db_path=db, now=t0 + timedelta(seconds=30))
    assert r2["failed"] == 1
    row = autopilot.list_effects(db_path=db, kind="flaky")[0]
    assert row["attempts"] == 2 and row["status"] == "pending"
    r3 = autopilot.run_due_effects({"flaky": boom}, db_path=db, now=t0 + timedelta(seconds=120))
    assert r3["failed"] == 1
    row = autopilot.list_effects(db_path=db, kind="flaky")[0]
    assert row["attempts"] == 3 and row["status"] == "failed"

    # defer 不计失败并延期
    autopilot.enqueue_effect("defer_me", "d1", {}, db_path=db, now=t0)
    rd = autopilot.run_due_effects({"defer_me": lambda p: {"defer": 30}}, db_path=db, now=t0 + timedelta(seconds=1))
    assert rd["deferred"] == 1
    drow = autopilot.list_effects(db_path=db, kind="defer_me")[0]
    assert drow["status"] == "pending" and drow["attempts"] == 0


def test_recover_stale_intents_stage_and_controller(tmp_path: Path, monkeypatch) -> None:
    db, eng = _new_db(tmp_path, "stage.db")
    now = datetime.now(timezone.utc)
    with Session(eng) as s:
        s.add(Task(id="T-CTRL", name="任务", status="running", src_type="edusrc", track_mode="deep_pentest"))
        s.add(ExplorationIntent(
            id="I-STALE", task_id="T-CTRL", title="失联意图", state="running",
            attempt_count=0, updated_at=now - timedelta(seconds=3600),
        ))
        s.add(ExplorationIntent(
            id="I-FRESH", task_id="T-CTRL", title="新鲜意图", state="running",
            attempt_count=0, updated_at=now,
        ))
        s.add(Target(id="TG1", task_id="T-CTRL", url="https://a.example.edu.cn", host="a.example.edu.cn",
                     source="manual", status="queued", verdict=""))
        s.add(Finding(id="F1", task_id="T-CTRL", vuln_type="idor", title="越权", severity_claimed="high",
                      target_url="https://a.example.edu.cn/api", status="pending_review"))
        s.commit()

    rec = autopilot.recover_stale_intents("T-CTRL", stale_seconds=60, db_path=db, now=now)
    assert rec["ok"] and rec["recovered"] == 1 and rec["blocked"] == 0 and "I-STALE" in rec["intent_ids"]
    with Session(eng) as s:
        it = s.get(ExplorationIntent, "I-STALE")
        assert it.state == "open" and it.attempt_count == 1
        fresh = s.get(ExplorationIntent, "I-FRESH")
        assert fresh.state == "running"

    # 再次失联且达到尝试上限 → blocked
    with Session(eng) as s:
        it = s.get(ExplorationIntent, "I-STALE")
        it.state = "running"
        it.attempt_count = 3
        it.updated_at = now - timedelta(seconds=3600)
        s.commit()
    rec2 = autopilot.recover_stale_intents("T-CTRL", stale_seconds=60, max_attempts=4, db_path=db, now=now)
    assert rec2["blocked"] == 1 and rec2["recovered"] == 0
    with Session(eng) as s:
        assert s.get(ExplorationIntent, "I-STALE").state == "blocked"

    snap = autopilot.controller_snapshot("T-CTRL", db_path=db)
    assert snap["stage"] == "working"
    assert snap["counts"]["targets_queued"] == 1 and snap["counts"]["findings_pending_review"] == 1

    # 清空活跃工作后将进入等待审核/空闲阶段
    with Session(eng) as s:
        s.get(Target, "TG1").status = "done"
        s.get(ExplorationIntent, "I-FRESH").state = "done"
        s.commit()
    assert autopilot.controller_snapshot("T-CTRL", db_path=db)["stage"] == "waiting_review"
    with Session(eng) as s:
        s.get(Finding, "F1").status = "reviewed"
        t = s.get(Task, "T-CTRL")
        t.status = "idle"
        s.commit()

    ctl = autopilot.evaluate_autopilot_controller("T-CTRL", db_path=db)
    assert ctl["ok"] and ctl["stage"]["stage"] == "idle"
    assert any(a.get("kind") == "finalize_task_enqueued" for a in ctl["actions"])
    effs = autopilot.list_effects(db_path=db, kind="finalize_task")
    assert len(effs) == 1 and effs[0]["status"] == "pending"


def test_finalize_task_bundle_and_verify(tmp_path: Path, monkeypatch) -> None:
    db, eng = _new_db(tmp_path, "bundle.db")
    monkeypatch.setenv("RIDDLE_EVIDENCE_DIR", str(tmp_path / "blobs"))
    blob = evidence_store.store_blob(b'{"secret":"bundle-blob-content"}', base=tmp_path / "blobs")["sha256"]
    with Session(eng) as s:
        s.add(Task(id="T-BUNDLE", name="证据包任务", status="idle", src_type="edusrc", track_mode="src_sweep"))
        s.add(Finding(
            id="F-B1", task_id="T-BUNDLE", vuln_type="idor", title="越权读取学生信息",
            severity_claimed="high", target_url="https://a.example.edu.cn/api/student?id=2",
            status="reviewed", raw_request="GET /api/student?id=2 HTTP/1.1\r\nHost: a.example.edu.cn\r\n\r\n",
            poc="curl 'https://a.example.edu.cn/api/student?id=2'", description="越权读取",
        ))
        s.add(Review(id="R-B1", finding_id="F-B1", task_id="T-BUNDLE", verdict="accepted",
                     confidence="confirmed", severity_final="high", user_status="passed"))
        s.add(FusionTraffic(
            id="TR-B1", task_id="T-BUNDLE", finding_id="F-B1", role="proof", method="GET",
            url="https://a.example.edu.cn/api/student?id=2", status_code=200,
            request_head="GET /api/student?id=2", response_head="HTTP/1.1 200", body_sha256="x" * 64,
            body_blob_sha=blob, notes="", created_at=datetime.now(timezone.utc),
        ))
        s.commit()

    res = evidence_pack.finalize_task_bundle("T-BUNDLE", db_path=db, out_dir=tmp_path / "packs")
    assert res["ok"] is True and res["finding_count"] == 1 and res["traffic_count"] == 1
    zip_path = Path(res["zip_path"])
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names and "findings.json" in names and "cleanup_report.json" in names
        assert "report/task_summary.md" in names and "replay/README.md" in names
        assert f"evidence_blobs/{blob}" in names
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["signature_alg"] == "HMAC-SHA256" and len(manifest["signature"]) == 64
        assert manifest["task_id"] == "T-BUNDLE"
        assert any(x["path"] == "findings.json" for x in manifest["files"])

    ver = evidence_pack.verify_evidence_pack(zip_path)
    assert ver["ok"] is True and ver["task_id"] == "T-BUNDLE" and ver["mismatched"] == []

    # 篡改文件内容 → 校验失败
    with zipfile.ZipFile(zip_path) as zf:
        original = {n: zf.read(n) for n in zf.namelist()}
    original["findings.json"] = b"[]"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for n, data in original.items():
            zf.writestr(n, data)
    tampered = evidence_pack.verify_evidence_pack(buf.getvalue())
    assert tampered["ok"] is False and "findings.json" in tampered["mismatched"]

    import pytest
