"""C60 持续自治巡检回归：失联意图回收、空闲任务自动收尾入队、错误目标重排与过期租约清理。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.models import Base, ExplorationIntent, Target, Task
from app.orchestrator import autopilot, autonomy_watch


def test_autonomy_sweep_recovers_requeues_and_enqueues_finalize(tmp_path: Path, monkeypatch) -> None:
    db = str(tmp_path / "autonomy.db")
    eng = create_engine(f"sqlite:///{db}")
    Base.metadata.create_all(eng)
    now = datetime.now(timezone.utc)
    with Session(eng) as s:
        # 任务 A：运行中，带一个失联 running 意图 + 一个临时错误目标
        s.add(Task(id="T-A", name="运行任务", status="running", src_type="edusrc", track_mode="deep_pentest"))
        s.add(ExplorationIntent(
            id="I-STALE", task_id="T-A", title="失联", state="running",
            attempt_count=0, updated_at=now - timedelta(seconds=3600),
        ))
        s.add(Target(
            id="TG-ERR", task_id="T-A", url="https://a.example.edu.cn", host="a.example.edu.cn",
            source="manual", status="done", verdict="error", retry_count=0, last_error="timeout",
        ))
        # 任务 B：空闲无待办，应自动入队 finalize_task
        s.add(Task(id="T-B", name="空闲任务", status="idle", src_type="edusrc", track_mode="src_sweep"))
        # 任务 C：已暂停，不应被巡检处理
        s.add(Task(id="T-C", name="暂停任务", status="paused", src_type="edusrc", track_mode="src_sweep"))
        s.commit()

    res = autonomy_watch.run_autonomy_sweep(db_path=db, now=now)
    assert res["ok"] is True
    assert res["tasks"] == 2
    assert res["recovered_intents"] == 1
    assert res["requeued_targets"] == 1
    assert res["finalize_enqueued"] == 1

    with Session(eng) as s:
        it = s.get(ExplorationIntent, "I-STALE")
        assert it.state == "open" and it.attempt_count == 1
        tg = s.get(Target, "TG-ERR")
        assert tg.status == "queued" and tg.verdict == "" and tg.retry_count == 1
    effs = autopilot.list_effects(db_path=db, kind="finalize_task")
    assert len(effs) == 1 and effs[0]["effect_key"] == "T-B" and effs[0]["status"] == "pending"

    # 再次巡检：finalize 仍 pending 会幂等去重，不重复入队；错误目标已达 retry=1 <2 可再重排一次
    res2 = autonomy_watch.run_autonomy_sweep(db_path=db, now=now)
    assert res2["ok"] is True
    assert len(autopilot.list_effects(db_path=db, kind="finalize_task")) == 1


def test_autonomy_sweep_handles_missing_db(tmp_path: Path) -> None:
    res = autonomy_watch.run_autonomy_sweep(db_path=str(tmp_path / "nope.db"))
    assert res["ok"] is False and res["errors"]
