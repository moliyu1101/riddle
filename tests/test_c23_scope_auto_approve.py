"""C23 范围自主扩面三档策略与危险范围校验回归。"""
from __future__ import annotations

from sqlalchemy import create_engine as sync_create_engine
from sqlalchemy.orm import Session as SyncSession

from app.db.models import Base, Task
from app.fusion.scope_auto_approve import (
    auto_approve_scope_candidates,
    check_candidate_danger,
    policy_mode,
)
from app.tools.firmware_auditor import (
    list_task_scope_candidates,
    save_task_scope_candidates,
)


def test_danger_rules_and_policy_mode(monkeypatch):
    hosts = ["demo.edu.cn"]
    assert check_candidate_danger("https://github.com/x", hosts)[0] is True
    assert check_candidate_danger("https://*.com/x", hosts)[0] is True
    assert check_candidate_danger("https://*.edu.cn/x", hosts)[0] is True
    assert check_candidate_danger("https://10.0.0.0/8", hosts)[0] is True
    # 拼写变体（与 demo.edu.cn 编辑距离 ≤2）
    danger, reason = check_candidate_danger("https://app.demo.edi.cn/x", hosts)
    assert danger is True and "变体" in reason
    # 正常候选
    ok, why = check_candidate_danger("https://sub.demo.edu.cn/api", hosts)
    assert ok is False and why == ""

    monkeypatch.delenv("RIDDLE_SCOPE_AUTO_APPROVE", raising=False)
    assert policy_mode() == "all"
    assert policy_mode("off") == "off"
    assert policy_mode("covered") == "covered"
    monkeypatch.setenv("RIDDLE_SCOPE_AUTO_APPROVE", "0")
    assert policy_mode() == "off"


def test_auto_approve_three_modes_end_to_end(tmp_path):
    db_file = tmp_path / "scope_auto.db"
    eng = sync_create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(eng)
    with SyncSession(eng) as s:
        s.add(Task(
            id="t_sa", name="扩面测试", manual_targets=["https://app.demo.edu.cn"],
            program_profile={"allowed_hosts": ["demo.edu.cn"]},
        ))
        s.commit()
    eng.dispose()

    saved = save_task_scope_candidates(
        "t_sa",
        [
            {"url": "https://sub.demo.edu.cn/api"},
            {"url": "https://github.com/x"},
            {"url": "https://unrelated.example.org/x"},
            {"url": "https://app.demo.edi.cn/x"},
        ],
        db_path=db_file,
    )
    assert saved["added"] == 4 or saved.get("added") == 4 or saved.get("ok") is True

    # off：全部保持 pending
    r_off = auto_approve_scope_candidates("t_sa", mode="off", db_path=db_file)
    assert r_off["mode"] == "off" and r_off["auto_approved_count"] == 0 and r_off["pending_count"] == 4

    # covered：仅被任务授权域覆盖的自动批准；危险项拒绝；其余保持 pending
    r_cov = auto_approve_scope_candidates("t_sa", mode="covered", db_path=db_file)
    assert "https://sub.demo.edu.cn/api" in r_cov["auto_approved"]
    rej_urls = {x["url"] for x in r_cov["rejected"]}
    assert "https://github.com/x" in rej_urls and "https://app.demo.edi.cn/x" in rej_urls
    assert r_cov["pending"] == ["https://unrelated.example.org/x"]

    # all：剩余未覆盖但非危险的候选自动批准
    r_all = auto_approve_scope_candidates("t_sa", mode="all", db_path=db_file)
    assert r_all["auto_approved"] == ["https://unrelated.example.org/x"]
    assert r_all["pending_count"] == 0

    # 全部状态落定：2 条 confirmed + 2 条 rejected
    summary = list_task_scope_candidates("t_sa", db_path=db_file)
    assert summary.get("ok", True)
    items = summary.get("items") or []
    counts: dict[str, int] = {}
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
    assert counts.get("confirmed") == 2 and counts.get("rejected") == 2
