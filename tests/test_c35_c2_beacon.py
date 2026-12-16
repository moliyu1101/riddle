"""C35 C2 HTTP beacon 任务闭环回归：poll/审批前空任务/信封任务/report/心跳离线与任务 failed。"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from app.tools import c2_protocol as cp


def test_beacon_poll_report_and_sweep(monkeypatch, tmp_path):
    from app.db import session as session_mod

    db = str(tmp_path / "beacon.db")
    monkeypatch.setattr(session_mod, "DB_PATH", db)
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "unit-test-beacon-vault-key")

    created = cp.create_implant(task_id="t_b", note="beacon", db_path=db)
    assert created["ok"] is True
    iid, secret = created["implant_id"], created["secret"]

    # 下发任务（pending）
    t1 = cp.enqueue_beacon_task(iid, "whoami", db_path=db)
    assert t1["ok"] is True and t1["task_id"]

    def _sig(action: str, nonce: str) -> str:
        return cp.sign_action(secret, iid, nonce, action)

    # 未审批：即使签名正确也只返回空任务表
    pre = cp.beacon_poll(iid, "n1", _sig("poll", "n1"), db_path=db)
    assert pre["ok"] is True and pre["tasks"] == [] and pre.get("approval_required") is True

    # 错误签名被拒
    bad = cp.beacon_poll(iid, "n1", "0" * 64, db_path=db)
    assert bad["ok"] is False and "HMAC" in bad["error"]

    # 注册 + 审批
    reg_sig = cp.sign_registration(secret, iid, "reg1")
    assert cp.verify_registration(iid, "reg1", reg_sig, db_path=db)["ok"] is True
    assert cp.approve_implant(iid, True, db_path=db)["ok"] is True

    # 审批后 poll：拿到 1 个加密任务信封，可解密出 command
    poll = cp.beacon_poll(iid, "n2", _sig("poll", "n2"), db_path=db)
    assert poll["ok"] is True and poll["count"] == 1
    env = poll["tasks"][0]
    payload = cp.open_envelope(secret, env)
    assert payload["command"] == "whoami" and payload["task_id"] == t1["task_id"]
    # 已下发的任务不再重复派发
    assert cp.beacon_poll(iid, "n3", _sig("poll", "n3"), db_path=db)["count"] == 0

    # 回传结果（加密信封 + report 签名）
    res_env = cp.seal_envelope(secret, {"output": "uid=0(root)\n"})
    rep = cp.beacon_report(iid, "n4", _sig("report", "n4"), t1["task_id"], res_env, db_path=db)
    assert rep["ok"] is True and rep["status"] == "done"
    tasks = cp.list_beacon_tasks(iid, db_path=db)
    assert tasks[0]["status"] == "done" and "uid=0(root)" in tasks[0]["output"]

    # 心跳过期离线 + 在途 sent 任务置 failed
    t2 = cp.enqueue_beacon_task(iid, "id", db_path=db)
    cp.beacon_poll(iid, "n5", _sig("poll", "n5"), db_path=db)  # t2 -> sent
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    conn = sqlite3.connect(db)
    try:
        conn.execute("UPDATE c2_implants SET last_seen_at = ? WHERE id = ?", (old, iid))
        conn.execute("UPDATE c2_beacon_tasks SET delivered_at = ? WHERE id = ?", (old, t2["task_id"]))
        conn.commit()
    finally:
        conn.close()
    swept = cp.beacon_sweep(iid, implant_timeout_sec=60, task_timeout_sec=60, db_path=db)
    assert swept["ok"] is True and swept["implants_offline"] == 1 and swept["tasks_failed"] == 1
    row = sqlite3.connect(db).execute("SELECT online FROM c2_implants WHERE id = ?", (iid,)).fetchone()
    assert int(row[0]) == 0
    by_id = {t["id"]: t for t in cp.list_beacon_tasks(iid, db_path=db)}
    assert by_id[t2["task_id"]]["status"] == "failed"
