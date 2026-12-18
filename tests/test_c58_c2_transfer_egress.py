"""C58 C2 文件分块传输/端口转发租约与任务出口自动选路回归。"""
from __future__ import annotations

import base64
import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.tools import c2_protocol, c2_transfer, egress_auto, proxy_pool


def _new_implant(tmp_path: Path) -> tuple[str, str, str]:
    db = str(tmp_path / "c2_transfer.db")
    res = c2_protocol.create_implant(task_id="T-C2", note="transfer-test", db_path=db)
    assert res["ok"] is True
    return db, res["implant_id"], res["secret"]


def test_push_file_chunks_poll_and_reassemble(tmp_path: Path) -> None:
    db, iid, secret = _new_implant(tmp_path)
    data = "hello-c2-transfer-" * 30
    raw = data.encode("utf-8")
    push = c2_transfer.push_file(iid, "report.txt", base64.b64encode(raw).decode(), chunk_size=128, db_path=db)
    assert push["ok"] is True and push["total_chunks"] > 1
    assert push["sha256"] == hashlib.sha256(raw).hexdigest()
    assert len(push["task_ids"]) == push["total_chunks"]
    listed = c2_transfer.list_transfers(iid, db_path=db)
    assert listed and listed[0]["id"] == push["transfer_id"] and listed[0]["direction"] == "push"

    # 未审批前 beacon poll 不返回任务
    nonce = "n1"
    sig = c2_protocol.sign_action(secret, iid, nonce, "poll")
    poll0 = c2_protocol.beacon_poll(iid, nonce, sig, db_path=db)
    assert poll0["ok"] and poll0["count"] == 0 and poll0.get("approval_required") is True

    c2_protocol.approve_implant(iid, True, db_path=db)
    poll1 = c2_protocol.beacon_poll(iid, "n2", c2_protocol.sign_action(secret, iid, "n2", "poll"), db_path=db)
    assert poll1["ok"] and poll1["count"] == push["total_chunks"]
    env0 = poll1["tasks"][0]
    dec = c2_protocol.open_envelope(secret, env0)
    assert dec["command"].startswith(f"file_push|{push['transfer_id']}|report.txt|0|")
    # 重组分块校验
    from app.tools.c2_transfer import chunk_bytes, reassemble_chunks
    b64chunks = chunk_bytes(raw, 128)
    reas = reassemble_chunks(b64chunks, expected_sha256=push["sha256"])
    assert reas["ok"] is True and reas["data"] == raw
    bad = reassemble_chunks(b64chunks, expected_sha256="0" * 64)
    assert bad["ok"] is False


def test_pull_file_chunk_protocol_and_tamper_detection(tmp_path: Path) -> None:
    db, iid, _secret = _new_implant(tmp_path)
    raw = b"secret-pull-payload-" * 20
    sha = hashlib.sha256(raw).hexdigest()
    pull = c2_transfer.request_pull(iid, "out.log", chunk_size=96, expected_sha256=sha, expected_size=len(raw), db_path=db)
    assert pull["ok"] is True and pull["status"] == "waiting_chunks"
    chunks = c2_transfer.chunk_bytes(raw, 96)
    tid = pull["transfer_id"]
    last = None
    for idx, ch in enumerate(chunks):
        last = c2_transfer.submit_chunk(tid, idx, ch, total_chunks=len(chunks), db_path=db)
    assert last is not None and last["ok"] is True and last["status"] == "done"
    assert last["sha256"] == sha and last["size_bytes"] == len(raw)
    assert base64.b64decode(last["data_b64"]) == raw
    got = c2_transfer.get_transfer(tid, db_path=db)
    assert got and got["status"] == "done" and got["data_b64"]

    # 预期 sha 不一致 → failed
    raw2 = b"tampered-content" * 10
    pull2 = c2_transfer.request_pull(iid, "bad.bin", chunk_size=64, expected_sha256="a" * 64, db_path=db)
    chunks2 = c2_transfer.chunk_bytes(raw2, 64)
    last2 = None
    for idx, ch in enumerate(chunks2):
        last2 = c2_transfer.submit_chunk(pull2["transfer_id"], idx, ch, total_chunks=len(chunks2), db_path=db)
    assert last2 is not None and last2["ok"] is False and last2["status"] == "failed"


def test_port_forward_confirm_lease_and_sweep(tmp_path: Path) -> None:
    db, iid, _secret = _new_implant(tmp_path)
    denied = c2_transfer.create_port_forward(iid, "10.0.0.5", 3306, db_path=db)
    assert denied["ok"] is False and denied.get("approval_required") is True
    bad_host = c2_transfer.create_port_forward(iid, "bad host!", 3306, confirm=True, db_path=db)
    assert bad_host["ok"] is False

    created = c2_transfer.create_port_forward(
        iid, "10.0.0.5", 3306, listen_port=15432, ttl_seconds=600, confirm=True, db_path=db,
    )
    assert created["ok"] is True and created["status"] == "active" and created["expires_at"]
    assert created["task_id"]
    rows = c2_transfer.list_port_forwards(iid, db_path=db)
    assert rows and rows[0]["id"] == created["forward_id"] and rows[0]["remaining_seconds"] > 0

    # 人为把租约拨到过去，sweep 停止并下发 stop 任务
    conn = sqlite3.connect(db)
    try:
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        conn.execute("UPDATE c2_port_forwards SET expires_at = ? WHERE id = ?", (past, created["forward_id"]))
        conn.commit()
    finally:
        conn.close()
    swept = c2_transfer.sweep_expired_forwards(db_path=db)
    assert swept["ok"] and swept["stopped"] == 1 and created["forward_id"] in swept["forward_ids"]
    row = c2_transfer.list_port_forwards(iid, db_path=db)[0]
    assert row["status"] == "stopped" and row["stop_task_id"]
    again = c2_transfer.stop_port_forward(created["forward_id"], db_path=db)
    assert again["ok"] is True and again.get("already_stopped") is True


def test_egress_auto_select_priority_and_receipts(tmp_path: Path, monkeypatch) -> None:
    db = str(tmp_path / "egress.db")
    monkeypatch.delenv("RIDDLE_SSH_JUMP_HOST", raising=False)
    # 1) 无代理池、无 SSH → 直连
    r0 = egress_auto.auto_select_task_egress("T-EG", db_path=db)
    assert r0["ok"] and r0["mode"] == "direct"
    assert proxy_pool.list_task_egress_receipts("T-EG", db_path=db)[0]["egress_mode"] == "direct"

    # 2) 导入并启用代理池 → 代理池优先
    imp = proxy_pool.import_proxies("http://user:pass@127.0.0.1:7890", db_path=db)
    assert imp["ok"] is True
    proxy_pool.update_pool_settings(global_enabled=True, db_path=db)
    r1 = egress_auto.auto_select_task_egress("T-EG", db_path=db)
    assert r1["ok"] and r1["mode"] == "proxy_pool"
    assert r1["masked_endpoint"] and "pass" not in r1["masked_endpoint"]
    modes = {x["egress_mode"] for x in proxy_pool.list_task_egress_receipts("T-EG", db_path=db)}
    assert "proxy_pool" in modes

    # 3) 代理池禁用 + SSH 跳板配置 → SSH 跳板 SOCKS5
    proxy_pool.update_pool_settings(global_enabled=False, db_path=db)
    r2 = egress_auto.auto_select_task_egress(
        "T-EG", ssh_jump={"host": "jump.example.com", "port": 2222, "user": "ops",
                          "local_url": "socks5://127.0.0.1:1081"}, db_path=db,
    )
    assert r2["ok"] and r2["mode"] == "ssh_jump"
    assert r2["proxy_url"] == "socks5://127.0.0.1:1081"
    assert "ssh://ops@jump.example.com:2222" == r2["masked_endpoint"]
    modes2 = {x["egress_mode"] for x in proxy_pool.list_task_egress_receipts("T-EG", db_path=db)}
    assert "ssh_jump" in modes2
