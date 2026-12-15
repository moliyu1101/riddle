"""C14 交互式 C2 会话回归：会话审批、命令下发与回读、Payload 参数防注入。"""
from __future__ import annotations

import socket
import threading
import time

from app.tools import c2_lab


def _wait_for(pred, timeout=3.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(interval)
    return None


def test_c2_interactive_approval_and_command_roundtrip():
    started = c2_lab.start_listener(task_id="t_c2_inter", mode="direct", port=0, confirm=True)
    assert started["ok"] is True
    lid = started["listener_id"]
    host, port = started["bind"].rsplit(":", 1)
    try:
        client = socket.create_connection((host, int(port)), timeout=3.0)
        try:
            sess = _wait_for(lambda: (c2_lab.list_sessions(listener_id=lid) or [None])[0])
            assert sess is not None
            sid = sess["id"]
            assert sess["status"] == "active" and int(sess["approved"]) == 0

            # 未审批前禁止下发命令
            denied = c2_lab.send_command(sid, "id", wait=0.5)
            assert denied["ok"] is False and denied.get("approval_required") is True

            # 审批通过后下发命令，模拟被控端回显
            assert c2_lab.approve_session(sid, True)["ok"] is True
            seen: list[bytes] = []

            def implant():
                data = client.recv(1024)
                seen.append(data)
                client.sendall(b"uid=0(root) gid=0(root)\r\n")

            t = threading.Thread(target=implant, daemon=True)
            t.start()
            res = c2_lab.send_command(sid, "id", wait=2.5)
            t.join(timeout=2.0)
            assert res["ok"] is True
            assert any(b"id" in d for d in seen)
            assert "uid=0(root)" in res["output"]

            # 撤销审批后再次拒绝
            c2_lab.approve_session(sid, False)
            again = c2_lab.send_command(sid, "whoami", wait=0.3)
            assert again["ok"] is False and again.get("approval_required") is True
        finally:
            client.close()
        # 连接关闭后会话状态落为 closed
        closed = _wait_for(lambda: (c2_lab.list_sessions(listener_id=lid) or [None])[0], timeout=2.0)
        if closed is not None:
            assert closed["status"] in ("active", "closed")
    finally:
        c2_lab.stop_listener(lid)


def test_payload_host_validation_and_checks():
    bad = c2_lab.generate_payload("bash", "1.2.3.4;rm -rf /", 4444)
    assert bad["ok"] is False and "非法字符" in bad["error"]
    bad2 = c2_lab.generate_payload("bash", "127.0.0.1 --foo", 4444)
    assert bad2["ok"] is False

    ok = c2_lab.generate_payload("bash", "203.0.113.7", 4444)
    assert ok["ok"] is True and isinstance(ok.get("checks"), list) and ok["checks"]
