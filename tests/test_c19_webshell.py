"""C19 Webshell 台账回归：口令加密、连通性测试、confirm 门控执行。"""
from __future__ import annotations

import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from app.tools import webshell_manager as wm


def _start_shell_server():
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
            cmd = (body.get("cmd") or [""])[0]
            if cmd.startswith("echo "):
                out = cmd[5:]
            else:
                out = "OUT:" + cmd
            data = out.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_webshell_register_encrypt_test_exec_and_delete(monkeypatch, tmp_path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "ws.db"))
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "unit-test-webshell-vault-key")

    srv, port = _start_shell_server()
    try:
        bad = wm.register_webshell("not-a-url", db_path=str(tmp_path / "ws.db"))
        assert bad["ok"] is False

        reg = wm.register_webshell(
            f"http://127.0.0.1:{port}/shell.php", task_id="t_ws", kind="php",
            param_name="cmd", password="Sup3rPass!", password_param="pass", note="测试马",
            db_path=str(tmp_path / "ws.db"),
        )
        assert reg["ok"] is True
        ws = reg["webshell"]
        ws_id = ws["id"]
        assert ws["password_set"] is True and "password" not in ws

        # 口令加密落库，不含明文
        conn = sqlite3.connect(str(tmp_path / "ws.db"))
        try:
            enc = conn.execute("SELECT password_enc FROM webshell_ledger WHERE id = ?", (ws_id,)).fetchone()[0]
        finally:
            conn.close()
        assert enc.startswith("v2:") and "Sup3rPass!" not in enc

        # 列表不泄露口令
        listed = wm.list_webshells(task_id="t_ws", db_path=str(tmp_path / "ws.db"))
        assert len(listed) == 1 and listed[0]["password_set"] is True
        assert "Sup3rPass!" not in str(listed)

        # 连通性测试（echo 随机标记）
        tr = wm.test_webshell(ws_id, db_path=str(tmp_path / "ws.db"))
        assert tr["ok"] is True and tr["marker_matched"] is True and tr["status"] == "ok"
        assert len(tr["response_sha256"]) == 64

        # 无 confirm 拒绝执行
        deny = wm.exec_webshell_command(ws_id, "whoami", confirm=False, db_path=str(tmp_path / "ws.db"))
        assert deny["ok"] is False and deny.get("approval_required") is True

        # confirm 后执行并回读
        res = wm.exec_webshell_command(ws_id, "whoami", confirm=True, db_path=str(tmp_path / "ws.db"))
        assert res["ok"] is True and "OUT:whoami" in res["output"]

        assert wm.delete_webshell(ws_id, db_path=str(tmp_path / "ws.db")) is True
        assert wm.list_webshells(db_path=str(tmp_path / "ws.db")) == []
    finally:
        srv.shutdown()
