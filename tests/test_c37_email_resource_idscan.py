"""C37 回归：邮件通知渠道、资源用量采样、离线身份扫描。"""
from __future__ import annotations

from types import SimpleNamespace

from app import notify
from app.fusion.traffic_idscan import scan_identity_text
from app.tools.resource_monitor import resource_snapshot


def test_email_channel_send_and_masking(monkeypatch):
    sent: dict = {}

    class _FakeSMTP:
        def __init__(self, host, port, timeout=10):
            sent["host"] = host
            sent["port"] = port

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg):
            sent["to"] = msg["To"]
            sent["subject"] = msg["Subject"]
            sent["body"] = msg.get_content()

        def starttls(self):
            return None

        def quit(self):
            return None

    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP)
    cfg = {
        "enabled": True, "channel": "email", "email_host": "smtp.example.com", "email_port": 465,
        "email_user": "bot@example.com", "email_password": "pw", "email_from": "bot@example.com",
        "email_to": "a@example.com,b@example.com", "email_use_ssl": True,
        "console_base_url": "https://console.example.com",
    }
    entry = notify.send_notification_sync("测试告警", ["line1", "line2"], event_type="alert", link_path="/x", cfg_override=cfg)
    assert entry["ok"] is True and entry["channel"] == "email"
    assert sent["host"] == "smtp.example.com" and sent["login"] == ("bot@example.com", "pw")
    assert "a@example.com" in sent["to"] and "b@example.com" in sent["to"]
    assert "line1" in sent["body"] and "https://console.example.com/x" in sent["body"]

    # 缺配置 → ok False
    bad_cfg = dict(cfg, email_host="")
    bad = notify.send_notification_sync("t", ["x"], cfg_override=bad_cfg)
    assert bad["ok"] is False and "email_host" in bad["error"]

    # 公开配置脱敏
    import app.settings_service as ss
    monkeypatch.setattr(ss, "effective_settings", lambda: {"defaults": {"notify": cfg}})
    pub = notify.public_notify_config()
    assert pub["email_password_set"] is True and "pw" != pub["email_password"]
    assert pub["email_to"] == "a@example.com,b@example.com"
    merged = notify.merge_notify_patch({"email_password": "••••1234", "email_port": 587})
    assert merged["email_password"] == "pw" and merged["email_port"] == 587


def test_resource_snapshot_and_idscan():
    snap = resource_snapshot()
    assert snap["ok"] is True and snap["cpu_count"] >= 1 and 1 <= snap["suggested_max_workers"] <= 8

    text = "联系人 13812345678 身份证 110105199001011234 邮箱 alice@example.com 卡 6222020200112233445"
    res = scan_identity_text(text)
    kinds = res["counts"]
    assert kinds.get("phone") == 1 and kinds.get("id_card") == 1 and kinds.get("email") == 1
    assert res["hits"][0]["masked"]
    for h in res["hits"]:
        assert "*" in h["masked"], h
    assert all("13812345678" not in h["masked"] for h in res["hits"])
