"""C9 可观测与通知队列回归：SQLite outbox 重试退避 / OTel 封装 no-op 安全。"""
from __future__ import annotations

from pathlib import Path

from app import notify, telemetry


def test_notify_outbox_enqueue_and_retry_backoff(monkeypatch, tmp_path: Path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "notify_q.db"))

    qid = notify.enqueue_notification("测试告警", ["line1", "line2"], event_type="alert", link_path="/x")
    assert qid
    rows = notify.list_notify_queue()
    assert rows and rows[0]["id"] == qid and rows[0]["status"] == "pending" and rows[0]["attempts"] == 0

    calls: list[str] = []

    def failing_send(*a, **k):
        calls.append("fail")
        return {"ok": False, "error": "webhook down"}

    monkeypatch.setattr(notify, "send_notification_sync", failing_send)
    monkeypatch.setattr(notify, "raw_notify_config", lambda: {"enabled": True})

    t0 = 1000.0
    c1 = notify.process_pending_notifications(now=t0)
    assert c1["processed"] == 1 and c1["sent"] == 0
    row = notify.list_notify_queue()[0]
    assert row["status"] == "pending" and row["attempts"] == 1
    assert row["next_retry_at"] > t0

    # 未到期不再处理
    c2 = notify.process_pending_notifications(now=t0 + 1)
    assert c2["processed"] == 0

    # 到期后重试成功
    monkeypatch.setattr(notify, "send_notification_sync", lambda *a, **k: {"ok": True})
    c3 = notify.process_pending_notifications(now=row["next_retry_at"] + 1)
    assert c3["processed"] == 1 and c3["sent"] == 1
    row2 = notify.list_notify_queue()[0]
    assert row2["status"] == "sent" and row2["attempts"] == 2


def test_notify_outbox_reaches_failed_after_max_attempts(monkeypatch, tmp_path: Path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "notify_q2.db"))
    monkeypatch.setattr(notify, "raw_notify_config", lambda: {"enabled": True})
    monkeypatch.setattr(notify, "send_notification_sync", lambda *a, **k: {"ok": False, "error": "always down"})

    qid = notify.enqueue_notification("失败重试", ["x"])
    now = 2000.0
    for _ in range(notify.NOTIFY_QUEUE_MAX_ATTEMPTS):
        notify.process_pending_notifications(now=now)
        items = {r["id"]: r for r in notify.list_notify_queue()}
        now = items[qid]["next_retry_at"] + 1 if items[qid]["status"] == "pending" else now + 1

    final = {r["id"]: r for r in notify.list_notify_queue()}[qid]
    assert final["status"] == "failed"
    assert final["attempts"] == notify.NOTIFY_QUEUE_MAX_ATTEMPTS
    assert "always down" in final["last_error"]


def test_notify_outbox_skipped_when_disabled(monkeypatch, tmp_path: Path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "notify_q3.db"))
    monkeypatch.setattr(notify, "raw_notify_config", lambda: {"enabled": False})
    qid = notify.enqueue_notification("关闭态", ["x"])
    res = notify.process_pending_notifications(now=10.0)
    assert res["skipped"] == 1
    row = {r["id"]: r for r in notify.list_notify_queue()}[qid]
    assert row["status"] == "skipped"


def test_telemetry_noop_safe(monkeypatch):
    import asyncio

    for var in ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_TRACES_EXPORTER"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(telemetry, "_TRACER", None)
    assert telemetry.init_telemetry("riddle-test") is False
    assert telemetry.is_enabled() is False

    with telemetry.trace_span("test.span", k="v") as span:
        assert span is None

    @telemetry.traced("test.fn")
    def _f(x):
        return x + 1

    @telemetry.traced("test.afn")
    async def _af(x):
        return x * 2

    assert _f(1) == 2
    assert asyncio.run(_af(3)) == 6

    # 配置了 endpoint 但没有装 SDK 也不能抛异常
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
    assert isinstance(telemetry.init_telemetry("riddle-test"), bool)
    monkeypatch.setattr(telemetry, "_TRACER", None)
