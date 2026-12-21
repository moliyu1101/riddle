"""Phase 0 hardening regression tests: Vault AES-GCM v2, fail-closed guards, ask-tier blocking, default tool visibility, Dockerfile sanity."""
from __future__ import annotations

import base64
from pathlib import Path
from unittest.mock import patch

import pytest

from app import vault
from app.agents import tool_visibility as tv
from app.tools.executor import ToolExecutor

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_has_no_literal_backslash_n_continuation():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert r"requirements-redteam.txt \n" not in text


def test_vault_aes_gcm_v2_roundtrip_and_tamper_detection(monkeypatch):
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "unit-test-vault-secret-key-phase0")
    sample = {"password": "s3cr3t!value", "totp_secret": "JBSWY3DPEHPK3PXP"}
    token = vault.encrypt_secret_payload(sample)
    assert token.startswith("v2:")
    assert vault.decrypt_secret_payload(token) == sample

    # Tamper with ciphertext byte -> must fail integrity check
    raw = bytearray(base64.urlsafe_b64decode(token[3:]))
    raw[-1] ^= 0xFF
    tampered = "v2:" + base64.urlsafe_b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(ValueError, match="完整性校验失败"):
        vault.decrypt_secret_payload(tampered)


def test_vault_v1_backward_compatible_decrypt(monkeypatch):
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "unit-test-vault-secret-key-phase0")
    legacy_payload = {"token": "legacy-abc-123"}
    v1_token = vault._encrypt_v1_legacy(legacy_payload)
    assert v1_token.startswith("v1:")
    assert vault.decrypt_secret_payload(v1_token) == legacy_payload


def test_tool_visibility_defaults_enabled_at_24(monkeypatch):
    monkeypatch.delenv("RIDDLE_TOOL_VISIBILITY_LIMIT", raising=False)
    tools = [
        {"type": "function", "function": {"name": f"tool_{i}", "description": f"desc {i}", "parameters": {"type": "object", "properties": {}}}}
        for i in range(40)
    ]
    res = tv.split_tools(tools, query_text="tool_35")
    assert res["enabled"] is True
    assert res["limit"] == 24
    assert len(res["visible"]) <= 24
    assert len(res["deferred"]) >= 16


def test_executor_honeyguard_fail_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("RIDDLE_GUARD_FAIL_OPEN", raising=False)
    ex = ToolExecutor("https://example.com", work_dir=str(tmp_path))
    with patch("app.tools.honeyguard.scan_command", side_effect=RuntimeError("boom")):
        res = ex.run_shell("echo hi")
    assert res["ok"] is False
    assert res["blocked"] is True
    assert res.get("guard_error") is True


def test_executor_intercept_ask_blocks_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("RIDDLE_ASK_COMPAT_ALLOW", raising=False)
    monkeypatch.delenv("RIDDLE_GUARD_FAIL_OPEN", raising=False)
    ex = ToolExecutor("https://example.com", work_dir=str(tmp_path))
    fake_ic = {
        "tier": "ask",
        "action": "ask",
        "rule": "listener_change",
        "approval_status": "pending",
        "entry_id": "apr-123",
        "reason": "needs manual approval",
    }
    with patch("app.fusion.intercept.evaluate_command", return_value=fake_ic):
        res = ex.run_shell("echo hi")
    assert res["ok"] is False
    assert res["blocked"] is True
    assert res.get("awaiting_approval") is True
    assert res.get("approval_id") == "apr-123"


def test_executor_intercept_fail_closed_on_exception(tmp_path, monkeypatch):
    monkeypatch.delenv("RIDDLE_GUARD_FAIL_OPEN", raising=False)
    ex = ToolExecutor("https://example.com", work_dir=str(tmp_path))
    with patch("app.fusion.intercept.evaluate_command", side_effect=RuntimeError("db down")):
        res = ex.run_shell("echo hi")
    assert res["ok"] is False
    assert res["blocked"] is True
    assert res.get("guard_error") is True
