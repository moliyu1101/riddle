"""Phase 2 tests: Zero-Trust sandbox providers, IdentityBroker, custom tool sandbox routing, and decoupled callback service."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import callback_service, vault
from app.sandbox import (
    ContainerSandbox,
    IdentityBroker,
    LocalSubprocessSandbox,
    SandboxConfig,
    create_sandbox_provider,
)
from app.tools.custom_tools import _execute_tool_dict_spec


def test_local_sandbox_env_sanitization_and_path_confinement(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "should-never-leak-to-sandbox")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-should-not-leak")
    sbx = LocalSubprocessSandbox(SandboxConfig(work_dir=str(tmp_path), timeout_sec=10))

    res = sbx.exec_python(
        "import os, json\nprint(json.dumps({'has_vault': 'RIDDLE_VAULT_KEY' in os.environ, 'has_openai': 'OPENAI_API_KEY' in os.environ, 'x': args.get('x')}))",
        inputs={"x": 42},
    )
    assert res.ok is True
    assert '"has_vault": false' in res.stdout
    assert '"has_openai": false' in res.stdout
    assert '"x": 42' in res.stdout

    # Path escape must be blocked
    with pytest.raises(PermissionError):
        sbx.write_file("../escape.txt", "nope")


def test_local_sandbox_timeout(tmp_path):
    sbx = LocalSubprocessSandbox(SandboxConfig(work_dir=str(tmp_path), timeout_sec=1))
    res = sbx.exec_python("import time; time.sleep(5)", timeout=1)
    assert res.ok is False
    assert res.timed_out is True


def test_container_sandbox_security_flags(tmp_path):
    sbx = ContainerSandbox(SandboxConfig(work_dir=str(tmp_path), memory_limit_mb=256, cpu_limit=0.5, pids_limit=64))
    cmd = sbx.build_docker_command(["python3", "-c", "print(1)"], env={"RIDDLE_VAULT_KEY": "must-strip", "SAFE_FLAG": "yes"})
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert "--memory=256m" in cmd
    assert "--pids-limit=64" in cmd
    joined = " ".join(cmd)
    assert "RIDDLE_VAULT_KEY" not in joined
    assert "SAFE_FLAG=yes" in joined
    assert "/app/data" not in joined


def test_sandbox_factory_modes(monkeypatch, tmp_path):
    from app.sandbox.factory import UnavailableContainerSandbox

    monkeypatch.setenv("RIDDLE_SANDBOX_MODE", "local")
    assert isinstance(create_sandbox_provider(SandboxConfig(work_dir=str(tmp_path))), LocalSubprocessSandbox)
    monkeypatch.setenv("RIDDLE_SANDBOX_MODE", "container")
    monkeypatch.setattr("app.sandbox.factory.docker_available", lambda: False)
    assert isinstance(create_sandbox_provider(SandboxConfig(work_dir=str(tmp_path))), UnavailableContainerSandbox)
    monkeypatch.setattr("app.sandbox.factory.docker_available", lambda: True)
    assert isinstance(create_sandbox_provider(SandboxConfig(work_dir=str(tmp_path))), ContainerSandbox)


def test_identity_broker_injects_scoped_and_strips_internal_headers(monkeypatch):
    monkeypatch.setenv("RIDDLE_VAULT_KEY", "broker-unit-test-key")
    cred = SimpleNamespace(
        id="cred_admin",
        auth_kind="bearer",
        target_scope="allowed.example.com",
        username="",
        encrypted_secret=vault.encrypt_secret_payload({"token": "SECRET_JWT_XYZ"}),
        breaker_failures=0,
        breaker_until=None,
        last_status="ready",
        last_error="",
    )
    broker = IdentityBroker(credential_loader=lambda cid: cred if cid == "cred_admin" else None)

    # Allowed scope -> injects Authorization and strips X-Riddle-Credential-Id
    ok, pairs, meta = broker.inject_headers(
        "https://api.allowed.example.com/v1/me",
        {"X-Riddle-Credential-Id": "cred_admin", "Accept": "application/json"},
    )
    assert ok is True and meta["injected"] is True
    hdrs = dict(pairs)
    assert hdrs["Authorization"] == "Bearer SECRET_JWT_XYZ"
    assert "X-Riddle-Credential-Id" not in hdrs

    # Out-of-scope host -> blocked, no secret leaked
    ok2, pairs2, meta2 = broker.inject_headers(
        "https://evil.other.com/steal",
        {"X-Riddle-Credential-Id": "cred_admin"},
    )
    assert ok2 is False
    assert "Authorization" not in dict(pairs2)
    assert broker.blocked_scope_count == 1

    # Static role injection works without vault secret exposure
    broker.register_role_headers("user_a", {"Cookie": "sid=aaa"})
    ok3, pairs3, meta3 = broker.inject_headers("https://any.example.com", {"X-Riddle-Role": "user_a"})
    assert ok3 is True and dict(pairs3)["Cookie"] == "sid=aaa"
    assert "X-Riddle-Role" not in dict(pairs3)


def test_custom_tool_python_runs_in_sandbox_without_leaking_env(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_SANDBOX_MODE", "local")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-must-not-leak")
    res = _execute_tool_dict_spec(
        "custom_env_check",
        "python_script",
        {"script": "import os; print('LEAK' if 'OPENAI_API_KEY' in os.environ else 'CLEAN_' + str(args.get('tag')))"},
        {"tag": "v3"},
        cwd=tmp_path,
    )
    assert res["ok"] is True
    assert "CLEAN_v3" in res["output"]
    assert res["sandbox_backend"] == "local"


def test_decoupled_callback_service_health_and_oob_signing():
    sig = callback_service.sign_callback_event({"token": "t1", "a": 1}, "mysecret")
    assert len(sig) == 64
    client = TestClient(callback_service.app)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["decoupled"] is True
