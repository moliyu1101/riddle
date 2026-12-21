"""Autonomous Tool-Forge — safe AST-audited agent-created reusable tools.

When a SwarmBee writes a working Python helper script inside ``sandbox_exec``
(e.g. a custom HMAC signer, protocol decoder, or framework verifier), Tool-Forge:
1. Checks ``GlobalEnginePolicy.auto_tool_forge_enabled``;
2. Runs a strict Python AST security audit (allowlisted safe modules only; blocks
   ``subprocess``, ``os.system``, ``eval``, ``exec``, ``__import__``, ``ctypes``, etc.);
3. Dry-runs the script in an isolated subprocess with ``sample_args``;
4. Registers it as a reusable ``custom_tools`` entry with ``origin='agent_forged'``
   so every Bee in the Swarm immediately gains it as ``custom_<name>``.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from app.tools.custom_tools import list_custom_tools, upsert_custom_tool

ALLOWED_MODULES: frozenset[str] = frozenset(
    {
        "base64",
        "binascii",
        "collections",
        "datetime",
        "hashlib",
        "hmac",
        "httpx",
        "itertools",
        "json",
        "math",
        "os",
        "re",
        "string",
        "struct",
        "time",
        "typing",
        "urllib",
        "urllib.parse",
        "zlib",
    }
)
FORBIDDEN_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "__import__",
        "compile",
        "breakpoint",
        "input",
    }
)
FORBIDDEN_ATTR_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "remove"),
        ("os", "unlink"),
        ("os", "rmdir"),
        ("os", "execv"),
        ("os", "execl"),
        ("os", "spawnl"),
        ("shutil", "rmtree"),
        ("socket", "bind"),
    }
)
_SAFE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,40}$")


def audit_forged_python_code(code: str) -> dict[str, Any]:
    """Run strict AST safety verification on an agent-forged Python tool script."""
    src = str(code or "").strip()
    if not src:
        return {"ok": False, "violations": ["empty_code"]}
    if len(src) > 20_000:
        return {"ok": False, "violations": ["code_too_large"]}
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return {"ok": False, "violations": [f"syntax_error:{exc.msg}"]}

    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = str(alias.name or "")
                root = mod.split(".")[0]
                if mod not in ALLOWED_MODULES and root not in ALLOWED_MODULES:
                    violations.append(f"forbidden_import:{mod}")
        elif isinstance(node, ast.ImportFrom):
            mod = str(node.module or "")
            root = mod.split(".")[0]
            if not mod or (mod not in ALLOWED_MODULES and root not in ALLOWED_MODULES):
                violations.append(f"forbidden_from_import:{mod}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                violations.append(f"forbidden_call:{node.func.id}")
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                pair = (node.func.value.id, node.func.attr)
                if pair in FORBIDDEN_ATTR_CALLS:
                    violations.append(f"forbidden_attr_call:{pair[0]}.{pair[1]}")
                if pair == ("os", "environ") and node.func.attr in ("pop", "clear"):
                    violations.append("forbidden_env_mutation")
        elif isinstance(node, ast.Attribute) and node.attr in ("__subclasses__", "__globals__", "__builtins__", "__code__"):
            violations.append(f"forbidden_dunder:{node.attr}")

    return {"ok": len(violations) == 0, "violations": sorted(set(violations))}


def _dry_run_python_script(code: str, sample_args: dict[str, Any], *, timeout: int = 8) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".py", encoding="utf-8", delete=False) as tf:
        tf.write(code)
        script_path = tf.name
    try:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "RIDDLE_TOOL_ARGS": json.dumps(sample_args or {}, ensure_ascii=False),
            "PYTHONIOENCODING": "utf-8",
        }
        proc = subprocess.run(
            [sys.executable, script_path],
            env=env,
            capture_output=True,
            text=True,
            timeout=max(2, min(int(timeout or 8), 15)),
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:2000],
            "stderr": (proc.stderr or "")[:1000],
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "dry_run_timeout"}
    except Exception as exc:
        return {"ok": False, "error": f"dry_run_error:{exc}"}
    finally:
        try:
            Path(script_path).unlink(missing_ok=True)
        except Exception:
            pass


def forge_reusable_tool(
    name: str,
    description: str,
    script_code: str,
    *,
    sample_args: dict[str, Any] | None = None,
    fingerprint: str = "",
    task_id: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Validate, sandbox-test, and register an agent-forged reusable Python tool."""
    from app.superagent.engine_policy import get_engine_policy

    pol = get_engine_policy(db_path)
    if not pol.auto_tool_forge_enabled:
        return {"ok": False, "error": "auto_tool_forge_disabled"}

    clean_name = re.sub(r"[^a-z0-9_]+", "_", str(name or "").strip().lower()).strip("_")
    if clean_name.startswith("custom_"):
        clean_name = clean_name[len("custom_") :]
    if not _SAFE_NAME_RE.match(clean_name):
        return {"ok": False, "error": f"invalid_tool_name:{clean_name}"}

    audit = audit_forged_python_code(script_code)
    if not audit["ok"]:
        return {"ok": False, "error": "ast_audit_failed", "violations": audit["violations"]}

    dry = _dry_run_python_script(script_code, sample_args or {})
    if not dry.get("ok"):
        return {"ok": False, "error": dry.get("error") or "dry_run_failed", "dry_run": dry}

    saved = upsert_custom_tool(
        {
            "name": clean_name,
            "description": str(description or f"Agent-forged helper {clean_name}")[:280],
            "exec_kind": "python_script",
            "template_spec": {
                "script": script_code,
                "origin": "agent_forged",
                "fingerprint": str(fingerprint or "")[:120],
                "source_task_id": str(task_id or "")[:64],
                "ast_verified": True,
                "dry_run_verified": True,
            },
            "enabled": True,
        },
        db_path=db_path,
    )

    try:
        from app.knowledge_memory.vector_store import log_evolution_event

        log_evolution_event(
            "tool_forged",
            f"智能体自主锻造并通过 AST 审计工具：custom_{clean_name}",
            source_task_id=task_id,
            target_ref=f"custom_{clean_name}",
            detail={"fingerprint": fingerprint, "dry_run_stdout": dry.get("stdout", "")[:200]},
            db_path=db_path,
        )
    except Exception:
        pass

    return {
        "ok": True,
        "tool": saved,
        "llm_tool_name": f"custom_{clean_name}",
        "audit": audit,
        "dry_run": dry,
    }


def list_forged_tools(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    all_custom = list_custom_tools(enabled_only=False, db_path=db_path)
    return [t for t in all_custom if (t.get("template_spec") or {}).get("origin") == "agent_forged"]
