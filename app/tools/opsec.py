"""OPSEC 痕迹治理：子进程凭据剥离、统一 UA 身份、收尾清理清单。

- 子进程（run_shell / 后台 job）默认不再继承宿主密钥类环境变量（RIDDLE_*、各类 API Key/Token/Cookie 等）；
- HTTP 请求缺省注入统一 UA（可由 Program Profile `opsec_ua` 或 `RIDDLE_OPSEC_UA` 覆写）；
- 提供收尾清理清单，便于红队任务结束前核对监听/作业/临时文件/账号的清理。
"""
from __future__ import annotations

import os
import re
import ssl
from typing import Any

_SENSITIVE_RE = re.compile(
    r"(?:RIDDLE_|FUSION_|OPENAI|ANTHROPIC|DEEPSEEK|LLM_|AWS_|AZURE_|GOOGLE_|GCP_|GCLOUD|"
    r"GITHUB_TOKEN|GH_TOKEN|NVD_API_KEY|API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|"
    r"COOKIE|CREDENTIAL|PRIVATE_KEY)",
    re.I,
)
_SAFE_KEYS = frozenset({
    "PATH", "HOME", "USER", "USERNAME", "USERPROFILE", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TERM",
    "TMP", "TEMP", "TMPDIR", "WINDIR", "SYSTEMROOT", "COMSPEC", "PATHEXT", "OS", "PWD", "OLDPWD",
    "PLAYWRIGHT_BROWSERS_PATH", "WORKER_WORK_ROOT", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONPATH",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
})
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
_UA_INJECTED = False


def is_sensitive_key(key: str) -> bool:
    k = str(key or "")
    up = k.upper()
    if up in _SAFE_KEYS:
        return False
    return bool(_SENSITIVE_RE.search(k))


def _proxy_has_creds(val: str) -> bool:
    return "@" in (val or "")


def sanitized_subprocess_env(profile: dict[str, Any] | None = None, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """构造剥离凭据后的子进程环境变量（保留系统可运行必需变量与无凭据代理）。"""
    prof = profile if isinstance(profile, dict) else {}
    source = dict(base_env if base_env is not None else os.environ)
    out: dict[str, str] = {}
    for k, v in source.items():
        if is_sensitive_key(k):
            continue
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy") and _proxy_has_creds(str(v)):
            continue
        out[k] = str(v)
    extra = prof.get("opsec_env") if isinstance(prof.get("opsec_env"), dict) else {}
    for k, v in (extra or {}).items():
        kk = str(k)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", kk) and not is_sensitive_key(kk):
            out[kk] = str(v)[:400]
    return out


def resolve_default_ua(profile: dict[str, Any] | None = None) -> str:
    prof = profile if isinstance(profile, dict) else {}
    ua = str(prof.get("opsec_ua") or os.environ.get("RIDDLE_OPSEC_UA") or "").strip()
    return ua[:300] or _DEFAULT_UA


def ensure_ua_header(headers: dict[str, str] | None, profile: dict[str, Any] | None = None) -> dict[str, str]:
    """若调用方未显式携带 User-Agent，则注入任务统一 UA（不覆盖显式 UA）。"""
    out = dict(headers or {})
    if not any(str(k).lower() == "user-agent" for k in out):
        out["User-Agent"] = resolve_default_ua(profile)
    return out


def http_tls_verify_policy(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """解析原生 HTTP 客户端的 TLS 校验策略。

    优先级：Program Profile 的 ``tls_verify``（bool/字符串） > 环境变量
    ``RIDDLE_HTTP_TLS_VERIFY``；默认 ``off`` 保持对自签目标站的扫描兼容，
    开启 ``strict`` 时使用系统根证书或 ``ca_bundle`` / ``RIDDLE_HTTP_CA_BUNDLE``。
    """
    prof = profile if isinstance(profile, dict) else {}
    raw = prof.get("tls_verify")
    strict_tokens = ("1", "true", "on", "strict", "verify")
    off_tokens = ("0", "false", "off", "no")
    if isinstance(raw, bool):
        mode = "strict" if raw else "off"
    else:
        raw_s = str(raw or "").strip().lower()
        if raw_s in strict_tokens:
            mode = "strict"
        elif raw_s in off_tokens:
            mode = "off"
        else:
            env = str(os.environ.get("RIDDLE_HTTP_TLS_VERIFY", "") or "").strip().lower()
            mode = "strict" if env in strict_tokens else "off"
    bundle = str(prof.get("ca_bundle") or os.environ.get("RIDDLE_HTTP_CA_BUNDLE") or "").strip()
    return {"mode": mode, "ca_bundle": bundle}


def http_tls_verify_context(profile: dict[str, Any] | None = None) -> Any:
    """返回 httpx ``verify`` 参数：off → False；strict → 已配置的 SSLContext。"""
    policy = http_tls_verify_policy(profile)
    if policy["mode"] != "strict":
        return False
    bundle = policy["ca_bundle"]
    try:
        if bundle and os.path.isfile(bundle):
            return ssl.create_default_context(cafile=bundle)
    except Exception:
        pass
    return ssl.create_default_context()


def opsec_policy(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """返回当前 OPSEC 策略摘要（用于设置页/API 展示，不回显任何敏感值）。"""
    prof = profile if isinstance(profile, dict) else {}
    stripped = sorted(k for k in os.environ if is_sensitive_key(k))
    tls_policy = http_tls_verify_policy(prof)
    return {
        "ua": resolve_default_ua(prof),
        "strip_env": True,
        "stripped_env_count": len(stripped),
        "stripped_env_keys": stripped[:40],
        "proxy_with_credentials_dropped": True,
        "http_tls_verify": tls_policy["mode"],
        "http_ca_bundle_configured": bool(tls_policy["ca_bundle"]),
        "cleanup_checklist": [
            "停止所有回连监听与 OOB/SSH 隧道（/api/p4/c2/listener/status 确认无 online 会话）",
            "停止后台 job 与子进程（job_status / job_stop）",
            "删除工作区临时脚本、上传样本与临时文件",
            "撤销测试创建的账号、密钥、计划任务或持久化项",
            "在报告附录记录清理命令与清理后的验证输出",
        ],
    }


def cleanup_checklist(*, task_id: str = "", work_dir: str = "") -> dict[str, Any]:
    """生成任务收尾清理清单（含工作区临时文件计数提示）。"""
    from pathlib import Path

    temp_files: list[str] = []
    if work_dir:
        try:
            root = Path(work_dir)
            if root.is_dir():
                for p in list(root.rglob("*"))[:2000]:
                    if p.is_file() and p.suffix.lower() in (".tmp", ".temp", ".bak", ".py", ".sh", ".bat", ".ps1"):
                        temp_files.append(p.name)
                        if len(temp_files) >= 30:
                            break
        except Exception:
            temp_files = []
    return {
        "task_id": task_id,
        "work_dir": work_dir,
        "candidate_temp_files": temp_files,
        "checklist": opsec_policy()["cleanup_checklist"],
    }


# ---------------------------------------------------------------------------
# 命令级身份统一：扫描器 UA 参数注入 + CURL_HOME / SQLMAP_AGENT 环境兜底
# ---------------------------------------------------------------------------
import hashlib as _hashlib
import shlex as _shlex
import tempfile as _tempfile
from pathlib import Path as _Path

_UA_PRESENT_RE = re.compile(r"(?i)(?:\s-A(?:\s|$)|--user-agent\b|user-agent\s*:|--user-agent=)", re.I)


def _dq(value: str) -> str:
    """双引号包裹并转义（兼容 POSIX sh 与 Windows cmd）。"""
    return '"' + str(value).replace('"', '\\"') + '"'


def identity_inject_enabled() -> bool:
    return os.environ.get("RIDDLE_OPSEC_IDENTITY", "1").strip().lower() not in ("0", "false", "off", "no")


def rewrite_command_identity(command: str, ua: str | None = None) -> tuple[str, list[str]]:
    """对命令行中的已知扫描器自动补齐统一 UA 参数（已有 UA 设置则不重复注入）。"""
    cmd = str(command or "")
    if not cmd or not identity_inject_enabled():
        return cmd, []
    u = str(ua or resolve_default_ua()).strip() or _DEFAULT_UA
    notes: list[str] = []

    def has_ua(c: str) -> bool:
        return bool(_UA_PRESENT_RE.search(c))

    if re.search(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?nuclei(?:\s|$)", cmd, re.I) and not has_ua(cmd):
        cmd += f" -H {_dq('User-Agent: ' + u)}"
        notes.append("nuclei:-H UA")
    if re.search(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?ffuf(?:\s|$)", cmd, re.I) and not re.search(r"(?i)user-agent|random-agent", cmd):
        cmd += f" -H {_dq('User-Agent: ' + u)}"
        notes.append("ffuf:-H UA")
    if re.search(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?katana(?:\s|$)", cmd, re.I) and not has_ua(cmd):
        cmd += f" -H {_dq('User-Agent: ' + u)}"
        notes.append("katana:-H UA")
    if re.search(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?sqlmap(?:\s|$)", cmd, re.I) and not re.search(r"(?i)--user-agent|--random-agent", cmd):
        cmd += f" --user-agent={_dq(u)}"
        notes.append("sqlmap:--user-agent")
    if re.search(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?arjun(?:\s|$)", cmd, re.I) and not re.search(r"(?i)user-agent|random-agent", cmd):
        cmd += f" --headers {_dq('{\"User-Agent\":\"' + u + '\"}')}"
        notes.append("arjun:--headers UA")
    if re.search(r"(?:^|[;&|]\s*|\s)curl(?:\s|$)", cmd, re.I) and not has_ua(cmd):
        cmd += f" -A {_dq(u)}"
        notes.append("curl:-A UA")
    return cmd, notes


def opsec_env_overrides(ua: str | None = None) -> dict[str, str]:
    """生成子进程身份兜底环境：CURL_HOME(.curlrc) 与 SQLMAP_AGENT。"""
    if not identity_inject_enabled():
        return {}
    u = str(ua or resolve_default_ua()).strip() or _DEFAULT_UA
    out: dict[str, str] = {"SQLMAP_AGENT": u, "SQLMAP_USER_AGENT": u}
    try:
        tag = _hashlib.sha1(u.encode("utf-8", "ignore")).hexdigest()[:10]
        home = _Path(_tempfile.gettempdir()) / f"riddle_curl_home_{tag}"
        home.mkdir(parents=True, exist_ok=True)
        rc = home / ".curlrc"
        content = f'user-agent = "{u.replace(chr(34), "")}"\nheader = "Accept-Language: en-US,en;q=0.9"\n'
        if not rc.exists() or rc.read_text(encoding="utf-8", errors="replace") != content:
            rc.write_text(content, encoding="utf-8")
        out["CURL_HOME"] = str(home)
    except Exception:
        pass
    return out
