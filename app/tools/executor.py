"""工具执行器：worker 真实挖洞的底层能力。

提供给 LLM 通过 function calling 调用：
- run_shell: 受控执行任意命令（带超时、输出截断、自毁防护、工作目录隔离）
- http_request: 发原始 HTTP 请求，返回完整请求包+响应包（取证用）
"""
from __future__ import annotations

import base64
import difflib
import hashlib
import json
import os
import re
import selectors
import signal
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Optional

import httpx

from app.agents.business_profiler import profile_business, render_business_block
from app.agents.prefilter import capped_resolution
from app.config import worker_config
from app.telemetry import traced
from app.memory import drop_file_cache, drop_tree_cache, trim_process_memory
from app.tools.decoder import decode_transform as _decode_transform
from app.tools.guard import (
    CommandBlocked,
    NeedsConfirm,
    check_command,
    check_http_request,
    check_rm_cwd,
    check_task_forbidden,
    normalize_guard_ops,
    parse_forbidden_ops,
)
from app.tools.js_analyzer import analyze_javascript as analyze_js_text
from app.tools.js_analyzer import analyze_url as analyze_js_url
from app.tools.auth_tools import credential_brute as _credential_brute
from app.tools.auth_tools import login_form_scan as _login_form_scan
from app.tools.auth_tools import login_session as _login_session
from app.tools.attack_tools import crawl_links as _crawl_links
from app.tools.attack_tools import diff_response as _diff_response
from app.tools.attack_tools import http_batch as _http_batch
from app.tools.attack_tools import timing_probe as _timing_probe
from app.tools.browser_actions import browser_action as _browser_action_tool
from app.agents.knowledge import lookup_kb_file as _kb_lookup_tool
from app.tools.evidence_capture import capture_evidence as _capture_evidence_tool
from app.tools.evidence_trail import append_trail as _append_evidence_trail
from app.tools.probe_tools import access_boundary as _access_boundary
from app.tools.probe_tools import injection_probe as _injection_probe
from app.tools.probe_tools import sqli_probe as _sqli_probe
from app.tools.probe_tools import upload_probe as _upload_probe
from app.tools.program_profile import enforce_http_profile, normalize_program_profile
from app.tools.recon import asset_discovery as _asset_discovery
from app.tools.recon import fingerprint as _fingerprint
from app.tools.recon import _normalize_target as _norm_target
from app.tools.verify_chain import (
    _SIGNAL_SNIPPET,
    build_probe_request as _build_probe_request,
    get_verify_actions as _get_verify_actions,
    mark_action_result as _mark_action_result,
    summarize_evidence as _summarize_evidence,
)
from app.tools.waf_advisor import (
    _detect_waf as _waf_detect,
    _header_variants as _waf_header_variants,
    _normalize_headers as _waf_norm_headers,
    suggest_waf_bypass as _suggest_waf_bypass,
)

# 只读测绘查询硬上限：worker 用它确认归属/探攻击面，不是全量测绘，给小额度即可。
_FOFA_LOOKUP_MAX_SIZE = 30
# 企业 session cookie jar 上限，防异常站点塞爆内存。
_SESSION_MAX_COOKIES = 50
_SESSION_MAX_HEADERS = 30

# 单目标工作目录落地日志体积上限（字节）。24x7 防撞盘：超限后停止写新日志文件，
# 仍把截断输出回传给 LLM，不影响挖掘，只是不再落地完整证据。
_WORKDIR_MAX_BYTES = int(os.environ.get("WORKER_WORKDIR_MAX_BYTES", str(50 * 1024 * 1024)))
# 每写这么多次日志做一次真实全目录体积校准（捕获 shell 子进程 curl -o/wget/重定向直落的顶层文件；
# _dir_size 用非递归 glob，只数顶层文件，git clone 落的子目录树不在统计内）。
_WORKDIR_RESCAN_EVERY = 32
_SHELL_CAPTURE_MAX_BYTES = int(os.environ.get("WORKER_SHELL_CAPTURE_MAX_BYTES", str(512 * 1024)))
# HTTP 响应体读取上限（字节）：超限截断并标注，保护内存。与 _SHELL_CAPTURE_MAX_BYTES 同思路。
_HTTP_MAX_BYTES = int(os.environ.get("WORKER_HTTP_MAX_BYTES", str(2 * 1024 * 1024)))
# http_request 自动 WAF 绕过：检测到 WAF 拦截时自动重试无害变体（头/URL 编码/body 编码），
# 最多 3 次；绕过成功返回结果并标记 waf.bypassed。默认开启，可设 RIDDLE_AUTO_WAF_BYPASS=0 关闭。
_AUTO_WAF_BYPASS = os.environ.get("RIDDLE_AUTO_WAF_BYPASS", "1").strip().lower() not in ("0", "false", "no", "off")
# 自动绕过单次最多尝试的变体数，控制请求量。
_AUTO_WAF_MAX_TRIES = int(os.environ.get("RIDDLE_AUTO_WAF_MAX_TRIES", "3"))

# path_probe 内置字典：常见管理/接口路径 + 备份/源码泄露路径（SRC 高频）。
_PATH_DICT = [
    "admin", "login", "api", "upload", "uploads", "static", "assets", "swagger",
    "swagger-ui", "swagger-ui.html", "v3/api-docs", "v2/api-docs", "actuator",
    "actuator/health", "actuator/env", "console", "manage", "manager", "config",
    "backup", "test", "phpmyadmin", "adminer", "robots.txt", "sitemap.xml",
    ".well-known/security.txt", "druid", "druid/index.html", "nacos", "eureka",
    "graphql", "graphiql", "doc", "docs", "api-docs", "user", "users",
    "admin/login", "system", "index.php", "index.jsp", "web.config", "crossdomain.xml",
]
_BACKUP_PATH_DICT = [
    ".git/config", ".git/HEAD", ".git/index", ".svn/entries", ".svn/wc.db",
    ".DS_Store", "www.zip", "web.zip", "backup.zip", "site.zip", "code.zip",
    "src.zip", "wwwroot.zip", "html.zip", "web.rar", "www.rar", "backup.rar",
    "index.php.bak", "index.php~", "config.php.bak", "config.php~", ".env",
    ".env.bak", ".env.local", ".htaccess", ".gitignore", "WEB-INF/web.xml",
    "WEB-INF/classes/application.properties", "application.yml", "application.properties",
    "database.sql", "db.sql", "dump.sql", "backup.sql", "data.sql",
]
# 备份/源码泄露路径命中特征：body 含这些关键词才算真泄露（避免框架 404 页误报）。
_BACKUP_HIT_MARKERS = (
    "[core]", "repositoryformatversion", "ref:", "packed-refs", "svn:",
    "application.properties", "spring.datasource", "DB_PASSWORD", "APP_KEY",
    "CREATE TABLE", "INSERT INTO", "mysql", "password=", "secret=", "token=",
    "api_key", "apikey", "access_key", "BEGIN RSA", "BEGIN PRIVATE",
)
_REFLECT_GUIDANCE = (
    "本次未执行。请先反思：会不会删库、清缓存、覆盖已有文件导致改不回？"
    "能改成 SRC_TEST_ 哨兵、ROLLBACK、或只证明接口存在就不要做破坏。"
    "若确认是无害验证，再次调用并设 confirm_destructive=true，confirm_reason 写明原因。"
)


def _confirm_pause(exc: NeedsConfirm) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_confirm": True,
        "error": f"疑似不可逆操作，先停一下：{exc.reason}",
        "guidance": _REFLECT_GUIDANCE,
    }


def _truncate(text: str, limit: Optional[int] = None) -> str:
    from app.tools.runtime.http_runtime import truncate_text as _rt_truncate

    return _rt_truncate(text, limit=limit)


def _normalize_headers(headers: Any) -> dict[str, str]:
    from app.tools.runtime.http_runtime import normalize_headers as _rt_norm_headers

    return _rt_norm_headers(headers)


def _merge_forbidden_ops(src_rules: str, guard_ops: Optional[list[str]]) -> list[str]:
    """合并任务级拦截：额外规则文本解析出的禁止操作 + 界面勾选的八大类，保序去重。

    勾了什么拦什么；未勾选的类别一律放行，避免全局硬拦导致合法漏洞验证被挡、洞被忽略。
    """
    merged: list[str] = []
    for op in [*parse_forbidden_ops(src_rules), *normalize_guard_ops(guard_ops)]:
        if op not in merged:
            merged.append(op)
    return merged


class ToolExecutor:
    def __init__(
        self,
        target: str,
        work_dir: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
        enterprise: bool = False,
        fofa_key: str = "",
        fofa_base_url: str = "",
        engine: str = "fofa",
        src_rules: str = "",
        guard_ops: Optional[list[str]] = None,
        task_id: str = "",
        program_profile: Optional[dict[str, Any]] = None,
        credential_loader: Optional[Callable[[str], Any]] = None,
        credential_updater: Optional[Callable[[Any, bool, int, str], None]] = None,
    ):
        self.target = target
        self.task_id = task_id or ""
        self.program_profile = normalize_program_profile(program_profile)
        self._credential_loader = credential_loader
        self._credential_updater = credential_updater
        self._role_sessions: dict[str, dict[str, dict[str, str]]] = {}
        self._spawned_job_ids: set[str] = set()
        self.intent_id: str = ""
        self.db_path_override: Optional[str] = None
        self.cancel_event = cancel_event or threading.Event()
        # 企业模式：对目标生产环境的破坏性命令做额外硬拦截。
        self.enterprise = enterprise
        # WAF 拦截记忆：URL 曾被拦 → LLM 后续手动变形拿到正常响应时标记 llm_manual 闭环。
        self._waf_blocked_urls: dict[str, str] = {}
        # 显式登记的凭据键（session_set/凭据注入写入）：被动吸收的站点普通 cookie
        # （如设备会话 TWFID、CSRF token）不进这里——「凭据注入」状态只认显式凭据。
        self._explicit_session_keys: set[str] = set()
        # 任务级禁止操作：任务界面勾选的八大类拦截 + 额外规则文本解析的禁止操作，合并生效（保序去重）。
        # 勾了什么拦什么；未勾选的类别一律放行，避免全局硬拦导致合法漏洞验证被挡、洞被忽略。
        self._forbidden_ops = _merge_forbidden_ops(src_rules, guard_ops)
        # 资产测绘引擎：fofa_lookup 走任务选定的引擎（FOFA / Quake / Hunter / …），
        # key/base_url 由编排层按 resolve_engine_config 注入；base_url 空则用引擎默认端点。
        self.engine = engine or "fofa"
        self.fofa_key = fofa_key or ""
        self.fofa_base_url = (fofa_base_url or "").rstrip("/")
        # 每个目标独立工作目录；超过 60 字符的长 URL 截断后前缀可能相同（String(500)），
        # 追加内容哈希防碰撞——否则两个目标共享断点/暂存/证据文件，续挖互相认领会话态。
        safe_name = "".join(c if c.isalnum() else "_" for c in target)[:60]
        if len(target) > 60:
            digest = hashlib.sha1(target.encode("utf-8")).hexdigest()[:10]
            safe_name = f"{safe_name}_{digest}"
        self.work_dir = Path(work_dir or worker_config.work_root) / safe_name
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._log_seq = 0
        self._active_procs: set[subprocess.Popen] = set()
        # 会话态：worker 登录/拿到 token 后自动携带到后续 http_request，
        # 解决"明明登进去了，深挖请求却忘带凭证导致越权失败"的断链问题。
        # 每个 target 独立 executor 实例、session jar 相互隔离，不会串号。
        # 全模式启用（edu 用泄露凭证/用户凭证登录后同样必须带登录态深入）。
        self._session_cookies: dict[str, str] = {}
        self._session_headers: dict[str, str] = {}
        # 工作笔记：worker 用 update_notes 工具维护，每轮注入回 messages，
        # 解决"历史压缩后忘了自己发现过什么"的连续性断裂问题。
        self._worker_notes: str = ""
        # 结构化认知卡：让 worker 显式维护「已证实/已排除/活跃线索/当前计划」四个槽位，
        # 每轮随 session_status_block 注入，是「像人一样记忆」的核心：不重复踩同一坑、
        # 记住未验证的线索、清晰知道下一步要干嘛。由 update_cognition 工具写入。
        self._cognition: dict[str, list[str] | str] = {
            "confirmed": [],  # 已实证确认的事实/危害（端点/数据/凭据…）
            "excluded": [],   # 已排除的攻击方向 + 原因（避免反复尝试已证明失败的路）
            "leads": [],      # 未落定的活跃线索（待下一步验证）
            "plan": "",       # 当前打法/下一步计划（自由文本）
        }
        # HTTP 会话复用：持久 httpx.Client（惰性创建），避免同 host 大量请求每次重做 TCP+TLS 握手。
        self._client: Optional[httpx.Client] = None
        self._proxy_clients: dict[str, httpx.Client] = {}
        # 浏览器自动化会话（browser_action 工具）：惰性初始化 + idle 超时自动关闭。
        self._browser_session = None
        # 工作目录体积：增量估算 + 周期性全目录校准（见 _write_log），避免每次写日志都全目录扫描。
        self._workdir_bytes: int = self._dir_size()
        self._writes_since_scan: int = 0
        self._over_cap: bool = False   # 一旦确认超上限即置位：work_dir 只增不删，此后直接短路不再全扫
        # 业务类型自动识别缓存（host 级）：同一目标只识别一次，避免重复分析页面。
        self._business_cache: dict[str, dict[str, Any] | None] = {}
        # run_shell 终端化状态：工作目录/环境变量跨命令持久化 + 命令历史去重。
        # 让 worker 的 shell 更像真实终端（cd 后下一条命令保持目录），
        # 历史随断点保存，LLM 中断恢复后不重复执行同一批命令。
        self._shell_cwd: Path = self.work_dir
        self._shell_env: dict[str, str] = {}
        self._shell_history: list[str] = []

    def cancel_running(self) -> None:
        """协作取消：置取消信号 + 杀子进程。仅用于控制面真取消（pause/stop/超时）。

        注意：会 set cancel_event，worker 据此判定"被取消、结果丢弃"。所以
        【正常完成后的清理】绝不能调这个（否则正常结果会被误判成取消而丢弃，
        历史事故根因：每个 worker 完成都被丢弃、findings/done 永远为 0）。
        正常完成清理请用 kill_processes()。
        """
        self.cancel_event.set()
        self.kill_processes()

    def kill_processes(self) -> None:
        """只杀掉当前 executor 启动的所有子进程组，不触碰 cancel_event。

        用于 worker 正常完成后的资源清理（杀残留子进程），不污染取消信号。
        """
        for proc in list(self._active_procs):
            self._kill_process_group(proc)
        if getattr(self, "_spawned_job_ids", None):
            try:
                from app.tools.job_manager import job_pool
                for jid in list(self._spawned_job_ids):
                    job_pool.stop_job(jid)
                self._spawned_job_ids.clear()
            except Exception:
                pass
        self.close_http_client()
        self.close_browser()
        drop_tree_cache(self.work_dir, cap=80)
        trim_process_memory()

    def close_browser(self) -> None:
        """关闭浏览器自动化会话（browser_action 工具），释放 chromium 进程。"""
        session = getattr(self, "_browser_session", None)
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
            self._browser_session = None

    # ---- run_shell ----
    def _apply_shell_state(self, command: str) -> tuple[str, str]:
        """解析 cd/export/set 前缀命令，更新持久化 shell 状态。

        返回 (剩余命令, 状态提示)。纯 cd / 纯 export 返回空命令（不实际执行），
        `cd /x && cmd` 这类则更新状态后执行剩余部分。
        """
        cmd = command.strip()
        hint = ""
        if cmd == "cd":
            # 裸 cd：纯状态命令，不实际执行（真实 shell 会跳 $HOME 且无输出），
            # 改为报告当前工作目录，方便 LLM 确认所在位置。
            return "", f"[cwd] {self._shell_cwd}"
        m = re.match(r"^cd\s+(.+)$", cmd)
        if m:
            target = m.group(1).strip().strip('"').strip("'")
            rest = ""
            if "&&" in target:
                target, rest = target.split("&&", 1)
                target = target.strip()
            new_cwd = Path(target)
            if not new_cwd.is_absolute():
                new_cwd = self._shell_cwd / new_cwd
            try:
                new_cwd = new_cwd.resolve()
                if new_cwd.exists() and new_cwd.is_dir():
                    self._shell_cwd = new_cwd
                    hint = f"[cwd] {self._shell_cwd}"
                else:
                    hint = f"[cwd] 目录不存在，保持 {self._shell_cwd}"
            except Exception:
                hint = f"[cwd] 无法解析 {target}，保持 {self._shell_cwd}"
            return rest.strip(), hint
        m = re.match(r"^(?:export|set)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", cmd)
        if m:
            key, val = m.group(1), m.group(2).strip().strip('"').strip("'")
            self._shell_env[key] = val
            return "", f"[env] {key}={val}"
        return cmd, hint

    @staticmethod
    def _summarize_output(text: str, max_lines: int = 30) -> str:
        """大输出自动摘要：提取含关键信号的行，信息密度高于直接截断。"""
        lines = text.splitlines()
        keep: list[str] = []
        for ln in lines:
            low = ln.lower()
            if any(
                k in low
                for k in (
                    "error", "fatal", "exception", "denied", "forbidden",
                    "200", "403", "404", "500", "found", "success", "fail",
                    "token", "password", "secret", "flag", "admin", "upload",
                )
            ):
                keep.append(ln)
                if len(keep) >= max_lines:
                    break
        return "\n".join(keep)

    def _subproc_egress_env(self) -> tuple[bool, dict[str, str], str]:
        """返回 (ok, env_overrides, error)。Egress Guard 激活时 fail-closed：代理不可用则阻断子进程。"""
        from app.tools.egress_guard import egress_guard_active

        prof = self.program_profile or {}
        guard_on = egress_guard_active(prof)
        need_proxy = bool(prof.get("subprocess_proxy")) or os.environ.get("RIDDLE_SUBPROCESS_PROXY") == "1" or guard_on
        if not need_proxy:
            return True, {}, ""
        try:
            if getattr(self, "_subproc_proxy", None) is None:
                from app.fusion.local_http_proxy import SubprocessRecordingProxy

                self._subproc_proxy = SubprocessRecordingProxy(
                    task_id=self.task_id,
                    program_profile=prof,
                    db_path=getattr(self, "db_path_override", None),
                )
            return True, self._subproc_proxy.env_overrides(), ""
        except Exception as exc:  # noqa: BLE001
            if guard_on:
                return False, {}, f"Egress Guard fail-closed：子进程记录代理启动失败，已阻断子进程出网：{exc}"
            return True, {}, ""

    @traced("riddle.tool.run_shell")
    def run_shell(
        self,
        command: str,
        timeout: Optional[int] = None,
        confirm_destructive: Any = False,
        confirm_reason: str = "",
    ) -> dict[str, Any]:
        try:
            timeout = int(timeout) if timeout else worker_config.shell_timeout
        except (TypeError, ValueError):
            timeout = worker_config.shell_timeout
        # 硬上限 + 下限：防 LLM 传超大/非法 timeout 长期占用 worker 槽位（DoS）。
        timeout = max(1, min(timeout, worker_config.shell_timeout_max))
        try:
            # 任务级禁止操作优先硬拦（用户明确禁止，不弹确认）；再走原有自毁/破坏性防护。
            check_task_forbidden(command, self._forbidden_ops)
            check_command(
                command,
                enterprise=self.enterprise,
                confirm_destructive=confirm_destructive,
                confirm_reason=confirm_reason,
            )
        except NeedsConfirm as e:
            return _confirm_pause(e)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}

        # 终端化：解析 cd/export/set 前缀，更新持久化 shell 状态；纯状态命令不实际执行。
        command, state_hint = self._apply_shell_state(command)
        if not command:
            return {"ok": True, "return_code": 0, "elapsed_sec": 0.0,
                    "output": state_hint or "（shell 状态已更新）", "output_file": ""}

        _guard_fail_open = os.environ.get("RIDDLE_GUARD_FAIL_OPEN", "0").strip().lower() in ("1", "true", "yes", "on")
        _ask_compat_allow = os.environ.get("RIDDLE_ASK_COMPAT_ALLOW", "0").strip().lower() in ("1", "true", "yes", "on")

        # Honeyguard 蜜罐反制层：命令高危模式静态检测（默认 fail-closed；异常时仅在显式开启 RIDDLE_GUARD_FAIL_OPEN=1 下放行）
        try:
            from app.tools.honeyguard import scan_command as _hg_scan

            _hg = _hg_scan(command)
            if _hg.get("action") == "block":
                return {
                    "ok": False, "blocked": True, "honeyguard_blocked": True, "honeyguard": _hg,
                    "error": "Honeyguard 反制拦截：" + str(_hg.get("summary") or ""),
                }
        except Exception as _hg_exc:
            if not _guard_fail_open:
                return {
                    "ok": False,
                    "blocked": True,
                    "honeyguard_blocked": True,
                    "guard_error": True,
                    "error": f"Honeyguard 检查异常（fail-closed 已阻断）：{type(_hg_exc).__name__}: {_hg_exc}",
                }

        # OPSEC 命令级身份统一：扫描器自动补统一 UA + CURL_HOME/SQLMAP_AGENT 兜底
        self._opsec_identity_env: dict[str, str] = {}
        try:
            from app.tools.opsec import (
                identity_inject_enabled,
                opsec_env_overrides,
                resolve_default_ua,
                rewrite_command_identity,
            )

            if identity_inject_enabled():
                command, _id_notes = rewrite_command_identity(command, resolve_default_ua(self.program_profile))
                self._opsec_identity_env = opsec_env_overrides(resolve_default_ua(self.program_profile))
        except Exception:
            pass

        # rm 语义级检查：此时 cwd 已按 cd 前缀切换，用「将生效的 cwd」解析删除目标，
        # 堵住 `cd /app && rm -rf data` 这类文本层不含保护区路径的绕过（check_command 拦不住）。
        try:
            check_rm_cwd(command, str(self._shell_cwd))
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}

        # 融合层三层命令拦截：默认 fail-closed；ask 层待人工审批期间阻断等待审批
        # （如需旧版兼容放行，显式设置 RIDDLE_ASK_COMPAT_ALLOW=1）。
        try:
            from app.fusion import intercept as fusion_intercept

            if not hasattr(self, "_llm_judge_built"):
                self._llm_judge_built = True
                try:
                    self._llm_judge = fusion_intercept.build_llm_judge(None, role="judge")
                except Exception:
                    self._llm_judge = None
            ic = fusion_intercept.evaluate_command(
                command,
                tool="run_shell",
                cwd=str(self._shell_cwd),
                src_type="enterprise" if self.enterprise else "edusrc",
                task_id=self.task_id,
                forbidden_ops=self._forbidden_ops,
                llm_judge=getattr(self, "_llm_judge", None),
                record=True,
            )
            if ic.get("rule") == "manual_decision" and ic.get("approval_status") == "denied":
                return {"ok": False, "blocked": True, "error": f"人工审批台账已拒绝：{ic.get('reason')}"}
            if ic.get("tier") == "judge" and ic.get("action") == "deny":
                return {"ok": False, "blocked": True, "error": f"命令裁判拒绝执行：{ic.get('reason')}"}
            if (
                not _ask_compat_allow
                and ic.get("tier") == "ask"
                and ic.get("approval_status", "pending") == "pending"
                and ic.get("rule") != "manual_decision"
            ):
                return {
                    "ok": False,
                    "blocked": True,
                    "awaiting_approval": True,
                    "approval_id": str(ic.get("entry_id") or ic.get("id") or ""),
                    "error": f"命令已进入人工审批队列，批准后才可执行：{ic.get('reason')}",
                    "guidance": "请在控制台「护栏与审批」或 /api/v1/workflows 批准后再重试。",
                }
        except Exception as _ic_exc:
            if not _guard_fail_open:
                return {
                    "ok": False,
                    "blocked": True,
                    "guard_error": True,
                    "error": f"命令拦截层异常（fail-closed 已阻断）：{type(_ic_exc).__name__}: {_ic_exc}",
                }

        # 命令历史去重：重复执行时提示，避免 worker 反复跑同一命令。
        self._shell_history.append(command)
        repeat = self._shell_history.count(command)

        # Riddle 1.0: Route shell commands through ContainerSandbox when Docker sandbox mode is enabled.
        try:
            _sbx_mode = (os.environ.get("RIDDLE_SANDBOX_MODE") or "").strip().lower()
            if _sbx_mode == "container":
                from app.sandbox import create_sandbox_provider

                _provider = create_sandbox_provider(prefer_container=True)
                if getattr(_provider, "backend_name", "") == "container":
                    _sres = _provider.exec_command(command, timeout=timeout, cwd=str(self._shell_cwd))
                    return {
                        "ok": bool(_sres.exit_code == 0 and not _sres.timed_out),
                        "exit_code": _sres.exit_code,
                        "output": (_sres.stdout or "") + (_sres.stderr or ""),
                        "timed_out": _sres.timed_out,
                        "sandbox_backend": "container",
                        "duration_ms": _sres.duration_ms,
                    }
        except Exception as _sbx_exc:
            if (os.environ.get("RIDDLE_SANDBOX_STRICT") or "").strip() == "1":
                return {
                    "ok": False,
                    "blocked": True,
                    "sandbox_error": True,
                    "error": f"ContainerSandbox 严格模式执行失败：{type(_sbx_exc).__name__}: {_sbx_exc}",
                }

        start = time.time()
        proc: subprocess.Popen | None = None
        timed_out = False
        cancelled = False
        omitted_bytes = 0
        chunks: list[bytes] = []
        try:
            from app.tools.opsec import sanitized_subprocess_env

            shell_env = sanitized_subprocess_env(self.program_profile)
            shell_env.update(self._shell_env)
            if getattr(self, "_opsec_identity_env", None):
                shell_env.update(self._opsec_identity_env)
            try:
                from app.tools.honeyguard import git_hardening_env

                if "git " in (" " + str(command).lower()):
                    shell_env.update(git_hardening_env())
            except Exception:
                pass
            eg_ok, eg_env, eg_err = self._subproc_egress_env()
            if not eg_ok:
                return {"ok": False, "blocked": True, "egress_guard_blocked": True, "error": eg_err}
            if eg_env:
                shell_env.update(eg_env)
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=str(self._shell_cwd),
                env=shell_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,  # 独立进程组，便于超时整组 kill
            )
            self._active_procs.add(proc)
            deadline = start + timeout

            # 用线程读 stdout（read1 跨平台支持管道），避免 selectors 在 Windows 上
            # 只认 socket 不认管道导致 WinError 10038 使 run_shell 完全不可用。
            def _reader() -> None:
                nonlocal omitted_bytes
                assert proc is not None and proc.stdout is not None
                while True:
                    data = proc.stdout.read1(8192)
                    if not data:
                        break
                    room = max(0, _SHELL_CAPTURE_MAX_BYTES - sum(len(c) for c in chunks))
                    if room:
                        chunks.append(data[:room])
                    if len(data) > room:
                        omitted_bytes += len(data) - room

            reader = threading.Thread(target=_reader, daemon=True)
            reader.start()
            while True:
                if self.cancel_event.is_set():
                    cancelled = True
                    self._kill_process_group(proc)
                elif time.time() >= deadline:
                    timed_out = True
                    self._kill_process_group(proc)
                rc = proc.poll()
                if rc is not None:
                    break
                time.sleep(0.05)
            reader.join(timeout=3)
            rc = proc.wait(timeout=3)
            cancelled = cancelled or self.cancel_event.is_set()
        except Exception as e:
            return {"ok": False, "error": f"命令执行异常: {e}"}
        finally:
            if proc is not None:
                self._active_procs.discard(proc)
                if proc.poll() is None:
                    self._kill_process_group(proc)
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        pass

        elapsed = round(time.time() - start, 2)
        full_out = b"".join(chunks).decode("utf-8", "replace")
        if omitted_bytes:
            full_out += f"\n\n...[输出超过 {_SHELL_CAPTURE_MAX_BYTES} 字节，已丢弃约 {omitted_bytes} 字节以保护内存]..."
        # 完整输出落地，避免截断丢证据（带体积上限，防 24x7 撞盘）
        log_file = self._write_log(f"$ {command}\n\n{full_out}")

        output = _truncate(full_out)
        # 大输出自动摘要：超限时提取关键信号行，信息密度高于纯截断。
        if len(full_out) > (worker_config.llm_tool_output_truncate or worker_config.output_truncate):
            digest = self._summarize_output(full_out)
            if digest:
                output += f"\n\n[关键行摘要]\n{digest}"
        # 命令历史去重提示：同一命令反复执行时提醒，引导 worker 换思路。
        if repeat > 1:
            output += f"\n\n[提示] 该命令此前已执行过 {repeat} 次，如无新意图请避免重复执行。"
        # Windows 本地开发：cmd 不认 Linux 命令时附加环境提示，引导 worker 换命令而不是反复重试。
        if os.name == "nt" and rc != 0 and not timed_out and not cancelled:
            low = output.lower()
            if any(m in low for m in ("is not recognized", "was unexpected", "invalid syntax")):
                output += (
                    "\n\n[环境提示] 当前是 Windows cmd，不支持 grep/ls/cat/openssl/timeout/for 循环等 Linux 命令。"
                    "请改用 dir / type / findstr / curl.exe 或 powershell（Select-String、Get-ChildItem、Invoke-WebRequest），"
                    "路径用 C:\\xxx 或 C:/xxx，别用 /tmp/xxx。"
                )

        # 命令输出证据落盘：与 LLM 解耦，提交失败时仍可从盘上重建（见 evidence_trail）。
        _append_evidence_trail(
            self.work_dir,
            kind="run_shell",
            target=self.target,
            tool="run_shell",
            output=full_out,
            status=rc,
            notes=f"$ {command}",
        )
        shell_res: dict[str, Any] = {
            "ok": rc == 0 and not timed_out and not cancelled,
            "return_code": rc,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "elapsed_sec": elapsed,
            "output": output,
            "output_file": str(log_file) if log_file else "",
        }
        try:
            from app.tools.passive_scanner import scan_passive_sensitive
            p_alerts = scan_passive_sensitive(full_out[:64_000], url=self.target)
            if p_alerts:
                shell_res["passive_alerts"] = p_alerts
                if self.task_id:
                    from app.fusion import traffic_ledger
                    traffic_ledger.capture_sync(
                        self.work_dir,
                        {"ok": shell_res["ok"], "status_code": 200 if rc == 0 else 0, "body": output, "raw_request": f"$ {command[:400]}"},
                        self.target or "shell://command",
                        "SHELL",
                        self.target,
                        task_id=self.task_id,
                        persist_db=True,
                        db_path=getattr(self, "db_path_override", None),
                    )
        except Exception:
            pass
        return shell_res

    @staticmethod
    def _kill_process_group(proc: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _dir_size(self) -> int:
        try:
            return sum(f.stat().st_size for f in self.work_dir.glob("*") if f.is_file())
        except Exception:
            return 0

    def _write_log(self, content: str) -> Optional[Path]:
        """落地日志文件；工作目录超体积上限则跳过（返回 None），不再写盘。

        体积用增量计数 self._workdir_bytes 估算，避免每次写日志都全目录扫描（聚合 O(files²)）；
        每 _WORKDIR_RESCAN_EVERY 次写入做一次真实全目录扫描校准——因为 run_shell 的子进程
        （curl -o / wget / 输出重定向等直落顶层文件）会绕过本函数，纯计数器会漏统计、弱化
        _WORKDIR_MAX_BYTES 的防撞盘保护。估算值一旦达上限即置 _over_cap 终态、停止写盘且不再全扫。
        """
        # 超上限是终态（work_dir 只增不删）：直接短路，绝不再触发全目录扫描。
        if self._over_cap:
            return None
        data = content.encode("utf-8")
        # 仅按“写入次数”周期性校准，不再因“已达上限”而每次全扫（否则撞盘后退化成每写必扫）。
        if self._writes_since_scan >= _WORKDIR_RESCAN_EVERY:
            self._workdir_bytes = self._dir_size()
            self._writes_since_scan = 0
        if self._workdir_bytes >= _WORKDIR_MAX_BYTES:
            self._over_cap = True
            return None
        self._log_seq += 1
        log_file = self.work_dir / f"shell_{self._log_seq}.log"
        try:
            log_file.write_bytes(data)  # 与 write_text(encoding="utf-8") 字节数一致，便于精确计数
            drop_file_cache(log_file)
        except Exception:
            return None
        self._workdir_bytes += len(data)
        self._writes_since_scan += 1
        return log_file

    def _http_tls_verify(self) -> Any:
        """按 Program Profile / 环境变量解析原生 HTTP 客户端的 TLS 校验参数（缓存）。"""
        if not hasattr(self, "_http_tls_verify_cached"):
            try:
                from app.tools.opsec import http_tls_verify_context

                self._http_tls_verify_cached = http_tls_verify_context(self.program_profile)
            except Exception:
                self._http_tls_verify_cached = False
        return self._http_tls_verify_cached

    def _get_http_client(self, proxy_url: str = "") -> httpx.Client:
        """惰性复用的持久 HTTP client（支持直连池与多代理节点池）。"""
        verify = self._http_tls_verify()
        if proxy_url:
            p_map = getattr(self, "_proxy_clients", None)
            if p_map is None:
                p_map = {}
                self._proxy_clients = p_map
            existing = p_map.get(proxy_url)
            if existing is None or existing.is_closed:
                if len(p_map) >= 6:
                    oldest_k = next(iter(p_map))
                    old_c = p_map.pop(oldest_k, None)
                    if old_c is not None:
                        try:
                            old_c.close()
                        except Exception:
                            pass
                existing = httpx.Client(
                    proxy=proxy_url,
                    trust_env=False,
                    verify=verify,
                    timeout=20,
                    follow_redirects=False,
                    limits=httpx.Limits(max_keepalive_connections=4, max_connections=16, keepalive_expiry=20.0),
                )
                p_map[proxy_url] = existing
            return existing

        if self._client is None or self._client.is_closed:
            self._client = httpx.Client(
                verify=verify,
                timeout=20,
                follow_redirects=False,
                limits=httpx.Limits(
                    max_keepalive_connections=8, max_connections=32, keepalive_expiry=30.0
                ),
            )
        return self._client

    def close_http_client(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
        for pc in list((getattr(self, "_proxy_clients", None) or {}).values()):
            try:
                pc.close()
            except Exception:
                pass
        if hasattr(self, "_proxy_clients"):
            self._proxy_clients.clear()
        sp_proxy = getattr(self, "_subproc_proxy", None)
        if sp_proxy is not None:
            try:
                sp_proxy.close()
            except Exception:
                pass
            self._subproc_proxy = None

    # ---- http_request ----
    def http_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[dict[str, str]] = None,
        data: Optional[str] = None,
        json_body: Optional[Any] = None,
        follow_redirects: bool = False,
        timeout: int = 20,
        confirm_destructive: Any = False,
        confirm_reason: str = "",
        session_role: str = "",
        _is_session_login: bool = False,
    ) -> dict[str, Any]:
        # LLM 可能把 headers 传成非 dict 形态（list["K: V"] / "K: V\nK2: V2" / None），
        # 直接喂给 dict()/httpx 会抛 "dictionary update sequence element..." 崩掉整个 agent。
        # 这里统一规范化成 dict，容错所有 agent 的 http_request 调用。
        headers = _normalize_headers(headers)

        # 任务级 Program Profile 代码硬护栏（域名黑白名单 / 时间窗 / dry_run 只读 / RPS 令牌桶 / 合规头注入）
        allowed, block_reason, profile_headers = enforce_http_profile(
            self.program_profile,
            task_id=self.task_id,
            method=method,
            url=url,
            is_session_login=_is_session_login,
            apply_throttle=True,
        )
        if not allowed:
            return {
                "ok": False,
                "blocked": True,
                "program_profile_blocked": True,
                "error": block_reason,
                "url": url,
            }
        if profile_headers:
            headers = {**(headers or {}), **profile_headers}

        try:
            # 任务级禁止操作优先硬拦（用户明确禁止，不弹确认）；再走原有自毁/破坏性防护。
            check_task_forbidden(
                "\n".join([method or "", url or "", data or "", str(json_body) if json_body is not None else ""]),
                self._forbidden_ops,
            )
            check_http_request(
                method, url, data=data, json_body=json_body,
                confirm_destructive=confirm_destructive,
                confirm_reason=confirm_reason,
            )
        except NeedsConfirm as e:
            return {**_confirm_pause(e), "url": url}
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e), "url": url}

        role = (session_role or "").strip()
        is_anon = role.lower() in ("anonymous", "anon", "none", "unauth")
        use_named_role = bool(role and role != "default" and not is_anon)

        primary_snap = self.snapshot_session() if (is_anon or use_named_role) else None
        try:
            if is_anon:
                self._session_cookies = {}
                self._session_headers = {}
            elif use_named_role:
                role_bucket = self._role_sessions.get(role) or {"cookies": {}, "headers": {}}
                self._session_cookies = dict(role_bucket.get("cookies") or {})
                self._session_headers = dict(role_bucket.get("headers") or {})

            result = self._http_request_once(url, method, headers, data, json_body, follow_redirects, timeout)
            # WAF 感知层总是执行：检测拦截（记忆）+ LLM 手动变形闭环。
            if result.get("ok"):
                result = self._waf_perceive(result, url)
                # 自动变体层（开关可关）：只做无害变形重试，结论留给 LLM。
                if _AUTO_WAF_BYPASS:
                    result = self._maybe_auto_waf_bypass(result, url, method, headers, data, json_body, follow_redirects, timeout)

            if use_named_role:
                self._role_sessions[role] = {
                    "cookies": dict(self._session_cookies),
                    "headers": dict(self._session_headers),
                }
        finally:
            if primary_snap is not None:
                self.restore_session(primary_snap)

        if role:
            result["session_role"] = "anonymous" if is_anon else role

        # 重定向落点二次校验：防止 302 跳转逃逸至 Program Profile 禁测黑名单或域外站点
        if result.get("ok") and self.program_profile and result.get("final_url"):
            redir_ok, redir_reason, _ = enforce_http_profile(
                self.program_profile,
                task_id=self.task_id,
                method="GET",
                url=str(result["final_url"]),
                is_session_login=_is_session_login,
                apply_throttle=False,
            )
            if not redir_ok:
                return {
                    "ok": False,
                    "blocked": True,
                    "program_profile_blocked": True,
                    "error": f"重定向越界拦截：{redir_reason}",
                    "url": url,
                    "final_url": result.get("final_url"),
                }

        # 真实请求/响应证据落盘：与 LLM 解耦，即使后续 submit_finding 被慢中转超时丢弃，
        # 已发生的攻击与取证仍在盘上，可确定性重建 Finding（见 worker 的证据恢复逻辑）。
        _append_evidence_trail(
            self.work_dir,
            kind="http_request",
            target=self.target,
            tool="http_request",
            url=result.get("url") or url,
            method=result.get("final_method") or method,
            request=result.get("request") or (result.get("raw_request") or ""),
            status=result.get("status_code"),
            body=result.get("body") or "",
            response_headers=result.get("response_headers") or {},
            notes=result.get("error") if not result.get("ok") else "",
        )
        # 统一被动敏感信息扫描 + 融合层流量留痕（配置开启或命中高价值敏感泄露时自动实时落库）
        try:
            from app.fusion import traffic_ledger
            from app.fusion.config import load_config as _fusion_cfg
            from app.tools.passive_scanner import scan_passive_sensitive

            p_alerts = scan_passive_sensitive(
                str(result.get("body") or ""),
                result.get("response_headers") if isinstance(result.get("response_headers"), dict) else None,
                url=str(result.get("url") or url),
            )
            if p_alerts:
                result["passive_alerts"] = p_alerts
            should_persist = bool(_fusion_cfg().traffic_enabled or p_alerts)
            if should_persist:
                traffic_ledger.capture_sync(
                    self.work_dir,
                    result,
                    url,
                    method,
                    self.target,
                    task_id=self.task_id,
                    persist_db=bool(self.task_id),
                    db_path=getattr(self, "db_path_override", None),
                )
        except Exception:
            pass
        return result

    def _http_request_once(
        self,
        url: str,
        method: str,
        headers: Optional[dict[str, str]],
        data: Optional[str],
        json_body: Optional[Any],
        follow_redirects: bool,
        timeout: int,
    ) -> dict[str, Any]:
        """发送一次 HTTP 请求并构造完整结果（不含自动 WAF 绕过）。"""
        # 会话保持：把已维持的 cookie/header 合并进本次请求（用户传的同名键优先）。
        merged_headers, session_applied = self._apply_session(headers)
        try:
            from app.tools.opsec import ensure_ua_header

            merged_headers = ensure_ua_header(merged_headers, getattr(self, "program_profile", None))
        except Exception:
            pass

        req: httpx.Request | None = None
        chosen_proxy: dict[str, Any] | None = None
        db_ov = getattr(self, "db_path_override", None)
        try:
            from app.tools.proxy_pool import (
                record_task_egress_receipt,
                report_proxy_outcome,
                select_proxy_for_request,
            )

            use_pool_pref = (getattr(self, "program_profile", None) or {}).get("use_proxy_pool")
            chosen_proxy = select_proxy_for_request(force_use_pool=use_pool_pref, db_path=db_ov)
        except Exception:
            chosen_proxy = None

        def _send_via(p_url: str) -> tuple[httpx.Request, httpx.Response, str, bool, list[str]]:
            c = self._get_http_client(proxy_url=p_url)
            try:
                c.cookies.clear()
            except Exception:
                pass
            for _ck, _cv in self._session_cookies.items():
                try:
                    c.cookies.set(_ck, _cv)
                except Exception:
                    pass
            r_built = c.build_request(
                method.upper(), url, headers=merged_headers, content=data, json=json_body,
                timeout=timeout,
            )
            with capped_resolution():
                r_resp = c.send(r_built, stream=True, follow_redirects=follow_redirects)
            r_body, r_trunc = self._read_limited_response(r_resp)
            r_sess_upd = self._absorb_redirect_chain(r_resp, c)
            return r_built, r_resp, r_body, r_trunc, r_sess_upd

        t_req_start = time.perf_counter()
        egress_label = "direct"
        try:
            if chosen_proxy:
                try:
                    req, resp, body, truncated, session_updated = _send_via(chosen_proxy["proxy_url"])
                    lat_ms = int((time.perf_counter() - t_req_start) * 1000)
                    egress_label = chosen_proxy["masked_url"]
                    report_proxy_outcome(chosen_proxy["id"], ok=True, latency_ms=lat_ms, db_path=db_ov)
                    if getattr(self, "task_id", ""):
                        record_task_egress_receipt(
                            self.task_id,
                            egress_mode="proxy",
                            proxy_id=chosen_proxy["id"],
                            masked_endpoint=egress_label,
                            exit_ip=chosen_proxy.get("exit_ip", ""),
                            db_path=db_ov,
                        )
                except Exception as proxy_exc:
                    lat_ms = int((time.perf_counter() - t_req_start) * 1000)
                    report_proxy_outcome(chosen_proxy["id"], ok=False, latency_ms=lat_ms, error=str(proxy_exc), db_path=db_ov)
                    if not chosen_proxy.get("fallback_direct", True):
                        raise
                    req, resp, body, truncated, session_updated = _send_via("")
                    egress_label = "direct(fallback)"
                    if getattr(self, "task_id", ""):
                        record_task_egress_receipt(self.task_id, egress_mode="direct", masked_endpoint="direct", db_path=db_ov)
            else:
                req, resp, body, truncated, session_updated = _send_via("")
                if getattr(self, "task_id", ""):
                    record_task_egress_receipt(self.task_id, egress_mode="direct", masked_endpoint="direct", db_path=db_ov)
        except Exception as e:
            return {"ok": False, "error": f"HTTP 请求异常: {e}", "url": url}

        # 原始请求行（取证/格式参考）。响应报文不再单独回传：状态码 + response_headers +
        # body 已结构化提供，raw_response 会与它们 100% 重复，是当轮就纯冗余的双份大文本。
        # 模型 submit_finding 时按 prompt 规范从 body 自行裁剪取证，不依赖这份 raw_response。
        raw_req = self._raw_request(req, data, json_body)

        result = {
            "ok": True,
            "status_code": resp.status_code,
            "url": str(resp.url),
            "response_headers": dict(resp.headers),
            "body": _truncate(body),
            "body_len": len(body),
            "body_truncated": truncated,
            "raw_request": _truncate(raw_req, 1536),
        }
        # 响应自动分析：JSON 字段/敏感信息/技术栈，帮 worker 单轮拿到更多线索。
        analysis = self._analyze_http_response(body, dict(resp.headers))
        if analysis:
            result["analysis"] = analysis
        # 跟随重定向时给出跳转链摘要，方便 agent 看清 CAS/SSO 登录流程走到哪、最终落在哪。
        try:
            hist = list(getattr(resp, "history", []) or [])
            if hist:
                chain = [f"{h.status_code} {h.request.method} {str(h.url)}" for h in hist]
                chain.append(f"{resp.status_code} {resp.request.method} {str(resp.url)}")
                result["redirect_chain"] = chain[:12]
                result["final_url"] = str(resp.url)
        except Exception:
            pass
        if session_applied:
            result["session_applied"] = session_applied
        if session_updated:
            result["session_cookies_updated"] = session_updated
        # 业务类型自动识别：HTML 响应时用页面标题/meta/可见文本识别业务系统，
        # 动态注入业务逻辑测试引导（手动清单只给 URL 时编排层静态画像常缺失）。
        try:
            ct = (resp.headers.get("content-type") or "").lower()
            head = body[:2000].lower()
            if body and ("text/html" in ct or "<html" in head or "<!doctype html" in head):
                biz = self._detect_business_from_html(str(resp.url), body)
                if biz:
                    result["business"] = biz
        except Exception:
            pass
        return result

    @staticmethod
    def _is_waf_blocked(status: int, headers: dict[str, Any], body: str) -> bool:
        """判断响应是否被 WAF/拦截页阻断。

        具体 WAF 指纹（cloudflare/modsecurity 等）直接判定；generic 需要响应体命中
        至少 2 个拦截关键词才算，避免把普通 403（如仅含 "Forbidden"）误判成 WAF 而自动重试。
        """
        sig, _ = _waf_detect(int(status or 0), _waf_norm_headers(headers or {}), body or "")
        if sig.name == "none":
            return False
        if sig.name == "generic":
            low = (body or "").lower()
            hits = [k for k in sig.body_keywords if k in low]
            return len(hits) >= 2
        return True

    def _waf_bypass_variants(
        self,
        url: str,
        method: str,
        headers: Optional[dict[str, str]],
        data: Optional[str],
        json_body: Optional[Any],
    ) -> list[dict[str, Any]]:
        """生成无害的 WAF 绕过候选：头变体（UA/客户端 IP）+ URL query 编码 + form body 编码。

        只做编码/头层面的无害变形，不做任何破坏性操作。
        """
        variants: list[dict[str, Any]] = []
        base_headers = dict(headers or {})
        for hv in _waf_header_variants(("header", "ua")):
            merged = dict(base_headers)
            merged.update(hv)
            variants.append({"headers": merged, "technique": f"header:{next(iter(hv))}"})
        if "?" in url:
            encoded = self._url_encode_query(url)
            if encoded and encoded != url:
                variants.append({"url": encoded, "technique": "url_encode_query"})
        if isinstance(data, str) and "=" in data:
            encoded = self._url_encode_form(data)
            if encoded and encoded != data:
                variants.append({"data": encoded, "technique": "body_url_encode"})
        return variants

    @staticmethod
    def _url_encode_query(url: str) -> str:
        """对 URL query 参数值做 URL 编码（保留键名与分隔符），失败原样返回。"""
        try:
            parts = urllib.parse.urlsplit(url)
            if not parts.query:
                return url
            params = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            encoded = urllib.parse.urlencode(params, doseq=True)
            return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, encoded, parts.fragment))
        except Exception:
            return url

    @staticmethod
    def _url_encode_form(data: str) -> str:
        """对 application/x-www-form-urlencoded 的键值做 URL 编码，失败原样返回。"""
        try:
            params = urllib.parse.parse_qsl(data, keep_blank_values=True)
            return urllib.parse.urlencode(params, doseq=True)
        except Exception:
            return data

    @staticmethod
    def _waf_url_key(url: str) -> str:
        """WAF 拦截记忆的 URL 归一化键（去掉 query——变形重试的 query 变化不应算新目标）。"""
        try:
            parts = urllib.parse.urlsplit(str(url or ""))
            return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        except Exception:
            return str(url or "")

    def _waf_perceive(self, result: dict[str, Any], url: str) -> dict[str, Any]:
        """WAF 感知层（独立于自动变体开关，http_request 每次执行）：
        - 响应命中拦截特征：指纹识别 + 记住该 URL 被拦；
        - 响应正常但 URL 此前被拦：LLM 手动变形奏效，标记 llm_manual 绕过闭环；
        - 其余原样返回（无 waf 字段）。
        """
        status = result.get("status_code", 0)
        resp_headers = result.get("response_headers") or {}
        body = result.get("body") or ""
        if not self._is_waf_blocked(status, resp_headers, body):
            prev = self._waf_blocked_urls.pop(self._waf_url_key(url), None)
            if prev:
                result["waf"] = {
                    "detected": True, "type": prev, "bypassed": True,
                    "technique": "llm_manual",
                    "original_status": None,
                }
            return result
        sig, evidence = _waf_detect(int(status or 0), _waf_norm_headers(resp_headers), body)
        self._waf_blocked_urls[self._waf_url_key(url)] = sig.name
        result["waf"] = {
            "detected": True,
            "type": sig.name,
            "evidence": evidence,
            "bypassed": False,
        }
        return result

    def _maybe_auto_waf_bypass(
        self,
        result: dict[str, Any],
        url: str,
        method: str,
        headers: Optional[dict[str, str]],
        data: Optional[str],
        json_body: Optional[Any],
        follow_redirects: bool,
        timeout: int,
    ) -> dict[str, Any]:
        """自动变体层：对 _waf_perceive 已判定拦截的响应重试无害变形（最多 _AUTO_WAF_MAX_TRIES）。

        绕没绕过的最终结论不由本层下——变体未突破时只报告「已试 N 种」，
        由 LLM 接手继续尝试（手动变形成功会在 _waf_perceive 标记 llm_manual）。
        """
        waf_info = result.get("waf")
        if not (isinstance(waf_info, dict) and waf_info.get("detected") and not waf_info.get("bypassed")):
            return result
        resp_headers = result.get("response_headers") or {}
        original_body = result.get("body") or ""
        variants = self._waf_bypass_variants(url, method, headers, data, json_body)
        if variants:
            original_body = result.get("body") or ""
            tried: list[str] = []
            tried_detail: list[dict[str, Any]] = []
            original_ct = str((resp_headers or {}).get("content-type") or "").split(";")[0].lower()
            original_status = result.get("status_code", 0)
            for v in variants[:_AUTO_WAF_MAX_TRIES]:
                tried.append(v.get("technique", ""))
                v_result = self._http_request_once(
                    v.get("url", url),
                    method,
                    v.get("headers", headers),
                    v.get("data", data),
                    v.get("json_body", json_body),
                    follow_redirects,
                    timeout,
                )
                if not v_result.get("ok"):
                    tried_detail.append({"technique": v.get("technique", ""), "status": None,
                                         "error": str(v_result.get("error") or "")[:120]})
                    continue
                v_status = v_result.get("status_code", 0)
                v_headers = v_result.get("response_headers") or {}
                v_body = v_result.get("body") or ""
                tried_detail.append({"technique": v.get("technique", ""), "status": v_status,
                                     "body_len": len(v_body)})
                if self._is_waf_blocked(v_status, v_headers, v_body):
                    continue
                # 真绕过判定（三信号任一）：状态码不同 / Content-Type 差异（拦截页必是
                # text/html，API 正常响应常是 application/json——这是最强信号）/ 响应体
                # 长度差明显。仅靠长度阈值会把「拦截页与正常响应体积接近」的真绕过漏掉。
                v_ct = str(v_headers.get("content-type") or "").split(";")[0].lower()
                ct_differs = bool(original_ct and v_ct and original_ct != v_ct)
                if v_status != original_status or ct_differs or abs(len(v_body) - len(original_body)) > 50:
                    waf_info["bypassed"] = True
                    waf_info["technique"] = v.get("technique", "")
                    waf_info["original_status"] = original_status
                    waf_info["original_content_type"] = original_ct
                    waf_info["bypassed_content_type"] = v_ct
                    waf_info["original_body"] = _truncate(original_body, 500)
                    waf_info["tried_detail"] = tried_detail
                    v_result["waf"] = waf_info
                    return v_result
            waf_info["tried"] = tried
            waf_info["tried_detail"] = tried_detail
        result["waf"] = waf_info
        return result

    # ---- 会话状态管理（全模式）----
    def _apply_session(self, headers: Optional[dict[str, str]]) -> tuple[dict[str, str], list[str]]:
        """把维持的 session cookie/header 合并进请求头。返回 (合并后headers, 应用了哪些)。

        合并规则：用户本次显式传入的头优先（不被 session 覆盖），保证可手动覆写。
        会话为空时原样返回、零开销；全模式启用。
        """
        if not self._session_cookies and not self._session_headers:
            return (dict(headers) if headers else {}), []
        try:
            merged: dict[str, str] = {}
            applied: list[str] = []
            for k, v in self._session_headers.items():
                merged[k] = v
            if self._session_cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in self._session_cookies.items())
                merged["Cookie"] = cookie_str
                applied.append(f"Cookie({len(self._session_cookies)})")
            if self._session_headers:
                applied.append(f"headers({len(self._session_headers)})")
            # 用户本次传入的头覆盖 session（显式优先）。
            if headers:
                for k, v in headers.items():
                    merged[k] = v
            return merged, applied
        except Exception:
            return (dict(headers) if headers else {}), []

    def _put_cookie(self, name: str, value: str, updated: list[str]) -> None:
        if name in self._session_cookies:
            self._session_cookies[name] = value
            if name not in updated:
                updated.append(name)
        elif len(self._session_cookies) < _SESSION_MAX_COOKIES:
            self._session_cookies[name] = value
            if name not in updated:
                updated.append(name)

    def _absorb_set_cookie(self, resp: httpx.Response) -> list[str]:
        """从单个响应吸收 Set-Cookie 进 session jar（带数量上限防爆内存）。"""
        try:
            updated: list[str] = []
            for name, value in resp.cookies.items():
                self._put_cookie(name, value, updated)
            return updated
        except Exception:
            return []

    def _absorb_redirect_chain(self, resp: httpx.Response, client: "httpx.Client") -> list[str]:
        """吸收整条重定向链上每一跳的 Set-Cookie（CAS/SSO 登录链的关键）。

        httpx 跟随重定向时，中间的每个 302 响应都在 resp.history 里。CAS 登录的
        CASTGC / 跨域 JSESSIONID 往往就发在这些中间跳上；只读最终 resp.cookies 会漏。
        再用 client.cookies jar 兜底（httpx 已把整条链的 cookie 归并进 jar）。
        """
        updated: list[str] = []
        try:
            for hist in list(getattr(resp, "history", []) or []):
                try:
                    for name, value in hist.cookies.items():
                        self._put_cookie(name, value, updated)
                except Exception:
                    pass
            for name, value in resp.cookies.items():
                self._put_cookie(name, value, updated)
            # 兜底：client jar 里可能还有 history/resp.cookies 没暴露出来的（不同域）。
            try:
                for ck in client.cookies.jar:
                    if ck.name and ck.value:
                        self._put_cookie(ck.name, ck.value, updated)
            except Exception:
                pass
        except Exception:
            pass
        return updated

    def session_set(
        self,
        cookies: Optional[dict[str, str]] = None,
        headers: Optional[dict[str, str]] = None,
        clear: bool = False,
    ) -> dict[str, Any]:
        """worker 显式设置/查看会话态：手动登记拿到的 token/cookie，后续自动携带。全模式可用。"""
        try:
            if clear:
                self._session_cookies.clear()
                self._session_headers.clear()
                self._explicit_session_keys.clear()
            if isinstance(cookies, dict):
                for k, v in cookies.items():
                    if not isinstance(k, str):
                        continue
                    if k in self._session_cookies or len(self._session_cookies) < _SESSION_MAX_COOKIES:
                        self._session_cookies[k] = str(v)[:4096]
                        self._explicit_session_keys.add(f"c:{k}")
            if isinstance(headers, dict):
                for k, v in headers.items():
                    if not isinstance(k, str):
                        continue
                    if k in self._session_headers or len(self._session_headers) < _SESSION_MAX_HEADERS:
                        self._session_headers[k] = str(v)[:4096]
                        self._explicit_session_keys.add(f"h:{k}")
            return {
                "ok": True,
                "active_cookies": sorted(self._session_cookies.keys()),
                "active_headers": sorted(self._session_headers.keys()),
                "guidance": "已更新会话态，后续 http_request 会自动携带；继续以此据点深挖受限接口。",
            }
        except Exception as e:
            return {"ok": False, "error": f"session_set 异常: {type(e).__name__}: {e}"}

    def explicit_session_snapshot(self) -> tuple[dict[str, str], dict[str, str]]:
        """只取「显式登记」的凭据（session_set / 凭据注入写入），排除被动吸收的站点普通 cookie。"""
        ck = {k[2:]: self._session_cookies[k[2:]] for k in self._explicit_session_keys
              if k.startswith("c:") and k[2:] in self._session_cookies}
        hd = {k[2:]: self._session_headers[k[2:]] for k in self._explicit_session_keys
              if k.startswith("h:") and k[2:] in self._session_headers}
        return ck, hd

    def snapshot_session(self) -> dict[str, dict[str, str]]:
        """深拷贝当前会话状态（cookies + headers），供操作后恢复用。"""
        return {
            "cookies": dict(self._session_cookies or {}),
            "headers": dict(self._session_headers or {}),
        }

    def restore_session(self, snap: dict[str, dict[str, str]]) -> None:
        """从快照恢复会话状态（深拷贝写回）。失败静默不抛异常。"""
        try:
            self._session_cookies = dict(snap.get("cookies") or {})
            self._session_headers = dict(snap.get("headers") or {})
        except Exception:
            pass

    # ---- 工作笔记（跨轮持久记忆）----
    def update_notes(self, notes: str = "") -> dict[str, Any]:
        """worker 更新工作笔记。笔记每轮注入回 messages，不受历史压缩影响。"""
        self._worker_notes = (notes or "").strip()[:4000]
        return {"ok": True, "notes_len": len(self._worker_notes)}

    # ---- 结构化认知卡（跨轮持久、结构化工作记忆）----
    _COGNITION_SLOTS = ("confirmed", "excluded", "leads")
    _COGNITION_LIMITS = {"confirmed": 12, "excluded": 12, "leads": 10, "plan": 2000}

    def update_cognition(self, slot: str = "", text: str = "") -> dict[str, Any]:
        """向认知卡的一个槽位写入/更新内容。

        槽位语义（把思考过程结构化，避免重复踩坑/遗忘线索）：
          - confirmed：已实证确认的事实/危害（端点、能读到的数据、拿到的凭据）
          - excluded ：已排除的攻击方向 + 原因（不重复尝试已证明失败的路）
          - leads    ：未落定的活跃线索（待下一步验证的可能性）
          - plan     ：当前打法/下一步计划（自由文本，直接覆盖）
        slot 为列表槽时追加（去重）；plan 为覆盖。限量防膨胀。
        """
        slot = (slot or "").strip().lower()
        text = (text or "").strip()[:4000]
        if slot not in self._cognition:
            return {"ok": False, "kind": "arg_error", "error": f"认知槽位必须是 {list(self._COGNITION_SLOTS)} 或 plan。"}
        if not text:
            return {"ok": False, "kind": "arg_error", "error": "text 不能为空。"}
        if slot in self._COGNITION_SLOTS:
            items = self._cognition[slot]
            assert isinstance(items, list)
            if text not in items:
                items.append(text)
            limit = self._COGNITION_LIMITS[slot]
            if len(items) > limit:
                del items[: len(items) - limit]  # 保留最新
        else:
            self._cognition[slot] = text[: self._COGNITION_LIMITS["plan"]]
        return {"ok": True, "slot": slot, "counts": {s: len(v) if isinstance(v, list) else 0 for s, v in self._cognition.items() if s != "plan"}, "plan": str(self._cognition.get("plan"))[:80]}

    def session_status_block(self) -> str:
        """生成会话态 + 结构化认知卡 + 工作笔记摘要块，供 worker 每轮注入 messages。

        这是「像人一样记忆」的核心：历史被压缩成摘要后，worker 仍能『看到』自己
        持有哪些登录态、已证实什么、已排除什么、还有哪些线索没验证、下一步干嘛，
        不会重复扫同一条路、也不会忘了半途的线索。
        """
        lines = ["# 当前状态（跨轮持久，每轮自动注入）"]
        # 会话态
        cookies = sorted(self._session_cookies.keys()) if self._session_cookies else []
        headers = sorted(self._session_headers.keys()) if self._session_headers else []
        if cookies or headers:
            lines.append(f"- 会话态：持有 cookie {cookies}，鉴权头 {headers}（http_request 自动携带）")
        else:
            lines.append("- 会话态：暂无登录态（拿到凭证后用 session_set 登记）")
        if self._role_sessions:
            role_desc = [
                f"{r}(cookie={len(b.get('cookies') or {})},header={len(b.get('headers') or {})})"
                for r, b in sorted(self._role_sessions.items())
            ]
            lines.append(f"- 多角色命名会话：{', '.join(role_desc)}（通过 session_role 指定或 diff_http_responses 对比）")
        # 结构化认知卡
        cog = self._cognition
        lines.append("- 认知卡（用 update_cognition 维护）：")
        if cog.get("confirmed"):
            lines.append("  · 已证实：" + "；".join(cog["confirmed"]))
        else:
            lines.append("  · 已证实：（无，发现实锤先 Update_cognition 收集，别光在脑子里）")
        if cog.get("excluded"):
            lines.append("  · 已排除：" + "；".join(cog["excluded"]))
        if cog.get("leads"):
            lines.append("  · 活跃线索：" + "；".join(cog["leads"]))
        if cog.get("plan"):
            lines.append("  · 当前计划：" + str(cog.get("plan")))
        else:
            lines.append("  · 当前计划：（暂无，明确下一步后用 update_cognition(plan=…) 写下，才能节奏不乱）")
        # 工作笔记
        if self._worker_notes:
            lines.append("- 工作笔记：")
            lines.append(self._worker_notes)
        else:
            lines.append("- 工作笔记：（空，本轮结束前用 update_notes 记录进度，断点续挖才能接上）")
        return "\n".join(lines) + "\n\n"

    def export_resume_state(self) -> dict[str, Any]:
        """导出可跨 worker 续挖的进度快照（认知卡 + 笔记 + 会话态 + shell 状态）。"""
        return {
            "worker_notes": self._worker_notes or "",
            "cognition": {k: (list(v) if isinstance(v, list) else str(v)) for k, v in self._cognition.items()},
            "session_cookies": dict(self._session_cookies or {}),
            "session_headers": dict(self._session_headers or {}),
            "role_sessions": {
                r: {
                    "cookies": dict((b or {}).get("cookies") or {}),
                    "headers": dict((b or {}).get("headers") or {}),
                }
                for r, b in (self._role_sessions or {}).items()
            },
            "shell_cwd": str(self._shell_cwd),
            "shell_env": dict(self._shell_env or {}),
            "shell_history": list(self._shell_history[-50:]),
        }

    def restore_resume_state(
        self,
        *,
        worker_notes: str = "",
        cognition: dict | None = None,
        session_cookies: dict | None = None,
        session_headers: dict | None = None,
        role_sessions: dict | None = None,
        shell_cwd: str = "",
        shell_env: dict | None = None,
        shell_history: list | None = None,
    ) -> None:
        """从上一轮 LLM 中断快照恢复认知卡、笔记、会话态与 shell 状态。"""
        if worker_notes:
            self._worker_notes = str(worker_notes).strip()[:4000]
        if isinstance(cognition, dict):
            for slot, val in cognition.items():
                if slot in self._COGNITION_SLOTS and isinstance(val, list):
                    self._cognition[slot] = [str(x)[:4000] for x in val][: self._COGNITION_LIMITS[slot]]
                elif slot == "plan" and isinstance(val, str):
                    self._cognition[slot] = val[: self._COGNITION_LIMITS["plan"]]
        cookies = session_cookies if isinstance(session_cookies, dict) else {}
        headers = session_headers if isinstance(session_headers, dict) else {}
        if cookies or headers:
            self.session_set(cookies=cookies or None, headers=headers or None)
        if isinstance(role_sessions, dict):
            for r, b in role_sessions.items():
                if isinstance(r, str) and isinstance(b, dict):
                    self._role_sessions[r] = {
                        "cookies": {str(k): str(v) for k, v in (b.get("cookies") or {}).items()},
                        "headers": {str(k): str(v) for k, v in (b.get("headers") or {}).items()},
                    }
        if shell_cwd:
            try:
                p = Path(shell_cwd)
                if p.exists() and p.is_dir():
                    self._shell_cwd = p
            except Exception:
                pass
        if isinstance(shell_env, dict):
            self._shell_env = {str(k): str(v) for k, v in shell_env.items()}
        if isinstance(shell_history, list):
            self._shell_history = [str(x) for x in shell_history if isinstance(x, str)][-50:]

    # ---- 任务级加密凭据会话建立 & 多角色越权差分 ----
    @staticmethod
    def _extract_json_auth_token(body: str) -> str:
        try:
            parsed = json.loads(body)
        except Exception:
            return ""
        candidates = ("access_token", "token", "jwt", "id_token", "auth_token", "authToken", "accessToken")
        queue: list[tuple[Any, int]] = [(parsed, 0)]
        while queue:
            cur, depth = queue.pop(0)
            if isinstance(cur, dict):
                for key in candidates:
                    val = cur.get(key)
                    if isinstance(val, str) and len(val.strip()) >= 12:
                        return val.strip()
                if depth < 2:
                    for v in cur.values():
                        if isinstance(v, dict):
                            queue.append((v, depth + 1))
        return ""

    @staticmethod
    def _looks_like_login_rejection(status_code: int, body: str) -> bool:
        if status_code in (401, 403):
            return True
        low = (body or "")[:2000].lower()
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                if obj.get("code") in (401, 403) or obj.get("status") in (401, 403):
                    return True
                if obj.get("success") is False or obj.get("authenticated") is False:
                    return True
        except Exception:
            pass
        fail_markers = ("密码错误", "账号或密码错误", "用户名或密码", "invalid password", "invalid credentials", "login failed", "unauthorized")
        return any(m in low for m in fail_markers)

    def session_login(self, credential_id: str, session_role: str = "") -> dict[str, Any]:
        """使用任务级加密凭据保险库建立命名会话（零明文泄露 + TOTP 自动生成 + 401/403 熔断保护）。"""
        from app.vault import (
            decrypt_secret_payload,
            generate_totp,
            is_breaker_open,
            load_credential_sync,
            record_credential_auth_sync,
            scope_matches_url,
        )

        cid = (credential_id or "").strip()
        if not cid:
            return {"ok": False, "error": "必须传入非空的 credential_id"}

        cred = self._credential_loader(cid) if callable(self._credential_loader) else load_credential_sync(cid, task_id=self.task_id)
        if cred is None:
            return {"ok": False, "error": f"未找到当前任务关联的凭据 `{cid}`"}

        if is_breaker_open(cred):
            return {
                "ok": False,
                "blocked": True,
                "circuit_open": True,
                "credential_id": cid,
                "error": f"凭据 `{cred.role_name}` 因连续认证失败已进入 30 分钟熔断保护期，禁止继续尝试登录以防锁死测试账号。",
            }

        check_url = (cred.login_url or self.target or "").strip()
        if check_url and not scope_matches_url(cred.target_scope, check_url):
            return {
                "ok": False,
                "blocked": True,
                "credential_id": cid,
                "error": f"凭据范围守卫拦截：凭据 `{cred.role_name}` 仅允许用于 `{cred.target_scope}`，禁止用于 `{check_url}`。",
            }

        try:
            secret = decrypt_secret_payload(cred.encrypted_secret)
        except Exception as e:
            return {"ok": False, "credential_id": cid, "error": f"凭据保险库解密校验失败：{e}"}

        role = (session_role or cred.role_name or "default").strip()
        kind = (cred.auth_kind or "cookie").strip().lower()
        role_cookies: dict[str, str] = {}
        role_headers: dict[str, str] = {}

        extra_hdrs = secret.get("headers")
        if isinstance(extra_hdrs, dict):
            for k, v in extra_hdrs.items():
                if str(k).strip() and str(v).strip():
                    role_headers[str(k).strip()] = str(v).strip()

        def _record_status(ok_flag: bool, sc: int = 0, err: str = "") -> None:
            if callable(self._credential_updater):
                self._credential_updater(cred, ok_flag, sc, err)
            else:
                record_credential_auth_sync(cred, ok=ok_flag, status_code=sc, error=err)

        totp_used = False
        status_code = 200

        if kind == "cookie":
            raw_ck = secret.get("cookies") or secret.get("cookie") or ""
            if isinstance(raw_ck, dict):
                for k, v in raw_ck.items():
                    if str(k).strip():
                        role_cookies[str(k).strip()] = str(v)
            elif isinstance(raw_ck, str):
                for part in raw_ck.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        if k.strip():
                            role_cookies[k.strip()] = v.strip()
            if not role_cookies and not role_headers:
                return {"ok": False, "credential_id": cid, "error": "该 cookie 凭据未配置有效 Cookie 键值"}
            self._role_sessions[role] = {"cookies": dict(role_cookies), "headers": dict(role_headers)}
            if role == "default":
                self.session_set(cookies=role_cookies, headers=role_headers)
            if cred.login_url:
                probe = self.http_request(cred.login_url, method="GET", follow_redirects=True, session_role=role, _is_session_login=True)
                status_code = int(probe.get("status_code") or 0)
                if probe.get("ok") and status_code in (401, 403):
                    _record_status(False, status_code, f"Cookie 验证返回 HTTP {status_code}")
                    return {"ok": False, "credential_id": cid, "session_role": role, "status_code": status_code, "error": f"预置 Cookie 已失效（HTTP {status_code}）"}
            _record_status(True, status_code, "")

        elif kind == "bearer":
            tok = str(secret.get("token") or secret.get("bearer") or secret.get("password") or "").strip()
            if not tok:
                return {"ok": False, "credential_id": cid, "error": "该 bearer 凭据未配置有效 Token"}
            role_headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
            self._role_sessions[role] = {"cookies": dict(role_cookies), "headers": dict(role_headers)}
            if role == "default":
                self.session_set(headers=role_headers)
            if cred.login_url:
                probe = self.http_request(cred.login_url, method="GET", follow_redirects=True, session_role=role, _is_session_login=True)
                status_code = int(probe.get("status_code") or 0)
                if probe.get("ok") and status_code in (401, 403):
                    _record_status(False, status_code, f"Bearer Token 验证返回 HTTP {status_code}")
                    return {"ok": False, "credential_id": cid, "session_role": role, "status_code": status_code, "error": f"预置 Bearer Token 被拒绝（HTTP {status_code}）"}
            _record_status(True, status_code, "")

        elif kind == "basic":
            pwd = str(secret.get("password") or "").strip()
            raw_pair = f"{cred.username}:{pwd}".encode("utf-8")
            role_headers["Authorization"] = "Basic " + base64.b64encode(raw_pair).decode("ascii")
            self._role_sessions[role] = {"cookies": dict(role_cookies), "headers": dict(role_headers)}
            if role == "default":
                self.session_set(headers=role_headers)
            if cred.login_url:
                probe = self.http_request(cred.login_url, method="GET", follow_redirects=True, session_role=role, _is_session_login=True)
                status_code = int(probe.get("status_code") or 0)
                if probe.get("ok") and status_code in (401, 403):
                    _record_status(False, status_code, f"Basic 认证返回 HTTP {status_code}")
                    return {"ok": False, "credential_id": cid, "session_role": role, "status_code": status_code, "error": f"Basic 认证被拒绝（HTTP {status_code}）"}
            _record_status(True, status_code, "")

        elif kind in ("form", "json"):
            if not cred.login_url:
                return {"ok": False, "credential_id": cid, "error": f"{kind} 登录方式必须配置 login_url"}
            u_field = str(secret.get("username_field") or "username").strip()
            p_field = str(secret.get("password_field") or "password").strip()
            payload_fields: dict[str, Any] = {}
            if isinstance(secret.get("extra_fields"), dict):
                payload_fields.update(secret["extra_fields"])
            payload_fields[u_field] = cred.username
            payload_fields[p_field] = str(secret.get("password") or "")

            totp_seed = str(secret.get("totp_secret") or "").strip()
            if totp_seed:
                t_field = str(secret.get("totp_field") or "totp").strip()
                payload_fields[t_field] = generate_totp(totp_seed)
                totp_used = True

            self._role_sessions[role] = {"cookies": dict(role_cookies), "headers": dict(role_headers)}
            if kind == "json":
                resp = self.http_request(
                    cred.login_url,
                    method="POST",
                    json_body=payload_fields,
                    follow_redirects=True,
                    session_role=role,
                    _is_session_login=True,
                )
            else:
                form_str = urllib.parse.urlencode({k: str(v) for k, v in payload_fields.items()})
                resp = self.http_request(
                    cred.login_url,
                    method="POST",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=form_str,
                    follow_redirects=True,
                    session_role=role,
                    _is_session_login=True,
                )
            if not resp.get("ok"):
                _record_status(False, 0, str(resp.get("error") or "请求失败"))
                return {"ok": False, "credential_id": cid, "session_role": role, "error": resp.get("error") or "登录请求失败"}

            status_code = int(resp.get("status_code") or 0)
            body = str(resp.get("body") or "")
            jwt_tok = self._extract_json_auth_token(body)
            if jwt_tok:
                self._role_sessions.setdefault(role, {"cookies": {}, "headers": {}})["headers"]["Authorization"] = f"Bearer {jwt_tok}"

            cur_bucket = self._role_sessions.get(role) or {"cookies": {}, "headers": {}}
            has_session_material = bool(cur_bucket.get("cookies") or cur_bucket.get("headers"))

            if self._looks_like_login_rejection(status_code, body) and not jwt_tok:
                eff_sc = status_code if status_code in (401, 403) else 401
                _record_status(False, eff_sc, f"登录认证被拒绝 (HTTP {status_code})")
                return {
                    "ok": False,
                    "credential_id": cid,
                    "session_role": role,
                    "status_code": status_code,
                    "circuit_open": is_breaker_open(cred),
                    "error": f"凭据登录被目标拒绝（HTTP {status_code}），已记入熔断计数。",
                }
            if status_code >= 400 and not has_session_material:
                _record_status(False, status_code, f"HTTP {status_code}")
                return {"ok": False, "credential_id": cid, "session_role": role, "status_code": status_code, "error": f"登录入口返回异常状态码 HTTP {status_code}"}

            if role == "default":
                self.session_set(cookies=cur_bucket.get("cookies"), headers=cur_bucket.get("headers"))
            _record_status(True, status_code, "")
        else:
            return {"ok": False, "credential_id": cid, "error": f"不支持的认证类型：{kind}"}

        final_bucket = self._role_sessions.get(role) or {"cookies": {}, "headers": {}}
        return {
            "ok": True,
            "credential_id": cid,
            "session_role": role,
            "auth_kind": kind,
            "status_code": status_code,
            "totp_used": totp_used,
            "cookie_names": sorted((final_bucket.get("cookies") or {}).keys()),
            "header_names": sorted((final_bucket.get("headers") or {}).keys()),
            "guidance": f"角色 `{role}` 登录态已就绪（零明文托管）。后续可通过 http_request(..., session_role='{role}') 或 diff_http_responses 开展鉴权与越权验证。",
        }

    def diff_http_responses(
        self,
        url: str,
        method: str = "GET",
        role_a: str = "user_a",
        role_b: str = "user_b",
        headers: Optional[dict[str, str]] = None,
        data: Optional[str] = None,
        json_body: Optional[Any] = None,
    ) -> dict[str, Any]:
        """双角色会话 HTTP 响应对比工具：自动化校验水平越权、垂直越权与未授权访问。"""
        ra = (role_a or "user_a").strip()
        rb = (role_b or "user_b").strip()
        resp_a = self.http_request(url=url, method=method, headers=headers, data=data, json_body=json_body, session_role=ra)
        resp_b = self.http_request(url=url, method=method, headers=headers, data=data, json_body=json_body, session_role=rb)

        if not resp_a.get("ok") or not resp_b.get("ok"):
            return {
                "ok": False,
                "url": url,
                "role_a": ra,
                "role_b": rb,
                "error_a": resp_a.get("error", ""),
                "error_b": resp_b.get("error", ""),
                "error": resp_a.get("error") or resp_b.get("error") or "对比请求未完成",
            }

        sc_a = int(resp_a.get("status_code") or 0)
        sc_b = int(resp_b.get("status_code") or 0)
        body_a = str(resp_a.get("body") or "")
        body_b = str(resp_b.get("body") or "")
        len_a = int(resp_a.get("body_len") or len(body_a))
        len_b = int(resp_b.get("body_len") or len(body_b))
        sim = round(difflib.SequenceMatcher(None, body_a[:4000], body_b[:4000]).ratio(), 4)

        keys_only_a: list[str] = []
        keys_only_b: list[str] = []
        shared_keys: list[str] = []
        try:
            ja = json.loads(body_a)
            jb = json.loads(body_b)
            if isinstance(ja, dict) and isinstance(jb, dict):
                ka, kb = set(ja.keys()), set(jb.keys())
                keys_only_a = sorted(ka - kb)[:20]
                keys_only_b = sorted(kb - ka)[:20]
                shared_keys = sorted(ka & kb)[:30]
        except Exception:
            pass

        if sc_a in (401, 403) and sc_b in (401, 403):
            verdict_hint = "both_rejected"
            summary = f"两侧角色（{ra} / {rb}）均返回鉴权拒绝（{sc_a} / {sc_b}），请先确认会话是否有效。"
        elif sc_a == 200 and sc_b in (401, 403, 404):
            verdict_hint = "access_controlled"
            summary = f"访问控制生效：{ra} 返回 200（{len_a}B），而 {rb} 被拦截为 {sc_b}（{len_b}B）。"
        elif sc_a == 200 and sc_b == 200 and sim >= 0.80 and len_b > 20:
            verdict_hint = "potential_idor_or_shared_resource"
            summary = (
                f"高关注度信号：{ra} 与 {rb} 均返回 HTTP 200，响应长度 {len_a}B vs {len_b}B，文本相似度 {sim:.2f}。"
                f"请核查 body_b 中是否确实包含仅属于 {ra} 的私有业务字段（确认非公开公共接口后方可判定越权）。"
            )
        else:
            verdict_hint = "divergent_responses"
            summary = f"响应存在差异：{ra}=HTTP {sc_a}({len_a}B) vs {rb}=HTTP {sc_b}({len_b}B)，相似度={sim:.2f}。"

        return {
            "ok": True,
            "url": url,
            "method": method.upper(),
            "role_a": ra,
            "role_b": rb,
            "status_a": sc_a,
            "status_b": sc_b,
            "len_a": len_a,
            "len_b": len_b,
            "len_delta": len_b - len_a,
            "similarity": sim,
            "shared_json_keys": shared_keys,
            "keys_only_in_a": keys_only_a,
            "keys_only_in_b": keys_only_b,
            "verdict_hint": verdict_hint,
            "diff_summary": summary,
            "raw_request_a": resp_a.get("raw_request", ""),
            "raw_request_b": resp_b.get("raw_request", ""),
            "body_a": _truncate(body_a, 1500),
            "body_b": _truncate(body_b, 1500),
        }

    # ---- P1：双图实时写回、异步后台作业、接口/小程序契约审计与 OOB 验证 ----
    def _allowed_roots_from_target(self) -> list[str]:
        from app.fusion import scope_guard

        roots: list[str] = []
        h = scope_guard.normalize_host(self.target)
        if h:
            r = scope_guard.root_domain(h)
            if r:
                roots.append(r)
        for pat in (self.program_profile or {}).get("allowed_hosts") or []:
            ph = scope_guard.normalize_host(str(pat).lstrip("*."))
            if ph:
                pr = scope_guard.root_domain(ph)
                if pr and pr not in roots:
                    roots.append(pr)
        return roots

    def upsert_assets(self, assets: list[dict[str, Any]]) -> dict[str, Any]:
        from app.tools.graph_writeback import upsert_assets_sync

        return upsert_assets_sync(
            assets,
            task_id=self.task_id,
            source="worker_upsert",
            allowed_roots=self._allowed_roots_from_target() or None,
            db_path=self.db_path_override,
        )

    def record_fact(
        self,
        fact: str,
        category: str = "general",
        target_url: str = "",
        dimension: str = "",
        evidence: str = "",
    ) -> dict[str, Any]:
        from app.tools.graph_writeback import record_fact_sync

        res = record_fact_sync(
            fact,
            category=category,
            target_url=target_url or self.target,
            dimension=dimension,
            evidence=evidence,
            task_id=self.task_id,
            intent_id=self.intent_id,
            db_path=self.db_path_override,
        )
        if res.get("ok"):
            self.update_cognition(slot="confirmed", text=f"[{category}] {fact}")
        return res

    def job_start(self, command: str, label: str = "", timeout: int = 300) -> dict[str, Any]:
        from app.tools.job_manager import job_pool

        try:
            from app.tools.honeyguard import scan_command as _hg_scan

            _hg = _hg_scan(command)
            if _hg.get("action") == "block":
                return {
                    "ok": False, "blocked": True, "honeyguard_blocked": True, "honeyguard": _hg,
                    "error": "Honeyguard 反制拦截：" + str(_hg.get("summary") or ""),
                }
        except Exception:
            pass
        try:
            from app.tools.opsec import identity_inject_enabled, opsec_env_overrides, resolve_default_ua, rewrite_command_identity

            if identity_inject_enabled():
                command, _ = rewrite_command_identity(command, resolve_default_ua(self.program_profile))
                self._opsec_identity_env = opsec_env_overrides(resolve_default_ua(self.program_profile))
        except Exception:
            pass
        eg_ok, eg_env, eg_err = self._subproc_egress_env()
        if not eg_ok:
            return {"ok": False, "blocked": True, "egress_guard_blocked": True, "error": eg_err}
        job_env = dict(self._shell_env)
        if eg_env:
            job_env.update(eg_env)
        res = job_pool.start_job(
            command,
            cwd=self._shell_cwd,
            task_id=self.task_id,
            label=label,
            timeout=timeout,
            enterprise=self.enterprise,
            forbidden_ops=self._forbidden_ops,
            env=job_env,
        )
        if res.get("ok") and res.get("job_id"):
            self._spawned_job_ids.add(str(res["job_id"]))
        return res

    def job_status(self, job_id: str) -> dict[str, Any]:
        from app.tools.job_manager import job_pool

        return job_pool.get_status(job_id, task_id=self.task_id)

    def job_output(self, job_id: str, offset: int = 0, max_chars: int = 8000) -> dict[str, Any]:
        from app.tools.job_manager import job_pool
        from app.tools.passive_scanner import scan_passive_sensitive

        res = job_pool.get_output(job_id, offset=offset, max_chars=max_chars, task_id=self.task_id)
        if res.get("ok") and res.get("stdout"):
            alerts = scan_passive_sensitive(str(res["stdout"]), url=self.target)
            if alerts:
                res["passive_alerts"] = alerts
        return res

    def job_stop(self, job_id: str) -> dict[str, Any]:
        from app.tools.job_manager import job_pool

        self._spawned_job_ids.discard((job_id or "").strip())
        return job_pool.stop_job(job_id, task_id=self.task_id)

    def audit_api_contracts(self, url: str = "", spec_text: str = "") -> dict[str, Any]:
        from app.tools.contract_auditor import audit_api_contracts

        eff_url = (url or self.target or "").strip()
        return audit_api_contracts(
            url=eff_url,
            spec_text=spec_text or "",
            http_fetcher=lambda u: self.http_request(u, method="GET", follow_redirects=True),
            task_id=self.task_id,
            allowed_roots=self._allowed_roots_from_target() or None,
            db_path=self.db_path_override,
        )

    def contract_test_matrix(
        self,
        url: str = "",
        spec_text: str = "",
        include_write: bool = False,
        max_cases: int = 12,
        max_endpoints: int = 20,
    ) -> dict[str, Any]:
        from app.tools.api_test_matrix import auto_contract_matrix

        return auto_contract_matrix(
            self,
            url=(url or self.target or "").strip(),
            spec_text=spec_text or "",
            include_write=bool(include_write),
            max_cases=max_cases,
            max_endpoints=max_endpoints,
        )

    def auth_specialist(
        self,
        jwt_token: str = "",
        oauth_url: str = "",
        target_host: str = "",
        saml_xml: str = "",
        reset_url: str = "",
        set_cookie: str = "",
    ) -> dict[str, Any]:
        from app.tools.auth_specialist import auto_auth_specialist

        return auto_auth_specialist(
            jwt_token=jwt_token, oauth_url=oauth_url,
            target_host=(target_host or self.target or "").strip(),
            saml_xml=saml_xml, reset_url=reset_url, set_cookie=set_cookie,
        )

    def workflow_explore(
        self,
        url: str = "",
        business_id: str = "",
        include_write: bool = False,
        max_cases: int = 6,
    ) -> dict[str, Any]:
        from app.tools.business_workflow import auto_workflow_explore

        return auto_workflow_explore(
            self, url=(url or self.target or "").strip(), business_id=business_id,
            include_write=bool(include_write), max_cases=max_cases,
        )

    def exploit_chain_plan(
        self,
        findings: list[dict[str, Any]] | None = None,
        target_host: str = "",
    ) -> dict[str, Any]:
        from app.tools.exploit_chain_planner import plan_exploit_chains

        return plan_exploit_chains(
            list(findings or []), target_host=(target_host or self.target or "").strip(),
        )

    def internal_recon_plan(
        self,
        host: str = "",
        ports: list[int] | None = None,
        ad_result: dict[str, Any] | None = None,
        credentials_roles: list[str] | None = None,
    ) -> dict[str, Any]:
        from app.tools.internal_recon import plan_internal_recon

        return plan_internal_recon(
            host=str(host or self.target or "").strip(), ports=ports, ad_result=ad_result,
            credentials_roles=credentials_roles,
        )

    def internal_recon_request(
        self,
        host: str = "",
        ports: list[int] | None = None,
        ad_result: dict[str, Any] | None = None,
        credentials_roles: list[str] | None = None,
        ttl_seconds: int = 3600,
    ) -> dict[str, Any]:
        from app.tools.internal_recon import request_internal_recon_approval

        return request_internal_recon_approval(
            str(host or self.target or "").strip(), task_id=self.task_id, ports=ports,
            ad_result=ad_result, credentials_roles=credentials_roles, ttl_seconds=ttl_seconds,
            db_path=self.db_path_override,
        )

    def internal_recon_execute(
        self,
        approval_id: str,
        step_ids: list[str] | None = None,
        credentials: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from app.tools.internal_recon import execute_internal_recon

        return execute_internal_recon(
            str(approval_id or "").strip(), step_ids=step_ids, credentials=credentials,
            db_path=self.db_path_override, executor=self,
        )

    def audit_miniprogram(self, path: str) -> dict[str, Any]:
        from app.tools.miniprogram_auditor import audit_miniprogram_path

        raw = (path or "").strip()
        if not raw:
            return {"ok": False, "error": "必须传入 .wxapkg 文件路径或已解包目录路径"}
        cand = Path(raw)
        if not cand.is_absolute():
            cand = (self._shell_cwd / cand).resolve()
        return audit_miniprogram_path(
            cand,
            task_id=self.task_id,
            allowed_roots=self._allowed_roots_from_target() or None,
            db_path=self.db_path_override,
        )

    def oob_generate_token(self, label: str = "") -> dict[str, Any]:
        from app.tools.oob_verifier import generate_oob_token

        return generate_oob_token(
            task_id=self.task_id,
            label=label,
            db_path=self.db_path_override,
        )

    def oob_check(self, token: str) -> dict[str, Any]:
        from app.tools.oob_verifier import check_oob_interactions

        return check_oob_interactions(
            token=token,
            task_id=self.task_id,
            db_path=self.db_path_override,
        )

    def service_auth_check(self, service: str, host: str = "", port: int = 0) -> dict[str, Any]:
        from app.fusion.scope_guard import normalize_host
        from app.tools.protocol_probes import check_service_auth

        eff_host = (host or "").strip() or normalize_host(self.target)
        return check_service_auth(
            eff_host,
            service,
            port=port,
            program_profile=self.program_profile,
            task_id=self.task_id,
        )

    def mcp_list_tools(self) -> dict[str, Any]:
        from app.tools.mcp_client import list_mcp_servers

        servers = list_mcp_servers(enabled_only=True, db_path=self.db_path_override)
        return {
            "ok": True,
            "servers_count": len(servers),
            "servers": [
                {
                    "id": s["id"],
                    "name": s["name"],
                    "transport": s["transport"],
                    "tools": s["tools"],
                }
                for s in servers
            ],
        }

    def mcp_call_tool(
        self,
        server: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from app.tools.mcp_client import call_mcp_tool_sync

        return call_mcp_tool_sync(
            server,
            tool_name,
            arguments=arguments,
            db_path=self.db_path_override,
        )

    def expand_graph_digest(self, digest_id: str) -> dict[str, Any]:
        from app.agents.context_budget import expand_graph_digest_sync

        return expand_graph_digest_sync(
            digest_id,
            task_id=self.task_id,
            db_path=self.db_path_override,
        )

    def query_sibling_traces(self, keyword: str = "", host: str = "", limit: int = 15) -> dict[str, Any]:
        from app.agents.context_budget import query_sibling_traces_sync

        return query_sibling_traces_sync(
            task_id=self.task_id,
            keyword=keyword,
            host=host,
            limit=limit,
            db_path=self.db_path_override,
        )

    def audit_apk_package(self, apk_path: str) -> dict[str, Any]:
        from app.tools.apk_auditor import audit_apk_file

        return audit_apk_file(
            apk_path,
            task_id=self.task_id,
            writeback_assets=True,
            db_path=self.db_path_override,
        )

    def inspect_visual_evidence(self, image_path: str, question: str = "", llm_client: Any = None) -> dict[str, Any]:
        from app.tools.vision_inspector import inspect_visual_evidence_sync

        p = Path(image_path)
        if not p.is_absolute():
            p = (self.work_dir / p).resolve()
        allowed = [self.work_dir, self.work_dir.parent]
        return inspect_visual_evidence_sync(
            p,
            question=question or "请客观提取该截图中的可见功能入口、接口路径或报错信息。",
            allowed_roots=allowed,
            llm_client=llm_client,
        )

    def audit_whitebox_source(self, source_dir: str, base_url: str = "") -> dict[str, Any]:
        from app.tools.whitebox_auditor import audit_whitebox_and_seed_intents

        return audit_whitebox_and_seed_intents(
            source_dir,
            base_url=base_url or self.target,
            task_id=self.task_id,
            seed_intents=True,
            db_path=self.db_path_override,
        )

    def audit_firmware_image(self, firmware_path: str, vendor: str = "", model: str = "") -> dict[str, Any]:
        from app.tools.firmware_auditor import audit_firmware_file

        return audit_firmware_file(firmware_path, vendor_hint=vendor, model_hint=model)

    def active_protocol_enum(
        self, host: str, service: str, username: str = "", password: str = "",
        database: str = "", port: int = 0,
    ) -> dict[str, Any]:
        from app.tools.active_clients import active_protocol_enum as _fn

        return _fn(
            service, host, port=port, username=username, password=password, database=database,
            program_profile=self.program_profile, task_id=self.task_id,
        )

    def ssh_exec(
        self, host: str, username: str, password: str = "", key_path: str = "",
        command: str = "id", port: int = 22, confirm: bool = False,
    ) -> dict[str, Any]:
        from app.tools.active_clients import ssh_exec_command

        try:
            from app.tools.program_profile import enforce_http_profile

            allowed, reason, _ = enforce_http_profile(
                self.program_profile, task_id=self.task_id, method="GET", url=f"http://{host}:{port or 22}/",
                apply_throttle=True,
            )
            if not allowed:
                return {"ok": False, "blocked": True, "program_profile_blocked": True, "error": reason}
        except Exception:
            pass
        return ssh_exec_command(
            host, port=port or 22, username=username, password=password, key_path=key_path,
            command=command, confirm=confirm,
        )

    def build_poc_scaffold(self, kind: str, url: str, *, param: str = "", method: str = "GET",
                           token: str = "", extra: dict[str, Any] | None = None) -> dict[str, Any]:
        from app.tools.poc_scaffold import build_poc_scaffold

        return build_poc_scaffold(kind, url, param=param, method=method, token=token, extra=extra)

    def save_script(self, name: str, content: str) -> dict[str, Any]:
        """把一段文本脚本保存到任务工作区 scripts/ 目录（限制大小与路径穿越）。"""
        import re as _re

        raw = str(name or "").strip()
        safe = _re.sub(r"[^A-Za-z0-9._-]", "_", raw)[:80]
        if not safe or safe in (".", "..") or "/" in raw or "\\" in raw or ".." in raw:
            return {"ok": False, "error": "脚本名非法：仅允许文件名（不允许路径分隔符/..）"}
        text = str(content or "")
        if len(text.encode("utf-8", "replace")) > 64 * 1024:
            return {"ok": False, "error": "脚本内容过大（上限 64KB）"}
        sdir = self.work_dir / "scripts"
        sdir.mkdir(parents=True, exist_ok=True)
        path = (sdir / safe).resolve()
        if not str(path).startswith(str(sdir.resolve())):
            return {"ok": False, "error": "脚本路径越界"}
        path.write_text(text, encoding="utf-8")
        return {"ok": True, "name": safe, "path": str(path), "bytes": len(text.encode("utf-8", "replace"))}

    def run_script(self, name: str, args: str = "", timeout: int = 60) -> dict[str, Any]:
        """运行工作区 scripts/ 下的已保存脚本（按扩展名选择解释器，继承守卫链）。"""
        import shlex as _shlex
        import sys as _sys

        safe = Path(str(name or "")).name
        if not safe or ".." in str(name or ""):
            return {"ok": False, "error": "脚本名非法"}
        path = (self.work_dir / "scripts" / safe).resolve()
        if not path.is_file():
            return {"ok": False, "error": f"脚本不存在：{safe}（先 save_script 保存）"}
        suffix = path.suffix.lower()
        a = str(args or "").strip()
        if suffix == ".py":
            cmd = f'"{_sys.executable}" "{path}" {a}'.strip()
        elif suffix in (".sh", ".bash"):
            cmd = f'bash "{path}" {a}'.strip()
        elif suffix == ".js":
            cmd = f'node "{path}" {a}'.strip()
        else:
            return {"ok": False, "error": f"不支持的脚本类型 {suffix or '(无扩展名)'}（支持 .py/.sh/.js）"}
        res = self.run_shell(cmd, timeout=timeout)
        res["script"] = safe
        return res

    def http_probe(self, **kwargs: Any) -> dict[str, Any]:
        return self.http_batch(**kwargs)

    def honeypot_risk_check(self, signals: dict[str, Any]) -> dict[str, Any]:
        from app.tools.honeyguard import evaluate_honeypot_risk

        return evaluate_honeypot_risk(signals)

    def protocol_enumerate(self, host: str, service: str, port: int = 0) -> dict[str, Any]:
        from app.tools.protocol_clients import enumerate_service

        return enumerate_service(
            service, host, port=port, program_profile=self.program_profile, task_id=self.task_id,
        )

    def audit_k8s_cluster(self, api_url: str, token: str = "") -> dict[str, Any]:
        from app.tools.cloud_ad_audit import audit_k8s_cluster as _audit

        try:
            from app.tools.program_profile import enforce_http_profile

            allowed, reason, _ = enforce_http_profile(
                self.program_profile, task_id=self.task_id, method="GET", url=api_url, apply_throttle=True,
            )
            if not allowed:
                return {"ok": False, "blocked": True, "program_profile_blocked": True, "error": reason}
        except Exception:
            pass
        return _audit(api_url, token=token)

    def audit_ad_domain(self, host: str) -> dict[str, Any]:
        from app.tools.cloud_ad_audit import audit_ad_domain as _audit

        try:
            from app.tools.program_profile import enforce_http_profile

            allowed, reason, _ = enforce_http_profile(
                self.program_profile, task_id=self.task_id, method="GET", url=f"http://{host}:389/", apply_throttle=True,
            )
            if not allowed:
                return {"ok": False, "blocked": True, "program_profile_blocked": True, "error": reason}
        except Exception:
            pass
        return _audit(host)

    def propose_cyberspace_candidates(self, query: str, max_results: int = 20) -> dict[str, Any]:
        from app.tools.firmware_auditor import query_cyberspace_candidates_sync, save_task_scope_candidates

        res = query_cyberspace_candidates_sync(
            query,
            engine_name=self.engine or "fofa",
            max_results=max_results,
            api_key_override=self.fofa_key,
            base_url_override=self.fofa_base_url,
        )
        if not res.get("ok"):
            return res
        saved = save_task_scope_candidates(
            self.task_id,
            res.get("candidates") or [],
            engine=self.engine or "fofa",
            query=query,
            db_path=self.db_path_override,
        )
        return {
            "ok": True,
            "pending_user_confirmation": True,
            "engine": res.get("engine"),
            "total_matched_in_engine": res.get("total_matched_in_engine", 0),
            "staged_candidates_count": saved.get("added", 0),
            "sample_candidates": (res.get("candidates") or [])[:10],
            "guidance": "测绘候选资产已写入任务待确认列表，须等待人工确认测试范围入队后再对目标执行漏洞复现。",
        }

    def execute_custom_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        from app.tools.custom_tools import execute_custom_tool_sync

        return execute_custom_tool_sync(
            tool_name,
            arguments=arguments,
            task_id=self.task_id,
            program_profile=self.program_profile,
            cwd=self._shell_cwd,
            db_path=self.db_path_override,
        )

    # ---- decode_transform ----
    def decode_transform(self, value: str = "", mode: str = "auto") -> dict[str, Any]:
        """编码/解码/哈希分析（纯内存，无外部副作用）。详见 tools/decoder.py。"""
        return _decode_transform(value, mode)

    # ---- fofa_lookup（只读资产测绘，确认归属 + 探攻击面）----
    def fofa_lookup(self, query: str = "", size: int = 10) -> dict[str, Any]:
        """对任务选定的测绘引擎发一次只读查询，返回命中规模和样本
        （host/ip/port/title/domain/org）。

        用途：① 确认目标归属（org/备案/证书）填准 owner；② 看同 IP/同域还开了
        哪些端口/服务，发现隐藏攻击面。查询统一按 FOFA 语法书写，非 FOFA 引擎
        （Quake / Hunter / …）在请求前自动翻译。只读查询，不对目标产生任何请求。
        """
        from app.engines.sync import engine_display_name, engine_search_sync, result_rows_to_dicts

        engine_name = self.engine or "fofa"
        disp = engine_display_name(engine_name)
        if not self.fofa_key:
            return {"ok": False, "error": f"未配置 {disp} key，无法查询。",
                    "guidance": "跳过测绘，直接用 http_request 验证归属（看证书/页脚/备案）。"}
        q = (query or "").strip()
        if not q:
            return {"ok": False, "kind": "arg_error", "error": "query 不能为空",
                    "guidance": f'传 {disp} 查询语法，如 ip="1.2.3.4" 或 host="example.com"。'}
        safe_size = max(1, min(int(size or 10), _FOFA_LOOKUP_MAX_SIZE))
        try:
            res = engine_search_sync(
                engine_name, self.fofa_key, q,
                page=1, page_size=safe_size, base_url=self.fofa_base_url or None,
            )
        except Exception as e:
            return {"ok": False, "error": f"{disp} 调用失败: {type(e).__name__}: {e}"[:300],
                    "guidance": f"{disp} 不可用，改用 http_request 直接验证归属。"}

        sample = []
        for r in result_rows_to_dicts(res, limit=safe_size):
            sample.append({
                "host": r.get("host", ""),
                "ip": r.get("ip", ""),
                "port": r.get("port", ""),
                "title": (r.get("title", "") or "")[:120],
                "domain": r.get("domain", ""),
                "org": r.get("org", ""),
                "protocol": r.get("protocol", ""),
            })
        return {
            "ok": True,
            "query": q,
            "engine": engine_name,
            "size": res.size,
            "sample": sample,
            "guidance": "据此核实 owner 归属、发现同 IP/同域其它端口与服务；测绘只读，验证仍需 http_request 实证。",
        }

    # ---- asset_discovery（主动侦察攻击面：子域 / 路径 / 同 IP）----
    def asset_discovery(
        self,
        target: str = "",
        enum_type: str = "subdomain",
        max_results: int = 20,
    ) -> dict[str, Any]:
        """主动侦察攻击面（只读）。复用任务选定的测绘引擎；无 key 时内置字典/TCP 回退。"""
        try:
            check_task_forbidden(target or "", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _asset_discovery(
                target,
                enum_type,
                engine=self.engine or "fofa",
                api_key=self.fofa_key or "",
                base_url=self.fofa_base_url or "",
                client=self._get_http_client(),
                max_results=max_results,
            )
        except Exception as e:
            return {"ok": False, "error": f"asset_discovery 异常: {type(e).__name__}: {e}"}

    # ---- fingerprint（系统/中间件/框架/WAF/版本识别 + 已知漏洞匹配）----
    def fingerprint(
        self,
        url: str = "",
        headers: Optional[dict[str, Any]] = None,
        body: str = "",
        title: str = "",
    ) -> dict[str, Any]:
        """识别目标指纹并匹配内置已知漏洞表（只给验证思路，不自动打）。"""
        try:
            check_task_forbidden("\n".join([url or "", title or ""]), self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _fingerprint(
                url=url,
                headers=headers,
                body=body,
                title=title,
                client=self._get_http_client(),
            )
        except Exception as e:
            return {"ok": False, "error": f"fingerprint 异常: {type(e).__name__}: {e}"}

    # ---- 指纹实测验证链（按内置只读探针实测已知漏洞，不碰数据）----
    def verify_known_vuln(
        self,
        url: str = "",
        vuln_name: str = "",
    ) -> dict[str, Any]:
        """对指纹命中的已知漏洞做只读探针实测：逐条发 GET，判定特征命中。
        命中只代表组件/端点暴露，是否构成可交漏洞由 worker 按实际危害判断。
        """
        try:
            check_task_forbidden(f"GET {url or ''} {vuln_name or ''}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        if not vuln_name or not url:
            return {"ok": False, "kind": "arg_error",
                    "error": "需同时传目标 url 和要实测的已知漏洞 vuln_name（来自 fingerprint 的 known_vulns）。"}
        norm = _norm_target(url)
        if not norm:
            return {"ok": False, "kind": "arg_error", "error": f"目标无法解析: {url}"}
        base = norm["base"]
        actions = _get_verify_actions(vuln_name)
        if not actions:
            return {"ok": False, "kind": "no_probe",
                    "error": f"「{vuln_name}」无内置结构化探针（需端口/特殊协议/危险载荷），"
                             "请按 fingerprint 返回的 verify 思路用 http_request 自行实证。"}
        results: list[dict[str, Any]] = []
        try:
            for a in actions:
                probe = _build_probe_request(base, a)
                resp = self.http_request(
                    probe["url"], method=probe["method"], timeout=12, follow_redirects=True
                )
                if not resp.get("ok"):
                    results.append({
                        "label": a.get("label") or a.get("path", ""),
                        "method": probe["method"], "path": a.get("path", ""),
                        "status": 0, "signal": False, "hit": False,
                        "snippet": (resp.get("error") or "")[:_SIGNAL_SNIPPET],
                    })
                    continue
                results.append(
                    _mark_action_result(
                        a, resp.get("status_code") or 0,
                        resp.get("body") or "", resp.get("response_headers") or {}
                    )
                )
        except Exception as e:
            return {"ok": False, "error": f"verify_known_vuln 异常: {type(e).__name__}: {e}"}
        verdict = _summarize_evidence(results)
        return {
            "ok": True,
            "vuln_name": vuln_name,
            "base_url": base,
            "probes_count": len(results),
            "probes": results,
            "verdict": verdict.get("verdict", "unknown"),
            "summary": verdict.get("summary", ""),
            "guidance": (
                "探针只读探测，命中只代表该组件/端点暴露且版本疑似受影响。"
                "构成可交漏洞需按风险确认实际危害（如确实读到配置/数据/未授权操作），"
                "实证成功 + 有危害才 submit_finding；纯端点可达无特征不算洞。"
            ),
        }

    # ---- 凭证爆破与登录态自动化（阶段三）----
    def credential_brute(
        self,
        login_url: str = "",
        username: str = "",
        usernames: Optional[list[str]] = None,
        passwords: Optional[list[str]] = None,
        use_builtin_dict: bool = True,
        max_attempts: int = 20,
        edu_mode: bool = False,
    ) -> dict[str, Any]:
        """弱口令验证（限量限速）：内置字典 + 表单识别 + 成功判定。"""
        try:
            check_task_forbidden(
                "\n".join([login_url or "", username or "", " ".join(usernames or [])]),
                self._forbidden_ops,
            )
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _credential_brute(
                self,
                login_url=login_url,
                username=username,
                usernames=usernames,
                passwords=passwords,
                use_builtin_dict=use_builtin_dict,
                max_attempts=max_attempts,
                edu_mode=edu_mode,
            )
        except Exception as e:
            return {"ok": False, "error": f"credential_brute 异常: {type(e).__name__}: {e}"}

    def login_session(
        self,
        login_url: str = "",
        username: str = "",
        password: str = "",
        totp_secret: str = "",
    ) -> dict[str, Any]:
        """登录态自动化：自动登录并保持会话。"""
        try:
            check_task_forbidden("\n".join([login_url or "", username or ""]), self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _login_session(
                self, login_url=login_url, username=username, password=password, totp_secret=totp_secret,
            )
        except Exception as e:
            return {"ok": False, "error": f"login_session 异常: {type(e).__name__}: {e}"}

    def login_form_scan(
        self,
        url: str = "",
        max_paths: int = 8,
    ) -> dict[str, Any]:
        """登录入口/表单侦察：探测登录路径、识别字段与验证码。"""
        try:
            check_task_forbidden(url or "", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _login_form_scan(self, url=url, max_paths=max_paths)
        except Exception as e:
            return {"ok": False, "error": f"login_form_scan 异常: {type(e).__name__}: {e}"}

    # ---- 攻击面扩展 / 参数可控性探测（纯规则，限量限速防 DoS）----
    def http_batch(
        self,
        url: str = "",
        param_name: str = "",
        start: int = 1,
        end: int = 10,
        step: int = 1,
        method: str = "GET",
        data_template: str = "",
        delay: float = 0.15,
        max_items: int = 40,
        interest_contains: Optional[list[str]] = None,
        timeout: int = 15,
    ) -> dict[str, Any]:
        """批量遍历 IDOR/越权枚举（限量限速）。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _http_batch(
                self, url=url, param_name=param_name, start=start, end=end, step=step,
                method=method, data_template=data_template, delay=delay, max_items=max_items,
                interest_contains=interest_contains, timeout=timeout,
            )
        except Exception as e:
            return {"ok": False, "error": f"http_batch 异常: {type(e).__name__}: {e}"}

    def diff_response(
        self,
        url: str = "",
        params_a: Optional[dict] = None,
        params_b: Optional[dict] = None,
        method: str = "GET",
        timeout: int = 15,
    ) -> dict[str, Any]:
        """同一请求两组参数做响应差异对比，判定参数可控性。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _diff_response(self, url=url, params_a=params_a, params_b=params_b,
                                  method=method, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"diff_response 异常: {type(e).__name__}: {e}"}

    def timing_probe(
        self,
        url: str = "",
        method: str = "GET",
        data: str = "",
        samples: int = 5,
        timeout: int = 15,
    ) -> dict[str, Any]:
        """时序测量，辅助时间盲注/时序侧信道判定。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _timing_probe(self, url=url, method=method, data=data or None,
                                 samples=samples, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"timing_probe 异常: {type(e).__name__}: {e}"}

    def crawl_links(
        self,
        url: str = "",
        max_pages: int = 5,
        max_links: int = 60,
        same_host_only: bool = True,
        timeout: int = 10,
    ) -> dict[str, Any]:
        """攻击面链接抓取（只读 GET，限量限速）。"""
        try:
            check_task_forbidden(f"GET {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _crawl_links(self, url=url, max_pages=max_pages, max_links=max_links,
                                same_host_only=same_host_only, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"crawl_links 异常: {type(e).__name__}: {e}"}

    # ---- 专项漏洞探测（纯规则，只读/无害，限量限速防 DoS）----
    def sqli_probe(
        self,
        url: str = "",
        param_name: str = "",
        method: str = "GET",
        probe_types: Optional[list[str]] = None,
        timeout: int = 12,
    ) -> dict[str, Any]:
        """SQL 注入探测（报错/布尔/时间三类，只读无害）。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _sqli_probe(self, url=url, param_name=param_name, method=method,
                               probe_types=probe_types, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"sqli_probe 异常: {type(e).__name__}: {e}"}

    def upload_probe(
        self,
        url: str = "",
        file_field: str = "file",
        filename: str = "test.txt",
        content_type: str = "text/plain",
        timeout: int = 15,
    ) -> dict[str, Any]:
        """上传接口无害探测（只传纯文本占位，不落可执行文件）。"""
        try:
            check_task_forbidden(f"POST {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _upload_probe(self, url=url, file_field=file_field, filename=filename,
                                 content_type=content_type, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"upload_probe 异常: {type(e).__name__}: {e}"}

    def path_probe(
        self,
        url: str = "",
        max_paths: int = 40,
        include_backup: bool = True,
        timeout: int = 10,
    ) -> dict[str, Any]:
        """路径字典爆破 + 备份/源码泄露探测（批量只读 GET，限量限速防 DoS）。"""
        if not url:
            return {"ok": False, "kind": "arg_error", "error": "url 不能为空",
                    "guidance": "传目标 URL，如 https://example.com"}
        try:
            base = str(url).strip()
            if not base.startswith(("http://", "https://")):
                base = "https://" + base
            parsed = urllib.parse.urlsplit(base)
            origin = f"{parsed.scheme}://{parsed.netloc}"
        except Exception:
            return {"ok": False, "error": f"URL 解析失败: {url}"}
        try:
            check_task_forbidden(f"GET {origin}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}

        safe_max = max(1, min(int(max_paths or 40), 80))
        # 常规路径占前 60%，备份/源码泄露路径占后 40%：保证默认预算内两类都覆盖，
        # 否则 _PATH_DICT 有 43 条、默认 max_paths=40 时备份路径永远探测不到。
        reg_budget = max(1, int(safe_max * 0.6))
        paths = list(_PATH_DICT)[:reg_budget]
        if include_backup:
            paths += _BACKUP_PATH_DICT[: max(0, safe_max - reg_budget)]

        hits: list[dict[str, Any]] = []
        probed = 0
        for p in paths:
            if self.cancel_event.is_set():
                break
            target = f"{origin}/{p}"
            probed += 1
            try:
                res = self.http_request(url=target, method="GET", timeout=timeout)
            except Exception:
                continue
            if not isinstance(res, dict) or not res.get("ok"):
                continue
            code = res.get("status_code")
            if code not in (200, 301, 302, 401, 403):
                continue
            body = str(res.get("body") or "")
            is_backup = p in _BACKUP_PATH_DICT or any(
                p.endswith(sfx) for sfx in (".zip", ".rar", ".bak", ".sql", ".git", ".svn", ".env", ".DS_Store")
            )
            # 备份/源码泄露类：body 必须含特征关键词才算真泄露，避免框架 404 页误报。
            if is_backup and code == 200:
                low = body.lower()
                if not any(m in low for m in _BACKUP_HIT_MARKERS):
                    continue
            hits.append({
                "path": "/" + p,
                "status": code,
                "length": len(body),
                "title": str(res.get("title") or "")[:120],
                "snippet": body[:300],
                "backup": is_backup,
            })
            time.sleep(0.08)  # 限速防 DoS
        hits.sort(key=lambda h: (0 if h["backup"] else 1, h["status"]))
        return {
            "ok": True,
            "base": origin,
            "probed": probed,
            "hit_count": len(hits),
            "hits": hits[:40],
            "guidance": "命中只是「路径存在/有响应」信号，必须用 http_request 复现取证确认实际危害后再 submit_finding。"
                        "备份/源码泄露类（.git/.env/www.zip 等）命中后优先验证能否下载读取敏感内容。",
        }

    def injection_probe(
        self,
        url: str = "",
        param_name: str = "",
        method: str = "GET",
        probe_types: Optional[list[str]] = None,
        timeout: int = 12,
    ) -> dict[str, Any]:
        """CORS/SSRF/命令注入/SSTI/XXE 五类注入探针（只读无害，限量限速）。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _injection_probe(self, url=url, param_name=param_name, method=method,
                                    probe_types=probe_types, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"injection_probe 异常: {type(e).__name__}: {e}"}

    def access_boundary(
        self,
        url: str = "",
        method: str = "GET",
        data: str = "",
        timeout: int = 12,
    ) -> dict[str, Any]:
        """权限边界测试（无认证 vs 当前会话，只读无害）。"""
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _access_boundary(self, url=url, method=method, data=data, timeout=timeout)
        except Exception as e:
            return {"ok": False, "error": f"access_boundary 异常: {type(e).__name__}: {e}"}

    def capture_evidence(
        self,
        url: str = "",
        method: str = "GET",
        data: str = "",
        timeout: int = 15,
        screenshot: bool = False,
    ) -> dict[str, Any]:
        """存证快照：抓取指定页面 HTTP 快照并持久化，返回 evidence_ref（只读无害）。

        screenshot=True 时额外用 playwright 截真实渲染图（自动注入会话 cookie）。
        """
        try:
            check_task_forbidden(f"{method} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _capture_evidence_tool(
                self, url=url, method=method, data=data, timeout=timeout, screenshot=bool(screenshot),
            )
        except Exception as e:
            return {"ok": False, "error": f"capture_evidence 异常: {type(e).__name__}: {e}"}

    def browser_action(
        self,
        action: str = "",
        url: str = "",
        selector: str = "",
        text: str = "",
        value: str = "",
        wait_ms: int = 0,
        timeout: int = 20,
    ) -> dict[str, Any]:
        """真实浏览器自动化：JS 渲染页/登录后页面/多步业务流交互（playwright 无头）。

        open/click/fill/submit/extract/screenshot/wait/close 八种操作；浏览器会话跨调用保持，
        登录/交互产生的 cookie 自动同步回 http_request 会话；只允许访问目标域。
        """
        try:
            check_task_forbidden(f"browser_action {action} {url}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _browser_action_tool(
                self,
                action=action,
                url=url,
                selector=selector,
                text=text,
                value=value,
                wait_ms=wait_ms,
                timeout=timeout,
            )
        except Exception as e:
            return {"ok": False, "error": f"browser_action 异常: {type(e).__name__}: {e}"}

    def kb_lookup(self, query: str = "", max_chars: int = 4000) -> dict[str, Any]:
        """查询挖洞知识库篇目全文：知识库文档互相引用（如「见 authbypass-test.md §18」），
        当前文档指引跳转其他篇目时用它查全文。"""
        try:
            check_task_forbidden(f"kb_lookup {query}", self._forbidden_ops)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}
        try:
            return _kb_lookup_tool(query=query, max_chars=max_chars)
        except Exception as e:
            return {"ok": False, "error": f"kb_lookup 异常: {type(e).__name__}: {e}"}

    @staticmethod
    def _read_limited_response(resp: httpx.Response) -> tuple[str, bool]:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        try:
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                if total + len(chunk) > _HTTP_MAX_BYTES:
                    room = max(0, _HTTP_MAX_BYTES - total)
                    if room:
                        chunks.append(chunk[:room])
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
        finally:
            resp.close()
        body = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
        if truncated:
            body += f"\n\n...[响应超过 {_HTTP_MAX_BYTES} 字节，已截断以保护内存]..."
        return body, truncated

    # ---- http_request 响应自动分析 ----
    # 帮 worker 单轮拿到更多信息：JSON 字段名/敏感信息/技术栈，减少重复请求与解析轮次。
    _JSON_FIELD_MAX = 24
    _ID_CARD_RE = re.compile(r"\b\d{17}[\dXx]\b")
    _PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
    _SENSITIVE_KEYWORDS = (
        "token", "secret", "apikey", "api_key", "accesskey", "access_key",
        "password", "passwd", "authorization", "privatekey", "私钥", "密钥",
    )
    _TECH_BODY_MARKERS = {
        "thinkphp": "ThinkPHP", "laravel": "Laravel", "spring": "Spring",
        "shiro": "Shiro", "django": "Django", "flask": "Flask",
        "ruoyi": "RuoYi", "若依": "RuoYi", "nacos": "Nacos", "druid": "Druid",
        "swagger": "Swagger", "wordpress": "WordPress", "actuator": "SpringBoot-Actuator",
    }

    @classmethod
    def _json_field_names(cls, value: Any, depth: int = 0) -> list[str]:
        out: list[str] = []
        if depth > 2 or not isinstance(value, (dict, list)) or len(out) >= cls._JSON_FIELD_MAX:
            return out
        if isinstance(value, dict):
            for k in list(value.keys())[: cls._JSON_FIELD_MAX]:
                out.append(str(k))
                if len(out) >= cls._JSON_FIELD_MAX:
                    break
        elif value:
            out.extend(cls._json_field_names(value[0], depth + 1))
        return out

    # ---- 业务类型自动识别（侦察后动态修正画像）----
    _HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
    _HTML_META_RE = re.compile(
        r'<meta[^>]+(?:name|property)=["\'](?:description|keywords|og:title)["\'][^>]*content=["\']([^"\']+)["\']',
        re.I,
    )

    def _detect_business_from_html(self, url: str, body: str) -> dict[str, Any] | None:
        """从 HTML 响应提取业务特征并识别业务类型（host 级缓存，只识别一次）。

        手动清单只给 URL 时，编排层静态画像常缺失；Worker 侦察到真实页面后，
        用页面标题/meta/可见文本自动识别业务，动态注入业务逻辑测试引导。
        """
        try:
            host = (httpx.URL(url).host or "").lower()
        except Exception:
            host = ""
        if host and host in self._business_cache:
            return self._business_cache[host] or None
        title = ""
        m = self._HTML_TITLE_RE.search(body)
        if m:
            title = re.sub(r"<[^>]+>", "", m.group(1)).strip()[:200]
        metas = [mm.group(1).strip()[:200] for mm in self._HTML_META_RE.finditer(body)]
        visible = re.sub(r"<script.*?</script>|<style.*?</style>", " ", body, flags=re.I | re.S)
        visible = re.sub(r"<[^>]+>", " ", visible)
        visible = re.sub(r"\s+", " ", visible).strip()[:600]
        biz = profile_business(
            url=url,
            title=title,
            priority_reason=" ".join(x for x in (*(m for m in metas), visible) if x)[:600],
        )
        if not biz or biz.confidence < 0.5:
            self._business_cache[host] = None
            return None
        out = {
            "biz_id": biz.biz_id,
            "label": biz.label,
            "confidence": round(biz.confidence, 2),
            "evidence": list(biz.evidence),
            "block": render_business_block(biz),
        }
        self._business_cache[host] = out
        return out

    @staticmethod
    def _analyze_http_response(body: str, headers: dict[str, str]) -> dict[str, Any]:
        """从响应体/响应头提取结构化线索，附加到 http_request 返回，提升单轮信息密度。"""
        analysis: dict[str, Any] = {}
        # 1) JSON 结构：提取字段名，帮 worker 快速定位可用字段
        try:
            parsed = json.loads(body)
            fields = ToolExecutor._json_field_names(parsed)
            if fields:
                analysis["json_fields"] = fields
        except Exception:
            pass
        # 2) 敏感信息：身份证/手机号/敏感字段名
        hits: list[str] = []
        if ToolExecutor._ID_CARD_RE.search(body):
            hits.append("id_card")
        if ToolExecutor._PHONE_RE.search(body):
            hits.append("phone")
        low = body.lower()
        if any(k in low for k in ToolExecutor._SENSITIVE_KEYWORDS):
            hits.append("secret_or_token")
        if hits:
            analysis["sensitive_hits"] = hits
        # 3) 技术栈指纹：响应头 + 高置信框架特征
        tech: list[str] = []
        for hk in ("server", "x-powered-by", "x-aspnet-version"):
            v = headers.get(hk) or headers.get(hk.title()) or ""
            if v:
                tech.append(f"{hk}={v[:60]}")
        for marker, name in ToolExecutor._TECH_BODY_MARKERS.items():
            if marker in low:
                tech.append(name)
        if tech:
            analysis["tech"] = tech[:6]
        return analysis

    @staticmethod
    def _raw_request(req: httpx.Request, data: Optional[str], json_body: Any) -> str:
        lines = [f"{req.method} {req.url.raw_path.decode('latin-1')} HTTP/1.1"]
        lines.append(f"Host: {req.url.host}")
        for k, v in req.headers.items():
            if k.lower() == "host":
                continue
            lines.append(f"{k}: {v}")
        body = ""
        if req.content:
            try:
                body = req.content.decode("utf-8", "replace")
            except Exception:
                body = "<binary>"
        return "\n".join(lines) + "\n\n" + body

    # ---- analyze_javascript（条件开放给 worker）----
    def analyze_javascript(
        self,
        url: str = "",
        text: str = "",
        max_depth: int = 2,
        max_assets: int = 80,
    ) -> dict[str, Any]:
        """分析入口 URL 或 JS 文本，返回高价值链路和统一接口清单。"""
        try:
            safe_depth = max(0, min(int(max_depth or 2), 4))
            safe_assets = max(1, min(int(max_assets or 80), 150))
            if url:
                result = analyze_js_url(url, max_depth=safe_depth, max_assets=safe_assets)
            elif text:
                result = analyze_js_text(text[:800_000], base_url=self.target, source="worker_text")
            else:
                return {
                    "ok": False,
                    "kind": "arg_error",
                    "error": "analyze_javascript 需要 url 或 text",
                    "guidance": "传入口 URL 或已抓到的 JS 文本；不要空调用。",
                }
            return {
                "ok": True,
                "summary": result.get("summary", {}),
                "chains": result.get("chains", [])[:8],
                "endpoint_inventory": result.get("endpoint_inventory", [])[:80],
                "state_machines": result.get("state_machines", [])[:6],
                "assets": result.get("assets", [])[:30],
                "fetch_errors": result.get("fetch_errors", [])[:20],
                "guidance": self._js_analyze_guidance(result),
            }
        except Exception as e:
            return {"ok": False, "error": f"JS 分析异常: {type(e).__name__}: {e}"}

    @staticmethod
    def _js_analyze_guidance(result: dict[str, Any]) -> str:
        chains = result.get("chains") or []
        kinds = {c.get("kind") for c in chains if isinstance(c, dict)}
        base = (
            "这些只是 JS 静态线索。优先按 chains 里的 probes 用 http_request/run_shell 做真实验证；"
            "没有实证危害不要 submit_finding。"
        )
        if "client_signed_encrypted_api" in kinds:
            return (
                base
                + " 已命中「客户端签名+AES 加密请求体」链路：立刻提取 ClientAppID/ClientAppSecret/AES 口令，"
                "按前端算法构造 HeadJson + PWDDATA_ 加密 body，POST Admin/Client* 接口并解密 Model 取证；"
                "只发现密钥不算洞。"
            )
        if "frontend_secret_followup" in kinds:
            return base + " 发现高价值 secret：继续搜索签名/加密函数并伪造一次受限调用。"
        if "business_state_machine" in kinds:
            return (
                base
                + " 已命中「业务状态机/多步流」链路：按 state_machines 的 probes 实测步骤跳过"
                "（直接请求第 N 步）、状态篡改（status 待审批→已通过/未支付→已支付）、"
                "步骤令牌删除/复用、并发竞态；必须用 http_request 实证状态真实变化。"
            )
        return base

    # ---- suggest_waf_bypass（纯本地，不发网络）----
    def suggest_waf_bypass(
        self,
        payload: str,
        status_code: int | None = None,
        response_headers: Optional[dict[str, Any]] = None,
        response_body: str = "",
        context: str = "generic",
    ) -> dict[str, Any]:
        try:
            return _suggest_waf_bypass(
                payload=payload,
                status_code=status_code,
                response_headers=response_headers,
                response_body=response_body,
                context=context,
            )
        except Exception as e:
            return {"ok": False, "error": f"WAF 建议生成异常: {type(e).__name__}: {e}"}

    def run_sandbox_python(
        self,
        code: str,
        *,
        inputs: Optional[dict[str, Any]] = None,
        timeout: int = 20,
    ) -> dict[str, Any]:
        """Execute a short Python analysis/verification script inside the Zero-Trust sandbox."""
        from app.tools.runtime.shell_runtime import run_sandbox_python as _rt_sandbox_py

        proxy_url = ""
        try:
            eg_ok, eg_env, eg_err = self._subproc_egress_env()
            if not eg_ok:
                return {"ok": False, "blocked": True, "egress_guard_blocked": True, "error": eg_err}
            proxy_url = str((eg_env or {}).get("HTTP_PROXY") or "")
        except Exception:
            proxy_url = ""
        return _rt_sandbox_py(
            code,
            inputs=inputs,
            timeout=timeout,
            work_dir=getattr(self, "_shell_cwd", None) or getattr(self, "work_dir", None),
            task_id=getattr(self, "task_id", ""),
            proxy_url=proxy_url,
            forbidden_ops=getattr(self, "_forbidden_ops", None),
            enterprise=bool(getattr(self, "enterprise", False)),
        )

    def read_skill(self, skill_name: str, file_path: str = "SKILL.md", agent_key: str = "worker") -> dict[str, Any]:
        """按需渐进加载多文件技能包内容并记录真实调用遥测。"""
        from app.fusion.skill_packages import read_skill_file

        return read_skill_file(
            skill_name,
            file_path or "SKILL.md",
            record_telemetry=True,
            agent_key=agent_key,
            task_id=self.task_id,
            db_path=self.db_path_override,
        )
