"""FastAPI 入口。lifespan 启动时初始化 DB + 恢复 24x7 任务。

知蠹 Riddle — AI 自主漏洞挖掘平台
Powered By moliyu1101
License: CC BY-NC 4.0（署名-非商业性使用）
"""
from __future__ import annotations

import asyncio
import faulthandler
import json
import logging
import os
import signal
import sys
import threading
from contextlib import asynccontextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.agent_runtime import (
    AGENT_THREAD_POOL_SIZE,
    ASSISTANT_MAX_CONCURRENCY,
    COLLECTOR_IO_POOL_SIZE,
    DEFAULT_THREAD_POOL_SIZE,
    DETECTED_CPUS,
    DETECTED_MEM_GIB,
    ESCALATION_MAX_CONCURRENCY,
    KILLSWEEP_MAX_CONCURRENCY,
    REVIEW_MAX_CONCURRENCY,
    WORKER_MAX_CONCURRENCY,
)
from app.api import assets, backup, chat, console_compat, findings, fusion, intel, notify, p1_surfaces, p2_infra, p3_governance, p4_advanced, runtime_logs, sessions_lineage, settings, skill_agent_hub, stream, tasks, update, vulns
from app.api.v1 import router as v1_router
from app.backup import run_periodic_backup
from app.config import worker_config
from app.db.session import DB_PATH, checkpoint_and_dispose, init_db
from app.ds2api_proxy import ENABLED as DS2API_ENABLED, router as ds2api_router
from app.orchestrator import manager
from app.settings_service import init_settings_cache
from app.security import SECURITY_HEADERS, auth_enabled, protected_path, request_allowed, resolve_role, token_from_headers
from app.waf import WAF_BLOCK_MODE, inspect_request, waf_headers
from app.workdir_cleanup import run_periodic_cleanup
from app.memory import run_periodic_memory_reclaim
from app.fusion.vulnintel import run_periodic_intel_sync
from app.workfiles import workfile_response

# Vite 构建产物目录（多阶段构建拷贝到此）
WEB_DIR = Path(__file__).resolve().parent.parent / "web" / "dist"
INDEX_FILE = WEB_DIR / "index.html"
DIAG_LOG = logging.getLogger("riddle.diag")
LOOP_LAG_INTERVAL = float(os.environ.get("RIDDLE_LOOP_LAG_INTERVAL", "5"))
LOOP_LAG_WARN_SECONDS = float(os.environ.get("RIDDLE_LOOP_LAG_WARN_SECONDS", "10"))


def _json_dump(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, default=str)


def _task_summary(loop) -> list[dict]:
    items: list[dict] = []
    for task in asyncio.all_tasks(loop):
        coro = task.get_coro()
        items.append({
            "done": task.done(),
            "cancelled": task.cancelled(),
            "coro": getattr(coro, "__qualname__", repr(coro)),
        })
    return items


def _install_diagnostics(loop) -> None:
    try:
        faulthandler.enable(file=sys.stderr, all_threads=True)
        if hasattr(signal, "SIGUSR1"):
            faulthandler.register(signal.SIGUSR1, file=sys.stderr, all_threads=True)
    except Exception as exc:
        DIAG_LOG.warning("failed to enable faulthandler diagnostics: %s", exc)

    def _dump_runtime(signum, _frame) -> None:
        DIAG_LOG.error("received diagnostic signal: %s", signum)
        try:
            DIAG_LOG.error("orchestrator snapshot: %s", _json_dump(manager.diagnostic_snapshot()))
        except Exception as exc:
            DIAG_LOG.exception("failed to dump orchestrator snapshot: %s", exc)
        try:
            DIAG_LOG.error("asyncio task snapshot: %s", _json_dump(_task_summary(loop)[:100]))
        except Exception as exc:
            DIAG_LOG.exception("failed to dump asyncio tasks: %s", exc)
        try:
            faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
        except Exception as exc:
            DIAG_LOG.exception("failed to dump thread traceback: %s", exc)

    if hasattr(signal, "SIGUSR1") and threading.current_thread() is threading.main_thread():
        try:
            signal.signal(signal.SIGUSR1, _dump_runtime)
        except (ValueError, RuntimeError) as exc:
            DIAG_LOG.warning("failed to register SIGUSR1 diagnostics: %s", exc)


async def _loop_lag_monitor() -> None:
    loop = asyncio.get_running_loop()
    expected = loop.time() + LOOP_LAG_INTERVAL
    while True:
        await asyncio.sleep(LOOP_LAG_INTERVAL)
        now = loop.time()
        lag = max(0.0, now - expected)
        expected = now + LOOP_LAG_INTERVAL
        if lag >= LOOP_LAG_WARN_SECONDS:
            DIAG_LOG.warning(
                "event loop lag detected: %.2fs; snapshot=%s",
                lag,
                _json_dump(manager.diagnostic_snapshot()),
            )


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        from app.api.update import startup_update_guard

        startup_update_guard()
    except Exception:
        pass
    _install_diagnostics(asyncio.get_running_loop())
    try:
        from app.telemetry import init_telemetry

        init_telemetry()
    except Exception:
        pass
    default_executor = ThreadPoolExecutor(
        max_workers=DEFAULT_THREAD_POOL_SIZE,
        thread_name_prefix="riddle-default",
    )
    asyncio.get_running_loop().set_default_executor(default_executor)
    lag_monitor = asyncio.create_task(_loop_lag_monitor())
    cleanup_task = asyncio.create_task(run_periodic_cleanup())
    memory_task = asyncio.create_task(run_periodic_memory_reclaim())
    backup_task = asyncio.create_task(run_periodic_backup())
    intel_sync_task = asyncio.create_task(run_periodic_intel_sync())
    mcp_health_task = None
    try:
        from app.tools.mcp_client import check_all_mcp_healths, mcp_health_check_allowed

        if mcp_health_check_allowed():
            mcp_health_task = asyncio.create_task(asyncio.to_thread(check_all_mcp_healths))
    except Exception:
        pass
    fastlane_task = None
    try:
        from app.fusion.vulnintel import run_fastlane_intel_loop

        fastlane_task = asyncio.create_task(run_fastlane_intel_loop())
    except Exception:
        pass
    notify_queue_task = None
    try:
        from app.notify import run_notify_queue_worker

        notify_queue_task = asyncio.create_task(run_notify_queue_worker())
    except Exception:
        pass
    await init_db()
    await init_settings_cache()
    try:
        from sqlalchemy import func, select
        from app.db.models import Task
        from app.db.session import SessionLocal

        async with SessionLocal() as _s:
            _task_cnt = (await _s.execute(select(func.count()).select_from(Task))).scalar() or 0
        DIAG_LOG.info("数据库就绪：DB_PATH=%s tasks=%d", DB_PATH, _task_cnt)
    except Exception as exc:
        DIAG_LOG.warning("启动统计任务数失败：DB_PATH=%s err=%s", DB_PATH, exc)
    autonomy_task = None
    try:
        from app.orchestrator.autonomy_watch import run_periodic_autonomy_sweep

        autonomy_task = asyncio.create_task(run_periodic_autonomy_sweep())
    except Exception:
        pass
    DIAG_LOG.info(
        "并发档: cpus=%.1f mem_gib=%.1f worker=%s review=%s killsweep=%s escalation=%s assistant=%s agent_pool=%s collector_io=%s",
        DETECTED_CPUS,
        DETECTED_MEM_GIB,
        WORKER_MAX_CONCURRENCY,
        REVIEW_MAX_CONCURRENCY,
        KILLSWEEP_MAX_CONCURRENCY,
        ESCALATION_MAX_CONCURRENCY,
        ASSISTANT_MAX_CONCURRENCY,
        AGENT_THREAD_POOL_SIZE,
        COLLECTOR_IO_POOL_SIZE,
    )
    if not auth_enabled():
        DIAG_LOG.warning(
            "安全告警：未配置任何访问令牌（RIDDLE_API_TOKEN / _READ_TOKEN / _OBSERVER_TOKEN），"
            "所有 /api 接口（含报告助手命令执行、设置修改、任务删除）对可达网络完全开放。"
            "生产/公网部署务必设置 RIDDLE_API_TOKEN，或仅监听 127.0.0.1。"
        )
    if os.environ.get("RIDDLE_RESTORE_ON_STARTUP", "1").lower() not in {"0", "false", "no", "off"}:
        await manager.restore_on_startup()  # 重启恢复 running/idle 任务
    else:
        await manager.pause_on_startup()
    try:
        from app.api.update import confirm_startup_healthy

        confirm_startup_healthy()
    except Exception:
        pass
    try:
        yield
    finally:
        lag_monitor.cancel()
        cleanup_task.cancel()
        memory_task.cancel()
        backup_task.cancel()
        intel_sync_task.cancel()
        wait_list = [lag_monitor, cleanup_task, memory_task, backup_task, intel_sync_task]
        if autonomy_task is not None:
            autonomy_task.cancel()
            wait_list.append(autonomy_task)
        if notify_queue_task is not None:
            notify_queue_task.cancel()
            wait_list.append(notify_queue_task)
        if fastlane_task is not None:
            fastlane_task.cancel()
            wait_list.append(fastlane_task)
        for t in wait_list:
            try:
                await t
            except asyncio.CancelledError:
                pass
        await manager.shutdown()
        await checkpoint_and_dispose()
        default_executor.shutdown(wait=False, cancel_futures=True)


def _read_version() -> str:
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text(encoding="utf-8").strip() or "0.2.0"
    except OSError:
        return "0.2.0"


APP_VERSION = _read_version()
app = FastAPI(title="知蠹 Riddle 1.0 · Super-Agent × Swarm", version=APP_VERSION, lifespan=lifespan)
# 真实浏览器截图静态目录：/workfiles/<任务目录>/evidence/screenshots/*.png。
# 安全静态服务：/workfiles 已纳入 security_middleware 鉴权（full/readonly 可访问，
# observer 与未认证拒绝）；<img> 为同源请求自动携带 riddle_token cookie，无需
# Authorization 头。内容安全（路径穿越防护 + HTML/SVG 强制下载）见 app/workfiles.py。
_work_root = Path(worker_config.work_root)


@app.get("/workfiles/{file_path:path}", include_in_schema=False)
async def serve_workfiles(file_path: str):
    return workfile_response(_work_root, file_path)
# 可选的 LLM 反代（默认关闭；仅当 DS2API_PROXY_ENABLED=1 才挂载）。
if DS2API_ENABLED:
    app.include_router(ds2api_router)
app.include_router(settings.router)
app.include_router(backup.router)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    waf_decision = inspect_request(request)
    if not waf_decision.allowed and WAF_BLOCK_MODE:
        response = JSONResponse(
            {"detail": "请求被知蠹 Riddle WAF 拦截", "reason": waf_decision.reason},
            status_code=waf_decision.status_code,
        )
    elif auth_enabled() and protected_path(request.url.path):
        allowed, role = request_allowed(request)
        if not allowed:
            if role in {"readonly", "observer"}:
                detail = "观摩令牌不允许访问敏感信息或执行写操作" if role == "observer" else "只读令牌不允许此操作"
                response = JSONResponse(
                    {"detail": detail},
                    status_code=403,
                )
            else:
                response = JSONResponse(
                    {"detail": "需要知蠹 Riddle 访问令牌"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    for key, value in waf_headers(waf_decision).items():
        response.headers.setdefault(key, value)
    if request.url.path.startswith("/api/console/"):
        response.headers.setdefault("X-Riddle-API-Notice", "Legacy compat endpoint; prefer /api/v1/* for new integrations")
    return response

app.include_router(tasks.router)
app.include_router(findings.router)
app.include_router(stream.router)
app.include_router(intel.router)
app.include_router(runtime_logs.router)
app.include_router(vulns.router)
app.include_router(update.router)
app.include_router(fusion.router)
app.include_router(notify.router)
app.include_router(chat.router)
app.include_router(assets.router)
app.include_router(p1_surfaces.router)
app.include_router(p1_surfaces.oob_public_router)
app.include_router(p2_infra.router)
app.include_router(p3_governance.router)
app.include_router(p4_advanced.router)
app.include_router(console_compat.router)
app.include_router(skill_agent_hub.router)
app.include_router(sessions_lineage.router)
app.include_router(v1_router)


@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/health/ready")
async def health_ready():
    """Deep readiness probe checking DB, sandbox availability, and required auth."""
    from app.db.gateway import sync_connection
    from app.sandbox.factory import sandbox_runtime_status

    db_ok = False
    db_error = ""
    try:
        with sync_connection() as conn:
            conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception as exc:
        db_error = f"{type(exc).__name__}: {exc}"

    sb = sandbox_runtime_status()
    auth_on = auth_enabled()
    require_auth = os.environ.get("RIDDLE_REQUIRE_AUTH", "").strip().lower() in {"1", "true", "yes", "on"}
    auth_ok = (not require_auth) or auth_on

    ready = bool(db_ok and sb.get("ready", True) and auth_ok)
    payload = {
        "ok": ready,
        "ready": ready,
        "checks": {
            "database": {"ok": db_ok, "error": db_error},
            "sandbox": sb,
            "auth": {"enabled": auth_on, "required": require_auth, "ok": auth_ok},
        },
    }
    if not ready:
        return JSONResponse(payload, status_code=503)
    return payload


CREDIT = "Powered By moliyu1101"


@app.get("/api/about")
async def about():
    return {
        "name": "知蠹 Riddle",
        "version": APP_VERSION,
        "description": "AI 自主漏洞挖掘平台",
        "author": "moliyu1101",
        "license": "CC BY-NC 4.0",
        "credit": CREDIT,
    }


@app.get("/api/auth/status")
async def auth_status(request: Request):
    role = resolve_role(token_from_headers(request.headers))
    return {"auth_required": auth_enabled(), "role": role}


# 极简品牌图标：瞄准镜 reticle（作战终端 / 漏洞猎手意象），单色矢量，明暗标签页都清晰
FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none" '
    'stroke="#3b9eff" stroke-width="2.2" stroke-linecap="round">'
    '<circle cx="16" cy="16" r="9"/>'
    '<path d="M16 2.5v6M16 23.5v6M2.5 16h6M23.5 16h6"/>'
    '<circle cx="16" cy="16" r="2" fill="#3b9eff" stroke="none"/>'
    '</svg>'
)


@app.get("/favicon.svg")
async def favicon_svg():
    return Response(content=FAVICON_SVG, media_type="image/svg+xml",
                    headers={"Cache-Control": "no-cache"})


@app.get("/favicon.ico")
async def favicon_ico():
    ico_file = WEB_DIR / "favicon.ico"
    if ico_file.is_file():
        return FileResponse(str(ico_file), headers={"Cache-Control": "no-cache"})
    # 浏览器默认请求 .ico 且未导出站点图标时兜底返回 SVG
    return Response(content=FAVICON_SVG, media_type="image/svg+xml", headers={"Cache-Control": "no-cache"})


@app.get("/logo.png")
async def logo_png():
    # 顶栏/登录页品牌 logo：Next.js/Vite 构建时 public/logo.png 会复制到 web/dist/logo.png
    logo_file = WEB_DIR / "logo.png"
    if logo_file.exists():
        return FileResponse(str(logo_file), media_type="image/png",
                            headers={"Cache-Control": "no-cache"})
    return Response(status_code=404)


# Vite 兼容静态资源目录（/assets/*.js|css）
if (WEB_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(WEB_DIR / "assets")), name="assets")


@app.get("/{full_path:path}", include_in_schema=False)
async def spa_fallback(full_path: str):
    """Next.js 静态导出多路由托管（按静态文件、目录索引与根页顺序解析）。"""
    clean = (full_path or "").strip("/")
    if clean.startswith(("api/", "workfiles/")) or clean in {"api", "workfiles"}:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    if not WEB_DIR.exists():
        if not clean:
            return {"msg": "前端未构建，请运行 npm --prefix frontend run build 或使用 Docker 镜像"}
        return JSONResponse({"detail": "Not Found"}, status_code=404)

    web_root = WEB_DIR.resolve()
    is_hashed_static = clean.startswith("_next/static/")
    headers = (
        {"Cache-Control": "public, max-age=31536000, immutable"}
        if is_hashed_static
        else {"Cache-Control": "no-cache"}
    )
    candidates = (["index.html"] if not clean else [clean, f"{clean}/index.html", f"{clean}.html"])
    for rel in candidates:
        cand = (web_root / rel).resolve()
        try:
            if not cand.is_relative_to(web_root):
                continue
        except ValueError:
            continue
        if cand.is_file():
            return FileResponse(str(cand), headers=headers)

    if is_hashed_static:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    if INDEX_FILE.is_file():
        return FileResponse(str(INDEX_FILE), headers={"Cache-Control": "no-cache"})
    return {"msg": "前端未构建，请运行 npm --prefix frontend run build 或使用 Docker 镜像"}
