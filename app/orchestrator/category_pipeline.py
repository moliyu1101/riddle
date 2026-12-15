"""多智能体任务前置自动化流水线（Reverse Agent + Cyberspace Scout）。

职责分工：
1. `mobile_app`（移动 APP）：
   - `reverse_agent` 自动解包任务挂载的 `.apk`，提取服务端域名、API 路由、签名/Pinning 特征与凭据线索，
     自动写入任务 `Target` 队列与双图资产库，随后无缝交由 `Planner` 与 `Worker` 智能体执行漏洞挖掘与复现。
2. `miniprogram`（微信小程序）：
   - `reverse_agent` 自动解包 `.wxapkg`，还原页面路由、云函数、敏感密钥与后端接口，自动写入任务 `Target` 队列与双图，
     交由 `Planner` 与 `Worker` 继续执行。
3. `firmware_device`（固件与网络设备）：
   - `reverse_agent` 先逆向解包上传的固件/设备包（若未传文件则根据设备描述推导特征），提取嵌入式 Web 服务、
     CGI/管理路由、代码风险汇点并生成对应引擎原生测绘指纹语法；
   - `cyberspace_scout` 自动调用已配置的空间测绘引擎检索候选公网设备，将结果汇报写入任务的待确认范围池（`task_scope_candidates`），
     并将任务置为 `paused`（`pipeline_stage = "awaiting_scope_confirm"`）通知用户确认范围；
   - 用户在任务内勾选确认目标范围后，任务恢复 `running`（`pipeline_stage = "ready"`），`Planner` 与 `Worker` 对确认后的设备执行完整复现验证。
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ExplorationIntent, Target, Task
from app.db.session import DB_PATH
from app.engines.sync import engine_display_name
from app.fusion.scope_guard import normalize_host
from app.settings_service import llm_client_for_task, resolve_engine_name
from app.tools.apk_auditor import audit_apk_file
from app.tools.firmware_auditor import (
    audit_firmware_file,
    build_multi_engine_queries,
    query_cyberspace_candidates_sync,
    save_task_scope_candidates,
    synthesize_device_fingerprint,
)
from app.tools.miniprogram_auditor import audit_miniprogram_path
from app.tools.whitebox_auditor import audit_whitebox_zip_bytes


def _extract_origins_and_urls(urls: list[str], limit: int = 80) -> list[str]:
    out: list[str] = []
    for raw in urls:
        s = str(raw or "").strip()
        if not s.startswith(("http://", "https://")):
            continue
        p = urlsplit(s)
        if not p.netloc:
            continue
        origin = f"{p.scheme}://{p.netloc}"
        if origin not in out:
            out.append(origin)
        if len(out) >= limit:
            break
    return out


async def _enqueue_discovered_targets(
    session: AsyncSession,
    task: Task,
    urls: list[str],
    *,
    source_tag: str,
    reason: str,
) -> int:
    clean = [str(u).strip() for u in urls if str(u).strip()]
    if not clean:
        return 0
    existing_rows = (
        await session.execute(select(Target.url, Target.host, Target.source).where(Target.task_id == task.id))
    ).all()
    existing_urls = {str(r[0]) for r in existing_rows}
    existing_host_src = {(str(r[1]), str(r[2])) for r in existing_rows}

    added = 0
    src_val = source_tag[:20]
    manual_list = list(task.manual_targets or [])
    manual_seen = set(manual_list)

    for u in clean[:200]:
        full_u = u if u.startswith(("http://", "https://")) else f"https://{u}"
        if full_u not in manual_seen:
            manual_seen.add(full_u)
            manual_list.append(full_u)
        host = (urlsplit(full_u).netloc or normalize_host(full_u) or full_u).lower()[:255]
        if full_u in existing_urls or (host, src_val) in existing_host_src:
            continue
        existing_urls.add(full_u)
        existing_host_src.add((host, src_val))
        session.add(
            Target(
                id=uuid.uuid4().hex,
                task_id=task.id,
                url=full_u[:500],
                host=host,
                source=src_val,
                priority_score=92.0,
                priority_reason=reason[:200],
                status="queued",
                verdict="",
            )
        )
        added += 1

    task.manual_targets = manual_list
    if task.target_source == "fofa" and manual_list and not (task.fofa_query or "").strip():
        task.target_source = "manual"
    return added


async def _seed_reverse_intent(
    session: AsyncSession,
    task_id: str,
    target_url: str,
    *,
    title: str,
    hypothesis: str,
    directive: str,
    dimension: str = "auth_idor",
    priority: float = 190.0,
) -> None:
    if not target_url:
        return
    full_u = target_url if target_url.startswith(("http://", "https://")) else f"https://{target_url}"
    host = (normalize_host(full_u) or full_u)[:255]
    now = datetime.now(timezone.utc)
    session.add(
        ExplorationIntent(
            id=uuid.uuid4().hex,
            task_id=task_id,
            parent_intent_id="",
            anchor_finding_id="",
            target_url=full_u[:500],
            host=host,
            dimension=dimension,
            title=title[:300],
            hypothesis=hypothesis[:1000],
            directive=directive[:1500],
            priority=priority,
            state="open",
            assigned_worker="",
            attempt_count=0,
            result_summary="",
            facts=[],
            reflection="{}",
            created_at=now,
            updated_at=now,
        )
    )


def _derive_device_query_via_llm_or_fallback(task: Task, brief: str) -> dict[str, Any]:
    """当固件/网络设备任务未上传固件文件时，由智能体根据任务名称与描述自动推导测绘指纹语法。"""
    text_hint = f"{task.name or ''} {brief or ''}".strip()
    try:
        llm = llm_client_for_task(task, role="planner")
        prompt = (
            "你是空间测绘指纹分析智能体。请根据以下网络设备或固件任务描述，输出一条精准的 FOFA 查询语法（仅输出 JSON："
            '{"fofa_query": "...", "verify_paths": ["/", "..."]}，严禁输出多余解释）：\n'
            f"{text_hint[:600]}"
        )
        resp = llm.chat([{"role": "user", "content": prompt}])
        content = str(resp.get("content") or "").strip()
        start = content.find("{")
        end = content.rfind("}")
        if 0 <= start < end:
            obj = json.loads(content[start : end + 1])
            fq = str(obj.get("fofa_query") or "").strip()
            if fq:
                vpaths = [str(p) for p in (obj.get("verify_paths") or ["/"]) if str(p).startswith("/")] or ["/"]
                return {
                    "fofa_query": fq,
                    "queries_by_engine": build_multi_engine_queries(fq),
                    "verify_paths": vpaths[:10],
                }
    except Exception:
        pass

    # 确定性兜底：提取任务名核心型号词生成跨引擎查询语句
    kw = (task.name or "Router").replace("挖掘任务", "").replace("固件", "").replace("网络设备", "").strip(" -_/")
    syn = synthesize_device_fingerprint({"model": kw[:40] if kw else ""})
    return {
        "fofa_query": syn["fofa_query"],
        "queries_by_engine": syn["queries_by_engine"],
        "verify_paths": syn["verify_paths"],
    }


async def run_autonomous_category_stage(
    runner: Any,
    session: AsyncSession,
    task: Task,
    *,
    db_path: str | Path | None = None,
) -> bool:
    """推进分类多智能体前置阶段。返回 True 表示任务已转入待人工确认状态，当前 tick 应立即结束。"""
    prof = dict(task.program_profile or {})
    cat = str(prof.get("task_category") or "").strip().lower()
    if cat in ("firmware", "net_device"):
        cat = "firmware_device"

    meta = dict(prof.get("category_meta") or {})
    stage = str(meta.get("pipeline_stage") or "").strip()
    staged_files: list[dict[str, Any]] = list(meta.get("staged_files") or [])

    if stage == "ready":
        return False
    if stage == "awaiting_scope_confirm":
        # 仍在等待用户在任务页确认测绘资产范围，暂停执行避免未确权发包
        task.status = "paused"
        await session.commit()
        await runner.pause("等待人工确认测绘资产测试范围")
        return True

    if cat not in ("mobile_app", "miniprogram", "firmware_device") and not staged_files:
        return False

    target_db = str(db_path or DB_PATH)

    # =========================================================================
    # 1. 移动 APP：逆向智能体自动解包 APK -> 自动把提取出的后端资产加入任务目标清单 -> 交由规划与渗透智能体
    # =========================================================================
    if cat == "mobile_app":
        await runner._log(
            session,
            "reverse_agent",
            "reverse_start",
            f"移动 APP 逆向智能体已接管：正在解包 {len(staged_files)} 个客户端安装包并提取服务端接口…",
        )
        discovered_targets: list[str] = []
        summaries: list[str] = []
        total_routes = 0

        for sf in staged_files:
            fpath = str(sf.get("staged_path") or "")
            if not fpath or not Path(fpath).is_file():
                continue
            res = await asyncio.to_thread(
                audit_apk_file,
                fpath,
                task_id=task.id,
                writeback_assets=True,
                db_path=target_db,
            )
            if res.get("ok"):
                origins = list(res.get("backend_origins") or [])
                urls = list(res.get("discovered_urls") or [])
                routes = list(res.get("discovered_api_routes") or [])
                total_routes += len(urls) + len(routes)
                for t_u in [*origins, *_extract_origins_and_urls(urls)]:
                    if t_u not in discovered_targets:
                        discovered_targets.append(t_u)
                pkg = res.get("package_name") or Path(fpath).name
                sec_cnt = len(res.get("passive_secrets") or [])
                summaries.append(
                    f"APK `{pkg}`：提取后端域名 {len(origins)} 个、URL {len(urls)} 条、路由 {len(routes)} 条、密钥线索 {sec_cnt} 项；示例路由：{', '.join(routes[:12])}"
                )

        enqueued = await _enqueue_discovered_targets(
            session,
            task,
            discovered_targets,
            source_tag="apk_reverse",
            reason="移动 APP 逆向智能体自动提取入队",
        )

        reverse_note = "\n".join(summaries) if summaries else "已完成客户端附件检查。"
        meta["pipeline_stage"] = "ready"
        meta["reverse_summary"] = reverse_note
        meta["extracted_targets_count"] = len(discovered_targets)
        meta["extracted_routes_count"] = total_routes
        prof["category_meta"] = meta
        prof["task_brief"] = f"{prof.get('task_brief') or ''}\n\n[逆向智能体产出报告]\n{reverse_note}".strip()[:4000]
        task.program_profile = prof

        for u in discovered_targets[:8]:
            await _seed_reverse_intent(
                session,
                task.id,
                u,
                title=f"[APP 逆向联动] 验证客户端解包提取的服务端接口与鉴权边界 ({u})",
                hypothesis=reverse_note[:600],
                directive=(
                    f"逆向智能体已从 APK 中提取出服务端 `{u}` 及关联 API 路由（已同步入双图）。"
                    "请结合路由清单、签名/Token 机制与泄漏凭据线索开展接口未授权、对象级越权（IDOR）及参数注入复现验证。"
                ),
            )

        await session.commit()
        await runner._log(
            session,
            "reverse_agent",
            "reverse_done",
            f"APP 逆向完成：自动将 {len(discovered_targets)} 个服务端目标（新增入队 {enqueued} 个，接口路由 {total_routes} 条）加入任务清单，交由规划与渗透智能体开始测试",
        )
        return False

    # =========================================================================
    # 2. 微信小程序：逆向智能体自动解包 .wxapkg -> 自动把后端接口加入任务目标清单 -> 交由规划与渗透智能体
    # =========================================================================
    if cat == "miniprogram":
        await runner._log(
            session,
            "reverse_agent",
            "reverse_start",
            f"小程序逆向智能体已接管：正在解包 {len(staged_files)} 个小程序代码包并还原页面、云函数与后端接口…",
        )
        discovered_targets = []
        summaries = []
        total_apis = 0

        for sf in staged_files:
            fpath = str(sf.get("staged_path") or "")
            if not fpath or not Path(fpath).exists():
                continue
            res = await asyncio.to_thread(
                audit_miniprogram_path,
                fpath,
                task_id=task.id,
                db_path=target_db,
            )
            if res.get("ok"):
                apis = list(res.get("api_urls") or [])
                total_apis += len(apis)
                for t_u in _extract_origins_and_urls(apis):
                    if t_u not in discovered_targets:
                        discovered_targets.append(t_u)
                summaries.append(
                    f"小程序 `{Path(fpath).name}`：页面 {res.get('pages_count', 0)} 个、云函数 {len(res.get('cloud_functions') or [])} 个、API {len(apis)} 条、敏感告警 {len(res.get('passive_alerts') or [])} 项"
                )

        enqueued = await _enqueue_discovered_targets(
            session,
            task,
            discovered_targets,
            source_tag="wxapkg_reverse",
            reason="小程序逆向智能体自动提取入队",
        )

        reverse_note = "\n".join(summaries) if summaries else "已完成小程序包检查。"
        meta["pipeline_stage"] = "ready"
        meta["reverse_summary"] = reverse_note
        meta["extracted_targets_count"] = len(discovered_targets)
        meta["extracted_routes_count"] = total_apis
        prof["category_meta"] = meta
        prof["task_brief"] = f"{prof.get('task_brief') or ''}\n\n[逆向智能体产出报告]\n{reverse_note}".strip()[:4000]
        task.program_profile = prof

        for u in discovered_targets[:8]:
            await _seed_reverse_intent(
                session,
                task.id,
                u,
                title=f"[小程序逆向联动] 验证解包提取的后端 API 与身份鉴权边界 ({u})",
                hypothesis=reverse_note[:600],
                directive=(
                    f"逆向智能体已从小程序包提取出后端 `{u}` 及接口契约（已同步入双图）。"
                    "请重点测试小程序接口未授权读写、OpenID/用户标识越权替换及泄漏 AppSecret 利用复现。"
                ),
            )

        await session.commit()
        await runner._log(
            session,
            "reverse_agent",
            "reverse_done",
            f"小程序逆向完成：自动将 {len(discovered_targets)} 个服务端目标（新增入队 {enqueued} 个，接口 {total_apis} 条）加入任务清单，交由规划与渗透智能体开始测试",
        )
        return False

    # =========================================================================
    # 3. 固件与网络设备：逆向智能体解包提取指纹 -> 空间测绘智能体自动检索公网设备 -> 任务内汇报并等待用户确认范围
    # =========================================================================
    if cat == "firmware_device":
        await runner._log(
            session,
            "reverse_agent",
            "reverse_start",
            "固件与设备逆向智能体已启动：正在分析固件文件系统、管理接口、风险汇点并提取空间测绘指纹…",
        )

        queries_by_engine: dict[str, str] = {}
        verify_paths: list[str] = ["/"]
        reverse_lines: list[str] = []

        for sf in staged_files:
            fpath = str(sf.get("staged_path") or "")
            if not fpath or not Path(fpath).is_file():
                continue
            fw_res = await asyncio.to_thread(audit_firmware_file, fpath)
            if fw_res.get("ok"):
                queries_by_engine = dict(fw_res.get("queries_by_engine") or {})
                verify_paths = list(fw_res.get("verify_paths") or ["/"])
                srvs = ", ".join(fw_res.get("web_servers") or []) or "嵌入式管理服务"
                titles = ", ".join((fw_res.get("fingerprints") or {}).get("titles") or []) or "-"
                sinks_cnt = len(fw_res.get("review_points") or [])
                reverse_lines.append(
                    f"固件 `{Path(fpath).name}`：Web 服务={srvs} | 标题指纹={titles} | 提取接口路由 {fw_res.get('routes_count', 0)} 条 | 高关注风险汇点 {sinks_cnt} 处 | 重点路径：{', '.join(verify_paths[:8])}"
                )

        if not queries_by_engine:
            derived = await asyncio.to_thread(
                _derive_device_query_via_llm_or_fallback,
                task,
                str(prof.get("task_brief") or ""),
            )
            queries_by_engine = dict(derived.get("queries_by_engine") or {})
            verify_paths = list(derived.get("verify_paths") or ["/"])
            reverse_lines.append(f"设备特征推导完成：生成基础测绘指纹 `{derived.get('fofa_query', '')}`")

        eng = resolve_engine_name(task) or "fofa"
        disp = engine_display_name(eng)
        selected_query = queries_by_engine.get(eng) or queries_by_engine.get("fofa") or (task.fofa_query or "").strip()
        reverse_summary = "\n".join(reverse_lines)

        await runner._log(
            session,
            "reverse_agent",
            "reverse_done",
            f"逆向分析完成：{reverse_summary}；已交接给空间测绘智能体使用 {disp} 执行公网设备检索",
        )

        # 空间测绘智能体自动检索候选设备（不主动发包触碰设备）
        cy_res = await asyncio.to_thread(
            query_cyberspace_candidates_sync,
            selected_query,
            engine_name=eng,
            max_results=30,
        )
        candidates = list(cy_res.get("candidates") or []) if cy_res.get("ok") else []
        if candidates:
            await asyncio.to_thread(
                save_task_scope_candidates,
                task.id,
                candidates,
                engine=eng,
                query=selected_query,
                db_path=target_db,
            )

        meta["pipeline_stage"] = "awaiting_scope_confirm"
        meta["reverse_summary"] = reverse_summary
        meta["verify_paths"] = verify_paths
        meta["queries_by_engine"] = queries_by_engine
        meta["cyberspace_engine"] = eng
        meta["cyberspace_engine_display"] = disp
        meta["cyberspace_query"] = selected_query
        meta["cyberspace_matched_total"] = int(cy_res.get("total_matched_in_engine") or 0) if cy_res.get("ok") else 0
        meta["cyberspace_candidates_count"] = len(candidates)
        meta["cyberspace_error"] = "" if cy_res.get("ok") else str(cy_res.get("error") or "")

        prof["category_meta"] = meta
        prof["task_brief"] = f"{prof.get('task_brief') or ''}\n\n[逆向智能体产出报告]\n{reverse_summary}".strip()[:4000]
        task.program_profile = prof
        task.engine = eng
        task.fofa_query = selected_query
        task.status = "paused"
        await session.commit()

        if cy_res.get("ok") and candidates:
            msg = (
                f"空间测绘智能体已通过 {disp}（语法：{selected_query}）检索到 {len(candidates)} 台候选设备（总命中 {meta['cyberspace_matched_total']}）。"
                "请在任务页面确认纳入验证的目标范围，确认后渗透验证智能体将立即继续漏洞复现。"
            )
        elif cy_res.get("key_missing"):
            msg = (
                f"固件逆向已完成并生成 {disp} 测绘指纹 `{selected_query}`；当前尚未配置 {disp} API Key，"
                "任务已暂停等待您在系统配置填入 Key 后重新测绘，或在任务页面直接补充确认目标地址。"
            )
        else:
            msg = (
                f"固件逆向已完成（测绘语法：{selected_query}），{disp} 暂未返回匹配结果（{meta['cyberspace_error'] or '0 命中'}）；"
                "可在任务确认面板调整测绘语句重查或补充目标地址后继续验证。"
            )

        await runner._log(session, "cyberspace_scout", "awaiting_scope_confirm", msg)
        await runner.pause("等待人工确认测绘结果测试范围")
        return True

    # =========================================================================
    # 4. Web / API 任务若附带了白盒源码包等附件，自动解包入图并派发意图
    # =========================================================================
    if staged_files:
        primary_url = (task.manual_targets or [""])[0]
        for sf in staged_files:
            fpath = str(sf.get("staged_path") or "")
            if fpath.lower().endswith(".zip") and Path(fpath).is_file():
                raw_z = await asyncio.to_thread(Path(fpath).read_bytes)
                ext_dir = Path(fpath).parent / f"wb_{uuid.uuid4().hex[:6]}"
                await asyncio.to_thread(
                    audit_whitebox_zip_bytes,
                    raw_z,
                    ext_dir,
                    base_url=primary_url,
                    task_id=task.id,
                    seed_intents=True,
                    db_path=target_db,
                )
        meta["pipeline_stage"] = "ready"
        prof["category_meta"] = meta
        task.program_profile = prof
        await session.commit()

    return False
