"""纵深轨（deep_pentest / hybrid）编排职责 Mixin：
Planner 事件驱动唤醒、ExplorationIntent 前沿队列认领与派发、终态事实与反思回写、控制面操作。
"""
from __future__ import annotations

import asyncio
import logging
import threading
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent_runtime import AGENT_EXECUTOR, agent_semaphore
from app.agents.planner import (
    DIMENSION_LABELS,
    build_deterministic_reflection,
    plan_next_intents,
    seed_deep_intents_for_target,
    should_upgrade_target_to_deep,
    spawn_chain_followup_intent,
)
from app.agents.worker import Worker
from app.db.models import ExplorationIntent, Finding, Target, Task, TaskCredential
from app.db.session import SessionLocal
from app.events import bus
from app.fusion.scope_guard import normalize_host
from app.orchestrator._common import (
    WORKER_SEM_ACQUIRE_TIMEOUT,
    WORKER_WALL_TIMEOUT,
    _WORKER_TRACE_KINDS,
    _consume_task_exception,
    _llm_for_task,
    _log_bg_task_exc,
    _now_iso,
)
from app.settings_service import resolve_engine_config, resolve_worker_prompt_version
from app.tools.program_profile import normalize_track_mode
from app.vault import render_credentials_prompt_block

logger = logging.getLogger(__name__)

MAX_AUTO_PLANNER_ROUNDS = 5
_TERMINAL_INTENT_STATES = ("done", "blocked", "exhausted", "stopped")


async def claim_intent_atomic(session: AsyncSession, intent_id: str, worker_label: str) -> bool:
    """原子领取意图（CAS：仅当 state='open' 时改为 running），抢占失败返回 False。"""
    from sqlalchemy import update as _sa_update

    res = await session.execute(
        _sa_update(ExplorationIntent)
        .where(ExplorationIntent.id == intent_id, ExplorationIntent.state == "open")
        .values(
            state="running",
            attempt_count=ExplorationIntent.attempt_count + 1,
            assigned_worker=worker_label,
        )
    )
    await session.commit()
    return int(getattr(res, "rowcount", 0) or 0) == 1


async def intent_dependencies_satisfied(
    session: AsyncSession, task_id: str, depends_on: list[Any] | None
) -> bool:
    """依赖意图全部进入终态才允许领取；不存在的依赖按满足处理，避免永久卡死。"""
    deps = [str(d).strip() for d in (depends_on or []) if str(d).strip()]
    if not deps:
        return True
    states = (
        await session.execute(
            select(ExplorationIntent.state).where(
                ExplorationIntent.task_id == task_id, ExplorationIntent.id.in_(deps)
            )
        )
    ).scalars().all()
    return all(str(st) in _TERMINAL_INTENT_STATES for st in states)


class DeepTrackMixin:
    def _reap_intent_workers(self) -> None:
        done_ids = [iid for iid, t in self._active_intent_workers.items() if t.done()]
        for iid in done_ids:
            t = self._active_intent_workers.pop(iid, None)
            if t is not None:
                _consume_task_exception(t)

    async def _recover_deep_intents(self, session: AsyncSession) -> int:
        """进程重启恢复：将中断在 running 状态的探索意图重置回 open 待派发。"""
        rows = (
            await session.execute(
                select(ExplorationIntent).where(
                    ExplorationIntent.task_id == self.task_id,
                    ExplorationIntent.state == "running",
                )
            )
        ).scalars().all()
        for it in rows:
            it.state = "open"
            it.assigned_worker = ""
        if rows:
            await session.commit()
        return len(rows)

    async def _count_active_intents(self, session: AsyncSession) -> tuple[int, int, int]:
        """返回 (open_count, running_count, total_count)。"""
        rows = (
            await session.execute(
                select(ExplorationIntent.state, func.count())
                .where(ExplorationIntent.task_id == self.task_id)
                .group_by(ExplorationIntent.state)
            )
        ).all()
        counts = {str(state or ""): int(cnt or 0) for state, cnt in rows}
        open_c = counts.get("open", 0)
        run_c = counts.get("running", 0)
        total_c = sum(counts.values())
        return open_c, run_c, total_c

    async def _ensure_anchor_target(
        self, session: AsyncSession, task_id: str, url: str, host: str
    ) -> Target:
        """确保 ExplorationIntent 对应域名存在锚点 Target 记录，保证 Finding 外键与审核链路完整。"""
        norm_h = normalize_host(host or url) or host or "unknown"
        existing = (
            await session.execute(
                select(Target)
                .where(Target.task_id == task_id, Target.host == norm_h)
                .order_by(Target.created_at)
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        tgt = Target(
            task_id=task_id,
            url=(url or f"https://{norm_h}")[:500],
            host=norm_h[:255],
            source="deep_intent",
            priority_score=100.0,
            priority_reason="纵深探索意图锚点目标",
            status="done",
            verdict="deep_root",
        )
        session.add(tgt)
        await session.flush()
        return tgt

    async def _load_task_credentials_prompt(self, session: AsyncSession, task_id: str) -> str:
        creds = (
            await session.execute(
                select(TaskCredential).where(TaskCredential.task_id == task_id).order_by(TaskCredential.created_at)
            )
        ).scalars().all()
        return render_credentials_prompt_block(list(creds))

    async def _tick_deep_track(self, session: AsyncSession, task: Task, effective_cap: int) -> None:
        """纵深轨单拍推进：吸收根目标 -> 按需唤醒 Planner -> 认领并并发派发 open 意图。"""
        self._reap_intent_workers()
        try:
            from app.orchestrator.autopilot import recover_stale_intents

            rec = recover_stale_intents(self.task_id)
            if rec.get("recovered") or rec.get("blocked"):
                await self._log(
                    session,
                    "planner",
                    "autopilot_recover_intents",
                    f"Autopilot 回收失联意图：重置待派发 {rec.get('recovered', 0)} 条，阻塞止损 {rec.get('blocked', 0)} 条",
                    level="warn",
                    recovered=rec.get("recovered", 0),
                    blocked=rec.get("blocked", 0),
                    intent_ids=rec.get("intent_ids") or [],
                )
        except Exception:
            logger.debug("autopilot stale-intent recovery skipped task=%s", self.task_id[:8], exc_info=True)
        mode = normalize_track_mode(task.track_mode)

        # 纯纵深模式下，队列里的初始手动目标作为根资产由 Planner 拆解多维意图，不再走单线程广度直扫
        if mode == "deep_pentest":
            queued_roots = (
                await session.execute(
                    select(Target).where(Target.task_id == self.task_id, Target.status == "queued").limit(50)
                )
            ).scalars().all()
            if queued_roots:
                for qt in queued_roots:
                    qt.status = "done"
                    qt.verdict = "deep_root"
                await session.commit()

        open_c, run_c, total_c = await self._count_active_intents(session)
        loop = asyncio.get_running_loop()
        now = loop.time()

        # P3：任务级成本预算网关硬校验——达到 100% 时诚实停止新增规划与派单，将待执行意图置为 paused
        from app.llm.budget_gateway import evaluate_budget_gate

        task_gate = evaluate_budget_gate(self.task_id, program_profile=task.program_profile)
        if not task_gate.get("allow_continue", True):
            if open_c > 0:
                open_rows = (
                    await session.execute(
                        select(ExplorationIntent).where(
                            ExplorationIntent.task_id == self.task_id,
                            ExplorationIntent.state == "open",
                        )
                    )
                ).scalars().all()
                for orow in open_rows:
                    orow.state = "paused"
                    orow.result_summary = str(task_gate.get("stop_reason") or "任务预算耗尽暂停")[:500]
                await session.commit()
                await self._log(
                    session,
                    "planner",
                    "budget_exhausted",
                    str(task_gate.get("stop_reason") or "任务成本预算已达 100% 上限，暂停后续意图派单"),
                    level="warn",
                    usage_ratio=task_gate.get("usage_ratio", 1.0),
                    paused_intents=len(open_rows),
                )
            return

        # P4：Autopilot 无人值守进展熵看门狗——连续空转时自动冷压上下文或暂停低优意图止损
        try:
            from app.orchestrator.autopilot import evaluate_autopilot_watchdog

            wd = evaluate_autopilot_watchdog(self.task_id)
            if wd.get("paused_low_priority_intents", 0) > 0:
                await session.refresh(task)
                open_c, run_c, total_c = await self._count_active_intents(session)
                await self._log(
                    session,
                    "planner",
                    "autopilot_idle_converge",
                    f"Autopilot 停滞看门狗触发：连续 {wd['stagnant_streak']} 条意图零新事实/新资产产出，已自动暂停 {wd['paused_low_priority_intents']} 条低优意图止损",
                    level="warn",
                    stagnant_streak=wd["stagnant_streak"],
                    paused_intents=wd["paused_low_priority_intents"],
                )
        except Exception:
            logger.debug("autopilot watchdog skipped task=%s", self.task_id[:8], exc_info=True)

        should_plan = False
        if self._planner_force_wakeup:
            should_plan = True
        elif mode == "deep_pentest" and total_c == 0 and self._planner_rounds == 0:
            should_plan = True
        elif (
            mode == "deep_pentest"
            and open_c == 0
            and run_c == 0
            and len(self._active_intent_workers) == 0
            and self._planner_rounds < MAX_AUTO_PLANNER_ROUNDS
            and (now - self._planner_last_run_at) >= 12.0
        ):
            should_plan = True

        if should_plan:
            self._planner_force_wakeup = False
            self._planner_last_run_at = now
            self._planner_rounds += 1
            try:
                planner_llm = _llm_for_task(task, role="planner")
            except Exception:
                planner_llm = None
            self._planner_running = True
            try:
                plan_res = await plan_next_intents(session, task, llm=planner_llm)
            finally:
                self._planner_running = False
            await session.commit()
            added_n = int(plan_res.get("added") or 0)
            if added_n > 0:
                await self._log(
                    session,
                    "planner",
                    "planner_round",
                    f"Planner 第 {self._planner_rounds} 轮规划完成：新增 {added_n} 条探索意图，覆盖度 {int((plan_res['coverage_matrix']['coverage_ratio']) * 100)}%",
                    added=added_n,
                    round=self._planner_rounds,
                    coverage_ratio=plan_res["coverage_matrix"]["coverage_ratio"],
                )

        # 按优先级认领 open 状态的 ExplorationIntent 并派发专攻 Worker
        free_slots = max(0, effective_cap - len(self._active_workers) - len(self._active_intent_workers))
        if free_slots <= 0:
            return

        candidates = (
            await session.execute(
                select(ExplorationIntent)
                .where(ExplorationIntent.task_id == self.task_id, ExplorationIntent.state == "open")
                .order_by(ExplorationIntent.priority.desc(), ExplorationIntent.created_at)
                .limit(max(free_slots * 3, free_slots))
            )
        ).scalars().all()

        claimed = 0
        for intent in candidates:
            if claimed >= free_slots:
                break
            # 依赖未全部终态的意图暂缓派发（保持 open，后续拍次再试）
            if not await intent_dependencies_satisfied(session, self.task_id, intent.depends_on):
                continue
            # CAS 原子领取：并发/重入时只有一个执行者能把 open 改成 running
            if not await claim_intent_atomic(session, intent.id, f"intent-{intent.id[:8]}"):
                continue
            claimed += 1
            self._spawn_intent_worker(task.id, intent.id)

    async def _apply_goal_terminal_state(self, session: AsyncSession, task: Task) -> None:
        """完成判定接线：任务收尾时用目标闸门复核，有未达成目标则把 idle 收敛为 incomplete。"""
        try:
            from app.fusion import goal_gate
            from app.fusion.config import load_config

            if not load_config().goal_gate_enabled:
                return
            ev_all = await goal_gate.evaluate_task_goals(session, [task.id])
            ev = ev_all.get(task.id) or {}
            if not ev.get("configured"):
                return
            honest = goal_gate.terminal_state(ev, proposed="idle")
            if honest != "idle":
                task.status = honest
                await session.commit()
                await self._log(
                    session,
                    "planner",
                    "goal_gate_terminal",
                    f"目标闸门复核：{ev.get('summary')}，未全部达成，任务终态记为 {honest}（未完成）",
                    level="warn",
                    unmet_ids=ev.get("unmet_ids") or [],
                )
        except Exception:
            logger.debug("goal terminal state skipped task=%s", str(getattr(task, "id", ""))[:8], exc_info=True)

    def _spawn_intent_worker(self, task_id: str, intent_id: str) -> None:
        if intent_id in self._active_intent_workers:
            return
        cancel_ev = threading.Event()
        self._intent_cancel_events[intent_id] = cancel_ev
        coro = self._run_intent_worker(task_id, intent_id, cancel_ev)
        self._active_intent_workers[intent_id] = asyncio.create_task(coro)

    async def _run_intent_worker(self, task_id: str, intent_id: str, cancel_event: threading.Event) -> None:
        loop = asyncio.get_running_loop()
        live_key = f"intent:{intent_id}"

        async with SessionLocal() as session:
            intent = await session.get(ExplorationIntent, intent_id)
            task_obj = await session.get(Task, task_id)
            if not intent or not task_obj:
                self._intent_cancel_events.pop(intent_id, None)
                return

            anchor_tgt = await self._ensure_anchor_target(
                session, task_id, intent.target_url, intent.host
            )
            anchor_target_id = anchor_tgt.id
            cred_prompt = await self._load_task_credentials_prompt(session, task_id)
            sibling_intents = (
                await session.execute(
                    select(ExplorationIntent)
                    .where(
                        ExplorationIntent.task_id == task_id,
                        ExplorationIntent.host == intent.host,
                        ExplorationIntent.id != intent.id,
                    )
                    .order_by(ExplorationIntent.updated_at.desc())
                    .limit(10)
                )
            ).scalars().all()
            prior_facts: list[str] = []
            prior_reflections: list[str] = []
            for sib in sibling_intents:
                for fc in (sib.facts or []):
                    if fc and fc not in prior_facts:
                        prior_facts.append(str(fc))
                if sib.reflection:
                    ref_s = sib.reflection.get("summary", "") if isinstance(sib.reflection, dict) else str(sib.reflection)
                    if ref_s:
                        prior_reflections.append(f"[{sib.dimension}] {ref_s}")

            from app.llm.budget_gateway import query_reflection_entries

            for cr in query_reflection_entries(exclude_task_id=task_id, host=intent.host, limit=4):
                cr_line = f"[历史任务·{cr['dimension']}·{cr['terminal_state']}] {cr['summary']}"
                if cr_line not in prior_reflections:
                    prior_reflections.append(cr_line[:240])

            duplicate_history = await self._build_duplicate_history(session, task_id, anchor_tgt)
            src_type = task_obj.src_type or "enterprise"
            src_rules = task_obj.src_rules or ""
            guard_ops = task_obj.guard_ops or []
            program_profile = dict(task_obj.program_profile or {})
            engine_cfg = resolve_engine_config(task_obj)
            prompt_version = resolve_worker_prompt_version(task_obj)
            target_url = intent.target_url or anchor_tgt.url
            dim_label = DIMENSION_LABELS.get(intent.dimension, intent.dimension)
            intent_ctx = {
                "intent_id": intent.id,
                "dimension": f"{intent.dimension} ({dim_label})",
                "title": intent.title,
                "hypothesis": intent.hypothesis,
                "directive": intent.directive,
                "prior_facts": prior_facts[:8],
                "prior_reflections": prior_reflections[:6],
            }
            await session.commit()

        self._live[live_key] = {
            "target_id": live_key,
            "host": intent.host or target_url,
            "url": target_url,
            "round": 0,
            "mode": "deep_intent",
            "playbook": f"纵深·{dim_label}",
            "action": f"🎯 意图启动: {intent.title[:80]}",
            "started_at": _now_iso(),
            "last_activity_at": _now_iso(),
            "findings": 0,
        }

        llm = _llm_for_task(task_obj, role="worker")
        self._live[live_key].update(self._llm_payload(llm, "纵深专攻模型"))

        def emit(kind: str, data: dict) -> None:
            if cancel_event.is_set():
                return

            def _do() -> None:
                if cancel_event.is_set():
                    return
                try:
                    payload = {**(data or {}), **self._llm_payload(llm, "纵深专攻模型")}
                    finding_payload = payload.pop("finding", None) if kind == "finding_submitted" else None
                    if finding_payload:
                        llm_meta = self._llm_payload(llm, "纵深专攻模型")
                        finding_payload = {
                            **finding_payload,
                            "_llm_model": llm_meta.get("model") or "",
                            "_llm_base_url": llm_meta.get("base_url") or "",
                        }
                        ft = asyncio.create_task(
                            self._persist_single_finding(task_id, anchor_target_id, finding_payload)
                        )
                        ft.add_done_callback(lambda f: _log_bg_task_exc(f, "intent_persist_finding"))
                    if kind in _WORKER_TRACE_KINDS:
                        self._persist_worker_trace(task_id, anchor_target_id, kind, dict(payload))
                    st = self._live.get(live_key)
                    if st is not None:
                        st["last_activity_at"] = _now_iso()
                        if "round" in payload:
                            st["round"] = payload["round"]
                        if kind == "finding_submitted":
                            st["findings"] = st.get("findings", 0) + 1
                            st["action"] = f"🎯 发现漏洞: {payload.get('title', '')[:80]}"
                        elif kind == "tool_http":
                            st["action"] = f"{payload.get('method', 'GET')} {payload.get('url', '')[:90]}"
                        elif kind == "tool_diff_http_responses":
                            st["action"] = f"⚖️ 越权差分: {payload.get('role_a')} vs {payload.get('role_b')}"
                        elif kind == "tool_session_login":
                            st["action"] = f"🔑 会话登录: {payload.get('session_role') or payload.get('credential_id', '')[:12]}"
                    pt = asyncio.create_task(
                        bus.publish(
                            task_id,
                            {
                                "agent": "worker",
                                "kind": kind,
                                "target_id": anchor_target_id,
                                "intent_id": intent_id,
                                "ts": _now_iso(),
                                **payload,
                            },
                        )
                    )
                    pt.add_done_callback(lambda f: _log_bg_task_exc(f, "bus.publish"))
                except Exception:
                    logger.debug("intent emit failed intent=%s kind=%s", intent_id[:8], kind, exc_info=True)

            loop.call_soon_threadsafe(_do)

        worker_sem = agent_semaphore("worker")
        try:
            await asyncio.wait_for(worker_sem.acquire(), timeout=WORKER_SEM_ACQUIRE_TIMEOUT)
        except asyncio.TimeoutError:
            self._live.pop(live_key, None)
            self._intent_cancel_events.pop(intent_id, None)
            async with SessionLocal() as s2:
                it2 = await s2.get(ExplorationIntent, intent_id)
                if it2 and it2.state == "running":
                    it2.state = "open"
                    it2.assigned_worker = ""
                    await s2.commit()
            return

        worker_holder: dict[str, Worker] = {}
        blackboard = self._get_blackboard()

        def do_intent_work() -> tuple[dict[str, Any], dict[str, Any]]:
            w = Worker(
                target_url,
                llm=llm,
                on_event=emit,
                target_meta={"source": "deep_intent", "priority_reason": intent.title},
                duplicate_history=duplicate_history,
                cancel_event=cancel_event,
                src_type=src_type,
                fofa_key=engine_cfg["key"],
                fofa_base_url=engine_cfg["base_url"],
                engine=engine_cfg["engine"],
                prompt_version=prompt_version,
                src_rules=src_rules,
                guard_ops=guard_ops,
                blackboard=blackboard,
                worker_id=f"intent-{intent_id[:8]}",
                task_id=task_id,
                program_profile=program_profile,
                credentials_prompt_block=cred_prompt,
                intent_context=intent_ctx,
            )
            worker_holder["worker"] = w
            try:
                res_dict = w.run().model_dump(mode="json")
                cog_dict = dict(w.executor._cognition or {})
                return res_dict, cog_dict
            finally:
                w.executor.kill_processes()

        result_dict: dict[str, Any] = {"verdict": "error", "findings": []}
        cognition_dict: dict[str, Any] = {}
        was_cancelled = False
        try:
            fut = loop.run_in_executor(AGENT_EXECUTOR, do_intent_work)
            result_dict, cognition_dict = await asyncio.wait_for(fut, timeout=WORKER_WALL_TIMEOUT)
        except asyncio.CancelledError:
            was_cancelled = True
            cancel_event.set()
            if w_inst := worker_holder.get("worker"):
                w_inst.executor.cancel_running()
        except Exception as exc:
            result_dict = {"verdict": "error", "findings": [], "error": str(exc)}
        finally:
            worker_sem.release()
            llm_fields = self._live_llm_fields(live_key)
            self._live.pop(live_key, None)
            self._intent_cancel_events.pop(intent_id, None)

        findings = result_dict.get("findings") or []
        if findings:
            try:
                await self._salvage_findings(task_id, anchor_target_id, findings, llm_fields=llm_fields)
            except Exception:
                logger.warning("intent salvage findings failed intent=%s", intent_id[:8], exc_info=True)

        if was_cancelled or intent_id in self._cancelled_intents:
            self._cancelled_intents.discard(intent_id)
            return

        async with SessionLocal() as session:
            it_row = await session.get(ExplorationIntent, intent_id)
            task_row = await session.get(Task, task_id)
            if not it_row:
                return
            facts, reflection, term_state = build_deterministic_reflection(it_row, result_dict, cognition_dict)
            it_row.state = term_state
            it_row.assigned_worker = ""
            it_row.result_summary = str(result_dict.get("summary") or result_dict.get("error") or "")[:1000]
            it_row.facts = facts
            it_row.reflection = reflection

            try:
                from app.llm.budget_gateway import record_reflection_entry

                dead_ends = [str(x).strip() for x in ((cognition_dict or {}).get("excluded") or []) if str(x).strip()]
                record_reflection_entry(
                    task_id=task_id,
                    intent_id=intent_id,
                    host=it_row.host or target_url,
                    dimension=it_row.dimension,
                    terminal_state=term_state,
                    failure_kind=str(result_dict.get("failure_kind") or ""),
                    block_count=1 if term_state == "blocked" else 0,
                    findings_count=len(findings),
                    dead_ends=dead_ends,
                    confirmed_facts=facts,
                    summary=reflection,
                )
            except Exception:
                logger.debug("record_reflection_entry skipped intent=%s", intent_id[:8], exc_info=True)

            chained_count = 0
            if task_row and findings:
                for f_item in findings:
                    if isinstance(f_item, dict):
                        chained = await spawn_chain_followup_intent(
                            session, task_row, f_item, host_hint=it_row.host
                        )
                        if chained is not None:
                            chained_count += 1

            # 自治多跳攻击链合成：基于本任务真实沉淀的 Finding + ExplorationIntent.facts 自动派生关联深挖意图
            if task_row and (facts or findings):
                try:
                    from app.capabilities.chain_analyzer import synthesize_risk_chains

                    task_findings = (
                        await session.execute(select(Finding).where(Finding.task_id == task_id))
                    ).scalars().all()
                    task_intents = (
                        await session.execute(
                            select(ExplorationIntent).where(ExplorationIntent.task_id == task_id)
                        )
                    ).scalars().all()
                    fact_pool: list[dict[str, Any]] = [
                        {"kind": f.vuln_type or "", "title": f.title or ""}
                        for f in task_findings
                        if (f.status or "") != "superseded"
                    ]
                    for ti in task_intents:
                        for fx in (ti.facts or []):
                            fact_pool.append({"kind": ti.dimension or "", "title": str(fx)})
                    existing_titles = {str(ti.title or "") for ti in task_intents}
                    chain_res = synthesize_risk_chains(fact_pool)
                    for ch in (chain_res.get("chains") or [])[:3]:
                        c_title = f"[自治攻击链] {ch['title']}"[:300]
                        if c_title in existing_titles:
                            continue
                        existing_titles.add(c_title)
                        session.add(
                            ExplorationIntent(
                                task_id=task_id,
                                parent_intent_id=intent_id,
                                target_url=it_row.target_url,
                                host=it_row.host,
                                dimension="chain_escalate",
                                title=c_title,
                                hypothesis="；".join(ch.get("supporting_facts") or [])[:500],
                                directive="；".join(ch.get("verification_steps") or [])[:800],
                                priority=192.0 if ch.get("severity") == "critical" else 182.0,
                                state="open",
                            )
                        )
                        chained_count += 1
                except Exception:
                    logger.debug("auto chain synthesis skipped intent=%s", intent_id[:8], exc_info=True)

            await session.commit()
            if facts or chained_count > 0:
                self._planner_force_wakeup = True

            await self._log(
                session,
                "planner",
                "intent_completed",
                f"探索意图完成 [{it_row.dimension}] {it_row.title[:48]} → {term_state}（发现 {len(findings)} 项，沉淀事实 {len(facts)} 条）",
                intent_id=intent_id,
                dimension=it_row.dimension,
                state=term_state,
                findings=len(findings),
                chained_intents=chained_count,
            )

    async def _cancel_active_intent_workers(self, reason: str, *, mark_state: str = "open") -> None:
        intent_ids = list(self._active_intent_workers.keys())
        if not intent_ids:
            return
        for iid in intent_ids:
            self._cancelled_intents.add(iid)
            if ev := self._intent_cancel_events.get(iid):
                ev.set()
            if t := self._active_intent_workers.pop(iid, None):
                t.cancel()
            self._live.pop(f"intent:{iid}", None)

        async with SessionLocal() as session:
            rows = (
                await session.execute(
                    select(ExplorationIntent).where(
                        ExplorationIntent.task_id == self.task_id,
                        ExplorationIntent.id.in_(intent_ids),
                    )
                )
            ).scalars().all()
            for it in rows:
                if it.state == "running":
                    it.state = mark_state
                    it.assigned_worker = ""
            await session.commit()

    async def control_intent(self, intent_id: str, action: str) -> dict[str, Any]:
        """对单条探索意图执行 pause / resume / cancel / reopen 控制面动作。"""
        act = (action or "").strip().lower()
        async with SessionLocal() as session:
            it = await session.get(ExplorationIntent, intent_id)
            if not it or it.task_id != self.task_id:
                return {"ok": False, "error": "探索意图不存在"}

            if act in ("pause", "cancel"):
                if intent_id in self._active_intent_workers:
                    self._cancelled_intents.add(intent_id)
                    if ev := self._intent_cancel_events.pop(intent_id, None):
                        ev.set()
                    if t := self._active_intent_workers.pop(intent_id, None):
                        t.cancel()
                    self._live.pop(f"intent:{intent_id}", None)
                it.state = "paused" if act == "pause" else "stopped"
                it.assigned_worker = ""
            elif act in ("resume", "reopen"):
                it.state = "open"
                it.assigned_worker = ""
            else:
                return {"ok": False, "error": f"不支持的动作：{act}"}

            await session.commit()
            return {"ok": True, "intent_id": intent_id, "state": it.state}

    def trigger_planner_wakeup(self) -> None:
        self._planner_force_wakeup = True

    async def _maybe_hybrid_upgrade_or_chain(
        self,
        session: AsyncSession,
        task_obj: Task | None,
        tgt: Target,
        worker_result: dict[str, Any],
    ) -> None:
        """混合模式（hybrid）广度目标完成后的自动升轨与高危链路延续钩子。"""
        if not task_obj:
            return
        mode = normalize_track_mode(task_obj.track_mode)
        if mode not in ("hybrid", "deep_pentest"):
            return

        added_total = 0
        for f_item in (worker_result.get("findings") or []):
            if isinstance(f_item, dict):
                ch = await spawn_chain_followup_intent(session, task_obj, f_item, host_hint=tgt.host)
                if ch is not None:
                    added_total += 1

        if mode == "hybrid" and should_upgrade_target_to_deep(tgt, worker_result):
            has_creds = bool(
                (
                    await session.execute(
                        select(func.count()).select_from(TaskCredential).where(TaskCredential.task_id == task_obj.id)
                    )
                ).scalar()
                or 0
            )
            seeded = await seed_deep_intents_for_target(
                session, task_obj, tgt, worker_result, has_credentials=has_creds
            )
            added_total += len(seeded)

        if added_total > 0:
            self._planner_force_wakeup = True
