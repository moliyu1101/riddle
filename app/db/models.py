"""SQLAlchemy 数据库模型（对应设计文档 §5 + §8.5 状态机）。

设计为 24x7 不停歇：所有状态全部持久化，进程重启可从这些表完整恢复。
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


CST = timezone(timedelta(hours=8))  # 东八区（北京时间）


def to_cst(dt: datetime) -> datetime:
    """UTC naive（或带 tz）时间统一转东八区 datetime，供分桶/聚合使用。"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(CST)


def to_cst_iso(dt: datetime | None) -> str | None:
    """数据库存 UTC naive 时间（列无时区信息），输出统一转东八区 ISO 字符串。

    前端用 slice(0,19) 截取时直接得到东八区时间值；用 new Date 解析时按
    +08:00 偏移正确换算本地时区。
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(CST).isoformat()


class Base(DeclarativeBase):
    pass


class Task(Base):
    """一个挖掘任务 = 一个资产范围（FOFA 语法 / 域名清单），running 时永不自停。"""
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    src_type: Mapped[str] = mapped_column(String(20), default="edusrc")
    vuln_types: Mapped[list] = mapped_column(JSON, default=list)        # 选定漏洞类型
    src_rules: Mapped[str] = mapped_column(Text, default="")            # 任务附加 SRC 规则（叠加内置标准，不替换）
    guard_ops: Mapped[list] = mapped_column(JSON, default=list)         # 任务级八大类拦截勾选（空=全不拦，勾什么拦什么）
    target_source: Mapped[str] = mapped_column(String(20), default="fofa")  # fofa / manual / both / site
    fofa_query: Mapped[str] = mapped_column(Text, default="")
    manual_targets: Mapped[list] = mapped_column(JSON, default=list)
    # 用户登录凭据绑定列表：[{target, username, password, cookie, authorization, login_url, raw, note}]
    auth_bindings: Mapped[list] = mapped_column(JSON, default=list)
    model_config_json: Mapped[dict] = mapped_column("model_config", JSON, default=dict)
    fofa_config: Mapped[dict] = mapped_column(JSON, default=dict)       # keys/max_pages/page_size/cursor
    engine: Mapped[str] = mapped_column(String(20), default="")         # 搜索引擎：fofa/quake/hunter/zoomeye/shodan/censys
    concurrency: Mapped[int] = mapped_column(Integer, default=3)
    deepen_cap: Mapped[int] = mapped_column(Integer, default=2)         # 单目标深挖回炉上限（人工+AI+lead）
    # 双轨编排模式：src_sweep（SRC广度流水线） / deep_pentest（事件驱动Planner+意图队列纵深渗透） / hybrid（广度筛出高价值自动升格纵深）
    track_mode: Mapped[str] = mapped_column(String(24), default="src_sweep", index=True)
    # SRC/渗透项目硬约束配置：rps/window_start/window_end/timezone/allowed_hosts/denied_hosts/custom_headers/dry_run/allow_race
    program_profile: Mapped[dict] = mapped_column(JSON, default=dict)
    # Planner 跨唤醒持久化待办链（管理串行攻击链依赖）
    planner_todo: Mapped[list] = mapped_column(JSON, default=list)
    # created / running / paused / stopped / idle
    status: Mapped[str] = mapped_column(String(20), default="created")
    # 单调递增任务版本（每次暂停/停止/范围变更自增，阻断旧代次迟交写入）
    task_version: Mapped[int] = mapped_column(Integer, default=1)
    # 可选幂等创建请求 ID，防止双击/重试创建重复任务
    request_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)

    targets: Mapped[list["Target"]] = relationship(back_populates="task", cascade="all, delete-orphan")


class Target(Base):
    """单个待挖目标（host 级）。状态机贯穿 24x7 恢复逻辑。"""
    __tablename__ = "targets"
    # 目标库去重：普通搜集同一 source 下 host 唯一；单站协作可让同一 host 按不同路线并行。
    __table_args__ = (
        Index("ux_targets_task_host", "task_id", "host", "source", unique=True),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    url: Mapped[str] = mapped_column(String(500))
    host: Mapped[str] = mapped_column(String(255), index=True)         # 去重键
    ip: Mapped[str] = mapped_column(String(64), default="")
    org: Mapped[str] = mapped_column(String(300), default="")
    title: Mapped[str] = mapped_column(String(500), default="")
    source: Mapped[str] = mapped_column(String(20), default="fofa")    # fofa / manual
    is_edu: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    school: Mapped[str] = mapped_column(String(200), default="")  # 搜集阶段判定的候选归属学校

    # EduSRC 目标优先级评分（决定 worker 先打谁，高分先派；只排序不过滤）
    priority_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    priority_reason: Mapped[str] = mapped_column(String(300), default="")
    # queued / assigned / scanning / done / skipped / dead
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    verdict: Mapped[str] = mapped_column(String(20), default="")       # found / no_vuln / error
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    # 硬骨头库：仅记录终态 dead/skipped 的原因，便于审计与回捞
    dead_reason: Mapped[str] = mapped_column(String(300), default="")
    # 非终态最近错误：临时 LLM/网络/恢复回队等，不再污染 dead_reason
    last_error: Mapped[str] = mapped_column(String(500), default="")
    # 审核打回深挖：本轮要定向打穿什么(指令+原 finding 摘要)，以及已深挖次数(防死循环)
    deepen_context: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    deepen_count: Mapped[int] = mapped_column(Integer, default=0)
    # 搜集阶段顺带查到的、过滤打分后的该域泄露凭证（喂给 worker 作额外攻击面）。
    leaked_creds: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # 用户凭据：入队时从 Task.auth_bindings 匹配写入；worker 启动 bootstrap 用。
    auth_context: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # 最近一次凭据使用反馈（无明文）：status/kinds/reason/...
    auth_status: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    assigned_worker: Mapped[str] = mapped_column(String(64), default="")
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)

    task: Mapped["Task"] = relationship(back_populates="targets")
    findings: Mapped[list["Finding"]] = relationship(back_populates="target", cascade="all, delete-orphan")


class Finding(Base):
    """worker 产出的原始漏洞，对应 schemas.Finding。"""
    __tablename__ = "findings"
    # 漏洞库去重：全局 dedup_key 唯一（空 key 不约束；superseded 会改写 key 腾位）
    __table_args__ = (
        Index("ux_findings_dedup_global", "dedup_key", unique=True, sqlite_where=text("dedup_key != ''")),
        # 跨 host 查重按归一化类型的别名集合做 IN 预筛，复合索引覆盖 (vuln_type, status)
        # 让 `WHERE vuln_type IN (...) AND status != superseded` 走索引而非全表扫。
        Index("ix_findings_vuln_type_status", "vuln_type", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    # task_id/target_id 可空：任务删除时过审漏洞孤立化保留（脱离级联删除）
    task_id: Mapped[str | None] = mapped_column(ForeignKey("tasks.id"), index=True, nullable=True)
    target_id: Mapped[str | None] = mapped_column(ForeignKey("targets.id"), index=True, nullable=True)
    worker_id: Mapped[str] = mapped_column(String(64), default="")
    vuln_type: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(500))
    severity_claimed: Mapped[str] = mapped_column(String(10))
    target_url: Mapped[str] = mapped_column(String(500))
    owner: Mapped[str] = mapped_column(String(300), default="")  # 归属单位(学校)+确认依据
    description: Mapped[str] = mapped_column(Text, default="")
    steps: Mapped[list] = mapped_column(JSON, default=list)
    poc: Mapped[str] = mapped_column(Text, default="")
    poc_http: Mapped[str] = mapped_column(Text, default="")  # 全局原始 HTTP 请求包（yakit/Burp 手动请求包）
    raw_request: Mapped[str] = mapped_column(Text, default="")
    raw_response: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    affected_scope: Mapped[str] = mapped_column(Text, default="")
    kill_chain: Mapped[list] = mapped_column(JSON, default=list)  # 攻击链路：[{method, detail}, ...]
    # 报告助手对话历史：[{role:'user'|'assistant', content:'...'}]，按 finding 持久化
    assistant_messages: Mapped[list] = mapped_column(JSON, default=list)
    self_check: Mapped[dict] = mapped_column(JSON, default=dict)
    dedup_key: Mapped[str] = mapped_column(String(128), default="", index=True)  # 漏洞级去重
    # 端点池归因：submit 当时实际打出该洞的模型（单端点模式也会记录）
    llm_model: Mapped[str] = mapped_column(String(200), default="")
    llm_base_url: Mapped[str] = mapped_column(String(300), default="")
    # pending_review / reviewed
    status: Mapped[str] = mapped_column(String(20), default="pending_review", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    target: Mapped["Target"] = relationship(back_populates="findings")
    review: Mapped["Review | None"] = relationship(back_populates="finding", uselist=False, cascade="all, delete-orphan")


class Review(Base):
    """审核 agent 对 Finding 的结论，对应 schemas.Review。"""
    __tablename__ = "reviews"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True, unique=True)
    # task_id 可空：任务删除时过审漏洞的审核记录随漏洞保留（孤立化）
    task_id: Mapped[str | None] = mapped_column(ForeignKey("tasks.id"), index=True, nullable=True)
    verdict: Mapped[str] = mapped_column(String(20))           # accepted / ignored
    confidence: Mapped[str] = mapped_column(String(20))        # confirmed / likely / uncertain
    severity_final: Mapped[str | None] = mapped_column(String(10), nullable=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False)
    ignore_reasons: Mapped[list] = mapped_column(JSON, default=list)
    downgrade_reasons: Mapped[list] = mapped_column(JSON, default=list)
    reproduced: Mapped[bool] = mapped_column(Boolean, default=False)
    reviewer_notes: Mapped[str] = mapped_column(Text, default="")
    deepen_directive: Mapped[str] = mapped_column(Text, default="")  # verdict=deepen 时的深挖指令
    reviewed_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    # ===== 用户复审（人工二次审核，仅 AI accepted 进入）=====
    # pending=待复审 / passed=通过(进待提交) / rejected=不通过
    user_status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    user_severity: Mapped[str | None] = mapped_column(String(10), nullable=True)  # 用户调整后的等级
    user_notes: Mapped[str] = mapped_column(Text, default="")                     # 用户复审备注
    # 用户编辑后的报告内容（覆盖 finding 原值，None 表示用原值）
    user_edits: Mapped[dict] = mapped_column(JSON, default=dict)
    # 待提交后：是否已提交到 SRC
    submitted: Mapped[bool] = mapped_column(Boolean, default=False)
    user_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    finding: Mapped["Finding"] = relationship(back_populates="review")


class Killsweep(Base):
    """通杀候选：审核 accepted 一个洞后，通杀 Hunter 分析该系统是否为通用产品、能否一打一片。

    按「产品指纹」去重——同款系统（同一 product_key）只分析一条。
    """
    __tablename__ = "killsweeps"
    __table_args__ = (
        # 同一任务内同款产品只留一条（产品指纹去重）
        Index("ux_killsweeps_task_product", "task_id", "product_key", unique=True),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    origin_finding_id: Mapped[str] = mapped_column(String(32), default="")  # 触发分析的源漏洞
    product_key: Mapped[str] = mapped_column(String(120), default="", index=True)  # 产品指纹去重键(归一化)
    product_name: Mapped[str] = mapped_column(String(200), default="")  # 通用产品/框架名称
    vuln_type: Mapped[str] = mapped_column(String(80), default="")
    vuln_summary: Mapped[str] = mapped_column(Text, default="")          # 通杀漏洞说明
    fofa_query: Mapped[str] = mapped_column(Text, default="")            # 圈定同款系统的 FOFA 语法
    fingerprint: Mapped[str] = mapped_column(Text, default="")           # 指纹依据(title/body/server/favicon)
    asset_count: Mapped[int] = mapped_column(Integer, default=0)         # 全网同款资产规模
    edu_count: Mapped[int] = mapped_column(Integer, default=0)           # 教育行业同款规模
    is_killsweep: Mapped[bool] = mapped_column(Boolean, default=False)   # 是否判定可通杀
    confidence: Mapped[str] = mapped_column(String(20), default="")      # confirmed/likely/uncertain
    verified_url: Mapped[str] = mapped_column(String(500), default="")   # 实际验证的同款站点
    verified: Mapped[bool] = mapped_column(Boolean, default=False)       # 是否打了1个同款验证成功
    # 通杀影响明细表：[{school, url, host, title, vuln_title, status, evidence, dedup_key}]
    # 既用于前端展示，也会进入 worker 查重上下文，避免同学校同通杀洞反复提交。
    affected_table: Mapped[list] = mapped_column(JSON, default=list)
    # 出洞闭环回写：该通杀产品实际产出的 finding 关联
    # [{finding_id, title, school, host, status, severity, created_at}]
    derived_findings: Mapped[list] = mapped_column(JSON, default=list)
    # 分析进度：{stage: fingerprint|fofa|verify|done, label, pct, ts}
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    # 失败原因分类：llm_error / no_key / timeout / cancelled / other
    fail_reason: Mapped[str] = mapped_column(String(30), default="")
    notes: Mapped[str] = mapped_column(Text, default="")                 # 分析结论/批量建议
    # analyzing / done / failed / cancelled / invalid
    status: Mapped[str] = mapped_column(String(20), default="analyzing", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class TaskEvent(Base):
    """审计/实时日志事件。"""
    __tablename__ = "task_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    agent: Mapped[str] = mapped_column(String(20), default="")     # orchestrator/collector/worker/reviewer
    level: Mapped[str] = mapped_column(String(10), default="info")  # info/warn/error
    kind: Mapped[str] = mapped_column(String(40), default="")       # 事件类型
    message: Mapped[str] = mapped_column(Text, default="")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    ts: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class Intel(Base):
    """全局情报库（跨任务共享）：沉淀挖洞过程中可复用的知识。

    单表四类，用 kind 区分，避免多表冗余：
      - cred         验证过的有效凭证/撞库结果   match_key=root域
      - fingerprint  指纹→打法映射(CVE/payload/默认口令)  match_key=系统指纹标识
      - endpoint     有效路径/未授权端点          match_key=系统指纹标识
      - profile      目标画像(技术栈/WAF/突破口)   match_key=root域

    去重：(kind, match_key, dedup_hash) 唯一；重复命中只 +hit_count、更新 last_seen，绝不新增行。
    检索：触发式——按当前目标的 root域/系统指纹匹配 match_key，命中才注入，不冗余。
    """
    __tablename__ = "intel"
    __table_args__ = (
        # 全局去重：同类+同检索键+同内容指纹只留一条
        Index("ux_intel_dedup", "kind", "match_key", "dedup_hash", unique=True),
        # 检索加速：按 kind+match_key 查
        Index("ix_intel_lookup", "kind", "match_key"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    kind: Mapped[str] = mapped_column(String(20), index=True)          # cred/fingerprint/endpoint/profile
    match_key: Mapped[str] = mapped_column(String(255), default="")    # 触发检索键(root域 或 系统指纹)
    dedup_hash: Mapped[str] = mapped_column(String(64), default="")    # 内容指纹(去重)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)          # 实际情报内容(按 kind 不同结构)
    summary: Mapped[str] = mapped_column(String(500), default="")      # 一句话摘要(注入 prompt 用)
    source_host: Mapped[str] = mapped_column(String(255), default="")  # 贡献该情报的 host
    source_task_id: Mapped[str] = mapped_column(String(32), default="")
    confidence: Mapped[str] = mapped_column(String(20), default="likely")  # verified(出洞验证)/likely(声称有效)
    hit_count: Mapped[int] = mapped_column(Integer, default=1, index=True)  # 命中/复用次数(越高越可信)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class SystemSettings(Base):
    """全局系统配置（单行 id=global）。任务级配置可覆盖此处默认值。"""
    __tablename__ = "system_settings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="global")
    llm: Mapped[dict] = mapped_column(JSON, default=dict)       # base_url/api_key/model/temperature
    fofa: Mapped[dict] = mapped_column(JSON, default=dict)      # key/max_pages/page_size/default_intent_mode
    engines: Mapped[dict] = mapped_column(JSON, default=dict)   # {engine_name: {key, base_url, ...}}
    defaults: Mapped[dict] = mapped_column(JSON, default=dict)  # concurrency/skip_score_threshold/engine
    ui: Mapped[dict] = mapped_column(JSON, default=dict)        # 外观：主题色 / 背景图元数据
    auth: Mapped[dict] = mapped_column(JSON, default=dict)      # 访问令牌：full_token/read_token/observer_token
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class ReportVersion(Base):
    """漏洞报告版本历史：每次人工编辑/助手改稿落一份快照，可回看、可回滚。

    snapshot 保存该版本生效的报告字段（title/description/affected_scope/steps/poc/
    severity/user_notes），与 Review.user_edits 同构；version 从 1 起按 finding 递增。
    """
    __tablename__ = "report_versions"
    __table_args__ = (
        # 同一 finding 内版本号唯一（回滚按 version 定位）
        Index("ux_report_versions_finding_version", "finding_id", "version", unique=True),
        # 列表按时间倒序取
        Index("ix_report_versions_finding_created", "finding_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[str] = mapped_column(String(20), default="user_edit")  # user_edit/assistant/review/system
    note: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class FusionGoal(Base):
    """融合层目标闸门：任务级「目标 + 可核验验收标准」持久化。

    任务收官不再由模型自评决定，而是逐条核对本表目标是否 met；只要还有
    unmet 目标，终态一律记 incomplete（诚实终态）。新表由 init_db 的
    create_all 自动建立，Alembic 0002 做了幂等兜底，老库升级零数据风险。
    """
    __tablename__ = "fusion_goals"
    __table_args__ = (
        Index("ux_fusion_goals_task_key", "task_id", "goal_key", unique=True),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(32), index=True)
    goal_key: Mapped[str] = mapped_column(String(64), default="")
    title: Mapped[str] = mapped_column(String(500))
    criteria: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(20), default="existence")  # existence / capability
    match_terms: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open / met
    evidence_ref: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class FusionGraphNode(Base):
    """融合层双图架构：资产图 / 探索图节点（旁路镜像，不改主数据模型）。"""
    __tablename__ = "fusion_graph_nodes"
    __table_args__ = (Index("ix_fgraph_nodes_task", "task_id", "graph"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(32), index=True)
    graph: Mapped[str] = mapped_column(String(20), default="asset")  # asset / exploration
    kind: Mapped[str] = mapped_column(String(30), default="")
    label: Mapped[str] = mapped_column(String(500), default="")
    ref_id: Mapped[str] = mapped_column(String(64), default="")  # 对应主表记录 id
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class FusionGraphEdge(Base):
    """双图边：spawns / derived_from / yields / proves / covers / anchors。"""
    __tablename__ = "fusion_graph_edges"
    __table_args__ = (Index("ix_fgraph_edges_task", "task_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(30), default="")
    src: Mapped[str] = mapped_column(String(32), default="", index=True)
    dst: Mapped[str] = mapped_column(String(32), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class FusionTraffic(Base):
    """融合层流量留痕：逐请求记录 + finding 四类证据绑定 + sha256 版本化。"""
    __tablename__ = "fusion_traffic"
    __table_args__ = (Index("ix_fusion_traffic_task", "task_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(32), index=True)
    finding_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    role: Mapped[str] = mapped_column(String(20), default="supporting")  # baseline/proof/verification/supporting
    method: Mapped[str] = mapped_column(String(10), default="GET")
    url: Mapped[str] = mapped_column(String(1000), default="")
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    request_head: Mapped[str] = mapped_column(Text, default="")
    response_head: Mapped[str] = mapped_column(Text, default="")
    body: Mapped[str] = mapped_column(Text, default="")  # 响应正文样本（截断至 4000 字符，审核员可直接核验）
    body_len: Mapped[int] = mapped_column(Integer, default=0)  # 原始响应正文长度
    body_sha256: Mapped[str] = mapped_column(String(64), default="", index=True)
    body_blob_sha: Mapped[str] = mapped_column(String(64), default="")  # 内容寻址不可变 blob 的 sha256
    notes: Mapped[str] = mapped_column(Text, default="")
    evidence_version: Mapped[int] = mapped_column(Integer, default=0)  # 每次绑定/改绑自增，用于报告 stale 检测
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class ChatConversation(Base):
    """独立多轮对话会话（按 Agent 角色分组，支持置顶、重命名、模型覆盖与多轮上下文持久化）。"""
    __tablename__ = "chat_conversations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    agent_key: Mapped[str] = mapped_column(String(64), default="assistant", index=True)
    title: Mapped[str] = mapped_column(String(200), default="新对话")
    model_override: Mapped[str] = mapped_column(String(200), default="")
    # 任务协作专属会话标识：general | task_input
    task_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    purpose: Mapped[str] = mapped_column(String(32), default="general", index=True)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    pinned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now, index=True)

    activities: Mapped[list["ChatActivity"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
    )


class ChatActivity(Base):
    """对话步骤流水（user / thinking / tool_use / tool_result / assistant / result / error / stopped）。"""
    __tablename__ = "chat_activities"
    __table_args__ = (Index("ix_chat_activities_conv_id", "conversation_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    conversation_id: Mapped[str] = mapped_column(
        ForeignKey("chat_conversations.id", ondelete="CASCADE"),
        index=True,
    )
    kind: Mapped[str] = mapped_column(String(30), index=True)
    text: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    tool_name: Mapped[str] = mapped_column(String(80), default="")
    attachments: Mapped[list] = mapped_column(JSON, default=list)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)

    conversation: Mapped["ChatConversation"] = relationship(back_populates="activities")


class AssetCompany(Base):
    """全局资产归属主体（企业/高校）及其范围规则（domain/ip/cidr/icp/keyword）。"""
    __tablename__ = "asset_companies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    nkey: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    scope_rules: Mapped[list] = mapped_column(JSON, default=list)  # [{kind, value}]
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)


class GlobalAsset(Base):
    """全局共享六类资产图真值库：root_domain / subdomain / ip / service / app / endpoint。"""
    __tablename__ = "global_assets"
    __table_args__ = (
        Index("ux_global_assets_type_key", "asset_type", "dedup_key", unique=True),
        Index("ix_global_assets_root_domain", "root_domain"),
        Index("ix_global_assets_company", "company_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    asset_type: Mapped[str] = mapped_column(String(24), index=True)  # root_domain/subdomain/ip/service/app/endpoint
    dedup_key: Mapped[str] = mapped_column(String(512))
    value: Mapped[str] = mapped_column(String(1000), default="")
    company_id: Mapped[str | None] = mapped_column(ForeignKey("asset_companies.id", ondelete="SET NULL"), nullable=True)
    company_name: Mapped[str] = mapped_column(String(200), default="")
    company_source: Mapped[str] = mapped_column(String(20), default="scope")  # explicit / scope
    root_domain: Mapped[str] = mapped_column(String(255), default="")
    host: Mapped[str] = mapped_column(String(255), default="", index=True)
    ip: Mapped[str] = mapped_column(String(64), default="", index=True)
    c_segment: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[int] = mapped_column(Integer, default=0)
    protocol: Mapped[str] = mapped_column(String(32), default="")
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    title: Mapped[str] = mapped_column(String(500), default="")
    technologies: Mapped[list] = mapped_column(JSON, default=list)
    open_ports: Mapped[list] = mapped_column(JSON, default=list)
    bound_domains: Mapped[list] = mapped_column(JSON, default=list)
    method: Mapped[str] = mapped_column(String(16), default="")
    params: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(32), default="auto_collect")  # auto_collect/task_sync/manual
    task_ids: Mapped[list] = mapped_column(JSON, default=list)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class AssetCollectJob(Base):
    """资产自动收集任务记录与实时进度日志（支持 AI 自然语言自主收集与规则收集）。"""
    __tablename__ = "asset_collect_jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), default="资产自动收集")
    mode: Mapped[str] = mapped_column(String(20), default="ai", index=True)  # ai / manual
    prompt: Mapped[str] = mapped_column(Text, default="")
    seeds: Mapped[list] = mapped_column(JSON, default=list)
    company_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    company_name: Mapped[str] = mapped_column(String(200), default="")
    sources: Mapped[list] = mapped_column(JSON, default=list)  # crtsh/dns/http_probe/engine/task_sync
    engine: Mapped[str] = mapped_column(String(24), default="")
    engine_query: Mapped[str] = mapped_column(Text, default="")
    max_pages: Mapped[int] = mapped_column(Integer, default=3)
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)  # running/done/failed/stopped
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    logs: Mapped[list] = mapped_column(JSON, default=list)
    ai_plan: Mapped[dict] = mapped_column(JSON, default=dict)
    ai_trace: Mapped[list] = mapped_column(JSON, default=list)
    ai_summary: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ExplorationIntent(Base):
    """纵深轨/混动轨持久化探索意图队列（Frontier）与终态反思（Reflection）节点。"""
    __tablename__ = "exploration_intents"
    __table_args__ = (
        Index("ix_exp_intents_frontier", "task_id", "state", "priority"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), index=True)
    parent_intent_id: Mapped[str] = mapped_column(String(32), default="")
    anchor_finding_id: Mapped[str] = mapped_column(String(32), default="")
    target_url: Mapped[str] = mapped_column(String(500), default="")
    host: Mapped[str] = mapped_column(String(255), default="", index=True)
    dimension: Mapped[str] = mapped_column(String(40), default="recon", index=True)
    title: Mapped[str] = mapped_column(String(300))
    hypothesis: Mapped[str] = mapped_column(Text, default="")
    directive: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[float] = mapped_column(Float, default=100.0, index=True)
    # open / running / paused / done / blocked / exhausted / stopped
    state: Mapped[str] = mapped_column(String(20), default="open", index=True)
    assigned_worker: Mapped[str] = mapped_column(String(64), default="")
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    result_summary: Mapped[str] = mapped_column(Text, default="")
    facts: Mapped[list] = mapped_column(JSON, default=list)
    depends_on: Mapped[list] = mapped_column(JSON, default=list, server_default=text("'[]'"))  # 前置依赖意图 id 列表：全部终态后才可领取
    reflection: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now, index=True)


class TaskCredential(Base):
    """任务级多角色加密凭据保险库（密码/Token/Cookie/TOTP 密文存储，对模型零明文暴露，带连续失败熔断）。"""
    __tablename__ = "task_credentials"
    __table_args__ = (
        Index("ix_task_credentials_task_role", "task_id", "role_name"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), index=True)
    role_name: Mapped[str] = mapped_column(String(64), default="user_a")
    # cookie / bearer / basic / form / json
    auth_kind: Mapped[str] = mapped_column(String(24), default="cookie")
    login_url: Mapped[str] = mapped_column(String(500), default="")
    target_scope: Mapped[str] = mapped_column(String(255), default="*")
    username: Mapped[str] = mapped_column(String(200), default="")
    encrypted_secret: Mapped[str] = mapped_column(Text, default="")
    breaker_failures: Mapped[int] = mapped_column(Integer, default=0)
    breaker_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str] = mapped_column(String(32), default="ready")
    last_error: Mapped[str] = mapped_column(String(300), default="")
    note: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=_now, onupdate=_now)
