<div align="center">

<p align="center">
  <img src="assets/logo.png" alt="知蠹 Riddle Logo" width="120">
</p>

# 知蠹 Riddle 1.0

**Super-Agent × 无角色自治蜂群（Swarm） · 持续自进化安全评估与漏洞挖掘平台**

[![License](https://img.shields.io/badge/License-CC%20BY--NC%204.0-blue)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.12+-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-009688)
![Next.js](https://img.shields.io/badge/Next.js-16-000000)
![React](https://img.shields.io/badge/React-19-61DAFB)
![MCP](https://img.shields.io/badge/MCP-2024--11-6E56CF)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED)

</div>

---

## 项目定位与设计哲学

传统扫描器困于**海量误报**与**业务逻辑盲区**；早期多智能体安全框架则困于**预设角色僵化、工具过载、人工填表繁琐、知识只增不汰**。

**知蠹 Riddle 1.0** 彻底重构为 **「单一全局策略 × 无角色同质蜂群 × 全自动持续进化」** 架构，践行一条极简原则：

> **人类只提供目标、红线与 Key / 凭据；其余的规划拆解、并发裂变、盲测复核、模型分层、工具锻造、知识蒸馏与经验淘汰，全部交由智能体闭环自治完成。**

* **零角色自治（Role-Free Swarm）**：废除固定岗位分工（`planner / worker / reviewer / judge` 脑裂），全平台统一使用 `GlobalEnginePolicy` 与短周期同质工蜂（`SwarmBee`），共享 12 个正交原子原语与可修订证据图，按预算与信息素自主协同。
* **零模拟真取证**：默认容器隔离沙箱（`ContainerSandbox`）+ `IdentityBroker` 零明文凭据代注 + 异源空白上下文盲测复核，拒绝「纸面猜洞」。
* **零人工持续进化**：每张工单结束自动触发**正向技法 / 负向避坑 / WAF 绕过**三极蒸馏、奖惩结算、达尔文低效淘汰与跨目标自动晋升标准 `SkillPackage`。
* **零繁琐表单**：支持自然语言、Burp 原始 HTTP 请求、`Copy as cURL`、`fetch(...)` 与 `mcpServers` JSON **直接粘贴解析注入**，不再需要人工逐格填参数。

---

## 架构代际跃升：相比旧版的 10 大核心强化

| 维度 | 旧版多角色流水线 | Riddle 1.0（Super-Agent × 自进化蜂群） |
| :--- | :--- | :--- |
| **编排范式** | 硬编码 6–8 个固定角色表，人设僵化、配置脑裂 | **无角色同质蜂群（Swarm）** + 单一 `GlobalEnginePolicy` 实时驱动，信息素协同与预算防爆裂变（`FissionGuard`） |
| **工具与武器库** | 80+ 冗余工具平铺，需人工编写 JSON/模板工具 | **12 个正交原子原语**（含实时调用统计/启停/描述覆写）+ **Autonomous Tool-Forge**（AST 安全审计 + 沙箱试跑自验证，自动造具入库复用） |
| **凭据与交互** | 多角色开关 + 8 格手动填表（角色名/协议/账密/URL/TOTP） | **全格式智能直贴**：自然语言多账号、Burp Raw HTTP、cURL（bash/cmd）、fetch 混合粘贴，自动加密并**零明文热注入蜂群** |
| **任务指挥** | 需选目标 URL + 9 维分类下拉 + 填标题与假设 | **AI 指挥台 (`/chat`)** + 任务内**一句话自然语言实时广播**，支持随时介入与并发调度 |
| **持续进化与蒸馏** | 人工点击触发、正则拼死板 Markdown、只增不汰 | **全自动三层自进化引擎**：正向/负向避坑/WAF 绕过自动蒸馏、奖惩回写、低可靠自动淘汰（支持人工锁定）、离线防退化闸门、跨目标自动晋升 `SkillPackage` |
| **漏洞情报复用** | CVE/KEV 拉取后仅静态展示，探针全靠手写死表 | **情报自动编译**：高危/KEV 情报自动编译为带前置指纹条件的经验记录与只读动态探针，直接接入 `verify_chain` |
| **漏洞防误报** | 同一上下文自写自审，易受确认偏误误导 | **异源同伴盲测复核**（`verify_peer`）：空白上下文执行正例 PoC + 负对照校验 + 输出台账逐字回验 + L1–L4 机械证据门禁 |
| **模型路由** | 人工维护 4 角色固定模型路由表 | **免调参能力分层池**：只需填 API Key，自动测绘延迟与能力并编入 `Fast / Standard / Deep / Vision` 四档；异常自动熔断，预算 ≥ 80% 自动降级 `Fast` 保底 |
| **运行自愈** | 需人工盯守卡死 Worker、手动调整并发与登录态 | **环外 Watchdog 自省调优**：卡死/循环自动终止重派，按 WAF/空转/预算自动广播 `AdaptiveTuningSignal`，连续 `401` 自动裂变 `session_heal` 短周期恢复票据 |
| **双向 MCP 与前端** | 单向客户端、无鉴权、旧式配置堆砌控制台 | **双向 MCP 中心**（对外 8 工具 + Bearer/Token 鉴权；对内 HTTP/SSE/stdio + SHA-256 防 Rug-Pull 篡改告警）+ 全新重构 **27 路由原生控制台** |

---

## 全景功能架构

```mermaid
flowchart TD
    subgraph IN["入口与零表单接入"]
        direction LR
        U1["统一新建任务 / 6 大空间测绘<br>FOFA · Quake · Hunter · ZoomEye · Shodan · Censys"]
        U2["智能凭据直贴<br>自然语言 · Raw HTTP · cURL · fetch"]
        U3["AI 指挥台 /chat<br>与双向 MCP 接入 (8 工具)"]
    end

    subgraph CTRL["全局策略与零信任底座"]
        direction LR
        POL["GlobalEnginePolicy<br>单一策略源 · 自治开关 · 预算红线"]
        TIER["四档能力模型池<br>Fast · Standard · Deep · Vision"]
        VAULT["IdentityBroker 与加密保险库<br>零明文凭据代注 · 防火墙"]
    end

    subgraph SWARM["无角色自治蜂群 (Swarm)"]
        direction TB
        FR["SwarmFrontier 原子队列<br>表面去重 · 动态评分 · Mandate 继承"]
        BEE["同质工蜂 SwarmBee (8-20 轮)<br>12 原子原语 + 自造工具 + DefaultSwarmExecutor"]
        BD["SwarmBoard 信息素看板<br>Capability · WafThrottle · Directive"]
        WD["环外 Watchdog<br>防卡死 · 防循环 · 自省调优 · 401 会话自愈"]
    end

    subgraph VERIFY["可修订证据图与盲测复核"]
        direction LR
        EG["EvidenceGraph<br>版本化事实 · 冲突级联作废"]
        PV["异源同伴盲测 (verify_peer)<br>正例 PoC + 负对照校验"]
    end

    subgraph EVO["持续进化与武器锻造闭环"]
        direction LR
        DIST["三极自动蒸馏<br>正向技法 · 负向避坑 · WAF 绕过"]
        MEM["条件向量经验库<br>前置条件硬校验 · 奖惩结算 · 达尔文淘汰"]
        PROM["Skill 自动晋升与防退化闸门<br>auto SkillPackage · CVE 情报编译"]
        FORGE["Autonomous Tool-Forge<br>AST 安全审计 · 沙箱试跑自注册"]
    end

    subgraph OUT["交付与复测"]
        REP["SARIF 2.1.0 · Word 公文报告<br>证据包 · 回归回放 · Attention Inbox"]
    end

    U1 --> FR
    U2 --> VAULT
    U3 --> FR
    POL -.->|"实时生效"| BEE
    TIER -.->|"自动选型与降级"| BEE
    VAULT -.->|"零明文代注"| BEE
    FR --> BEE
    BEE <--> BD
    WD -.->|"巡检、调优与自愈"| BEE
    WD -.->|"裂变 session_heal"| FR
    BEE --> EG
    BEE -->|"submit_candidate"| PV
    PV -->|"实证通过"| REP
    PV -.->|"自动蒸馏与奖惩"| DIST
    DIST --> MEM
    MEM -->|"跨目标高可靠"| PROM
    PROM -.->|"自动注入技能索引"| BEE
    MEM -.->|"自动召回与避坑"| BEE
    BEE -.->|"sandbox_exec 锻造"| FORGE
    FORGE -.->|"热挂载自定义工具"| BEE
```

---

## 核心模块详解

### 1. 12 个正交原子原语（Swarm 原生工具面）

所有同质工蜂共享同一套正交原子原语，运行期自动叠加 `PromptInjectionFirewallMiddleware`、输出台账防幻觉校验与实时耗时/成功率统计；用户自定义工具与 AI 自造工具（`custom_*`）会自动挂载进蜂群注册表：

| 原语 | 职责 |
| :--- | :--- |
| `http_client` | 单包 / 双角色越权差分（`diff`） / Barrier 并发竞态（`race`），支持零明文身份代注 |
| `browser_runtime` | Playwright 交互渲染与 SPA XHR / Fetch / GraphQL / WebSocket 契约自动采集 |
| `sandbox_exec` | 隔离沙箱执行 Shell / Python 验证与逆向脚本，支持 `forge_as_tool` 一键触发工具锻造 |
| `oob_channel` | 带外 DNS / HTTP 探测令牌生成与异步回连断言 |
| `code_analyzer` | Python AST + 可选 Semgrep 路由/鉴权/污点分析，并可直接派发动态验证 Ticket |
| `asset_discover` | 统一资产侦察、DNS 解析与组件指纹识别 |
| `evidence_graph` | 断言/修订带版本事实（冲突级联作废）并零明文注册 `Capability` 信息素 |
| `memory_recall` | 前置条件硬核验的跨任务语义经验检索（正向技法 + 负向避坑） |
| `ticket_control` | 受 `FissionGuard` 预算约束裂变子 Ticket、广播信息素或发布 WAF 限流避让信号 |
| `submit_candidate` | 提交候选漏洞并自动派发异源空白同伴蜂执行盲测复核 |
| `mcp_invoke` | 受注入与出站防火墙保护的外部 MCP 工具调用（直连 `call_mcp_tool_sync`） |
| `task_control` | 读取任务 `Mandate` 授权边界与 `Attention Inbox` 态势 |

### 2. 全自动持续进化与蒸馏复用引擎

彻底打通旧版 `SkillPackage`、旧 `knowledge` 表与条件向量经验库（`knowledge_experiences`）：

* **三极自动蒸馏**：工单结束自动脱敏（剥离域名、IP 与认证头）并沉淀 **正向技法**（盲测确认）、**负向避坑**（假阳性/软 404/蜜罐）、**WAF 绕过**（限流后成功恢复）。
* **闭环奖惩与达尔文淘汰**：蜂群领票自动注入匹配经验并记录 ID，结束后按成败自动更新命中/失败计数与跨目标 host 集合；长期低可靠性且未人工锁定的条目自动归档淘汰。
* **防退化闸门与自动晋升技能**：正向经验在跨目标多轮成功且可靠性达标后，先通过离线防退化检查（无凭证泄漏、不与高置信负向反例冲突），自动晋升为标准 `skills_packages/auto-<slug>/SKILL.md` 技能包。
* **CVE/KEV 情报自动编译**：将高危 / CISA KEV 情报一键编译为条件校验经验与动态只读探针，自动合并进 `verify_chain` 实测链。
* **双轨语义检索**：默认零依赖运行（本地哈希向量 + 词法重合混合打分），配置 `RIDDLE_EMBEDDING_MODEL` 后自动融合外部 Embedding。

### 3. 自主武器锻造（Autonomous Tool-Forge）

当蜂群在沙箱中写出可复用的签名器、协议解析器或核验脚本时，可通过 `Tool-Forge` 安全管线自动固化为全局工具：

1. 检查 `GlobalEnginePolicy.auto_tool_forge_enabled` 策略开关；
2. 严格 **Python AST 安全审计**（仅放行安全白名单模块，硬阻断 `subprocess`、`os.system`、`eval`、`exec`、`__import__`、`__subclasses__` 等危险调用）；
3. 隔离低权限子进程带样例参数实测回放通过；
4. 自动写入 `custom_tools`（标记 `origin='agent_forged'`）并记录 `evolution_events`，全蜂群立刻获得 `custom_<name>`。

### 4. 免调参四档能力模型池 & 自省 Watchdog

* **自动能力分层**：只需在 `/system/llm` 填入 API Key，引擎自动测绘延迟与连通性，将模型编入 `Fast` / `Standard` / `Deep` / `Vision` 四档；连续报错自动熔断切换；任务 Token 消耗 ≥ 80% 时非盲测任务自动降级 `Fast` 档保底完成。
* **Watchdog 自省调优**：环外自动回收失联/死循环蜂群，按 WAF 告警频次、空转率与预算占比自动广播 `AdaptiveTuningSignal`；检测到连续 `401` 会话失效时自动裂变 `session_heal` 短周期恢复 Ticket。

### 5. 零繁琐表单与自然语言直贴体验

* **智能凭据直贴**（新建任务 & 任务详情保险库）：直接混贴自然语言多账号、Burp 原始 HTTP 请求（含自定义认证头如 `X-Token` / `satoken` 与登录 JSON 体）、Chrome `Copy as cURL`（兼容 bash 与 cmd 续行）、`Copy as fetch`；一键 AES 加密入库并热注入运行中的蜂群。
* **一句话实时指挥**：任务详情页直接输入自然语言指令广播给蜂群自行拆解，告别手选 9 维分类。
* **MCP 与工具直贴**：直接粘贴 Claude / Cursor `mcpServers` JSON 批量挂载外部 MCP；直接粘贴 cURL 或 Raw HTTP 自动生成自定义工具。

### 6. 双向 MCP 中心（IDE Agent 协同）

* **对外暴露 MCP Server**（`/api/v1/mcp` 与 stdio，共 **8 个工具**）：`riddle_launch_mandate`、`riddle_swarm_status`、`riddle_attention_inbox`、`riddle_list_verified_findings`、`riddle_evidence_graph`、`riddle_approve_intercept`、`riddle_inject_directive`、`riddle_get_sarif`。设置 `RIDDLE_MCP_SERVER_TOKEN` 即可启用 Bearer / `X-Riddle-MCP-Token` 鉴权。
* **挂载外部 MCP 服务**：支持 `HTTP / SSE / stdio` + 自定义 `Headers / Env / TLS`，内置 10 项预设模板与 **工具 Schema SHA-256 突变告警（防 Rug-Pull 投毒）**。

### 7. 全原生现代化控制台（27 路由全重构）

基于 Next.js 16 + React 19 + Shadcn UI 统一 `WorkspacePage` / `MetricStrip` / `SplitPane` 设计体系构建：

* **作战主线**：`作战总览 (/dashboard)` · `AI 指挥台 (/chat)` · `挖掘任务 (/function/tasks)` · `任务作战室与蜂群图谱 (/function/tasks/detail)` · `自治工作流 (/function/workflows)` · `漏洞与盲测复审 (/function/findings)` · `资产与双图 (/function/assets)` · `空间测绘收集 (/function/collect)` · `实证流量库 (/function/traffic)` · `受控执行台 (/function/commands)`
* **引擎与能力**：`全局自治策略 (/system/agents)` · `模型与四档能力池 (/system/llm)` · `自进化技能与经验库 (/system/skills)` · `原语与工具目录 (/system/tools)` · `双向 MCP 中心 (/system/mcp)`
* **基础设施与治理**：`漏洞情报流 (/system/vulnintel)` · `带外回连 OOB (/system/oob)` · `出口代理池 (/system/proxies)` · `C2 实验台 (/system/c2)` · `Webshell 台账 (/system/webshell)` · `治理与配额 (/system/governance)` · `护栏与审批 (/system/intercept)` · `运行日志 (/system/logs)` · `系统设置 (/system/settings)`

> 同时完整覆盖专项攻击面（Android `.apk` 逆向、微信小程序 `.wxapkg`、固件设备、白盒源码审计、OpenAPI / SourceMap 契约枚举）、EduSRC/企业双模式、Program Profile 硬护栏、TLS/CA MITM 解密抓包、SARIF 2.1.0 与公文级 Word 报告导出。

---

## 快速开始

### 方式一：Docker Compose 一键部署（推荐）

建议环境：2C4G 起、磁盘 ≥ 20 GB。

```bash
git clone https://github.com/moliyu1101/riddle.git
cd riddle
cp .env.example .env
# 编辑 .env，至少填写 LLM_API_KEY；公网部署务必设置 RIDDLE_API_TOKEN
docker compose up -d --build
docker compose logs -f riddle
```

访问 `http://<服务器IP>:18800/`。

### 方式二：本地源码运行

环境要求：**Python 3.12+**、**Node.js 20+**。

```bash
# 1. 安装后端依赖
pip install -r requirements.txt

# 2. 构建前端静态产物并同步至 web/dist/
npm --prefix frontend ci
npm --prefix frontend run build

# 3. 启动主服务（同时托管 API 与前端静态页）
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 18800
```

如需横向扩展独立并发蜂群节点，可另起分布式 Worker Daemon：

```bash
python -m app.swarm.worker_daemon --concurrency 4 --poll-interval 2.0
```

前端热更新调试：

```bash
npm --prefix frontend run dev
```

### 方式三：接入 Claude Code / Cursor 等外部 IDE Agent（MCP）

```json
{
  "mcpServers": {
    "riddle-1.0": {
      "url": "http://127.0.0.1:18800/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer <你的 RIDDLE_MCP_SERVER_TOKEN>"
      }
    }
  }
}
```

亦支持 stdio 模式运行：`python -m app.mcp_server.server`。

---

## 核心 API 速查（`/api/v1/*`）

| 域 | 端点 |
| :--- | :--- |
| **全局引擎与原语** | `GET/PUT /api/v1/engine/policy` · `GET /api/v1/engine/primitives` · `PUT /api/v1/engine/primitives/{name}` |
| **模型分层池** | `GET /api/v1/engine/model-tiers` · `POST /api/v1/engine/model-tiers/probe` |
| **自主工具锻造** | `GET /api/v1/engine/tools/forged` · `POST /api/v1/engine/tools/forge` |
| **自进化记忆与蒸馏** | `GET /api/v1/evolution/overview` · `GET /api/v1/evolution/experiences` · `POST /api/v1/evolution/recall` · `POST /api/v1/evolution/experiences/{id}/lock` · `POST /api/v1/evolution/experiences/{id}/promote` · `POST /api/v1/evolution/compile-intel` |
| **智能凭据直贴注入** | `POST /api/tasks/parse-auth-batch` · `POST /api/tasks/{task_id}/credentials/import-smart` |
| **Super-Agent & 蜂群** | `GET /api/v1/superagent/status` · `GET /api/v1/superagent/inbox` · `POST /api/v1/superagent/launch` · `GET /api/v1/swarm/overview` · `GET /api/v1/evidence/graph` |
| **双向 MCP 与交付** | `POST /api/v1/mcp` · `GET /api/v1/mcp/tools` · `GET /api/v1/tasks/{task_id}/sarif` |
| **治理与取证** | `GET/POST /api/p2/tls/ca` · `GET /api/fusion/traffic/search` · `POST /api/p4/autonomy/sweep` · `POST /api/fusion/report/task/{task_id}/finalize` |

---

## 关键环境变量

| 环境变量 | 说明 |
| :--- | :--- |
| `LLM_API_KEY` | **必填**，大模型 API Key（兼容 OpenAI / Anthropic 双协议，也可直接在 `/system/llm` 可视化配置） |
| `LLM_BASE_URL` / `LLM_MODEL` / `LLM_PROTOCOL` | 默认模型端点与协议（`auto` / `openai_chat` / `anthropic_messages`） |
| `RIDDLE_MCP_SERVER_TOKEN` | 可选，对外 `/api/v1/mcp` 鉴权令牌（支持 Bearer 或 `X-Riddle-MCP-Token`） |
| `RIDDLE_SWARM_CONCURRENCY` | 独立 `worker_daemon` 默认并发蜂数（默认 `4`） |
| `RIDDLE_EMBEDDING_MODEL` / `RIDDLE_EMBEDDING_BASE_URL` / `RIDDLE_EMBEDDING_API_KEY` | 可选，配置后经验库自动融合外部真实向量检索；不配置时零依赖运行本地混合检索 |
| `FOFA_KEY` / `QUAKE_KEY` / `HUNTER_KEY` / `ZOOMEYE_KEY` / `SHODAN_KEY` / `CENSYS_KEY` | 可选，六大空间测绘引擎 API Key |
| `RIDDLE_API_TOKEN` / `RIDDLE_READ_TOKEN` / `RIDDLE_OBSERVER_TOKEN` | 控制台三权分立访问令牌（公网部署务必设置 `RIDDLE_API_TOKEN`） |
| `RIDDLE_SUBPROCESS_PROXY` / `RIDDLE_SUBPROXY_MITM` / `RIDDLE_TLS_DIR` | 子进程记录代理与 HTTPS MITM 解密抓包开关及本地 CA 目录 |
| `RIDDLE_EGRESS_GUARD` / `RIDDLE_SCOPE_AUTO_APPROVE` / `RIDDLE_HONEYGUARD_MODE` | 出网守卫、范围自动扩面与反制模式安全边界 |
| `RIDDLE_HOST_PORT` | Docker 宿主机映射端口，默认 `18800` |

> **TLS / CA 说明**：首次启用子进程代理或访问 `GET /api/p2/tls/ca` 时自动生成本地 MITM CA 并注入子进程信任环境，将 HTTPS 实证流量落盘 `fusion_traffic`；生产数据位于 Docker 卷 `riddle_data`（SQLite WAL 模式，请通过控制台热快照备份）。

---

## 技术栈与质量保障

* **后端**：Python 3.12+ · FastAPI · SQLAlchemy (Async) · Alembic · SQLite (WAL) / PostgreSQL · httpx · Playwright · python-docx
* **前端**：Next.js 16 (Static Export) · React 19 · TypeScript · Tailwind CSS 4 · Shadcn UI · Lucide Icons
* **自动化验证**：1,380+ 项 `pytest` 单元测试与集成测试全覆盖（含策略统一、自进化蒸馏与晋升、AST 工具锻造、四档模型路由、智能凭据解析、双向 MCP 鉴权与 Watchdog 自愈）；前端 32 个静态页零 TS 错误构建通过。

---

## 免责声明与许可协议

**使用知蠹 Riddle 前，请完整阅读并同意以下条款：**

1. **严格限定授权范围**：本平台仅面向获得明确书面授权的渗透测试、安全评估、SRC 众测及学术研究场景。严禁对任何未授权目标实施扫描或测试，因违规使用产生的一切法律责任由使用者自行承担。
2. **技术与自动化风险**：大模型驱动的自主工具调用具有一定不确定性。尽管系统内置了高危操作硬拦截、范围守卫、AST 安全审计与 SSRF 防护，仍无法对极端场景提供 100% 绝对担保，请务必在充分评估测试边界后使用。
3. **开源许可**：本项目基于 **CC BY-NC 4.0** 协议发布，仅限学习研究与非商业用途，禁止任何商业化封装或恶意滥用。

---

<div align="center">

**Powered By moliyu1101** · 知蠹 Riddle 1.0

*仅供授权安全测试与研究 · 请遵守当地法律法规*

</div>
