"use client";

import { useSyncExternalStore } from "react";

export type Locale = "zh-CN" | "en" | "ru" | "ja" | "ko";

export const LOCALES: { value: Locale; label: string }[] = [
  { value: "zh-CN", label: "简体中文" },
  { value: "en", label: "English" },
  { value: "ru", label: "Русский" },
  { value: "ja", label: "日本語" },
  { value: "ko", label: "한국어" },
];

const DICT: Record<Locale, Record<string, string>> = {
  "zh-CN": {},
  en: {
    功能: "Workspace",
    系统: "System",
    仪表盘: "Dashboard",
    对话: "Chat",
    任务: "Tasks",
    发现: "Findings",
    流量: "Traffic",
    工具执行: "Commands",
    资产: "Assets",
    资产收集: "Asset Collection",
    LLM: "LLM",
    Agent: "Agent",
    MCP: "MCP",
    Skill: "Skill",
    工具: "Tools",
    漏洞情报: "Vuln Intel",
    代理池: "Proxy Pool",
    回连与宿主环境: "OOB & Host Env",
    "C2 实验台": "C2 Lab",
    护栏与审批: "Guardrails",
    日志: "Logs",
    系统配置: "Settings",
    "Webshell": "Webshell",
    "治理与配额": "Governance & Quota",
    "仅限授权安全测试与运维人员访问": "Authorized security testing & operations only",
    "系统标识": "System ID",
    "访问令牌 / 密码": "Access token / password",
    "登录中…": "Signing in…",
    "登 录": "Sign in",
    "连续登录失败会触发临时锁定": "Repeated failed logins trigger a temporary lockout",
    "我已阅读并同意": "I have read and agree to",
    "知蠹 Riddle 控制台": "Riddle Console",
  },
  ru: {
    功能: "Работа",
    系统: "Система",
    仪表盘: "Панель",
    对话: "Чат",
    任务: "Задачи",
    发现: "Находки",
    流量: "Трафик",
    工具执行: "Команды",
    资产: "Активы",
    资产收集: "Сбор активов",
    LLM: "LLM",
    Agent: "Агент",
    MCP: "MCP",
    Skill: "Навыки",
    工具: "Инструменты",
    漏洞情报: "Уязвимости",
    代理池: "Прокси",
    回连与宿主环境: "OOB и хост",
    "C2 实验台": "C2-стенд",
    护栏与审批: "Защита и согласования",
    日志: "Журналы",
    系统配置: "Настройки",
    "Webshell": "Webshell",
    "治理与配额": "Управление и квоты",
    "仅限授权安全测试与运维人员访问": "Только для авторизованного тестирования и эксплуатации",
    "系统标识": "Идентификатор системы",
    "访问令牌 / 密码": "Токен доступа / пароль",
    "登录中…": "Вход…",
    "登 录": "Войти",
    "连续登录失败会触发临时锁定": "Повторные неудачные входы приводят к временной блокировке",
    "我已阅读并同意": "Я прочитал и согласен с",
    "知蠹 Riddle 控制台": "Консоль Riddle",
  },
  ja: {
    功能: "ワークスペース",
    系统: "システム",
    仪表盘: "ダッシュボード",
    对话: "チャット",
    任务: "タスク",
    发现: "検出",
    流量: "トラフィック",
    工具执行: "コマンド実行",
    资产: "資産",
    资产收集: "資産収集",
    LLM: "LLM",
    Agent: "エージェント",
    MCP: "MCP",
    Skill: "スキル",
    工具: "ツール",
    漏洞情报: "脆弱性情報",
    代理池: "プロキシプール",
    回连与宿主环境: "OOB とホスト環境",
    "C2 实验台": "C2 ラボ",
    护栏与审批: "ガードと承認",
    日志: "ログ",
    系统配置: "システム設定",
    "Webshell": "Webshell",
    "治理与配额": "ガバナンスとクォータ",
    "仅限授权安全测试与运维人员访问": "認可されたセキュリティテストと運用関係者のみ",
    "系统标识": "システムID",
    "访问令牌 / 密码": "アクセストークン / パスワード",
    "登录中…": "ログイン中…",
    "登 录": "ログイン",
    "连续登录失败会触发临时锁定": "連続ログイン失敗で一時ロックされます",
    "我已阅读并同意": "以下を読み、同意します",
    "知蠹 Riddle 控制台": "Riddle コンソール",
  },
  ko: {
    功能: "작업 공간",
    系统: "시스템",
    仪表盘: "대시보드",
    对话: "대화",
    任务: "작업",
    发现: "발견",
    流量: "트래픽",
    工具执行: "명령 실행",
    资产: "자산",
    资产收集: "자산 수집",
    LLM: "LLM",
    Agent: "에이전트",
    MCP: "MCP",
    Skill: "스킬",
    工具: "도구",
    漏洞情报: "취약점 정보",
    代理池: "프록시 풀",
    回连与宿主环境: "OOB 및 호스트 환경",
    "C2 实验台": "C2 랩",
    护栏与审批: "가드 및 승인",
    日志: "로그",
    系统配置: "시스템 설정",
    "Webshell": "Webshell",
    "治理与配额": "거버넌스 및 쿼터",
    "仅限授权安全测试与运维人员访问": "승인된 보안 테스트 및 운영 담당자만 접근",
    "系统标识": "시스템 ID",
    "访问令牌 / 密码": "액세스 토큰 / 비밀번호",
    "登录中…": "로그인 중…",
    "登 录": "로그인",
    "连续登录失败会触发临时锁定": "연속 로그인 실패 시 일시적으로 잠깁니다",
    "我已阅读并同意": "다음을 읽고 동의합니다",
    "知蠹 Riddle 콘솔": "Riddle 콘솔",
  },
};

const PAGE_I18N: Record<Exclude<Locale, "zh-CN">, Record<string, string>> = {
  en: {
    作战总览: "Operations Overview",
    双图资产中心: "Dual-Graph Asset Center",
    "AI 自然语言资产收集": "AI Natural-Language Asset Collection",
    执行回放: "Execution Replay",
    漏洞与复审中心: "Findings & Review Center",
    挖掘任务: "Hunting Tasks",
    实证流量库: "Evidence Traffic Ledger",
    融合护栏与审批中心: "Fusion Guardrails & Approvals",
    运行日志与异常诊断: "Runtime Logs & Diagnostics",
    "情报与 CVE 时间流": "Intel & CVE Timeline",
    "C2 实验台与通知队列": "C2 Lab & Notification Queue",
    治理与配额: "Governance & Quota",
    "Webshell 台账": "Webshell Ledger",
    回连中继与宿主环境: "OOB Relay & Host Environment",
    "知蠹 Riddle 控制台": "Riddle Console",
    "知蠹 Riddle 全局作战态势：任务调度、AI/人工漏洞复审漏斗、硬骨头与通杀、融合三层护栏与多角色路由。":
      "Global Riddle operations posture: task scheduling, AI/manual finding review funnel, hard targets & one-shot templates, three-layer fusion guardrails, and role routing.",
    "全局共享六类资产真值库（企业/根域/子域/IP/服务/应用/接口）、资产图 × 探索图双图血缘拓扑，以及硬骨头与通杀调度。":
      "Shared source-of-truth for six asset classes (company/root domain/subdomain/IP/service/app/API), dual-graph lineage topology, and hard-target & one-shot scheduling.",
    "用自然语言描述目标资产与侦察意图，AI 自主思考拆解范围，多轮编排证书透明度、测绘引擎、DNS 解析与 HTTP 指纹探测，并实时沉淀至双图资产中心。":
      "Describe target assets and recon intent in natural language; AI plans scope and orchestrates CT logs, mapping engines, DNS resolution, and HTTP fingerprinting into the Dual-Graph Asset Center.",
    "AI 初审与人工复审闭环 · L1–L4 机械凭据分级 · 定向深挖回炉 · 蒸馏知识库与公文级 Word (.docx) 报告。":
      "AI triage & manual review loop · L1–L4 mechanical evidence grading · Targeted deepening · Distilled knowledge base & formal Word (.docx) reports.",
    "按 Web/API、移动 APP、微信小程序、固件与网络设备分类驱动多智能体逆向解析、范围确权与漏洞复现。":
      "Multi-agent reverse analysis, scope validation, and vulnerability reproduction across Web/API, mobile apps, mini-programs, firmware, and network devices.",
    "按任务归集 executor 留痕的 HTTP 原始流量，支持 baseline / proof / verification / supporting 四类证据链绑定与公文报告引用。":
      "HTTP traffic recorded per task by executors, with baseline / proof / verification / supporting evidence-chain binding and formal report citations.",
    "全局三大硬闸门实时管控 · 生产命令拦截人工审批台账 · 实证漏洞 L1–L4 门禁合规审计 · 任务与主体授权范围总览。":
      "Real-time control of three hard gates · Command interception approval ledger · L1–L4 evidence gate compliance audit · Task and subject scope overview.",
    "全局聚合各任务 Worker / Reviewer / Killsweep 运行异常，同时提供实时 SSE 事件流监控。":
      "Aggregated Worker / Reviewer / Killsweep runtime errors across tasks, with real-time SSE event stream monitoring.",
    "跨任务实战情报沉淀 (Utility 效用打分 + Intel Curator) · NVD/KEV 时间流同步 · 语义版本区间反查。":
      "Cross-task operational intel curation (Utility scoring + Intel Curator) · NVD/KEV timeline sync · Semantic version range lookup.",
    "内置智能体的提示词/资源绑定，以及自定义会话智能体的创建与管理":
      "Prompt/resource bindings for built-in agents, and creation/management of custom session agents",
    "回连监听（direct / ssh / manual）· Payload Lab · 会话审批与命令台 · 通知队列（仅限授权测试）":
      "OOB listeners (direct / ssh / manual) · Payload Lab · Session approvals & command console · Notification queue (authorized testing only)",
    "OPSEC 策略 · LLM 配额台账 · 范围自主扩面 · 宿主工具安装 · 资产同步":
      "OPSEC policy · LLM quota ledger · Scope auto-expansion · Host tool install · Asset sync",
    "全 Agent 共享的格式 / 模型 / 轮询配置。点击卡片编辑，星标为当前激活配置。":
      "Format/model/pooling config shared by all agents. Click a card to edit; the starred card is active.",
    "空间测绘引擎、融合治理开关、告警通知、快照备份与访问令牌。点击卡片进入编辑抽屉。":
      "Mapping engines, fusion governance toggles, alert notifications, snapshot backup, and access tokens. Click a card to edit.",
    "多文件技能库与蒸馏知识库 · 按 Agent 授权可见":
      "Multi-file skill library & distilled knowledge base · Visible per agent authorization",
    "口令加密落库 · 连通性测试 · confirm 门控命令执行（仅限授权目标）":
      "Encrypted credential storage · Connectivity test · confirm-gated command execution (authorized targets only)",
  },
  ru: {
    作战总览: "Обзор операций",
    双图资产中心: "Центр активов (два графа)",
    "AI 自然语言资产收集": "Сбор активов на естественном языке (ИИ)",
    执行回放: "Журнал выполнения",
    漏洞与复审中心: "Центр уязвимостей и проверки",
    挖掘任务: "Задачи поиска",
    实证流量库: "Реестр трафика-доказательств",
    融合护栏与审批中心: "Центр защит и согласований",
    运行日志与异常诊断: "Журналы и диагностика",
    "情报与 CVE 时间流": "Лента угроз и CVE",
    "C2 实验台与通知队列": "C2-стенд и очередь уведомлений",
    治理与配额: "Управление и квоты",
    "Webshell 台账": "Реестр Webshell",
    回连中继与宿主环境: "OOB-ретранслятор и среда хоста",
    "知蠹 Riddle 控制台": "Консоль Riddle",
    "知蠹 Riddle 全局作战态势：任务调度、AI/人工漏洞复审漏斗、硬骨头与通杀、融合三层护栏与多角色路由。":
      "Общая операционная картина Riddle: планирование задач, конвейер проверки находок ИИ/вручную, сложные цели и универсальные шаблоны, три слоя защиты и ролевая маршрутизация.",
    "全局共享六类资产真值库（企业/根域/子域/IP/服务/应用/接口）、资产图 × 探索图双图血缘拓扑，以及硬骨头与通杀调度。":
      "Общий реестр шести классов активов (компания/домен/поддомен/IP/сервис/приложение/API), топология двух графов и планирование целей.",
    "用自然语言描述目标资产与侦察意图，AI 自主思考拆解范围，多轮编排证书透明度、测绘引擎、DNS 解析与 HTTP 指纹探测，并实时沉淀至双图资产中心。":
      "Опишите активы и цель разведки на естественном языке — ИИ планирует охват и запускает CT-логи, движки картирования, DNS и HTTP-фингерпринтинг с сохранением в центр активов.",
    "AI 初审与人工复审闭环 · L1–L4 机械凭据分级 · 定向深挖回炉 · 蒸馏知识库与公文级 Word (.docx) 报告。":
      "Первичная проверка ИИ и ручное ревью · механическая классификация доказательств L1–L4 · целевое углубление · база знаний и официальный отчёт Word (.docx).",
    "按 Web/API、移动 APP、微信小程序、固件与网络设备分类驱动多智能体逆向解析、范围确权与漏洞复现。":
      "Мультиагентный анализ, проверка охвата и воспроизведение уязвимостей для Web/API, мобильных приложений, мини-программ, прошивок и сетевых устройств.",
    "按任务归集 executor 留痕的 HTTP 原始流量，支持 baseline / proof / verification / supporting 四类证据链绑定与公文报告引用。":
      "Сырой HTTP-трафик по задачам от executor с привязкой к четырём ролям доказательств (baseline / proof / verification / supporting) и ссылками в отчётах.",
    "全局三大硬闸门实时管控 · 生产命令拦截人工审批台账 · 实证漏洞 L1–L4 门禁合规审计 · 任务与主体授权范围总览。":
      "Управление тремя жёсткими шлюзами · журнал перехвата команд и ручных согласований · аудит шлюза доказательств L1–L4 · обзор охвата задач и субъектов.",
    "全局聚合各任务 Worker / Reviewer / Killsweep 运行异常，同时提供实时 SSE 事件流监控。":
      "Агрегированные ошибки Worker / Reviewer / Killsweep по задачам и мониторинг событий SSE в реальном времени.",
    "跨任务实战情报沉淀 (Utility 效用打分 + Intel Curator) · NVD/KEV 时间流同步 · 语义版本区间反查。":
      "Межзадачная курация разведданных (оценка полезности + Intel Curator) · синхронизация NVD/KEV · поиск по семантическим диапазонам версий.",
    "内置智能体的提示词/资源绑定，以及自定义会话智能体的创建与管理":
      "Привязка промптов и ресурсов встроенных агентов, создание и управление пользовательскими агентами сессий",
    "回连监听（direct / ssh / manual）· Payload Lab · 会话审批与命令台 · 通知队列（仅限授权测试）":
      "Обратные прослушивания (direct / ssh / manual) · Payload Lab · согласование сессий и консоль команд · очередь уведомлений (только авторизованные тесты)",
    "OPSEC 策略 · LLM 配额台账 · 范围自主扩面 · 宿主工具安装 · 资产同步":
      "Политика OPSEC · журнал квот LLM · авто-расширение охвата · установка хост-инструментов · синхронизация активов",
    "全 Agent 共享的格式 / 模型 / 轮询配置。点击卡片编辑，星标为当前激活配置。":
      "Общие для всех агентов настройки формата/модели/пула. Нажмите на карточку для редактирования; звёздочка — активная конфигурация.",
    "空间测绘引擎、融合治理开关、告警通知、快照备份与访问令牌。点击卡片进入编辑抽屉。":
      "Движки картирования, переключатели управления, уведомления, резервные копии и токены доступа. Нажмите на карточку для редактирования.",
    "多文件技能库与蒸馏知识库 · 按 Agent 授权可见":
      "Многофайловая библиотека навыков и база знаний · Видимость по авторизации агента",
    "口令加密落库 · 连通性测试 · confirm 门控命令执行（仅限授权目标）":
      "Шифрованное хранение паролей · проверка связи · выполнение команд с подтверждением confirm (только авторизованные цели)",
  },
  ja: {
    作战总览: "作戦概要",
    双图资产中心: "デュアルグラフ資産センター",
    "AI 自然语言资产收集": "AI 自然言語アセット収集",
    执行回放: "実行リプレイ",
    漏洞与复审中心: "脆弱性・レビューセンター",
    挖掘任务: "ハンティングタスク",
    实证流量库: "証拠トラフィック台帳",
    融合护栏与审批中心: "融合ガードレールと承認",
    运行日志与异常诊断: "実行ログと異常診断",
    "情报与 CVE 时间流": "インテリジェンスと CVE タイムライン",
    "C2 实验台与通知队列": "C2 ラボと通知キュー",
    治理与配额: "ガバナンスとクォータ",
    "Webshell 台账": "Webshell 台帳",
    回连中继与宿主环境: "OOB リレーとホスト環境",
    "知蠹 Riddle 控制台": "Riddle コンソール",
    "知蠹 Riddle 全局作战态势：任务调度、AI/人工漏洞复审漏斗、硬骨头与通杀、融合三层护栏与多角色路由。":
      "Riddle の全体作戦状況：タスクスケジューリング、AI/人手による脆弱性レビュー、難関ターゲットと汎用テンプレート、三層ガードレールとロールルーティング。",
    "全局共享六类资产真值库（企业/根域/子域/IP/服务/应用/接口）、资产图 × 探索图双图血缘拓扑，以及硬骨头与通杀调度。":
      "6 種アセットの共有マスタ（企業/ルートドメイン/サブドメイン/IP/サービス/アプリ/API）、資産グラフ×探索グラフの系譜トポロジ、難関・汎用スケジューリング。",
    "用自然语言描述目标资产与侦察意图，AI 自主思考拆解范围，多轮编排证书透明度、测绘引擎、DNS 解析与 HTTP 指纹探测，并实时沉淀至双图资产中心。":
      "対象資産と偵察意図を自然言語で記述すると、AI が範囲を分解し CT ログ・測絵エンジン・DNS・HTTP フィンガープリントを多段で実行し資産センターへ蓄積します。",
    "AI 初审与人工复审闭环 · L1–L4 机械凭据分级 · 定向深挖回炉 · 蒸馏知识库与公文级 Word (.docx) 报告。":
      "AI 一次審査と人手レビュー · L1–L4 機械的証拠グレード · 的を絞った深掘り · 蒸留ナレッジベースと公文式 Word (.docx) レポート。",
    "按 Web/API、移动 APP、微信小程序、固件与网络设备分类驱动多智能体逆向解析、范围确权与漏洞复现。":
      "Web/API・モバイルアプリ・ミニプログラム・ファームウェア・ネットワーク機器ごとにマルチエージェントで解析・範囲確認・脆弱性再現を行います。",
    "按任务归集 executor 留痕的 HTTP 原始流量，支持 baseline / proof / verification / supporting 四类证据链绑定与公文报告引用。":
      "タスクごとに executor が記録した HTTP 生トラフィックを集約し、baseline / proof / verification / supporting の証拠チェーン紐付けとレポート引用に対応。",
    "全局三大硬闸门实时管控 · 生产命令拦截人工审批台账 · 实证漏洞 L1–L4 门禁合规审计 · 任务与主体授权范围总览。":
      "三大ハードゲートのリアルタイム制御 · コマンド傍受の人手承認台帳 · L1–L4 証拠ゲート監査 · タスクと主体の認可範囲一覧。",
    "全局聚合各任务 Worker / Reviewer / Killsweep 运行异常，同时提供实时 SSE 事件流监控。":
      "各タスクの Worker / Reviewer / Killsweep 実行異常を集約し、リアルタイム SSE イベント監視を提供します。",
    "跨任务实战情报沉淀 (Utility 效用打分 + Intel Curator) · NVD/KEV 时间流同步 · 语义版本区间反查。":
      "タスク横断の実戦インテリジェンス蓄積（Utility スコア + Intel Curator）· NVD/KEV タイムライン同期 · セマンティックバージョン範囲照会。",
    "内置智能体的提示词/资源绑定，以及自定义会话智能体的创建与管理":
      "組み込みエージェントのプロンプト/リソース紐付け、およびカスタムセッションエージェントの作成と管理",
    "回连监听（direct / ssh / manual）· Payload Lab · 会话审批与命令台 · 通知队列（仅限授权测试）":
      "リバースリスナー（direct / ssh / manual）· Payload Lab · セッション承認とコマンドコンソール · 通知キュー（認可テストのみ）",
    "OPSEC 策略 · LLM 配额台账 · 范围自主扩面 · 宿主工具安装 · 资产同步":
      "OPSEC ポリシー · LLM クォータ台帳 · 範囲自動拡張 · ホストツール導入 · アセット同期",
    "全 Agent 共享的格式 / 模型 / 轮询配置。点击卡片编辑，星标为当前激活配置。":
      "全 Agent 共有の形式/モデル/プール設定。カードをクリックで編集、星印が現在の有効設定です。",
    "空间测绘引擎、融合治理开关、告警通知、快照备份与访问令牌。点击卡片进入编辑抽屉。":
      "測絵エンジン、融合ガバナンススイッチ、アラート通知、スナップショットバックアップ、アクセストークン。カードをクリックで編集。",
    "多文件技能库与蒸馏知识库 · 按 Agent 授权可见":
      "複数ファイルのスキルライブラリと蒸留ナレッジベース · Agent ごとの認可で表示",
    "口令加密落库 · 连通性测试 · confirm 门控命令执行（仅限授权目标）":
      "パスワード暗号化保存 · 疎通テスト · confirm ゲート付きコマンド実行（認可対象のみ）",
  },
  ko: {
    作战总览: "작전 개요",
    双图资产中心: "듀얼 그래프 자산 센터",
    "AI 自然语言资产收集": "AI 자연어 자산 수집",
    执行回放: "실행 재생",
    漏洞与复审中心: "취약점 및 검토 센터",
    挖掘任务: "헌팅 작업",
    实证流量库: "증거 트래픽 원장",
    融合护栏与审批中心: "융합 가드레일 및 승인 센터",
    运行日志与异常诊断: "실행 로그 및 이상 진단",
    "情报与 CVE 时间流": "정보 및 CVE 타임라인",
    "C2 实验台与通知队列": "C2 랩 및 알림 큐",
    治理与配额: "거버넌스 및 쿼터",
    "Webshell 台账": "Webshell 원장",
    回连中继与宿主环境: "OOB 릴레이 및 호스트 환경",
    "知蠹 Riddle 控制台": "Riddle 콘솔",
    "知蠹 Riddle 全局作战态势：任务调度、AI/人工漏洞复审漏斗、硬骨头与通杀、融合三层护栏与多角色路由。":
      "Riddle 전역 작전 현황: 작업 스케줄링, AI/수동 취약점 검토 퍼널, 난도 높은 목표 및 범용 템플릿, 3층 융합 가드레일과 역할 라우팅.",
    "全局共享六类资产真值库（企业/根域/子域/IP/服务/应用/接口）、资产图 × 探索图双图血缘拓扑，以及硬骨头与通杀调度。":
      "6개 자산 유형(기업/루트 도메인/서브도메인/IP/서비스/앱/API) 공유 원본 저장소, 자산 그래프×탐색 그래프 계보 토폴로지, 난도 목표 및 범용 스케줄링.",
    "用自然语言描述目标资产与侦察意图，AI 自主思考拆解范围，多轮编排证书透明度、测绘引擎、DNS 解析与 HTTP 指纹探测，并实时沉淀至双图资产中心。":
      "자연어로 대상 자산과 정찰 의도를 설명하면 AI가 범위를 분해하고 CT 로그, 매핑 엔진, DNS, HTTP 핑거프린팅을 다단계로 실행하여 자산 센터에 저장합니다.",
    "AI 初审与人工复审闭环 · L1–L4 机械凭据分级 · 定向深挖回炉 · 蒸馏知识库与公文级 Word (.docx) 报告。":
      "AI 1차 심사와 수동 검토 루프 · L1–L4 기계적 증거 등급 · 표적 심층 분석 · 증류 지식베이스 및 공문형 Word (.docx) 보고서.",
    "按 Web/API、移动 APP、微信小程序、固件与网络设备分类驱动多智能体逆向解析、范围确权与漏洞复现。":
      "Web/API, 모바일 앱, 미니프로그램, 펌웨어, 네트워크 장비별 멀티 에이전트 리버스 분석, 범위 검증, 취약점 재현.",
    "按任务归集 executor 留痕的 HTTP 原始流量，支持 baseline / proof / verification / supporting 四类证据链绑定与公文报告引用。":
      "작업별 executor가 기록한 HTTP 원시 트래픽을 집계하고 baseline / proof / verification / supporting 4종 증거 체인 연결과 보고서 인용을 지원합니다.",
    "全局三大硬闸门实时管控 · 生产命令拦截人工审批台账 · 实证漏洞 L1–L4 门禁合规审计 · 任务与主体授权范围总览。":
      "3대 하드 게이트 실시간 제어 · 명령 차단 수동 승인 원장 · L1–L4 증거 게이트 준수 감사 · 작업 및 주체 권한 범위 개요.",
    "全局聚合各任务 Worker / Reviewer / Killsweep 运行异常，同时提供实时 SSE 事件流监控。":
      "작업별 Worker / Reviewer / Killsweep 실행 오류를 집계하고 실시간 SSE 이벤트 스트림 모니터링을 제공합니다.",
    "跨任务实战情报沉淀 (Utility 效用打分 + Intel Curator) · NVD/KEV 时间流同步 · 语义版本区间反查。":
      "작업 간 실전 정보 축적(Utility 점수 + Intel Curator) · NVD/KEV 타임라인 동기화 · 시맨틱 버전 범위 조회.",
    "内置智能体的提示词/资源绑定，以及自定义会话智能体的创建与管理":
      "내장 에이전트의 프롬프트/리소스 바인딩 및 사용자 정의 세션 에이전트 생성과 관리",
    "回连监听（direct / ssh / manual）· Payload Lab · 会话审批与命令台 · 通知队列（仅限授权测试）":
      "역연결 리스너(direct / ssh / manual) · Payload Lab · 세션 승인 및 명령 콘솔 · 알림 큐(승인된 테스트만)",
    "OPSEC 策略 · LLM 配额台账 · 范围自主扩面 · 宿主工具安装 · 资产同步":
      "OPSEC 정책 · LLM 쿼터 원장 · 범위 자동 확장 · 호스트 도구 설치 · 자산 동기화",
    "全 Agent 共享的格式 / 模型 / 轮询配置。点击卡片编辑，星标为当前激活配置。":
      "모든 에이전트가 공유하는 형식/모델/풀링 설정. 카드를 클릭해 편집하며 별표가 현재 활성 설정입니다.",
    "空间测绘引擎、融合治理开关、告警通知、快照备份与访问令牌。点击卡片进入编辑抽屉。":
      "매핑 엔진, 융합 거버넌스 스위치, 경고 알림, 스냅샷 백업, 액세스 토큰. 카드를 클릭해 편집합니다.",
    "多文件技能库与蒸馏知识库 · 按 Agent 授权可见":
      "다중 파일 스킬 라이브러리와 증류 지식베이스 · 에이전트 권한별 표시",
    "口令加密落库 · 连通性测试 · confirm 门控命令执行（仅限授权目标）":
      "비밀번호 암호화 저장 · 연결성 테스트 · confirm 게이트 명령 실행(승인된 대상만)",
  },
};

for (const loc of ["en", "ru", "ja", "ko"] as const) {
  Object.assign(DICT[loc], PAGE_I18N[loc]);
}

const EXTRA_I18N: Record<Exclude<Locale, "zh-CN">, Record<string, string>> = {
  en: {
    "外部 MCP 工具服务器 · 按 Agent 授权可见": "External MCP tool servers · Visible per agent authorization",
    "内置工具描述/默认参数覆盖，以及自定义工具构建与在线试跑":
      "Override built-in tool descriptions/defaults, and build/test custom tools online",
    "公网 OOB 带外验证回连出口托管，以及宿主安全工具二进制体检清单":
      "Public OOB out-of-band callback relay hosting and host security toolchain inventory",
  },
  ru: {
    "外部 MCP 工具服务器 · 按 Agent 授权可见": "Внешние MCP-серверы инструментов · Видимость по авторизации агента",
    "内置工具描述/默认参数覆盖，以及自定义工具构建与在线试跑":
      "Переопределение описаний/параметров встроенных инструментов, создание и онлайн-тест пользовательских инструментов",
    "公网 OOB 带外验证回连出口托管，以及宿主安全工具二进制体检清单":
      "Публичный OOB-ретранслятор обратных вызовов и инвентаризация бинарных инструментов хоста",
  },
  ja: {
    "外部 MCP 工具服务器 · 按 Agent 授权可见": "外部 MCP ツールサーバー · Agent ごとの認可で表示",
    "内置工具描述/默认参数覆盖，以及自定义工具构建与在线试跑":
      "組み込みツールの説明/既定値の上書き、カスタムツール作成とオンライン試行",
    "公网 OOB 带外验证回连出口托管，以及宿主安全工具二进制体检清单":
      "パブリック OOB コールバックリレーのホスティングとホストセキュリティツールのバイナリ点検リスト",
  },
  ko: {
    "外部 MCP 工具服务器 · 按 Agent 授权可见": "외부 MCP 도구 서버 · 에이전트 권한별 표시",
    "内置工具描述/默认参数覆盖，以及自定义工具构建与在线试跑":
      "내장 도구 설명/기본값 재정의, 사용자 정의 도구 생성 및 온라인 시험",
    "公网 OOB 带外验证回连出口托管，以及宿主安全工具二进制体检清单":
      "공인 OOB 대역 외 검증 콜백 릴레이 호스팅 및 호스트 보안 도구 바이너리 점검 목록",
  },
};
for (const loc of ["en", "ru", "ja", "ko"] as const) {
  Object.assign(DICT[loc], EXTRA_I18N[loc]);
}

function isLocale(v: unknown): v is Locale {
  return v === "zh-CN" || v === "en" || v === "ru" || v === "ja" || v === "ko";
}

function readStored(): Locale {
  if (typeof window === "undefined") return "zh-CN";
  try {
    const v = window.localStorage.getItem("riddle_locale");
    if (isLocale(v)) return v;
  } catch {
    // ignore
  }
  return "zh-CN";
}

let currentLocale: Locale = typeof window !== "undefined" ? readStored() : "zh-CN";
const listeners = new Set<() => void>();

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key === "riddle_locale") {
      currentLocale = readStored();
      listeners.forEach((fn) => fn());
    }
  });
}

export function setLocale(locale: Locale): void {
  if (!isLocale(locale)) return;
  currentLocale = locale;
  try {
    window.localStorage.setItem("riddle_locale", locale);
    document.documentElement.lang = locale;
  } catch {
    // ignore
  }
  listeners.forEach((fn) => fn());
}

function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export function useLocale(): Locale {
  return useSyncExternalStore(
    subscribe,
    () => currentLocale,
    () => "zh-CN",
  );
}

export function translate(locale: Locale, text: string): string {
  return DICT[locale]?.[text] ?? text;
}

export function useT(): (text: string) => string {
  const locale = useLocale();
  return (text: string) => translate(locale, text);
}
