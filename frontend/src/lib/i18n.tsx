"use client";

import * as React from "react";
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
    "知蠹 Riddle 控制台": "Riddle 콘솔",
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

const CORE_I18N: Record<Exclude<Locale, "zh-CN">, Record<string, string>> = {
  en: {
    取消: "Cancel", 操作: "Actions", 刷新: "Refresh", 保存: "Save", 删除: "Delete", 清空: "Clear",
    关闭: "Close", 复制: "Copy", 创建: "Create", 提交: "Submit", 确认: "Confirm", 搜索: "Search",
    全部: "All", 全选: "Select all", 返回: "Back", 详情: "Details", 编辑: "Edit", 暂停: "Pause",
    启动: "Start", 停止: "Stop", 恢复: "Resume", 安装: "Install", 放行: "Approve", 拒绝: "Deny",
    复核: "Review", 轨迹: "Trace", 状态: "Status", 名称: "Name", 类型: "Type", 时间: "Time",
    描述: "Description", 任务: "Task", 任务名称: "Task name", 命令: "Command", 优先级: "Priority",
    等级: "Severity", 漏洞标题与目标: "Finding & Target", 证据等级: "Evidence Level",
    门禁核验依据: "Gate Basis", 全部任务: "All tasks", 全部等级: "All severities",
    全部状态: "All statuses", 全部分类: "All categories", "类型 / 来源": "Type / Source",
    目标进度: "Target Progress", "待审 / 漏洞": "Pending / Findings", "证据 / PoC": "Evidence / PoC",
    复审备注: "Review Note", 工具调用统计: "Tool Call Stats", "已提交 SRC": "Submitted to SRC",
    待人工复审: "Pending Manual Review", "加载中…": "Loading…", 暂无数据: "No data", 暂无记录: "No records",
    刷新实时数据: "Refresh Live Data", 保存配置: "Save Config", "保存中…": "Saving…",
    超时收口: "Timeout Sweep", 启动监听: "Start Listener", 生成载荷: "Generate Payload",
    审批通过: "Approve", 撤销审批: "Revoke Approval", 执行同步: "Run Sync",
    执行自主审批: "Run Auto-Approval", "当前筛选下暂无情报记录。": "No intel matches the current filter.",
    "当前筛选条件下暂无漏洞记录。": "No findings match the current filter.", 代理池暂无节点: "No proxy nodes.",
    暂无监听: "No listeners", 暂无配额策略: "No quota policies", 暂无调用记录: "No call records",
  },
  ru: {
    取消: "Отмена", 操作: "Действия", 刷新: "Обновить", 保存: "Сохранить", 删除: "Удалить", 清空: "Очистить",
    关闭: "Закрыть", 复制: "Копировать", 创建: "Создать", 提交: "Отправить", 确认: "Подтвердить", 搜索: "Поиск",
    全部: "Все", 全选: "Выбрать все", 返回: "Назад", 详情: "Детали", 编辑: "Редактировать", 暂停: "Пауза",
    启动: "Запуск", 停止: "Остановить", 恢复: "Возобновить", 安装: "Установить", 放行: "Разрешить", 拒绝: "Отклонить",
    复核: "Пересмотр", 轨迹: "Траектория", 状态: "Статус", 名称: "Название", 类型: "Тип", 时间: "Время",
    描述: "Описание", 任务: "Задача", 任务名称: "Название задачи", 命令: "Команда", 优先级: "Приоритет",
    等级: "Уровень", 漏洞标题与目标: "Уязвимость и цель", 证据等级: "Уровень доказательств",
    门禁核验依据: "Основание проверки", 全部任务: "Все задачи", 全部等级: "Все уровни",
    全部状态: "Все статусы", 全部分类: "Все категории", "类型 / 来源": "Тип / Источник",
    目标进度: "Прогресс цели", "待审 / 漏洞": "Ожидают / Находки", "证据 / PoC": "Доказательства / PoC",
    复审备注: "Примечание проверки", 工具调用统计: "Статистика инструментов", "已提交 SRC": "Отправлено в SRC",
    待人工复审: "Ожидает ручной проверки", "加载中…": "Загрузка…", 暂无数据: "Нет данных", 暂无记录: "Нет записей",
    刷新实时数据: "Обновить данные", 保存配置: "Сохранить настройки", "保存中…": "Сохранение…",
    超时收口: "Закрытие по таймауту", 启动监听: "Запустить прослушивание", 生成载荷: "Создать полезную нагрузку",
    审批通过: "Одобрить", 撤销审批: "Отозвать одобрение", 执行同步: "Запустить синхронизацию",
    执行自主审批: "Авто-одобрение", "当前筛选下暂无情报记录。": "Нет данных по текущему фильтру.",
    "当前筛选条件下暂无漏洞记录。": "Нет уязвимостей по текущему фильтру.", 代理池暂无节点: "Нет прокси-узлов.",
    暂无监听: "Нет прослушиваний", 暂无配额策略: "Нет квот", 暂无调用记录: "Нет вызовов",
  },
  ja: {
    取消: "キャンセル", 操作: "操作", 刷新: "更新", 保存: "保存", 删除: "削除", 清空: "クリア",
    关闭: "閉じる", 复制: "コピー", 创建: "作成", 提交: "送信", 确认: "確認", 搜索: "検索",
    全部: "すべて", 全选: "すべて選択", 返回: "戻る", 详情: "詳細", 编辑: "編集", 暂停: "一時停止",
    启动: "起動", 停止: "停止", 恢复: "再開", 安装: "インストール", 放行: "許可", 拒绝: "拒否",
    复核: "再確認", 轨迹: "履歴", 状态: "状態", 名称: "名前", 类型: "種類", 时间: "時刻",
    描述: "説明", 任务: "タスク", 任务名称: "タスク名", 命令: "コマンド", 优先级: "優先度",
    等级: "重要度", 漏洞标题与目标: "脆弱性と対象", 证据等级: "証拠レベル",
    门禁核验依据: "ゲート検証根拠", 全部任务: "すべてのタスク", 全部等级: "すべての重要度",
    全部状态: "すべての状態", 全部分类: "すべての分類", "类型 / 来源": "種類 / 出所",
    目标进度: "目標進捗", "待审 / 漏洞": "審査待ち / 脆弱性", "证据 / PoC": "証拠 / PoC",
    复审备注: "再確認メモ", 工具调用统计: "ツール呼び出し統計", "已提交 SRC": "SRC 提出済み",
    待人工复审: "人による再確認待ち", "加载中…": "読み込み中…", 暂无数据: "データなし", 暂无记录: "記録なし",
    刷新实时数据: "最新データを更新", 保存配置: "設定を保存", "保存中…": "保存中…",
    超时收口: "タイムアウト整理", 启动监听: "リスナー起動", 生成载荷: "ペイロード生成",
    审批通过: "承認", 撤销审批: "承認取消", 执行同步: "同期を実行",
    执行自主审批: "自動承認を実行", "当前筛选下暂无情报记录。": "現在のフィルタに一致する情報はありません。",
    "当前筛选条件下暂无漏洞记录。": "現在のフィルタに一致する脆弱性はありません。", 代理池暂无节点: "プロキシノードがありません。",
    暂无监听: "リスナーなし", 暂无配额策略: "クォータ設定なし", 暂无调用记录: "呼び出し記録なし",
  },
  ko: {
    取消: "취소", 操作: "작업", 刷新: "새로고침", 保存: "저장", 删除: "삭제", 清空: "비우기",
    关闭: "닫기", 复制: "복사", 创建: "생성", 提交: "제출", 确认: "확인", 搜索: "검색",
    全部: "전체", 全选: "전체 선택", 返回: "뒤로", 详情: "상세", 编辑: "편집", 暂停: "일시정지",
    启动: "시작", 停止: "중지", 恢复: "복원", 安装: "설치", 放行: "허용", 拒绝: "거부",
    复核: "재검토", 轨迹: "추적", 状态: "상태", 名称: "이름", 类型: "유형", 时间: "시간",
    描述: "설명", 任务: "작업", 任务名称: "작업 이름", 命令: "명령", 优先级: "우선순위",
    等级: "등급", 漏洞标题与目标: "취약점 및 대상", 证据等级: "증거 등급",
    门禁核验依据: "게이트 검증 근거", 全部任务: "모든 작업", 全部等级: "모든 등급",
    全部状态: "모든 상태", 全部分类: "모든 분류", "类型 / 来源": "유형 / 출처",
    目标进度: "대상 진행률", "待审 / 漏洞": "검토 대기 / 취약점", "证据 / PoC": "증거 / PoC",
    复审备注: "재검토 메모", 工具调用统计: "도구 호출 통계", "已提交 SRC": "SRC 제출됨",
    待人工复审: "수동 재검토 대기", "加载中…": "로딩 중…", 暂无数据: "데이터 없음", 暂无记录: "기록 없음",
    刷新实时数据: "실시간 데이터 새로고침", 保存配置: "설정 저장", "保存中…": "저장 중…",
    超时收口: "타임아웃 정리", 启动监听: "리스너 시작", 生成载荷: "페이로드 생성",
    审批通过: "승인", 撤销审批: "승인 취소", 执行同步: "동기화 실행",
    执行自主审批: "자동 승인 실행", "当前筛选下暂无情报记录。": "현재 필터에 일치하는 정보가 없습니다.",
    "当前筛选条件下暂无漏洞记录。": "현재 필터에 일치하는 취약점이 없습니다.", 代理池暂无节点: "프록시 노드가 없습니다.",
    暂无监听: "리스너 없음", 暂无配额策略: "할당량 정책 없음", 暂无调用记录: "호출 기록 없음",
  },
};
for (const loc of ["en", "ru", "ja", "ko"] as const) {
  Object.assign(DICT[loc], CORE_I18N[loc]);
}

const BIZ_I18N: Record<Exclude<Locale, "zh-CN">, Record<string, string>> = {
  en: {
    "方法": "Method", "状态码": "Status Code", "请求 URL": "Request URL", "证据角色": "Evidence Role",
    "绑定状态": "Binding", "摘要": "Summary", "全部方法": "All methods", "全部证据角色": "All evidence roles",
    "全部模式": "All modes", "运行中": "Running", "已创建": "Created", "已暂停": "Paused", "已停止": "Stopped",
    "已完成": "Completed", "已跳过": "Skipped", "成功": "Success", "失败": "Failed",
    "敏感泄露": "Sensitive Leak", "已绑定漏洞": "Bound to Finding", "刷新队列": "Refresh Queue",
    "审核": "Review", "编辑任务": "Edit Task", "漏洞描述": "Description", "原始请求": "Raw Request",
    "响应证据": "Response Evidence", "核定危险等级": "Assigned Severity", "复审状态": "Review Status",
    "等级与证据闸门": "Severity & Evidence Gate", "目标执行轨迹": "Target Execution Trace",
    "任务与范围状态": "Task & Scope Status", "实证 (proof)": "Evidence (proof)",
    "复验 (verification)": "Verification", "基线 (baseline)": "Baseline", "佐证 (supporting)": "Supporting",
    "导入工作区 JSONL": "Import Workspace JSONL", "清除结果": "Clear Results", "导入": "Import",
    "确认绑定证据": "Confirm Binding", "绑定到漏洞证据链": "Bind to Evidence Chain",
    "目标主机 / 标题": "Target Host / Title", "所属任务与机构": "Task & Organization",
    "评分 / 状态": "Score / Status", "学校 / 机构": "School / Org", "归属主体": "Owner",
    "硬骨头 (dead)": "Hard Target (dead)", "硬骨头与跳过总数": "Hard & Skipped Total",
    "已验证站点": "Verified Sites", "优先测绘引擎": "Preferred Engine", "最大推理轮次": "Max Reasoning Rounds",
    "全部记录": "All Records", "待人工审批": "Pending Approval", "已放行": "Approved", "已拒绝": "Denied",
    "拦截命令 / 工具": "Intercepted Command / Tool", "裁决级别": "Tier", "审批状态": "Approval Status",
    "审批操作": "Approval Actions", "范围定义": "Scope Definition", "护栏拦截项": "Guardrail Blocks",
    "范围规则": "Scope Rules", "保存配额": "Save Quota", "通道 Profile": "Channel Profile",
    "窗口(h)": "Window (h)", "上限": "Limit", "调用上限": "Max Calls", "新建 Skill": "New Skill",
    "方法论规则": "Methodology Rules", "测试手册": "Test Handbook", "实战蒸馏": "Field Distill",
    "绑定 Agent": "Bind Agent", "新建 Agent": "New Agent", "思考强度（Effort）": "Thinking Effort",
    "指定模型（可选）": "Model (optional)", "最大轮数（0=自适应）": "Max Rounds (0=auto)",
    "超时（秒）": "Timeout (s)", "独立提示词模式": "Independent Prompt Mode", "独立提示词": "Independent Prompt",
    "新建自定义 Agent": "New Custom Agent", "模式": "Mode", "端口（0=随机）": "Port (0=random)",
    "编码": "Encoding", "回调 Host": "Callback Host", "回调端口": "Callback Port",
    "回连监听": "OOB Listener", "回连会话与命令台": "OOB Sessions & Console",
    "通知队列（outbox）": "Notification Queue (outbox)",
  },
  ru: {
    "方法": "Метод", "状态码": "Код статуса", "请求 URL": "URL запроса", "证据角色": "Роль доказательства",
    "绑定状态": "Привязка", "摘要": "Сводка", "全部方法": "Все методы", "全部证据角色": "Все роли",
    "全部模式": "Все режимы", "运行中": "Работает", "已创建": "Создано", "已暂停": "Пауза", "已停止": "Остановлено",
    "已完成": "Завершено", "已跳过": "Пропущено", "成功": "Успех", "失败": "Ошибка",
    "敏感泄露": "Утечка данных", "已绑定漏洞": "Привязано", "刷新队列": "Обновить очередь",
    "审核": "Проверка", "编辑任务": "Изменить задачу", "漏洞描述": "Описание", "原始请求": "Исходный запрос",
    "响应证据": "Доказательство ответа", "核定危险等级": "Уровень опасности", "复审状态": "Статус проверки",
    "等级与证据闸门": "Уровень и шлюз доказательств", "目标执行轨迹": "Траектория цели",
    "任务与范围状态": "Статус задачи и охвата", "实证 (proof)": "Доказательство (proof)",
    "复验 (verification)": "Проверка (verification)", "基线 (baseline)": "Базовая линия (baseline)",
    "佐证 (supporting)": "Подтверждение (supporting)", "导入工作区 JSONL": "Импорт JSONL",
    "清除结果": "Очистить результаты", "导入": "Импорт", "确认绑定证据": "Подтвердить привязку",
    "绑定到漏洞证据链": "Привязать к доказательствам", "目标主机 / 标题": "Узел / заголовок",
    "所属任务与机构": "Задача и организация", "评分 / 状态": "Оценка / статус",
    "学校 / 机构": "Учебное заведение / орг.", "归属主体": "Владелец", "硬骨头 (dead)": "Сложная цель (dead)",
    "硬骨头与跳过总数": "Сложные и пропущенные", "已验证站点": "Проверенные сайты",
    "优先测绘引擎": "Предпочитаемый движок", "最大推理轮次": "Макс. раундов",
    "全部记录": "Все записи", "待人工审批": "Ожидает одобрения", "已放行": "Одобрено", "已拒绝": "Отклонено",
    "拦截命令 / 工具": "Перехваченная команда / инструмент", "裁决级别": "Уровень", "审批状态": "Статус согласования",
    "审批操作": "Действия", "范围定义": "Определение охвата", "护栏拦截项": "Блокировки защиты",
    "范围规则": "Правила охвата", "保存配额": "Сохранить квоту", "通道 Profile": "Профиль канала",
    "窗口(h)": "Окно (ч)", "上限": "Лимит", "调用上限": "Макс. вызовов", "新建 Skill": "Новый навык",
    "方法论规则": "Правила методики", "测试手册": "Руководство", "实战蒸馏": "Практический опыт",
    "绑定 Agent": "Привязать агента", "新建 Agent": "Новый агент", "思考强度（Effort）": "Усилие мышления",
    "指定模型（可选）": "Модель (необязательно)", "最大轮数（0=自适应）": "Макс. раундов (0=авто)",
    "超时（秒）": "Таймаут (с)", "独立提示词模式": "Отдельный промпт", "独立提示词": "Отдельный промпт",
    "新建自定义 Agent": "Новый агент", "模式": "Режим", "端口（0=随机）": "Порт (0=случайный)",
    "编码": "Кодировка", "回调 Host": "Хост обратного вызова", "回调端口": "Порт обратного вызова",
    "回连监听": "Обратное прослушивание", "回连会话与命令台": "Сессии OOB и консоль",
    "通知队列（outbox）": "Очередь уведомлений (outbox)",
  },
  ja: {
    "方法": "メソッド", "状态码": "ステータスコード", "请求 URL": "リクエスト URL", "证据角色": "証拠ロール",
    "绑定状态": "紐付け状態", "摘要": "概要", "全部方法": "すべてのメソッド", "全部证据角色": "すべての証拠ロール",
    "全部模式": "すべてのモード", "运行中": "実行中", "已创建": "作成済み", "已暂停": "一時停止", "已停止": "停止済み",
    "已完成": "完了", "已跳过": "スキップ", "成功": "成功", "失败": "失敗",
    "敏感泄露": "機密漏洩", "已绑定漏洞": "脆弱性に紐付け済み", "刷新队列": "キューを更新",
    "审核": "審査", "编辑任务": "タスク編集", "漏洞描述": "説明", "原始请求": "元のリクエスト",
    "响应证据": "レスポンス証拠", "核定危险等级": "危険度", "复审状态": "再確認状態",
    "等级与证据闸门": "重要度と証拠ゲート", "目标执行轨迹": "実行履歴",
    "任务与范围状态": "タスクと範囲の状態", "实证 (proof)": "証拠 (proof)",
    "复验 (verification)": "再検証 (verification)", "基线 (baseline)": "ベースライン (baseline)",
    "佐证 (supporting)": "補助 (supporting)", "导入工作区 JSONL": "JSONL をインポート",
    "清除结果": "結果をクリア", "导入": "インポート", "确认绑定证据": "紐付けを確認",
    "绑定到漏洞证据链": "証拠チェーンに紐付け", "目标主机 / 标题": "対象ホスト / タイトル",
    "所属任务与机构": "タスクと組織", "评分 / 状态": "スコア / 状態",
    "学校 / 机构": "学校 / 組織", "归属主体": "帰属主体", "硬骨头 (dead)": "難関 (dead)",
    "硬骨头与跳过总数": "難関とスキップ合計", "已验证站点": "検証済みサイト",
    "优先测绘引擎": "優先測絵エンジン", "最大推理轮次": "最大推論ラウンド",
    "全部记录": "すべての記録", "待人工审批": "人手承認待ち", "已放行": "許可済み", "已拒绝": "拒否済み",
    "拦截命令 / 工具": "傍受コマンド / ツール", "裁决级别": "判定レベル", "审批状态": "承認状態",
    "审批操作": "承認操作", "范围定义": "範囲定義", "护栏拦截项": "ガードレール項目",
    "范围规则": "範囲ルール", "保存配额": "クォータを保存", "通道 Profile": "チャネル Profile",
    "窗口(h)": "時間窓(h)", "上限": "上限", "调用上限": "呼び出し上限", "新建 Skill": "新規 Skill",
    "方法论规则": "方法論ルール", "测试手册": "テストハンドブック", "实战蒸馏": "実戦蒸留",
    "绑定 Agent": "Agent を紐付け", "新建 Agent": "新規 Agent", "思考强度（Effort）": "思考強度",
    "指定模型（可选）": "モデル指定（任意）", "最大轮数（0=自适应）": "最大ラウンド（0=自動）",
    "超时（秒）": "タイムアウト（秒）", "独立提示词模式": "独立プロンプト", "独立提示词": "独立プロンプト",
    "新建自定义 Agent": "カスタム Agent 作成", "模式": "モード", "端口（0=随机）": "ポート（0=ランダム）",
    "编码": "エンコード", "回调 Host": "コールバック Host", "回调端口": "コールバックポート",
    "回连监听": "リバースリスナー", "回连会话与命令台": "セッションとコマンド台",
    "通知队列（outbox）": "通知キュー（outbox）",
  },
  ko: {
    "方法": "메서드", "状态码": "상태 코드", "请求 URL": "요청 URL", "证据角色": "증거 역할",
    "绑定状态": "바인딩 상태", "摘要": "요약", "全部方法": "모든 메서드", "全部证据角色": "모든 증거 역할",
    "全部模式": "모든 모드", "运行中": "실행 중", "已创建": "생성됨", "已暂停": "일시정지", "已停止": "중지됨",
    "已完成": "완료", "已跳过": "건너뜀", "成功": "성공", "失败": "실패",
    "敏感泄露": "민감 정보 유출", "已绑定漏洞": "취약점 연결됨", "刷新队列": "큐 새로고침",
    "审核": "검토", "编辑任务": "작업 편집", "漏洞描述": "설명", "原始请求": "원시 요청",
    "响应证据": "응답 증거", "核定危险等级": "위험 등급", "复审状态": "재검토 상태",
    "等级与证据闸门": "등급 및 증거 게이트", "目标执行轨迹": "대상 실행 추적",
    "任务与范围状态": "작업 및 범위 상태", "实证 (proof)": "증거 (proof)",
    "复验 (verification)": "재검증 (verification)", "基线 (baseline)": "기준선 (baseline)",
    "佐证 (supporting)": "보조 (supporting)", "导入工作区 JSONL": "작업공간 JSONL 가져오기",
    "清除结果": "결과 지우기", "导入": "가져오기", "确认绑定证据": "증거 바인딩 확인",
    "绑定到漏洞证据链": "증거 체인에 바인딩", "目标主机 / 标题": "대상 호스트 / 제목",
    "所属任务与机构": "작업 및 기관", "评分 / 状态": "점수 / 상태",
    "学校 / 机构": "학교 / 기관", "归属主体": "소유 주체", "硬骨头 (dead)": "난도 목표 (dead)",
    "硬骨头与跳过总数": "난도 및 건너뜀 합계", "已验证站点": "검증된 사이트",
    "优先测绘引擎": "우선 매핑 엔진", "最大推理轮次": "최대 추론 라운드",
    "全部记录": "모든 기록", "待人工审批": "수동 승인 대기", "已放行": "승인됨", "已拒绝": "거부됨",
    "拦截命令 / 工具": "차단 명령 / 도구", "裁决级别": "판정 등급", "审批状态": "승인 상태",
    "审批操作": "승인 작업", "范围定义": "범위 정의", "护栏拦截项": "가드레일 차단 항목",
    "范围规则": "범위 규칙", "保存配额": "할당량 저장", "通道 Profile": "채널 Profile",
    "窗口(h)": "시간창(h)", "上限": "상한", "调用上限": "호출 상한", "新建 Skill": "새 Skill",
    "方法论规则": "방법론 규칙", "测试手册": "테스트 핸드북", "实战蒸馏": "실전 증류",
    "绑定 Agent": "Agent 연결", "新建 Agent": "새 Agent", "思考强度（Effort）": "사고 강도",
    "指定模型（可选）": "모델 지정(선택)", "最大轮数（0=自适应）": "최대 라운드(0=자동)",
    "超时（秒）": "타임아웃(초)", "独立提示词模式": "독립 프롬프트 모드", "独立提示词": "독립 프롬프트",
    "新建自定义 Agent": "사용자 정의 Agent 생성", "模式": "모드", "端口（0=随机）": "포트(0=랜덤)",
    "编码": "인코딩", "回调 Host": "콜백 Host", "回调端口": "콜백 포트",
    "回连监听": "역연결 리스너", "回连会话与命令台": "역연결 세션 및 명령 콘솔",
    "通知队列（outbox）": "알림 큐(outbox)",
  },
};
for (const loc of ["en", "ru", "ja", "ko"] as const) {
  Object.assign(DICT[loc], BIZ_I18N[loc]);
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

function translateLeaf(t: (text: string) => string, s: string): string {
  const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(s);
  if (!m || !m[2]) return s;
  const tr = t(m[2]);
  return tr === m[2] ? s : m[1] + tr + m[3];
}

export function translateChildren(t: (text: string) => string, children: React.ReactNode): React.ReactNode {
  if (typeof children === "string") return translateLeaf(t, children);
  if (Array.isArray(children)) {
    let changed = false;
    const out = children.map((c) => {
      if (typeof c !== "string") return c;
      const tr = translateLeaf(t, c);
      if (tr !== c) changed = true;
      return tr;
    });
    return changed ? out : children;
  }
  return children;
}

/** 基础 UI 组件用：自动翻译直接文本子节点（命中字典才替换，动态数据保持原样）。 */
export function useTChildren(): (children: React.ReactNode) => React.ReactNode {
  const t = useT();
  return (children: React.ReactNode) => translateChildren(t, children);
}
