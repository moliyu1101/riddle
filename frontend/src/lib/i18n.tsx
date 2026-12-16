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
