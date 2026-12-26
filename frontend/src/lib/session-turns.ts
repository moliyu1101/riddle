export interface SessionStepLike {
  id: string;
  step_type: string;
  kind: string;
  agent: string;
  level: string;
  title: string;
  summary: string;
  detail: string;
  tool_name: string;
  finding_id: string;
  round?: number | null;
  ts: string;
}

export interface UserConversationTurn {
  kind: "user";
  id: string;
  text: string;
  ts: string;
}

export interface AssistantConversationTurn<T extends SessionStepLike = SessionStepLike> {
  kind: "assistant";
  id: string;
  agent: string;
  ts: string;
  replyText: string;
  summaryText: string;
  processSteps: T[];
  findings: T[];
  errors: T[];
  isActive: boolean;
}

export type ConversationTurn<T extends SessionStepLike = SessionStepLike> =
  | UserConversationTurn
  | AssistantConversationTurn<T>;

export const SESSION_NOISE_KINDS = new Set([
  "llm_round_start",
  "worker_start",
  "worker_heartbeat",
]);

export function cleanDirectiveText(raw: string): string {
  const s = String(raw || "").trim();
  return s.replace(/^人工(?:实时干预)?指令\s*[:：]\s*/u, "").trim() || s;
}

export function summarizeProcessSteps<T extends SessionStepLike>(steps: T[]): string {
  if (!steps.length) return "";
  const thoughts = steps.filter((s) => s.step_type === "thought").length;
  const tools = steps.filter((s) => s.step_type === "tool_use").length;
  const milestones = steps.filter((s) => s.step_type === "milestone").length;
  const parts: string[] = [];
  if (thoughts > 0) parts.push(`${thoughts} 次思考`);
  if (tools > 0) parts.push(`${tools} 次工具调用`);
  if (milestones > 0 && parts.length === 0) parts.push(`${milestones} 条进度记录`);
  return `执行过程 ${steps.length} 步` + (parts.length > 0 ? `（${parts.join(" · ")}）` : "");
}

function makeAssistantTurn<T extends SessionStepLike>(seed: T): AssistantConversationTurn<T> {
  return {
    kind: "assistant",
    id: `turn_${seed.id}`,
    agent: seed.agent || "worker",
    ts: seed.ts || "",
    replyText: "",
    summaryText: "",
    processSteps: [],
    findings: [],
    errors: [],
    isActive: false,
  };
}

function finalizeAssistantTurn<T extends SessionStepLike>(turn: AssistantConversationTurn<T>): void {
  if (turn.replyText) {
    turn.summaryText = summarizeProcessSteps(turn.processSteps);
    return;
  }
  // Without an explicit assistant reply, elevate the latest meaningful thought
  // so users see crisp conversational takeaways instead of raw tool event dumps.
  for (let i = turn.processSteps.length - 1; i >= 0; i -= 1) {
    const st = turn.processSteps[i];
    if (st.step_type === "thought") {
      const txt = String(st.detail || st.summary || "").trim();
      if (txt && txt.length >= 6) {
        turn.replyText = txt;
        break;
      }
    }
  }
  turn.summaryText = summarizeProcessSteps(turn.processSteps);
}

/**
 * Group raw session step events into Pojun-style conversational turns:
 * - Drops scheduling noise (`llm_round_start`, `worker_start`, `worker_heartbeat`)
 * - Renders `directive` events as right-aligned user bubbles
 * - Groups consecutive thoughts/tools/milestones into a collapsible execution drawer
 * - Surfaces explicit `assistant` replies and `finding` cards prominently
 */
export function groupStepsIntoTurns<T extends SessionStepLike>(
  steps: T[],
  isRunning = false,
): ConversationTurn<T>[] {
  const turns: ConversationTurn<T>[] = [];
  let current: AssistantConversationTurn<T> | null = null;

  const flushCurrent = () => {
    if (!current) return;
    const hasContent =
      Boolean(current.replyText) ||
      current.processSteps.length > 0 ||
      current.findings.length > 0 ||
      current.errors.length > 0;
    if (hasContent) {
      finalizeAssistantTurn(current);
      turns.push(current);
    }
    current = null;
  };

  for (const step of steps || []) {
    if (!step) continue;
    if (SESSION_NOISE_KINDS.has(String(step.kind || ""))) continue;

    if (step.step_type === "directive") {
      flushCurrent();
      const raw = step.detail || step.summary || step.title || "";
      turns.push({
        kind: "user",
        id: `user_${step.id}`,
        text: cleanDirectiveText(raw),
        ts: step.ts || "",
      });
      continue;
    }

    if (step.step_type === "assistant") {
      const reply = String(step.detail || step.summary || "").trim();
      if (!reply) continue;
      if (!current) {
        current = makeAssistantTurn(step);
      } else if (current.replyText) {
        flushCurrent();
        current = makeAssistantTurn(step);
      }
      current.replyText = reply;
      if (step.ts) current.ts = step.ts;
      flushCurrent();
      continue;
    }

    if (!current) {
      current = makeAssistantTurn(step);
    }
    if (step.ts) current.ts = step.ts;

    if (step.step_type === "finding") {
      current.findings.push(step);
    } else if (step.step_type === "error") {
      current.errors.push(step);
      current.processSteps.push(step);
    } else {
      current.processSteps.push(step);
    }
  }

  flushCurrent();

  if (isRunning && turns.length > 0) {
    const last = turns[turns.length - 1];
    if (last.kind === "assistant") {
      last.isActive = true;
    }
  }

  return turns;
}
