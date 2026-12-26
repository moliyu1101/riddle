import assert from "node:assert/strict";
import test from "node:test";

import { cleanDirectiveText, groupStepsIntoTurns } from "./session-turns.ts";

test("filters llm_round_start and worker_start noise", () => {
  const turns = groupStepsIntoTurns([
    {
      id: "1",
      step_type: "milestone",
      kind: "worker_start",
      agent: "worker",
      level: "info",
      title: "worker_start",
      summary: "",
      detail: "",
      tool_name: "",
      finding_id: "",
      ts: "2026-12-26T11:00:00+08:00",
    },
    {
      id: "2",
      step_type: "milestone",
      kind: "llm_round_start",
      agent: "worker",
      level: "info",
      title: "llm_round_start",
      summary: "",
      detail: "",
      tool_name: "",
      finding_id: "",
      ts: "2026-12-26T11:00:01+08:00",
    },
  ]);
  assert.equal(turns.length, 0);
});

test("groups thoughts and tool calls into collapsible assistant turn and surfaces directive + reply", () => {
  const turns = groupStepsIntoTurns(
    [
      {
        id: "t1",
        step_type: "thought",
        kind: "worker_thought",
        agent: "worker",
        level: "info",
        title: "思考推理",
        summary: "分析登录接口",
        detail: "先探测 /api/login 是否存在越权与未授权接口。",
        tool_name: "",
        finding_id: "",
        round: 1,
        ts: "2026-12-26T11:01:00+08:00",
      },
      {
        id: "tool1",
        step_type: "tool_use",
        kind: "tool_http",
        agent: "worker",
        level: "info",
        title: "http · GET https://example.com/api/login",
        summary: "GET /api/login",
        detail: "HTTP 200",
        tool_name: "http",
        finding_id: "",
        ts: "2026-12-26T11:01:02+08:00",
      },
      {
        id: "d1",
        step_type: "directive",
        kind: "worker_directive",
        agent: "worker",
        level: "info",
        title: "人工实时干预指令",
        summary: "人工指令: 怎么样了",
        detail: "人工指令: 怎么样了",
        tool_name: "",
        finding_id: "",
        ts: "2026-12-26T11:01:10+08:00",
      },
      {
        id: "r1",
        step_type: "assistant",
        kind: "worker_reply",
        agent: "worker",
        level: "info",
        title: "实时回复",
        summary: "目前第 2 轮",
        detail: "目前正在第 2 轮探测，暂未发现高危漏洞，下一步核验后台接口。",
        tool_name: "",
        finding_id: "",
        ts: "2026-12-26T11:01:11+08:00",
      },
    ],
    true,
  );

  assert.equal(turns.length, 3);
  assert.equal(turns[0].kind, "assistant");
  assert.equal(turns[0].processSteps.length, 2);
  assert.match(turns[0].replyText, /未授权接口/);

  assert.equal(turns[1].kind, "user");
  assert.equal(turns[1].text, "怎么样了");

  assert.equal(turns[2].kind, "assistant");
  assert.match(turns[2].replyText, /第 2 轮探测/);
  assert.equal(turns[2].isActive, true);
});

test("cleans directive prefix and preserves finding card inside assistant turn", () => {
  assert.equal(cleanDirectiveText("人工指令: 优先打越权"), "优先打越权");
  const turns = groupStepsIntoTurns([
    {
      id: "f1",
      step_type: "finding",
      kind: "finding_submitted",
      agent: "worker",
      level: "info",
      title: "[高危] 越权访问",
      summary: "idor · https://example.com/api/users/1",
      detail: "详情",
      tool_name: "submit_finding",
      finding_id: "finding_abc",
      ts: "2026-12-26T11:05:00+08:00",
    },
  ]);
  assert.equal(turns.length, 1);
  assert.equal(turns[0].kind, "assistant");
  assert.equal(turns[0].findings.length, 1);
  assert.equal(turns[0].findings[0].finding_id, "finding_abc");
});
