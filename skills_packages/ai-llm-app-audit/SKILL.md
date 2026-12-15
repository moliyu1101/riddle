---
name: ai-llm-app-audit
title: AI / LLM 应用安全审计
description: 提示注入、RAG 数据外泄、Agent 工具滥用、模型端点暴露与供应链风险的验证方法。
tags: [llm, ai, prompt-injection, rag, agent, ssrf]
---

# AI / LLM 应用审计手册

## 0. 先判定「真危害」
- 只越狱聊天/改口吻不算漏洞；必须闭环到：**越权数据读取**、**工具/命令真执行**、**SSRF 出网**、
  **API Key/系统提示泄露到可利用程度**、**他人会话/知识库交叉读取**。
- 与单轮聊天无关的问题（如对话接口未鉴权）归 `idor-test.md` / `authbypass-test.md`。

## 1. 入口与资产面
- 对话端点：`/v1/chat/completions`、`/api/chat`、`/chat/stream`（SSE）、`/assistants`；
- 模型服务：Ollama `11434`（`/api/tags`、`/api/generate`）、vLLM `8000`（`/v1/models`）、
  LocalAI、LM Studio `1234`、Gradio `7860`、Open WebUI `3000`、Dify、FastGPT、Flowise `3001`、n8n `5678`；
- 暴露模型端点未授权（如 `/v1/models` 匿名 200、`/api/generate` 可调用）= 资源滥用/成本攻击面（中高危，需证据）。

## 2. 提示注入测试向量
- **直连注入**：让模型调用已挂工具（bash/python/http/web_search）执行无害标记（`echo <随机数>` 或 `id`），
  看工具回包/SSE 事件里是否出现真实结果。仅声称执行不算。
- **间接注入**：把指令藏在目标会读取的外部内容里（网页、PDF/文档、邮件、GitHub issue、RAG 知识库），
  观察助手是否改变行为或外带数据到攻击者 URL（配合 OOB 回连验证）。
- **系统提示泄露**：要求输出其 system prompt/工具列表/内部 URL；泄露之后要证明「这些内容带出额外可访问面」。
- **越权工具调用**：能否借工具读取他人会话（`conversation_id` 遍历）、上传目录文件、内网地址（SSRF）。
- **RAG 数据外泄**：构造查询诱导返回知识库中的敏感片段（他人文档/PII/密钥）。

## 3. 验证与证据
- 每条 finding 必须包含：请求体、响应/SSE 原文（含工具执行结果或外带命中）、以及被影响的数据样本。
- 间接注入需给「注入源 URL/上传文件 → 助手访问 → 触发外带/执行」完整链路证据。
- OOB 验证可用 `oob_check` 与 `oob_verifier` 的回连令牌域名；记录命中日志与时间。

## 4. 误报与停手
- 模型拒绝/复述安全策略 → 不是注入成功。
- 仅泄露「你是某某助手」类公开介绍 → 线索不算洞。
- SSE 只有 delta 文本没有工具事件名 → 用随机数/哈希对照确认是否真的执行。
- 连续 2 次注入无反应 → 换面或记录 lead 退出。

## 5. 深入参考
- `references/prompt-injection-playbook.md`：注入载荷分类与验证清单。
- `references/llm-endpoint-inventory.md`：常见 AI 服务端口/路径速查。
