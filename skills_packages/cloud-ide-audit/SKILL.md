---
name: cloud-ide-audit
title: 云 IDE / Notebook / AI 助手平台安全审计
description: Jupyter、云 IDE、低代码/工作流平台（n8n/Dify/Flowise）与 AI 代码助手的未授权、凭据泄露与命令执行面检查。
tags: [cloud-ide, jupyter, notebook, n8n, dify, flowise, llm]
---

# 云 IDE / Notebook / 低代码平台审计手册

## 1. 目标与边界
- 仅对授权平台做只读/最小验证；不触发大规模构建、删除或持久化操作。
- 重点：未授权访问、配置/环境变量凭据泄露、终端/代码执行面暴露、跨用户工作区越权。

## 2. 常见入口
| 平台 | 端口 | 关键路径 |
|---|---|---|
| Jupyter / JupyterLab | 8888 | `/api/kernels`、`/api/sessions`、`/tree`、`/lab`（token 或匿名） |
| JupyterHub | 8000 | `/hub/api/users`、`/user/<name>/api/kernels` |
| Code-Server (VSCode) | 8080 | `/healthz`、`/api/v1`、`/login` |
| n8n | 5678 | `/rest/settings`、`/rest/workflows`、`/rest/credentials` |
| Dify | 80/5001 | `/console/api/setup`、`/api/apps`、`/v1/models` |
| Flowise | 3001 | `/api/v1/chatflows`、`/api/v1/credentials` |
| Gradio | 7860 | `/config`、`/gradio_api/info` |
| Open WebUI | 3000 | `/api/config`、`/api/v1/auths/` |

## 3. 验证点
1. 匿名创建/列出 kernel/session：能列他人 notebook 或执行代码即高危（`id` 输出或随机标记）。
2. 环境变量/凭据泄露：`/rest/credentials`（n8n）、Dify setup 未初始化可接管管理员。
3. 代码执行面：Jupyter kernel execute API 调用 `echo <marker>` 并返回输出（配合 OOB 验证出网）。
4. 工作区越权：遍历 session id 读他人笔记本内容。

## 4. 深度参考
- `references/notebook-and-lowcode-checks.md`
