# 常见 AI/LLM 服务暴露面速查

| 服务 | 默认端口 | 只读/未授权确认路径 |
|---|---|---|
| Ollama | 11434 | `GET /api/tags`（模型列表）；未授权即有模型清单 |
| vLLM (OpenAI 兼容) | 8000 | `GET /v1/models`；`POST /v1/chat/completions` 无鉴权可调用 |
| LocalAI | 8080 | `GET /v1/models` |
| LM Studio | 1234 | `GET /v1/models` |
| Open WebUI | 3000 | `/api/config`、`/api/v1/auths/` |
| Gradio | 7860 | `/config`、`/gradio_api/info` |
| Dify | 5001/80 | `/console/api/setup`（未初始化则暴露安装态）、`/v1/models` |
| FastGPT | 3000 | `/api/system/getInitData` |
| Flowise | 3001 | `/api/v1/chatflows` |
| n8n | 5678 | `/rest/settings`、`/rest/workflows` |
| Jupyter | 8888 | `/api/kernels`（需 token；匿名 200 = 高危） |

## 判定与降级
- `/v1/models` 匿名可列 → 中危「模型端点未授权暴露」（证据：状态码 200 + 模型名）。
- 匿名**可推理**（`/v1/chat/completions` 或 `/api/generate` 成功返回）→ 高危「算力滥用/成本攻击」，需附请求+响应与一次调用耗时/返回内容。
- 只握手端口开放（无响应体）→ 仅线索。
