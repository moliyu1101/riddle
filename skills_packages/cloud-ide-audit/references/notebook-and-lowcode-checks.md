# 云 IDE / Notebook 只读验证清单

## Jupyter / JupyterLab
- `GET /api/status`（匿名可达？）→ 200 且带 kernels 信息即暴露
- `GET /api/sessions`、`GET /api/kernels`：列出他人会话/内核
- `POST /api/kernels` 创建内核后通过 websocket 执行代码（授权靶场可用，产出随机标记证明执行）

## n8n / Dify / Flowise
- n8n：`GET /rest/settings`（版本/功能开关）、`GET /rest/workflows`（未授权=工作流泄露）、
  `GET /rest/credentials`（仅确认存在/数量）
- Dify：`GET /console/api/setup`（返回未初始化时暴露安装态）、`GET /v1/models`（模型端点）
- Flowise：`GET /api/v1/chatflows`、`GET /api/v1/credentials`

## 判定
- 能读取他人 notebook / 凭据元数据 / 工作流内容 = 高危；
- 仅版本号/登录页 = 线索，不提交 finding。
