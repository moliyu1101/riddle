# API 网关路由与鉴权差异核验

- 对比 `/api/v1/admin/*` 与 `/api/v2/admin/*`、末尾斜杠、Content-Type 切换（JSON vs Form）的网关放行一致性。
- 检查 `X-Original-URL`、`X-Rewrite-URL` 及路径分号参数在反向代理与后端框架间的解析差异。
