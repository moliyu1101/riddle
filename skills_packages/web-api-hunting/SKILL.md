---
name: web-api-hunting
title: Web 与 REST/GraphQL 接口深挖
description: 面向现代前后端分离站点、Swagger/OpenAPI 与微服务网关的鉴权绕过、越权与注入系统化打法。
tags: [web, api, idor, auth]
---

# Web 与 API 接口深挖执行手册

## 1. 入口契约与路由还原
- 优先盘点前端构建产物（JS Chunk / `.js.map`）与 `/v2/api-docs`、`/v3/api-docs`、`/swagger.json`、`/graphql`。
- 发现新接口立即通过 `upsert_assets` 写入双图，再按鉴权层级分组核验。

## 2. 深入参考子手册
- 对象级与功能级越权核验细则：调用 `read_skill(skill_name='web-api-hunting', file_path='references/idor-checklist.md')`
- 参数注入与网关绕过矩阵：调用 `read_skill(skill_name='web-api-hunting', file_path='references/gateway-bypass.md')`
