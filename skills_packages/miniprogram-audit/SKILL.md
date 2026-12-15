---
name: miniprogram-audit
title: 微信小程序解包与后端鉴权审计
description: 针对 .wxapkg 解包还原的页面路由、云函数、OpenID 换绑与泄漏密钥执行后端实证。
tags: [miniprogram, wxapkg, cloud, idor]
---

# 微信小程序联动后端渗透指南

1. 检查解包提取出的所有 `/wxapi/*`、`/miniapp/*` 接口是否允许仅凭前端可控 `openid`、`unionid` 或 `phone` 参数直接查询/修改用户资料。
2. 检查前端包是否硬编码对象存储 STS/AKSK、地图或支付商户密钥（详见 `references/session-and-keys.md`）。
