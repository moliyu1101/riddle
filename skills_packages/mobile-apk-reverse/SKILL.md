---
name: mobile-apk-reverse
title: 移动 APP 客户端解包与服务端联动
description: 从 Android APK 逆向提取 BaseURL、隐藏网关、签名算法与硬编码凭据，联动服务端接口挖掘。
tags: [mobile, apk, reverse, api]
---

# 移动 APP 逆向联动服务端挖掘指南

1. 逆向智能体已完成 `.apk` 字节级字符串池与 Manifest 提取，所有服务端域名已入队。
2. 重点核查客户端专有网关（如 `app-api.*`、`mobile-gw.*`）是否缺少 Web 端同等级的会话与图形验证码校验。
3. 若接口存在 `sign` / `timestamp` 校验，可查阅 `references/signing-analysis.md` 定位客户端摘要拼接规则。
