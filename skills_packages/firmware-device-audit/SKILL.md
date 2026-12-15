---
name: firmware-device-audit
title: 固件与网络设备管理面复现验证
description: 结合固件解包提取的嵌入式 Web 服务、CGI/Lua/GoAhead 路由与风险汇点，对已确认范围设备执行漏洞复现。
tags: [firmware, iot, network-device, rce]
---

# 固件与网络设备管理面验证指南

1. 严格仅对用户已勾选确认纳入任务白名单（`allowed_hosts`）的设备地址发包。
2. 优先验证逆向提取出的免鉴权诊断/导出路径（如 `/cgi-bin/*.cgi`、`/goform/*`、`/boafrm/*`、`/api/system/*`）。
3. 对疑似无回显命令执行或 SSRF 汇点，调用 `oob_generate_token` 生成回连地址后发送无害回连探测并调用 `oob_check` 机械核验。
4. 细分汇点模式见 `references/embedded-web-sinks.md`。
