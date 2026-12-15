---
name: whitebox-code-review
title: 白盒源码污点追踪与黑盒实证
description: 从挂载源码包定位鉴权过滤器缺口与高危 Sink，构造最小无害请求在线验证可达性。
tags: [whitebox, sast, code-audit]
---

# 白盒线索驱动黑盒实证规范

1. 先检查全局拦截器/Middleware 放行规则（`excludePathPatterns`、正则路径前缀匹配缺陷）。
2. 静态源码命中仅作为高置信度假设，必须通过线上 HTTP/OOB 请求拿到真实执行回执才可提交漏洞。
