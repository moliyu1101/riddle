---
name: threat-modeling
title: 威胁建模与攻击面规划
description: 在任务开始阶段快速建立资产×威胁面×攻击路径的结构化威胁模型，指导优先级排序。
tags: [threat-model, recon, planning, attack-surface]
---

# 威胁建模与攻击面规划手册

## 1. 目标
把「一句话目标」拆成可验证的威胁面清单，避免无方向扫描。

## 2. 模型要素
- **资产**：域名/子域/IP/应用/服务/API/账号体系/供应链。
- **入口**：登录、注册、API、上传、Webhook、管理后台、第三方集成。
- **威胁面**：未授权访问、越权（IDOR/BFLA）、注入、上传、SSRF、认证绕过、
  业务逻辑、配置暴露、密钥泄露、供应链。
- **安全控制现状**：WAF、SSO、鉴权、验证码、限流。

## 3. 输出模板
```
目标：...
关键资产：...
高价值入口（按优先级）：1) ... 2) ...
假设与待验证威胁面：...
首批意图：recon → js_contract → unauth_exposure → auth_idor → ...
```

## 4. 深度参考
- `references/threat-model-template.md`
