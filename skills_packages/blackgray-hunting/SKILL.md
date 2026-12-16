---
name: blackgray-hunting
title: 黑灰产与恶意基础设施挖掘
description: 面向黑灰产站点、发卡/接码/赌博/色情/诈骗平台与 C2 基础设施的授权取证与危害验证方法。
tags: [blackgray, fraud, infrastructure, c2, phishing]
---

# 黑灰产与恶意基础设施挖掘手册

## 0. 边界
- 仅对执法/研究/授权项目范围内的站点开展只读取证；不参与任何黑灰产交易与资金往来。
- 不进行 DDoS、不下载/传播违法内容、不接触真实受害者数据；取证样本脱敏截断。

## 1. 常见目标类型
- 发卡平台、接码平台、改机工具站、钓鱼站点、赌博/色情/诈骗站、刷单/跑分平台、
  C2/远控面板（Cobalt Strike/Behinder/Godzilla/冰蝎变种）、暗网镜像代理。

## 2. 只读取证点
- 面板登录接口未授权/默认口令/已知 CVE 指纹（如 Behinder/Godzilla 特征路径与加密流量体）。
- 站点暴露的 `.git`/备份/数据库文件、可枚举的订单号/卡密接口（仅证明存在与数量，不批量拉取）。
- 前端 JS 中硬编码的支付商户号、Telegram Bot Token、对象存储 AK/SK。
- 同源/同证书/同 favicon 指纹聚类出同团伙资产（写入全局资产图）。

## 3. 证据纪律
- 保留 URL、响应片段（脱敏）、时间；不落库真实卡密/手机号/收款账号。
- 涉及被害人数据的场景仅统计数量与字段名，不保存内容。

## 4. 深度参考
- `references/blackgray-evidence-checklist.md`
