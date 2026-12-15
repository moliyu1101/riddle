---
name: osint-recon
title: OSINT 信息收集与资产拓展
description: 通过搜索引擎、证书透明、代码托管、云存储与历史快照等公开来源收集目标组织资产与泄露线索。
tags: [osint, recon, subdomain, github, certificate, leak]
---

# OSINT 信息收集与资产拓展手册

## 0. 边界
- 仅使用公开来源信息；不访问/探测未授权内网地址。
- 收集到的资产须经授权范围确认（scope candidates / 自动准入策略）后才进入主动测试。

## 1. 来源与手法
- **子域/资产**：证书透明度（crt.sh）、空间测绘引擎（FOFA/Quake/Hunter/ZoomEye/Shodan/Censys 6 大引擎）、
  DNS 历史记录、主站 JS 引用、备案/ICP 信息。
- **代码与泄露**：GitHub/GitLab 搜索组织名、域名、`@corp` 邮箱、`.env`/密钥关键词；公开 S3/OSS 桶命名规律。
- **历史与文档**：Wayback Machine 历史页面、招聘/公众号/推文泄露的内部系统路径、PDF 文档作者与元数据。
- **人员与邮箱**：公开邮箱格式推断（仅用于资产枚举，不针对个人）。

## 2. 工作流
1. 以企业主体/域名建立资产表（写入公司主体与 scope_rules）。
2. 汇总 6 大引擎结果 → 去重 → `save_task_scope_candidates` 入候选池（受 auto-approve 危险规则约束）。
3. 对每个确认资产执行轻量指纹与探活，再派发深度意图。

## 3. 证据
- 每条资产记录来源 URL/引擎与查询语句；不要将公开信息直接当漏洞提交。

## 4. 深度参考
- `references/osint-source-cheatsheet.md`
