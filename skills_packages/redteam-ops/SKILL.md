---
name: redteam-ops
title: 红队后渗透与横向方法论（授权范围内）
description: 从边界突破到内网横向、提权、凭据获取与证据回传的六阶段红队作业纪律与清理要求。
tags: [redteam, post-exploitation, privesc, lateral, pivoting, opsec]
---

# 红队后渗透与横向方法论

## 0. 授权与 OPSEC 红线
- 只在任务 Program Profile / task_scope 授权范围内行动；越界资产先走范围申请审批。
- 所有主动命令（SSH 执行、C2 会话命令）必须经过平台 `confirm=true` / `approve_session` 人工确认。
- 禁止破坏性动作：清日志、删库、勒索加密、持久化后门不清理；「取证优先、留痕留证据」。
- 不落地长期持久化机制；若测试需要，必须记录并在收尾阶段**移除**并留痕。

## 1. 六阶段作业流程
1. **落地与稳定化**：确认回连通道（C2 会话 / SSH / OOB），记录 hostname / id / 当前权限 / 网络位置。
2. **本地信息收集（只读）**：`id`、`uname -a`、`hostname`、网络接口、路由、环境变量、可读敏感配置、历史命令、挂载点。
3. **提权验证**：先做只读检查（sudo -l、SUID、cron、capabilities、内核版本；Windows 服务/ACL/计划任务/令牌），仅在授权范围内尝试最小化提权证明（读 `root:`/Administrator 标志文件）。
4. **凭据获取**：读取配置/环境变量/内存转储/密钥文件，验证凭据有效性时**只用只读查询**（如 `whoami`、`GetCallerIdentity`）。
5. **横向移动**：复用已获得凭据/密钥/隧道（SSH 跳板、socks 代理），每次只推进一跳，记录证据。
6. **数据外带与收尾**：仅外带证明受害范围的**最小样本**（脱敏、截断），然后清理临时文件/账号/会话并写报告。

## 2. 工具映射（平台内置）
| 目的 | 平台能力 |
|---|---|
| 回连监听 | `/api/p4/c2/listener/start`（direct/ssh/manual）+ Payload Lab |
| 会话命令 | 会话 `approve` 后 `/api/p4/c2/sessions/{id}/command` |
| SSH 执行 | worker 工具 `ssh_exec`（需 `confirm=true`） |
| 凭据枚举 | worker 工具 `active_protocol_enum`（redis/mysql/postgresql/mongodb/ldap） |
| 只读协议 | worker 工具 `protocol_enumerate` / `service_auth_check` |
| 域信息 | worker 工具 `audit_ad_domain` / 技能 `active-directory-audit` |
| 云与 K8s | worker 工具 `audit_k8s_cluster` / 技能 `cloud-k8s-audit` |

## 3. 证据标准（每条 finding）
- 请求/命令原文、返回摘录（脱敏）、时间、来源主机/会话 id。
- 提权类：显示前后身份差异（如 `id` 输出变化）与可读的受限文件标志。
- 横向类：源主机 → 目标主机 → 验证命令 → 结果四段闭环。

## 4. 深入参考
- `references/linux-privesc-checklist.md`：Linux 提权只读检查清单。
- `references/windows-ad-and-pivot.md`：Windows/AD 提权与跳板、清理清单。
