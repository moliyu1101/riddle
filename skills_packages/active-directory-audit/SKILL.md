---
name: active-directory-audit
title: Windows Active Directory 域安全审计
description: 域枚举、Kerberos 攻击面、NTLM 中继、ACL 滥用与 ADCS 证书服务的只读验证路径。
tags: [ad, kerberos, ntlm, ldap, smb, windows, adcs]
---

# Windows Active Directory 审计手册

## 0. 边界与合规
- 仅在授权域内操作；最小权限证明即可，**禁止**修改域策略、创建域管/后门账户、DCSync 全量导出。
- 只读/低影响验证优先：匿名 LDAP 查询、Kerberos 预认证探测、SMB 签名与 Guest 检测、LDAP 签名检测。
- 所有提权/横向动作先走 `judge/ask` 审批；默认只记录线索，不执行破坏性利用。

## 1. 侦察与枚举（只读）
- 域控发现：`nslookup -type=SRV _ldap._tcp.dc._msdcs.<domain>`；LDAP 389/636、Kerberos 88、SMB 445、WinRM 5985/5986、RDP 3389。
- 匿名/无凭据 LDAP RootDSE：`ldapsearch -x -H ldap://dc -s base -b "" namingContexts`
  若匿名可查目录树 → 中高危信息泄露（枚举用户/组/计算机/OU/描述字段中的密码）。
- 域内常见工具（若宿主可用）：`impacket`（GetNPUsers / GetUserSPNs / GetADUsers）、`netexec`（`nxc ldap/smb`）、
  `kerbrute`（用户枚举，需审批）、`certipy`（ADCS 枚举）。
- 无工具时用 `run_shell` 只读命令探测 445/88/389 端口与 SMB 签名 / LDAP 签名状态。

## 2. 攻击面清单与无害验证
| 面 | 只读验证 | 判定 |
|---|---|---|
| Kerberoast | `GetUserSPNs.py -request` 只拿 TGS 加密票据（不破解） | 可请求 SPN 票据 = 契约风险线索 |
| AS-REP Roast | `GetNPUsers.py -no-pass` 列 `DONT_REQ_PREAUTH` 用户 | 无需预认证账户 = 可离线比对 |
| 匿名 LDAP | 匿名 RootDSE / 目录查询 | 返回条目 = 信息泄露 |
| SMB 签名关闭 | `nxc smb` 读取 signing 状态 | 未强制签名 = 可中继（线索） |
| Guest 登录 | SMB null/guest 会话列举共享（只列不写） | 可读共享 = 高危 |
| ADCS | `certipy find -u ... -p ... -enum` 只读模板 | ESC 条件 = 提权线索 |
| ACL 滥用 | BloodHound 采集（需授权）或只读 ACL 查询 | 写到高权对象路径 = 线索 |

## 3. 证据与报告
- 每条 finding 必须含：域控制器地址、协议端口、请求/响应片段或命令输出摘录（脱敏密码/票据主体）。
- 「默认域策略弱」等纯配置判断需给出可核验依据（LDAP 属性/协议响应），否则只写 fact / lead。
- 涉及凭据只记录 `用户名@域` 与来源（如 Kerberoast 票据），不落明文口令。

## 4. 误报与停手
- 仅端口开放（445/88/389）不是漏洞；必须证明可匿名读取/可中继/可枚举敏感对象。
- 匿名绑定被拒、LDAP 返回 401/49 → 记录为正常，转其他面。
- 任何需要改配置/写操作（新建域账号、改 ACL、DCSync）一律停在审批层，不执行。

## 5. 深入参考
- `references/ad-protocol-checks.md`：端口、Banner 特征与只读命令速查。
