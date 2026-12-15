# AD 协议只读检查速查

## 端口
| 服务 | 端口 | 只读探测 |
|---|---|---|
| Kerberos | 88/TCP | 发送 AS-REQ 观察 `KDC_ERR_PREAUTH_REQUIRED`（0x19=25）表示要求预认证；`KDC_ERR_CLIENT_REVOKED` 等错误码可判断用户名存在 |
| LDAP | 389/636 | 匿名 BindRequest（`30 0c 02 01 01 60 07 02 01 03 04 00 80 00`）→ 返回 success(0) 则匿名可用 |
| SMB | 445/TCP | 握手观察 signing 要求；Guest/null 会话列共享只读 |
| Global Catalog | 3268/3269 | 匿名 LDAP 查询 |
| RPC/EPM | 135/TCP | 端口发现，无认证枚举可能泄露接口 |
| WinRM | 5985/5986 | HTTP 401/NTLM 特征；仅确认存在 |
| RDP | 3389/TCP | 协议协商包判断是否启用了 NLA |

## 常见暴露属性（LDAP 匿名/低权）
- `userPassword`、`pwdLastSet`、`description`（常含口令）、`kerberosPreauthNotRequired`（AS-REP）、
  `servicePrincipalName`（Kerberoast 对象）、`adminCount=1`（受保护用户）。

## 只读命令示例
```
# 匿名 RootDSE
ldapsearch -x -H ldap://dc.domain.local -s base -b "" namingContexts

# SPN 列 + 请求 TGS（不破解明文）
GetUserSPNs.py domain.local/user:pass -dc-ip DC_IP -request

# 无预认证用户
GetNPUsers.py domain.local/ -usersfile users.txt -dc-ip DC_IP -no-pass -format hashcat

# ADCS 模板只读枚举
certipy find -u user@domain.local -p 'PASS' -dc-ip DC_IP -vulnerable -stdout
```
（所有工具输出只摘取确证字段，不落完整票据/口令。）
