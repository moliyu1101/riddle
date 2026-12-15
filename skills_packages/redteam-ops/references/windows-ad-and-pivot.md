# Windows / AD 提权与跳板 + 清理清单

## 本地枚举（只读）
```
whoami /all
systeminfo
net user; net localgroup administrators
wmic service list brief   # 或 Get-Service
schtasks /query /fo LIST /v
```

## AD 场景（授权域内，最小权限证明）
- 复用 `active-directory-audit` 技能与 `audit_ad_domain`；凭据枚举仅做只读。
- Kerberoast / AS-REP：取得票据即留证，不进行离线破解以外的破坏动作。
- ADCS：只读枚举模板（certipy find），不申请会破坏 PKI 的证书。

## 跳板与横向
- SSH 跳板：`ssh -J user@jump user@target`；SOCKS 代理：`ssh -D 1080 user@jump` + `proxychains4`。
- 平台 SSH 工具 `ssh_exec` 与 `protocol_enumerate` 均受 Program Profile 主机边界限制。

## 收尾清理（必须核对）
- 删除测试上传的临时文件/脚本/计划任务；
- 撤销测试创建的账户/密钥/会话；
- 关闭不再需要的监听与隧道（`/api/p4/c2/listener/stop`、OOB 隧道停止）；
- 在报告中贴出清理命令与清理后的验证输出。
