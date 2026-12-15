# Linux 提权只读检查清单

## 基础态势
```
id; uname -a; hostname; cat /etc/os-release; ip a; ip route
env | sort; ls -la ~; cat ~/.bash_history 2>/dev/null | tail -100
```

## 常见向量（仅读取，不修改系统）
- sudo：`sudo -l`（免密项、可写脚本、编辑器逃逸）
- SUID/SGID：`find / -perm -4000 -type f 2>/dev/null`
- Capabilities：`getcap -r / 2>/dev/null`
- Cron：`ls -la /etc/cron* /var/spool/cron/crontabs 2>/dev/null`（可写脚本 → 线索）
- 服务与 socket：`ss -lntp 2>/dev/null`、`ps auxwwf`
- 可写敏感文件：`find /etc /opt /usr/local -writable -type f 2>/dev/null | head`
- 内核/容器：`cat /proc/1/cgroup`、`ls -la /.dockerenv`
- 密钥与配置：`~/.ssh/`、`/etc/ssh/sshd_config`、应用 `.env` / `config.*`

## 最小化证明
- 提权成功后只读取一个受限标志文件（如 `/root/flag` 或任务约定测试文件）并记录 `id` 前后对比。
- 不创建持久化账户/公钥；如测试需要临时文件，收尾删除并记录。
