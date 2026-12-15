# 嵌入式 Web 常见风险模式

- **鉴权绕过**：静态资源后缀白名单（如 `?images/1.gif`、`/.css`）、Cookie 标志位伪造（如 `admin=1`）或路径大小写绕过。
- **诊断接口注入**：`ping`、`traceroute`、`ntp_server`、`syslog_host` 等参数直接拼接进入 Shell 调用链。
- **配置文件读取**：备份下载接口未校验会话直接返回含管理员口令摘要的配置文件。
