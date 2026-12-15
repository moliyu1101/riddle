# OSINT 数据源速查

| 来源 | 用途 | 查询建议 |
|---|---|---|
| FOFA / Quake / Hunter / ZoomEye / Shodan / Censys | 资产与指纹 | `domain="target.edu.cn"` / `cert="target.edu.cn"` |
| crt.sh | 证书透明子域 | `https://crt.sh/?q=%25.target.edu.cn&output=json` |
| GitHub / GitLab 搜索 | 代码/密钥泄露 | 组织名、域名、`password`、`.env`、`.git` |
| Wayback Machine | 历史入口 | `web.archive.org/web/*/target.edu.cn/*` |
| ICP/IP 归属 | 高校/企业归属 | 教育网 IP 离线库 `edu_ip` |
| 公开云桶 | 对象存储泄露 | 桶命名：`<org>-static`、`<org>-backup` |

注意：所有结果只作为线索；进入主动测试前必须通过范围确认与危险范围校验。
