# 黑灰产只读取证检查清单

- [ ] 记录站点 URL、页面标题、ICP/备案、favicon 哈希、证书指纹
- [ ] 面板特征：路径（`/admin`、`/login`、webshell 连接路径）、默认口令只做 1-2 次尝试
- [ ] 敏感文件：`/.env`、`/config.php.bak`、`/backup.sql`（只确认存在与头部字段，不下载全量）
- [ ] 前端 JS：Bot Token、支付密钥、OSS AK/SK（脱敏展示前 8 位）
- [ ] 接口枚举：仅用单个 ID 证明可遍历（不批量导出）
- [ ] 归类：钓鱼 / 赌博 / 发卡 / 接码 / C2 面板 / 诈骗，写入 finding 标签
