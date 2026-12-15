# Spring / Actuator 敏感路径速查

## Actuator 端点
- `/actuator`（发现列表）、`/actuator/health`（一般不算漏洞）
- `/actuator/env`、`/actuator/configprops`、`/actuator/beans`（配置/凭据）
- `/actuator/heapdump`（内存转储，检出 Secret/AccessKey）
- `/actuator/mappings`、`/actuator/gateway/routes`（路由枚举）
- `/actuator/logfile`、`/actuator/httptrace`、`/actuator/auditevents`
- 旧版无前缀：`/env`、`/heapdump`、`/trace`、`/jolokia`

## Nacos / Druid / 其他
- Nacos：`/nacos/`、`/nacos/v1/console/server/state`、`/nacos/v1/cs/configs?dataId=&group=`
- Druid：`/druid/index.html`、`/druid/sql.json`、`/druid/weburi.json`
- Swagger：`/v2/api-docs`、`/v3/api-docs`、`/swagger-resources`、`/doc.html`

## 证明材料
- 截取含敏感字段/版本信息的响应片段，记录请求 URL 与状态码。
- heapdump 只提取与配置相关的少量键名与值片段，避免全量敏感数据落库。
