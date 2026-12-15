# IoT / 无线协议只读核验速查

## 端口与默认服务
| 协议 | 端口 | 只读核验 |
|---|---|---|
| MQTT | 1883/8883 | 空客户端连接；CONNACK 0 且能 SUBSCRIBE `#` 读到业务消息 = 未授权订阅 |
| CoAP | 5683/UDP | `GET /.well-known/core` 资源发现 |
| Modbus TCP | 502 | 只读保持寄存器（功能码 3）确认设备信息；不写寄存器 |
| SNMP | 161/UDP | community `public` 读取 `sysDescr`（`snmpwalk -v2c -c public <ip>`） |
| BACnet | 47808/UDP | Who-Is 发现设备对象列表 |
| UPnP | 1900/UDP | SSDP M-SEARCH 发现描述 URL |
| Zigbee/Z-Wave | 网关管理面 | 网关 Web 弱口令 / 未授权配网接口 |

## 管理面常见漏洞
- 路由器/摄像头默认口令（admin/admin、root/root、guest 无密码）、Telnet 23 开启、
  固件升级接口无签名校验、配置备份可下载（`/backup.cfg`、`/cgi-bin/export`）。
- 设备发现资产后写入双图并保留 `firmware`、`model`、`mac` 等标识。

## 只读示例
```
# MQTT 匿名连接与订阅（只读）
mosquitto_sub -h host -p 1883 -t '#' -C 5 -v

# SNMP 只读信息
snmpwalk -v2c -c public host 1.3.6.1.2.1.1

# WPS 扫描（授权范围内）
wash -i wlan0mon
```
