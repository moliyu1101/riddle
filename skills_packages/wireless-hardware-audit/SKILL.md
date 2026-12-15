---
name: wireless-hardware-audit
title: 无线网络与硬件 / IoT 设备审计
description: Wi-Fi、蓝牙 BLE、RFID/门禁、串口/JTAG 与 IoT 固件/管理面的授权测试方法。
tags: [wireless, wifi, ble, hardware, iot, uart, jtag, rfid]
---

# 无线 / 硬件 / IoT 审计手册

## 0. 授权与物理边界
- 无线测试仅在授权 SSID/BSSID 与物理场地内进行；**禁止**对周边无关设备做去认证/干扰。
- 硬件测试限于授权持有设备；拆机/写入固件前记录原始镜像 SHA256。
- 不执行破坏性固件刷写；只读提取与配置核验优先。

## 1. Wi-Fi 测试面
- 发现：监听模式扫描（需网卡支持）：`airmon-ng start wlan0`、`airodump-ng wlan0mon`、`iw dev`。
- 认证面：WPA2 握手/PMKID 捕获（`airodump-ng --bssid ... --write cap wlan0mon`；
  `hcxdumptool`/`hcxdumptool` 抓 PMKID）→ 字典复测仅对授权样例口令；弱口令/默认 WPS PIN 是常见实证。
- WPS：`wash -i wlan0mon`（需授权）→ 开启 WPS 的 AP 属于高风险配置。
- 企业网：802.1X 配置错误（证书不校验、PEAP 降级）导致凭据拦截。
- 管理面：AP/路由器管理后台弱口令（默认 admin/admin）、未授权管理 API、固件已知 CVE。

## 2. 蓝牙 / BLE
- 扫描：`bluetoothctl scan on`、`hcitool lescan`、`Bettercap` BLE 模块；
- GATT 枚举只读特征即证明数据暴露（`gatttool -b MAC --characteristics`、`bleah`）。
- 未加密可写的门禁/车锁/穿戴设备特征 = 高危（写操作前须审批并只做无害值测试）。

## 3. 硬件接口与固件
- 串口（UART）：TTL 3.3V，115200 常见；登录 root shell 无口令 / 默认口令 = 高危。
- JTAG/SWD：OpenOCD 只读 dump flash，`binwalk -e` 提取文件系统（SquashFS/CramFS）。
- 常见后门：调试 telnet/ssh 弱口令、硬编码密钥、`/etc/shadow` 可读、未签名的 OTA 更新。
- 固件审计可移交 `firmware-device-audit` 技能与 `firmware-audit` 审计器做自动化静态检查。

## 4. 协议面
- 物联网常用：MQTT 1883（匿名订阅 → 数据泄露）、CoAP 5683、Modbus 502（只读寄存器）、SNMP 161（community `public`）、AMQP 5672。
- 每个协议只读验证：如 MQTT CONNECT 后 SUBSCRIBE 授权主题，记录返回的 payload 片段。

## 5. 证据与报告
- 必含设备型号/固件版本/MAC/BSSID、执行命令或抓包摘要、敏感输出片段（脱敏）。
- 「开放 WPS」「默认口令后台」需附可复现的认证/访问证据，不仅端口扫描结果。

## 6. 深入参考
- `references/iot-protocol-checks.md`：MQTT/Modbus/SNMP/CoAP 只读核验与端口速查。
