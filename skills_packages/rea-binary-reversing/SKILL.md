---
name: rea-binary-reversing
title: 二进制逆向与行为分析
description: 对授权样本进行静态/动态二进制分析、协议还原与漏洞点定位的逆向工程方法（REA 流程）。
tags: [reverse, rea, binary, ghidra, frida, protocol]
---

# 二进制逆向与行为分析手册（REA 流程）

## 1. 环境与工具
- 静态：`file`、`strings`、`readelf`/`objdump`/`nm`、Ghidra（脚本化 headless）、Binary Ninja、IDA。
- 动态：`gdb`/`lldb`、`strace`/`ltrace`、`frida`、Wireshark/tcpdump、Android `adb`/`jadx`/`frida`。
- 自动化：`capa`、`rizin`/`radare2`、YARA。

## 2. 流程（REA）
1. **样本指纹**：哈希（sha256）、架构、编译器、加壳/混淆特征。
2. **字符串与导入表**：提取 URL/IP/协议特征/错误字符串/加密常量。
3. **控制流**：定位 `main`、关键校验函数、网络发送位置。
4. **协议还原**：抓包 + 断点验证字段；写出请求构造。
5. **漏洞定位**：缓冲区/整数/命令注入/反序列化/校验绕过。
6. **证据固化**：样本哈希、偏移、反汇编片段、验证请求。

## 3. 红线
- 只分析授权样本；不传播恶意样本；不在宿主直接运行未知二进制（隔离沙箱内）。

## 4. 深度参考
- `references/rea-tooling-notes.md`
