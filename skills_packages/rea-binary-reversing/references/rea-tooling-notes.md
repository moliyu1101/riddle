# REA 逆向工具速查

- 指纹：`file`, `rabin2 -I`, `diec`（Detect It Easy）
- 字符串：`strings -n 6`, `rabin2 -zz`
- 反汇编/反编译：`ghidraAnalyzeHeadless`, `objdump -d`, `r2 -A`
- 动态：`strace -f -s 256`, `frida -U -f pkg -l hook.js`, `adb logcat`
- 抓包：`tcpdump -i any -w cap.pcap`, `tshark -r cap.pcap -Y http`
- 移动端：`jadx -d out app.apk`, `apktool d app.apk`, `objection -g pkg explore`
- 记录：样本 sha256、关键函数地址/偏移、网络协议字段表
