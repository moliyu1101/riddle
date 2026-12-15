---
name: smart-contract-audit
title: 智能合约与 Web3 安全审计
description: Solidity/EVM 合约常见漏洞模式、只读链上核验与静态分析工具链的使用方法。
tags: [web3, solidity, evm, defi, reentrancy, audit]
---

# 智能合约审计手册

## 0. 授权与非破坏原则
- 仅审计授权合约/协议；**禁止**在链上广播攻击交易（重放/重入/闪电贷）——验证用只读 `eth_call`
  或本地分叉（anvil/foundry fork）复现即可。
- 测试网/靶场合约可将完整利用交易作为 PoC 存证，保留 tx hash。

## 1. 信息收集（只读）
- RPC：Chain RPC（Infura/Alchemy/公共节点）`eth_chainId`、`eth_getCode`、`eth_getStorageAt`；
- 反编译（无源码）：`heimdall decompile <addr>`、`panoramix`；
- 源码/ABI：Etherscan API、Sourcify、`cast etherscan-source`、区块浏览器验证源码；
- 代理模式：读 EIP-1967 槽位（`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`）判断是否可升级合约。

## 2. 常见漏洞模式
| 类别 | 关注点 | 只读验证 |
|---|---|---|
| 重入 | 外部调用先于状态更新、ERC777/回调 | 本地 fork 复现，检查 CEI 顺序 |
| 访问控制 | 缺失 `onlyOwner`/角色校验、`tx.origin` | `cast call` 读权限函数状态 |
| 整数/精度 | 未检查乘法、rounding 方向 | 源码+测试用例计算 |
| 预言机操纵 | 现货价/单一 DEX 喂价 | 读缓存价格与 TWAP 配置 |
| 闪电贷/MEV | 无滑点保护、可被 sandwich | 合约参数与池子流动性 |
| 签名重放 | `ecrecover` 无 nonce/chainid | 读 nonce 与签名校验逻辑 |
| 权限配置 | mint/burn/pause/setFee 权限过宽 | `cast call owner()/paused()` |
| 未初始化 | 代理 `initialize()` 可被抢先调用 | 读 initialized 标记与 implementation |

## 3. 工具链
- 静态：`slither .`（solc 版本/配置）、`solhint`、`mythril analyze`、`aderyn`。
- 动态/Fuzz：`echidna`、`medusa`、`foundry fuzz`（本地）。
- 只读查询：`cast call <addr> "<sig>(...)"`；`cast storage <addr> <slot>`。
- 变更验证：仅本地 fork，不向主网发送任何写交易。

## 4. 证据与报告
- 必须含：链/网络、合约地址、函数签名、调用参数、返回/事件片段或本地复现步骤（foundry 测试命令）。
- 纯「代码风格/最佳实践」不是漏洞；需给出可利用后果（资金损失/权限接管/状态破坏）。

## 5. 深入参考
- `references/evm-vuln-checklist.md`：漏洞检查表与代表 CVE/事件模式。
