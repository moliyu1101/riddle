# EVM 合约漏洞检查表

## 1. 资金安全
- [ ] 外部调用是否遵循 CEI（checks-effects-interactions），是否有重入锁
- [ ] `transfer`/`call` 失败处理与返回值检查
- [ ] 算术：solc <0.8 手工溢出检查；除法精度与舍入方向
- [ ] 闪电贷可操纵的现货价格输入
- [ ] 滑点/最小输出保护、deadline

## 2. 权限
- [ ] `onlyOwner` / `onlyRole` / `tx.origin` 误用
- [ ] 关键函数（mint/burn/pause/upgrade/setFee）权限边界
- [ ] 未初始化构造函数/`initialize()` 抢占
- [ ] 可任意升级的实现（admin 地址不可控）

## 3. 签名与随机
- [ ] `ecrecover` 零地址 / 签名延展（s 值）
- [ ] 缺少 nonce / chainid / deadline 重放
- [ ] 链上弱随机（`block.timestamp`/`blockhash`）

## 4. 代币兼容
- [ ] 非标准 ERC20（无返回值/USDT 风格）
- [ ] 手续费-on-transfer 代币的余额计算
- [ ] 回调钩子（ERC721/ERC777）重入
- [ ] `approve` 竞态与无限授权

## 5. 只读核验命令
```
cast code <addr> --rpc-url <rpc>
cast call <addr> "owner()(address)" --rpc-url <rpc>
cast call <addr> "paused()(bool)" --rpc-url <rpc>
cast storage <addr> 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url <rpc>
slither . --json
```
