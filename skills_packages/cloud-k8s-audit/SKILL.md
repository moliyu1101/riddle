---
name: cloud-k8s-audit
title: 云与 Kubernetes 攻防审计
description: 云元数据、对象存储、STS/IAM、K8s API/kubelet/etcd 与 CI/CD 的只读枚举与影响验证。
tags: [cloud, k8s, metadata, iam, s3, docker, cicd]
---

# 云与 Kubernetes 攻防审计手册

## 0. 授权与只读红线
- 所有云/K8s 入口必须来自任务授权范围（域名/IP/云账号归属）；先核 `program_profile`。
- 只做**只读列举与影响证明**：读元数据、列桶、列 Pod/Secret 名称即可证明危害；禁止删除/修改资源、
  禁止创建持久化后门与提权工具落地。
- 对最低权限凭据只验证「能读到哪类非授权数据」，不横向扩散。

## 1. 入口发现
- **SSRF → 云元数据**：对 Web/API 的 URL 拉取、Webhook、文档解析、图片代理等功能点测试
  `http://169.254.169.254/latest/meta-data/`（AWS）、`http://metadata.google.internal/`（GCP，需 Header
  `Metadata-Flavor: Google`）、`http://100.100.100.200/latest/meta-data/`（阿里云）、
  `http://169.254.169.254/metadata/instance?api-version=2021-02-01`（Azure，需 `Metadata: true`）。
- 常见可达端点：`/latest/meta-data/iam/security-credentials/`（临时 AK/SK/Token）、
  `/latest/user-data`（启动脚本常含明文 bootstrap 凭据）、`/latest/meta-data/instance-id`。
- **对象存储**：子域/JS/报错/日志中的 Bucket 名称；测试 `PUT/GET` 匿名读写与列出（只写无害探测文件或仅 GET 列表）。
- **CI/CD 与仓库**：`.git/config`、`/.env`、`/actuator/env`、Jenkins `/script`、GitLab `/-/metrics`、
  Docker Remote API `2375`（`/version`、`/containers/json`）、etcd `2379`（`/v2/keys`）、kubelet `10255/10250`、Kubelet `/pods`。
- **K8s API**：`6443/api/v1/namespaces`、`/api/v1/secrets`、`/apis`；匿名或默认 SA Token 可达即高危。
  ServiceAccount Token 常位于 Pod：`/var/run/secrets/kubernetes.io/serviceaccount/token`。

## 2. 验证与影响证明（必须留证）
1. 用 `http_request` 保留请求/响应原文；把获取到的元数据字段/桶列表对象/Secret 名称引用到 finding。
2. 凭据验证只用**只读调用**：STS `GetCallerIdentity`（`sts:GetCallerIdentity` 无权限即可判断是否有效）、
   列举自身可读桶。不要创建/删除任何资源。
3. 云元数据泄露 finding 的证据链 = 触发入口请求 → 元数据响应体（含 `AccessKeyId`/`Token` 片段）→ 用临时凭据只读列举结果。
4. K8s 未授权 = 匿名 GET `/api` 或 `/pods` 返回 200 + 资源清单；`kubelet_ro` 10255 `/pods` 同理。

## 3. 常见误报与停手条件
- 只到公开 Bucket 首页（无对象列表）不算；只返回元数据实例 ID 需补「能否读到 IAM 凭据/UserData」。
- 内网 169.254 响应超时/403 说明 SSRF 未达，不要把「支持 URL 参数」当 SSRF。
- WAF/网关统一返回 200 的壳页面不算未授权接口。
- 连续两次只读尝试被拒/相同响应 → 退出该方向，记录 `deepen_lead`。

## 4. 深入参考
- `references/cloud-metadata-paths.md`：四大云元数据与 STS/IMDSv2 路径速查。
- `references/k8s-attack-surface.md`：K8s API/kubelet/etcd/CI-CD 端点与只读验证清单。
