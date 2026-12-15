# Kubernetes / 容器 / CI-CD 只读攻击面清单

## 1. 只读未授权端点（GET）
| 端点 | 默认端口 | 判定 |
|---|---|---|
| K8s API `/api`、`/apis`、`/api/v1/namespaces` | 6443/443 | 匿名 200 + JSON 列表 = 高危未授权 |
| kubelet read-only `/pods`、`/runningpods/` | 10255 | 200 + Pod 列表 = 未授权 |
| kubelet `/metrics`、`/healthz` | 10250 | 版本暴露/信息面（中低危） |
| etcd `/v2/keys/`、`/version` | 2379 | 200 可读键值 = 严重 |
| Docker Remote API `/version`、`/containers/json` | 2375 | 200 = 高危 |
| cAdvisor `/api/v1.3/subcontainers/` | 4194 | 信息泄露 |
| Prometheus `/api/v1/status/config` | 9090 | 配置/凭据泄露 |
| Grafana `/api/health`、`/api/datasources` | 3000 | 匿名数据源 = 中高危 |

## 2. ServiceAccount / 凭据线索
- Pod 内挂载：`/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt,namespace}`
- 报告常见泄露点：`/.env`、`/config.json`、CI 变量、日志、GitHub Actions `pull_request_target` 注入。
- 检查 `kubeconfig` 明文（`~/.kube/config`、`KUBECONFIG` 环境变量、上传附件）。

## 3. CI/CD
- Jenkins：`/whoAmI/api/json`、`/script`（未授权 = 严重）、`/jnlpJars/jenkins-cli.jar`。
- GitLab：`/-/metrics`、`/api/v4/projects` 匿名枚举、`/-/health`。
- 供应链：package.json 私有源、`pip.conf`、`.npmrc` 中暴露的 Token；构建产物 `.map`。
- GitHub Actions：workflow 里的 `secrets.*` 引用与 `GITHUB_TOKEN` 权限声明过宽。

## 4. 验证记录要求
- 每个发现保留：请求方法与完整 URL、响应状态码、响应 JSON 截断片段（至少一个资源名）。
- 不写任何 K8s 资源、不创建 Pod、不触发 CronJob。
