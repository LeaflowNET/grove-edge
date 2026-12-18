# Leaflow Grove Edge & Tenant Cluster Runtime (`github.com/LeaflowNET/grove-edge`)

本仓库包含部署在区域 L0 Seed 集群与租户 Kubernetes 集群 / VPC 边缘节点侧的 Grove 运行时组件，零数据库、零直接 OpenStack 依赖，通过 `leaflow.grove.edge.v1.EdgeControlService`（ConnectRPC/gRPC 出向连接）与控制面 `grove-edgeapi` 通信。

## 组件与公开 GHCR 镜像

| 目录 | 二进制 | GHCR 镜像 | 运行位置 | 职责 |
|---|---|---|---|---|
| `cmd/edgeagent` | `edgeagent` | `ghcr.io/leaflownet/grove-edge/edgeagent` | 区域 L0 Seed 集群 | 出向对接控制面、协调 Kamaji `TenantControlPlane`、内置 fail-closed L4 TLS SNI / Konnectivity 网关、管理租户 Addon 与 etcd 实时指标/快照/压缩 |
| `cmd/csi` | `csi` | `ghcr.io/leaflownet/grove-edge/csi` | Controller 在 L0 Seed；Node DaemonSet 在租户 Worker | `grove.csi.leaflow.io` 块存储 CSI 驱动（RWO 动态建卷/挂卷/格式化/扩容/删卷/快照，显式拒绝 RWX） |
| `cmd/ccm` | `ccm` | `ghcr.io/leaflownet/grove-edge/ccm` | 区域 L0 Seed（租户 Namespace 内） | 租户集群 Cloud Controller Manager（节点 `providerID` / Region / AZ 标签同步、僵尸节点清理、LoadBalancer 与节点自动扩缩容同步） |
| `cmd/endpointproxy` | `endpointproxy` | `ghcr.io/leaflownet/grove-edge/endpointproxy` | 租户 VPC 私网 VIP 微型 VM | 纯 L4 TCP 透传代理，将租户私网 VIP `:6443` 流量转发到 L0 Seed SNI 网关 |
| `cmd/podidentity` | `podidentity` | `ghcr.io/leaflownet/grove-edge/podidentity` | 租户集群 `kube-system` | Pod Identity MutatingAdmissionWebhook，为启用 `iam.leaflow.cloud/workload-identity: "true"` 的 Pod 自动注入投射令牌卷与 `LEAFLOW_CREDENTIALS_URI` / `LEAFLOW_CREDENTIALS_AUTH_TOKEN_FILE` 环境变量 |

## 本地开发与验证

```bash
go mod verify
go vet ./...
go test -race -count=1 ./...
go build ./cmd/...
```

## 发版方式（GitHub Actions -> GHCR）

推送符合 `vX.Y.Z` 规范的 Git Tag 后，`.github/workflows/release.yml` 会自动执行完整 `-race` 单测并构建推送全部 5 个公开镜像到 `ghcr.io/leaflownet/grove-edge/<cmd>:<tag>`（同时更新 `latest`）。
