# Leaflow Grove Edge & Tenant Cluster Runtime (`leaflow/grove-edge`)

本仓库包含所有部署在**区域 L0 Seed 集群**与**租户 Kubernetes 集群 / VPC 边缘节点**侧的 Grove 运行时组件，与中心商业控制面（`leaflow/grove`）完全解耦，零数据库、零 Ent、零直接 OpenStack 依赖，仅通过 `leaflow.grove.edge.v1.EdgeControlService`（gRPC 出向连接）与中心 `grove-edgeapi` 通信。

## 组件一览

| 目录 | 二进制 / 镜像 | 运行位置 | 职责 |
|---|---|---|---|
| `cmd/edgeagent` | `grove-edgeagent` | 区域 L0 Seed 集群 | 出向对接中心 `edgeapi`、协调 Kamaji `TenantControlPlane`、内置 fail-closed L4 TLS SNI / Konnectivity 网关、管理租户 Addon 与 etcd 实时指标/快照/压缩 |
| `cmd/csi` | `grove-csi` (`--mode=controller\|node`) | Controller 在 L0 Seed；Node DaemonSet 在租户 Worker（零平台凭据） | `grove.csi.leaflow.io` 块存储 CSI 驱动（RWO 动态建卷/挂卷/格式化/扩容/删卷，显式拒绝 RWX） |
| `cmd/ccm` | `grove-ccm` | 区域 L0 Seed（租户 Namespace 内，不进租户 Worker） | 租户集群 Cloud Controller Manager（节点 `providerID` / Region / AZ 标签同步、僵尸节点清理、平台集群 LoadBalancer 同步） |
| `cmd/endpointproxy` | `grove-endpoint-proxy` | 租户 VPC 私网 VIP 微型 VM（零外部依赖） | 纯 L4 TCP 透传代理，将租户私网 VIP `:6443` 流量转发到 L0 Seed SNI 网关 |

## 本地开发与验证

在契约未发版前，本地通过被 `.gitignore` 忽略的 `go.work` 引用 `../grove/.preview/rpc/leaflow/grove`。

```bash
go vet ./...
go test -race -count=1 ./...
go build ./cmd/...
```

## 关联仓库

- 中心控制面：`leaflow/grove`
- VM 黄金镜像工厂：`images/grove`（构建预装 `grove-csi` 与 `grove-endpoint-proxy` 的 Debian 13 QCOW2 镜像）
- Cloud 控制台微前端：`atrium/grove`
