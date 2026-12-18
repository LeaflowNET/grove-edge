// Package driver implements the real Kamaji L0 Seed control-plane reconciliation driver for grove-edgeagent.
// It reconciles Kamaji TenantControlPlane and DataStore CRDs via client-go against a live L0 Seed Kubernetes cluster.
package driver

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/template"
	"time"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	typev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

//go:embed kubeconfig.yaml.tmpl
var kubeconfigTemplateText string

//go:embed kamaji_tcp.yaml.tmpl
var kamajiTCPTemplateText string

var (
	kubeconfigTmpl = template.Must(template.New("kubeconfig").Parse(kubeconfigTemplateText))
	kamajiTCPTmpl  = template.Must(template.New("kamaji_tcp").Parse(kamajiTCPTemplateText))
)

// ObservedCluster captures the live state of one hosted control plane on a Seed cell.
type ObservedCluster struct {
	ClusterID           string
	ObservedGeneration  int64
	ControlPlaneReady   bool
	ObservedVersion     string
	CACertPEM           string
	OIDCJWKSJSON        string
	ObservedEtcdUsedMiB int64
	Nodes               []*edgev1.ObservedNodeState
	Addons              []*edgev1.ObservedAddonState
	StatusMessage       string
}

// Driver abstracts hosted control plane lifecycle operations on a regional L0 Seed cell.
type Driver interface {
	ReconcileCluster(ctx context.Context, desired *edgev1.DesiredCluster) (*ObservedCluster, error)
	ExecuteCommand(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error)
	CollectEtcdMetrics(ctx context.Context) []*edgev1.EtcdPoolMetrics
	GCOrphanClusters(ctx context.Context, activeClusterIDs map[string]struct{}) error
	ActiveCount() int64
}

type clusterPKI struct {
	clusterID       string
	apiServerDomain string
	version         string
	credentialGen   int64
	datastoreName   string
	caPEM           string
	etcdUsedMiB     int64
}

// EtcdPoolDescriptor describes an etcd Kamaji DataStore hosted on a Seed Cell for auto-discovery.
type EtcdPoolDescriptor struct {
	DatastoreName      string `json:"datastore_name"`
	Name               string `json:"name"`
	PoolType           string `json:"pool_type"`
	MaxDBSizeMiB       int64  `json:"max_db_size_mib"`
	MaxClusters        int64  `json:"max_clusters"`
	TenantSoftQuotaMiB int64  `json:"tenant_soft_quota_mib"`
	TenantHardQuotaMiB int64  `json:"tenant_hard_quota_mib"`
}

// DefaultEtcdPools returns the baseline shared (<=8GiB) and dedicated (16GiB) DataStore pools.
func DefaultEtcdPools() []EtcdPoolDescriptor {
	return []EtcdPoolDescriptor{
		{
			DatastoreName:      "etcd-shared-01",
			Name:               "shared-01",
			PoolType:           "shared",
			MaxDBSizeMiB:       8192,
			MaxClusters:        30,
			TenantSoftQuotaMiB: 256,
			TenantHardQuotaMiB: 512,
		},
		{
			DatastoreName:      "etcd-dedicated-01",
			Name:               "dedicated-01",
			PoolType:           "dedicated",
			MaxDBSizeMiB:       16384,
			MaxClusters:        1,
			TenantSoftQuotaMiB: 8192,
			TenantHardQuotaMiB: 16384,
		},
	}
}

// ParseEtcdPoolsEnv parses GROVE_EDGE_ETCD_POOLS (JSON array of EtcdPoolDescriptor or comma-separated datastore names).
func ParseEtcdPoolsEnv(raw string) []EtcdPoolDescriptor {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultEtcdPools()
	}
	if strings.HasPrefix(trimmed, "[") {
		var parsed []EtcdPoolDescriptor
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil && len(parsed) > 0 {
			return parsed
		}
	}
	parts := strings.Split(trimmed, ",")
	out := make([]EtcdPoolDescriptor, 0, len(parts))
	for _, p := range parts {
		ds := strings.TrimSpace(p)
		if ds == "" {
			continue
		}
		poolType := "shared"
		maxDB := int64(8192)
		maxCls := int64(30)
		soft := int64(256)
		hard := int64(512)
		if strings.Contains(strings.ToLower(ds), "dedicated") {
			poolType = "dedicated"
			maxDB = 16384
			maxCls = 1
			soft = 8192
			hard = 16384
		}
		out = append(out, EtcdPoolDescriptor{
			DatastoreName:      ds,
			Name:               strings.TrimPrefix(ds, "etcd-"),
			PoolType:           poolType,
			MaxDBSizeMiB:       maxDB,
			MaxClusters:        maxCls,
			TenantSoftQuotaMiB: soft,
			TenantHardQuotaMiB: hard,
		})
	}
	if len(out) == 0 {
		return DefaultEtcdPools()
	}
	return out
}

// NodeVerifier resolves authoritative Compute VM metadata for a tenant Kubernetes node
// so the L0 Seed driver can initialize cloud-provider=external nodes (topology labels + providerID).
type NodeVerifier func(ctx context.Context, clusterID, nodeName string) (*edgev1.VerifyNodeInstanceResponse, error)

// KamajiDriver reconciles Kamaji TenantControlPlane and DataStore CRs on a real L0 Seed
// Kubernetes cluster via client-go. It is strictly fail-closed: live Seed Kubernetes clients are mandatory.
type KamajiDriver struct {
	mu             sync.RWMutex
	clusters       map[string]*clusterPKI
	pools          []EtcdPoolDescriptor
	defragActive   map[string]bool
	compactedAt    map[string]time.Time
	manifestDir    string
	seedKube       k8sSeedClient
	seedDyn        k8sDynamicClient
	tenantFactory  TenantClientFactory
	seedPlatformIP    string
	nodeVerifier      NodeVerifier
	drainPollInterval time.Duration
	jobPollInterval   time.Duration
	addonCfg          SeedAddonConfig
}

// SetDrainPollInterval overrides the polling cadence inside drainNodeOnTenant (used by fast unit tests).
func (k *KamajiDriver) SetDrainPollInterval(d time.Duration) {
	k.mu.Lock()
	k.drainPollInterval = d
	k.mu.Unlock()
}

// SetJobPollInterval overrides the polling cadence when waiting for Seed etcd maintenance Jobs (used in tests).
func (k *KamajiDriver) SetJobPollInterval(d time.Duration) {
	k.mu.Lock()
	k.jobPollInterval = d
	k.mu.Unlock()
}

// SetSeedPlatformIP configures the reachable PlatformNetwork IPv4 address of the L0 Seed SNI gateway
// advertised into tenant clusters' default/kubernetes Endpoints via Kamaji networkProfile.address.
func (k *KamajiDriver) SetSeedPlatformIP(ip string) {
	k.mu.Lock()
	k.seedPlatformIP = strings.TrimSpace(ip)
	k.mu.Unlock()
}

// SetNodeVerifier wires Grove central's VerifyNodeInstance RPC for Seed-side CCM node initialization.
func (k *KamajiDriver) SetNodeVerifier(fn NodeVerifier) {
	k.mu.Lock()
	k.nodeVerifier = fn
	k.mu.Unlock()
}

// ActiveCount returns the count of active TenantControlPlanes tracked on this Seed.
func (k *KamajiDriver) ActiveCount() int64 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return int64(len(k.clusters))
}

// CollectEtcdMetrics discovers live Kamaji DataStore CRs directly from the L0 Seed Kubernetes API.
func (k *KamajiDriver) CollectEtcdMetrics(ctx context.Context) []*edgev1.EtcdPoolMetrics {
	if k.seedDyn == nil {
		return nil
	}
	return k.collectSeedDataStoreMetrics(ctx)
}

// RenderTenantControlPlaneYAML renders a Kamaji TenantControlPlane CRD manifest with Private VIP certSANs.
func RenderTenantControlPlaneYAML(desired *edgev1.DesiredCluster) (string, error) {
	replicas := 1
	if desired.GetControlPlaneTier() == typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA {
		replicas = 2
	}
	if desired.GetSuspended() {
		replicas = 0
	}
	ds := desired.GetEtcdDatastoreName()
	if ds == "" {
		ds = "etcd-shared-01"
	}
	var buf bytes.Buffer
	err := kamajiTCPTmpl.Execute(&buf, struct {
		ClusterID         string
		DesiredGeneration int64
		EtcdDatastoreName string
		Replicas          int
		APIServerDomain   string
		KubernetesVersion string
		PodCIDR           string
		ServiceCIDR       string
		ExtraCertSANs     []string
	}{
		ClusterID:         desired.GetClusterId(),
		DesiredGeneration: desired.GetDesiredGeneration(),
		EtcdDatastoreName: ds,
		Replicas:          replicas,
		APIServerDomain:   desired.GetApiServerDomain(),
		KubernetesVersion: strings.TrimPrefix(desired.GetKubernetesVersion(), "v"),
		PodCIDR:           desired.GetPodCidr(),
		ServiceCIDR:       desired.GetServiceCidr(),
		ExtraCertSANs:     desired.GetExtraCertSans(),
	})
	if err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ReconcileCluster reconciles a hosted TenantControlPlane via live L0 Seed client-go clients
// and optionally writes the rendered manifest to manifestDir for auditability.
func (k *KamajiDriver) ReconcileCluster(ctx context.Context, desired *edgev1.DesiredCluster) (*ObservedCluster, error) {
	if k.seedKube == nil || k.seedDyn == nil {
		return nil, fmt.Errorf("kamaji driver requires live L0 Seed Kubernetes clients")
	}
	if k.manifestDir != "" {
		if err := os.MkdirAll(k.manifestDir, 0o755); err != nil {
			return nil, err
		}
		target := filepath.Join(k.manifestDir, desired.GetClusterId()+".yaml")
		if desired.GetDeleting() {
			_ = os.Remove(target)
		} else {
			rendered, err := RenderTenantControlPlaneYAML(desired)
			if err != nil {
				return nil, err
			}
			tmp := target + ".tmp"
			if err := os.WriteFile(tmp, []byte(rendered), 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(tmp, target); err != nil {
				return nil, err
			}
		}
	}
	return k.reconcileClusterOnSeed(ctx, desired)
}

// ExecuteCommand executes operational EdgeCommands directly against the live hosted tenant cluster.
func (k *KamajiDriver) ExecuteCommand(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	if k.seedKube == nil || k.seedDyn == nil {
		return "", fmt.Errorf("kamaji driver requires live L0 Seed Kubernetes clients")
	}
	return k.executeCommandOnSeed(ctx, cmd)
}

func cleanCertGroups(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, g := range raw {
		if trimmed := strings.TrimSpace(g); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{"system:masters"}
	}
	return out
}

func randomLowerAlnum(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}
