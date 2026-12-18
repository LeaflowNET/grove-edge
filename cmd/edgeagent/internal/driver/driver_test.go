package driver

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	typev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

func TestKamajiDriver_RendersTenantControlPlaneManifestWithPrivateVIP(t *testing.T) {
	dir := t.TempDir()
	seedKube := fake.NewSimpleClientset()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			TenantControlPlaneGVR: "TenantControlPlaneList",
			DataStoreGVR:          "DataStoreList",
		},
	)
	drv := NewKamajiK8sDriver(dir, seedKube, seedDyn, nil)

	desired := &edgev1.DesiredCluster{
		ClusterId:         "gcls_01kamaji",
		DesiredGeneration: 3,
		KubernetesVersion: "1.37.4",
		ControlPlaneTier:  typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA,
		EtcdDatastoreName: "etcd-dedicated-01",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/12",
		ApiServerDomain:   "gcls-01kamaji.k8s.hk-tp-1.grove.leaflow.cloud",
		ExtraCertSans:     []string{"10.20.1.15"},
	}

	obs, err := drv.ReconcileCluster(context.Background(), desired)
	require.NoError(t, err)
	require.NotNil(t, obs)

	raw, err := os.ReadFile(filepath.Join(dir, "gcls_01kamaji.yaml"))
	require.NoError(t, err)
	yamlText := string(raw)
	require.Contains(t, yamlText, "kind: TenantControlPlane")
	require.Contains(t, yamlText, "dataStore: etcd-dedicated-01")
	require.Contains(t, yamlText, "replicas: 2")
	require.Contains(t, yamlText, "10.20.1.15")
	require.Contains(t, yamlText, "gcls-01kamaji.k8s.hk-tp-1.grove.leaflow.cloud")
}

func TestKamajiDriver_FailClosedWithoutSeedClients(t *testing.T) {
	drv := &KamajiDriver{}
	_, err := drv.ReconcileCluster(context.Background(), &edgev1.DesiredCluster{ClusterId: "gcls_01missing"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "requires live L0 Seed Kubernetes clients")

	_, err = drv.ExecuteCommand(context.Background(), &edgev1.EdgeCommand{CommandId: "gcmd_1"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "requires live L0 Seed Kubernetes clients")
}
