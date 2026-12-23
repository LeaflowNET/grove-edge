package driver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	typev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

func generateTestCAPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-kamaji-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestKamajiK8sDriver_FullLiveClientGoLifecycle(t *testing.T) {
	ctx := context.Background()
	seedKube := kubefake.NewSimpleClientset()
	tenantKube := kubefake.NewSimpleClientset()

	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	}
	dsObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kamaji.clastix.io/v1alpha1",
			"kind":       "DataStore",
			"metadata": map[string]any{
				"name": "etcd-shared-01",
				"annotations": map[string]any{
					"grove.leaflow.io/observed-used-mib": "120",
				},
			},
			"spec": map[string]any{
				"driver":    "etcd",
				"endpoints": []any{"10.0.0.1:2379", "10.0.0.2:2379", "10.0.0.3:2379"},
				"tlsConfig": map[string]any{
					"certificateAuthority": map[string]any{
						"certificate": map[string]any{
							"secretReference": map[string]any{
								"name":      "etcd-certs",
								"namespace": "kamaji-system",
								"keyPath":   "ca.crt",
							},
						},
					},
					"clientCertificate": map[string]any{
						"certificate": map[string]any{
							"secretReference": map[string]any{
								"name":      "etcd-certs",
								"namespace": "kamaji-system",
								"keyPath":   "root-client.crt",
							},
						},
						"privateKey": map[string]any{
							"secretReference": map[string]any{
								"name":      "etcd-certs",
								"namespace": "kamaji-system",
								"keyPath":   "root-client.key",
							},
						},
					},
				},
			},
			"status": map[string]any{
				"usedBy": []any{"grove-gcls-01/apiserver"},
			},
		},
	}
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, dsObj)

	drv := driver.NewKamajiK8sDriver(
		t.TempDir(),
		seedKube,
		seedDyn,
		func(_ []byte) (kubernetes.Interface, error) { return tenantKube, nil },
	)

	// 1. CollectEtcdMetrics auto-discovers live Kamaji DataStore CRs from Seed API and fails closed
	// (healthy=false, 0 MiB) when all etcd endpoints are unreachable rather than fabricating health/usage.
	metrics := drv.CollectEtcdMetrics(ctx)
	require.Len(t, metrics, 1)
	require.Equal(t, "etcd-shared-01", metrics[0].GetDatastoreName())
	require.Equal(t, int64(3), metrics[0].GetMemberCount())
	require.False(t, metrics[0].GetHealthy())
	require.Equal(t, int64(0), metrics[0].GetUsedMib())
	require.Equal(t, int64(0), metrics[0].GetAllocatedMib())

	// Empty datastore_name on defrag/snapshot must fail explicitly (never fake-succeed).
	_, emptyDSErr := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DEFRAG_ETCD_POOL,
		PayloadJson: `{"datastore_name":""}`,
	})
	require.Error(t, emptyDSErr)

	// s3:// snapshot without an explicit uploader image must fail explicitly (never invoke missing curl).
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{
		EtcdSnapshotS3URI: "s3://grove-backups/etcd",
	})
	_, s3NoImgErr := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD,
		PayloadJson: `{"datastore_name":"etcd-shared-01"}`,
	})
	require.Error(t, s3NoImgErr)
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{})

	// 2. ReconcileCluster creates Namespace + Kamaji TenantControlPlane CR with Private VIP SAN.
	cid := "gcls_01testcluster"
	ns := driver.TenantNamespace(cid)
	desired := &edgev1.DesiredCluster{
		ClusterId:         cid,
		DesiredGeneration: 1,
		KubernetesVersion: "1.32.4",
		ControlPlaneTier:  typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA,
		EtcdDatastoreName: "etcd-shared-01",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/12",
		ApiServerDomain:   "cls.k8s.local",
		ExtraCertSans:     []string{"10.88.0.10"},
		Addons: []*edgev1.DesiredAddonSpec{
			{AddonType: "cilium", Enabled: true},
			{AddonType: "coredns", Enabled: true},
			{AddonType: "grove_csi", Enabled: true},
			{AddonType: "grove_ccm", Enabled: true},
			{AddonType: "metrics_server", Enabled: false},
		},
	}
	obs1, err := drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)
	require.False(t, obs1.ControlPlaneReady, "newly created control plane without Ready status must not falsely claim Ready")
	require.NotContains(t, obs1.StatusMessage, "Kamaji", "tenant-facing status must never leak internal implementation names")
	require.NotContains(t, obs1.StatusMessage, "TenantControlPlane", "tenant-facing status must never leak internal CRD names")

	tcpCR, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Get(ctx, "apiserver", metav1.GetOptions{})
	require.NoError(t, err)
	sans, found, err := unstructured.NestedStringSlice(tcpCR.Object, "spec", "networkProfile", "certSANs")
	require.NoError(t, err)
	require.True(t, found)
	require.Contains(t, sans, "10.88.0.10")
	// HA control plane must set replicas=2, host topologySpreadConstraints, and apiserver-pdb.
	haReplicas, _, err := unstructured.NestedInt64(tcpCR.Object, "spec", "controlPlane", "deployment", "replicas")
	require.NoError(t, err)
	require.Equal(t, int64(2), haReplicas)
	tsc, tscFound, err := unstructured.NestedSlice(tcpCR.Object, "spec", "controlPlane", "deployment", "topologySpreadConstraints")
	require.NoError(t, err)
	require.True(t, tscFound)
	require.Len(t, tsc, 1)
	apiserverPDB, err := seedKube.PolicyV1().PodDisruptionBudgets(ns).Get(ctx, "apiserver-pdb", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, int32(1), apiserverPDB.Spec.MinAvailable.IntVal)

	// 3. Simulate Kamaji marking TCP Ready, writing CA + admin kubeconfig Secrets, and tenant nodes joining.
	require.NoError(t, unstructured.SetNestedField(tcpCR.Object, "Ready", "status", "kubernetes", "version", "status"))
	require.NoError(t, unstructured.SetNestedField(tcpCR.Object, "v1.32.4", "status", "kubernetes", "version", "version"))
	_, err = seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Update(ctx, tcpCR, metav1.UpdateOptions{})
	require.NoError(t, err)

	caCertPEM, caKeyPEM := generateTestCAPEM(t)
	_, err = seedKube.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver-ca", Namespace: ns},
		Data:       map[string][]byte{"ca.crt": caCertPEM, "ca.key": caKeyPEM},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = seedKube.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver-admin-kubeconfig", Namespace: ns},
		Data:       map[string][]byte{"admin.conf": []byte("apiVersion: v1\nkind: Config\n")},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	_, err = tenantKube.CoreV1().Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-01"},
		Spec:       corev1.NodeSpec{ProviderID: "grove://gcls_01/gnode_01"},
		Status: corev1.NodeStatus{
			NodeInfo:   corev1.NodeSystemInfo{KubeletVersion: "v1.32.4"},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Message: "kubelet ready"}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = tenantKube.CoreV1().Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-02"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "PLEG unhealthy"}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	// Seed real kube-system addon workloads in tenant cluster:
	// - cilium DaemonSet ready (2/2) -> "ready"
	// - coredns Deployment degraded (0/2) -> "degraded"
	// - grove-csi-controller Deployment absent -> "installing"
	// - metrics_server disabled -> "disabled"
	two := int32(2)
	_, err = tenantKube.AppsV1().DaemonSets(metav1.NamespaceSystem).Create(ctx, &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium", Namespace: metav1.NamespaceSystem},
		Status:     appsv1.DaemonSetStatus{DesiredNumberScheduled: 2, NumberReady: 2},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = tenantKube.AppsV1().Deployments(metav1.NamespaceSystem).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "coredns", Namespace: metav1.NamespaceSystem},
		Spec:       appsv1.DeploymentSpec{Replicas: &two},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 0},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	obs2, err := drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)
	require.True(t, obs2.ControlPlaneReady)
	require.Equal(t, "Control plane is ready", obs2.StatusMessage)
	require.Equal(t, string(caCertPEM), obs2.CACertPEM)
	require.Equal(t, int64(120), obs2.ObservedEtcdUsedMiB, "must read real observed etcd usage instead of hardcoded 24")
	require.Len(t, obs2.Nodes, 2)
	addonStatus := map[string]string{}
	for _, a := range obs2.Addons {
		addonStatus[a.GetAddonType()] = a.GetStatus()
	}
	require.Equal(t, "running", addonStatus["cilium"])
	require.Equal(t, "degraded", addonStatus["coredns"])
	require.Equal(t, "installing", addonStatus["grove_csi"])
	require.Equal(t, "disabled", addonStatus["metrics_server"])

	// 4. Execute ISSUE_BOOTSTRAP_TOKEN -> creates real kube-system/bootstrap-token-* Secret on tenant cluster!
	btOut, err := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_BOOTSTRAP_TOKEN,
		ClusterId:   cid,
	})
	require.NoError(t, err)
	var btRes map[string]string
	require.NoError(t, json.Unmarshal([]byte(btOut), &btRes))
	require.True(t, strings.HasPrefix(btRes["ca_cert_hash"], "sha256:"))
	tokenID, _, ok := strings.Cut(btRes["bootstrap_token"], ".")
	require.True(t, ok)
	btSec, err := tenantKube.CoreV1().Secrets(metav1.NamespaceSystem).Get(ctx, "bootstrap-token-"+tokenID, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, corev1.SecretTypeBootstrapToken, btSec.Type)

	// 5. Execute ISSUE_KUBECONFIG for scoped service -> reconciles Namespace + Role + RoleBinding and signs non-admin cert!
	kcPayload, _ := json.Marshal(map[string]any{
		"cluster_id":         cid,
		"endpoint":           "https://cls.k8s.local:6443",
		"subject":            "grove-service:sandbox",
		"groups":             []string{"grove:service:sandbox"},
		"allowed_namespaces": []string{"sandbox-ns"},
	})
	kcOut, err := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_KUBECONFIG,
		ClusterId:   cid,
		PayloadJson: string(kcPayload),
	})
	require.NoError(t, err)
	var kcRes map[string]string
	require.NoError(t, json.Unmarshal([]byte(kcOut), &kcRes))
	_, err = tenantKube.CoreV1().Namespaces().Get(ctx, "sandbox-ns", metav1.GetOptions{})
	require.NoError(t, err)
	_, err = tenantKube.RbacV1().Roles("sandbox-ns").Get(ctx, "grove-service-namespace-admin", metav1.GetOptions{})
	require.NoError(t, err)
	rbs, err := tenantKube.RbacV1().RoleBindings("sandbox-ns").List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, rbs.Items, 1)

	// Verify signed client cert carries non-admin group.
	for _, line := range strings.Split(kcRes["kubeconfig_yaml"], "\n") {
		if strings.Contains(line, "client-certificate-data:") {
			b64 := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "client-certificate-data:"))
			raw, decErr := base64.StdEncoding.DecodeString(b64)
			require.NoError(t, decErr)
			blk, _ := pem.Decode(raw)
			parsedCert, parseErr := x509.ParseCertificate(blk.Bytes)
			require.NoError(t, parseErr)
			require.Equal(t, []string{"grove:service:sandbox"}, parsedCert.Subject.Organization)
		}
	}

	// 6. Execute CORDON_NODE, DRAIN_NODE, and DELETE_NODE on real tenant client!
	_, err = drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_CORDON_NODE,
		ClusterId:   cid,
		PayloadJson: `{"kubernetes_node_name":"worker-02"}`,
	})
	require.NoError(t, err)
	n2, err := tenantKube.CoreV1().Nodes().Get(ctx, "worker-02", metav1.GetOptions{})
	require.NoError(t, err)
	require.True(t, n2.Spec.Unschedulable)

	_, err = drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DELETE_NODE,
		ClusterId:   cid,
		PayloadJson: `{"kubernetes_node_name":"worker-02"}`,
	})
	require.NoError(t, err)
	_, err = tenantKube.CoreV1().Nodes().Get(ctx, "worker-02", metav1.GetOptions{})
	require.Error(t, err)

	// 7. Execute DEFRAG_ETCD_POOL -> creates a real compact+rolling-defrag batch/v1 Job on Seed, waits for completion, and annotates DataStore CR!
	drv.SetJobPollInterval(5 * time.Millisecond)
	seedKube.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ca := action.(k8stesting.CreateAction)
		j := ca.GetObject().(*batchv1.Job).DeepCopy()
		j.Status.Succeeded = 1
		_ = seedKube.Tracker().Add(j)
		return true, j, nil
	})
	_, err = drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DEFRAG_ETCD_POOL,
		PayloadJson: `{"datastore_name":"etcd-shared-01","etcd_pool_id":"getcd_01"}`,
	})
	require.NoError(t, err)
	dsAfter, err := seedDyn.Resource(driver.DataStoreGVR).Get(ctx, "etcd-shared-01", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, dsAfter.GetAnnotations()["grove.leaflow.io/last-defrag-requested-at"])
	jobs, err := seedKube.BatchV1().Jobs("kamaji-system").List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, jobs.Items, 1)
	job := jobs.Items[0]
	require.Contains(t, job.Name, "grove-etcd-defrag-etcd-shared-01")
	require.Contains(t, job.Spec.Template.Spec.Containers[0].Command[2], "etcdctl compact")
	require.GreaterOrEqual(t, len(job.Spec.Template.Spec.Volumes), 2)
	envMap := map[string]string{}
	for _, ev := range job.Spec.Template.Spec.Containers[0].Env {
		envMap[ev.Name] = ev.Value
	}
	require.Equal(t, "/etc/etcd-tls/ca/ca.crt", envMap["ETCDCTL_CACERT"])
	require.Equal(t, "/etc/etcd-tls/client/root-client.crt", envMap["ETCDCTL_CERT"])
	require.Equal(t, "/etc/etcd-tls/client/root-client.key", envMap["ETCDCTL_KEY"])

	// 8. Execute SNAPSHOT_ETCD without durable storage config -> must fail closed instead of discarding to /tmp!
	_, err = drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD,
		PayloadJson: `{"datastore_name":"etcd-shared-01","etcd_pool_id":"getcd_01"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "etcd snapshot destination not configured")

	// 9. Configure Seed-side CSI & CCM + durable snapshot hostPath and verify zero token leakage into tenant cluster!
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{
		EdgeBaseURL:          "https://edge.grove.test",
		EdgeToken:            "super-secret-seed-token",
		CSIImage:             "grove-csi:test",
		CCMImage:             "grove-ccm:test",
		CSIRegion:            "hk-tp-1",
		EtcdSnapshotHostPath: "/var/lib/grove/etcd-snapshots",
	})
	_, err = drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)
	// Seed namespace MUST hold HA grove-csi-controller, grove-ccm, PDBs, and grove-edge-auth Secret.
	csiDep, err := seedKube.AppsV1().Deployments(driver.TenantNamespace(cid)).Get(ctx, "grove-csi-controller", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, csiDep.Spec.Replicas)
	require.Equal(t, int32(2), *csiDep.Spec.Replicas, "HA cluster must deploy 2 grove-csi-controller replicas")
	require.Len(t, csiDep.Spec.Template.Spec.TopologySpreadConstraints, 1)
	for _, c := range csiDep.Spec.Template.Spec.Containers {
		if c.Name != "grove-csi-controller" {
			require.Contains(t, c.Args, "--leader-election=true", "HA CSI sidecar %s must enable leader election", c.Name)
			require.Contains(t, c.Args, "--leader-election-namespace=kube-system")
		}
	}
	_, err = seedKube.PolicyV1().PodDisruptionBudgets(driver.TenantNamespace(cid)).Get(ctx, "grove-csi-controller-pdb", metav1.GetOptions{})
	require.NoError(t, err)

	ccmDep, err := seedKube.AppsV1().Deployments(driver.TenantNamespace(cid)).Get(ctx, "grove-ccm", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, ccmDep.Spec.Replicas)
	require.Equal(t, int32(2), *ccmDep.Spec.Replicas, "HA cluster must deploy 2 grove-ccm replicas")
	require.Len(t, ccmDep.Spec.Template.Spec.TopologySpreadConstraints, 1)
	require.Contains(t, ccmDep.Spec.Template.Spec.Containers[0].Args, "--leader-elect=true")
	_, err = seedKube.PolicyV1().PodDisruptionBudgets(driver.TenantNamespace(cid)).Get(ctx, "grove-ccm-pdb", metav1.GetOptions{})
	require.NoError(t, err)

	_, err = seedKube.CoreV1().Secrets(driver.TenantNamespace(cid)).Get(ctx, "grove-edge-auth", metav1.GetOptions{})
	require.NoError(t, err)
	// Tenant cluster MUST have CSIDriver, default StorageClass, and credential-free grove-csi-node DaemonSet.
	_, err = tenantKube.StorageV1().CSIDrivers().Get(ctx, "grove.csi.leaflow.io", metav1.GetOptions{})
	require.NoError(t, err)
	_, err = tenantKube.StorageV1().StorageClasses().Get(ctx, "grove-block", metav1.GetOptions{})
	require.NoError(t, err)
	csiNodeDS, err := tenantKube.AppsV1().DaemonSets(metav1.NamespaceSystem).Get(ctx, "grove-csi-node", metav1.GetOptions{})
	require.NoError(t, err)
	for _, c := range csiNodeDS.Spec.Template.Spec.Containers {
		for _, env := range c.Env {
			require.NotContains(t, env.Name, "TOKEN", "tenant grove-csi-node must never receive Seed bearer tokens")
		}
	}
	_, err = tenantKube.CoreV1().Secrets(metav1.NamespaceSystem).Get(ctx, "grove-edge-auth", metav1.GetOptions{})
	require.Error(t, err, "grove-edge-auth must never exist in tenant cluster")

	// With durable snapshot hostPath configured, SNAPSHOT_ETCD succeeds and mounts /backups.
	_, err = drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD,
		PayloadJson: `{"datastore_name":"etcd-shared-01","etcd_pool_id":"getcd_01"}`,
	})
	require.NoError(t, err)
}

func TestKamajiDriver_ControlPlaneAdvertiseIPForSingleNICTenantVPC(t *testing.T) {
	ctx := context.Background()
	seedKube := kubefake.NewSimpleClientset()
	scheme := runtime.NewScheme()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	})
	drv := driver.NewKamajiK8sDriver(
		t.TempDir(),
		seedKube,
		seedDyn,
		func([]byte) (kubernetes.Interface, error) { return kubefake.NewSimpleClientset(), nil },
	)
	drv.SetSeedPlatformIP("10.200.0.10")

	cid := "gcls_01single_nic_vpc"
	desired := &edgev1.DesiredCluster{
		ClusterId:               cid,
		DesiredGeneration:       1,
		KubernetesVersion:       "1.37.4",
		ControlPlaneTier:        typev1.ControlPlaneTier_CONTROL_PLANE_TIER_STANDARD,
		EtcdDatastoreName:       "etcd-shared-01",
		PodCidr:                 "10.244.0.0/16",
		ServiceCidr:             "10.96.0.0/16",
		ApiServerDomain:         "single.k8s.hk-tp-1.grove.leaflow.cloud",
		ControlPlaneAdvertiseIp: "10.90.1.201",
	}
	_, err := drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)

	tcpCR, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(driver.TenantNamespace(cid)).Get(ctx, "apiserver", metav1.GetOptions{})
	require.NoError(t, err)
	addr, found, err := unstructured.NestedString(tcpCR.Object, "spec", "networkProfile", "address")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "10.90.1.201", addr, "tenant VPC cluster must advertise its VPC Private VIP rather than Seed platform IP")
	sans, _, err := unstructured.NestedStringSlice(tcpCR.Object, "spec", "networkProfile", "certSANs")
	require.NoError(t, err)
	require.Contains(t, sans, "10.90.1.201")
}

func TestKamajiDriver_CiliumENIVPCNativeRoutingAndPodCIDRStamping(t *testing.T) {
	ctx := context.Background()
	seedKube := kubefake.NewSimpleClientset()
	tenantKube := kubefake.NewSimpleClientset()
	scheme := runtime.NewScheme()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	})
	drv := driver.NewKamajiK8sDriver(
		t.TempDir(),
		seedKube,
		seedDyn,
		func([]byte) (kubernetes.Interface, error) { return tenantKube, nil },
	)
	drv.SetNodeVerifier(func(_ context.Context, _, nodeName string) (*edgev1.VerifyNodeInstanceResponse, error) {
		return &edgev1.VerifyNodeInstanceResponse{
			Exists:               true,
			Running:              true,
			NodeId:               "gnode_01vpcnative",
			ProviderId:           "grove://gnode_01vpcnative",
			RegionCode:           "hk-tp-1",
			AvailabilityZoneCode: "zone_01",
			NodeSpecName:         "standard-2c4g",
			VpcIp:                "10.90.1.42",
			PodCidr:              "10.244.0.64/26",
		}, nil
	})

	cid := "gcls_01vpc_native"
	ns := driver.TenantNamespace(cid)
	desired := &edgev1.DesiredCluster{
		ClusterId:         cid,
		DesiredGeneration: 1,
		KubernetesVersion: "1.37.4",
		ControlPlaneTier:  typev1.ControlPlaneTier_CONTROL_PLANE_TIER_STANDARD,
		EtcdDatastoreName: "etcd-shared-01",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/16",
		VpcCidr:           "10.90.0.0/16",
		CniType:           typev1.CniType_CNI_TYPE_CILIUM_ENI,
		ApiServerDomain:   "native.k8s.hk-tp-1.grove.leaflow.cloud",
		Addons: []*edgev1.DesiredAddonSpec{
			{AddonType: "cilium", Version: "1.19.1", Enabled: true, ConfigJson: `{"devices":"eth0 ens3 enp1s0"}`},
		},
	}

	// First reconcile creates Kamaji TenantControlPlane with --allocate-node-cidrs=false.
	_, err := drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)
	tcpCR, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Get(ctx, "apiserver", metav1.GetOptions{})
	require.NoError(t, err)
	cmArgs, _, err := unstructured.NestedStringSlice(tcpCR.Object, "spec", "controlPlane", "deployment", "extraArgs", "controllerManager")
	require.NoError(t, err)
	require.Equal(t, []string{"--allocate-node-cidrs=false"}, cmArgs)

	// Mark TCP Ready + seed admin kubeconfig Secret + uninitialized tenant node.
	require.NoError(t, unstructured.SetNestedMap(tcpCR.Object, map[string]any{
		"kubernetes": map[string]any{
			"version": map[string]any{"status": "Ready", "version": "v1.37.4"},
		},
	}, "status"))
	_, err = seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Update(ctx, tcpCR, metav1.UpdateOptions{})
	require.NoError(t, err)
	_, err = seedKube.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver-admin-kubeconfig", Namespace: ns},
		Data:       map[string][]byte{"admin.conf": []byte("apiVersion: v1\nkind: Config\n")},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = tenantKube.CoreV1().Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "native-worker-1"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{Key: "node.cloudprovider.kubernetes.io/uninitialized", Effect: corev1.TaintEffectNoSchedule}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	// Second reconcile installs native-routing Cilium Helm Job & stamps node.Spec.PodCIDR.
	_, err = drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)

	job, err := seedKube.BatchV1().Jobs(ns).Get(ctx, "grove-bootstrap-cilium", metav1.GetOptions{})
	require.NoError(t, err)
	script := strings.Join(job.Spec.Template.Spec.Containers[0].Command, " ")
	require.Contains(t, script, "--set-string 'devices=eth0 ens3 enp1s0'")
	require.Contains(t, script, "--set routingMode=native")
	require.Contains(t, script, `--set ipv4NativeRoutingCIDR="10.244.0.0/16"`)
	require.Contains(t, script, "--set autoDirectNodeRoutes=false")
	require.Contains(t, script, "--set ipam.mode=kubernetes")
	require.Contains(t, script, "--set k8s.requireIPv4PodCIDR=true")
	require.Contains(t, script, "--set bpf.masquerade=true")
	require.Contains(t, script, "--set ipMasqAgent.enabled=true")
	require.Contains(t, script, "ipMasqAgent.config.nonMasqueradeCIDRs[0]=10.244.0.0/16")
	require.Contains(t, script, "ipMasqAgent.config.nonMasqueradeCIDRs[1]=10.90.0.0/16")

	updatedNode, err := tenantKube.CoreV1().Nodes().Get(ctx, "native-worker-1", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "10.244.0.64/26", updatedNode.Spec.PodCIDR)
	require.Equal(t, []string{"10.244.0.64/26"}, updatedNode.Spec.PodCIDRs)
	require.Empty(t, updatedNode.Spec.Taints, "uninitialized taint should be removed once PodCIDR is stamped")
	require.Equal(t, "10.90.1.42", updatedNode.Status.Addresses[0].Address)
}

func TestKamajiDriver_DynamicStorageClassesAndAddonAutoUpgrade(t *testing.T) {
	ctx := context.Background()
	seedKube := kubefake.NewSimpleClientset()
	tenantKube := kubefake.NewSimpleClientset()
	scheme := runtime.NewScheme()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	})

	drv := driver.NewKamajiK8sDriver(
		t.TempDir(),
		seedKube,
		seedDyn,
		func([]byte) (kubernetes.Interface, error) { return tenantKube, nil },
	)
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{
		EdgeBaseURL:        "https://grove-edge.test",
		EdgeToken:          "tok_v1",
		CSIImage:           "ghcr.io/leaflownet/grove-edge/csi:v0.1.2",
		CCMImage:           "ghcr.io/leaflownet/grove-edge/ccm:v0.1.2",
		MetricsServerImage: "registry.k8s.io/metrics-server/metrics-server:v0.7.2",
		CSIRegion:          "hk-tp-1",
	})

	cid := "gcls_01dynsc"
	ns := driver.TenantNamespace(cid)
	desired := &edgev1.DesiredCluster{
		ClusterId:         cid,
		DesiredGeneration: 1,
		KubernetesVersion: "1.37.4",
		ControlPlaneTier:  typev1.ControlPlaneTier_CONTROL_PLANE_TIER_STANDARD,
		EtcdDatastoreName: "default",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/16",
		ApiServerDomain:   "dynsc.hk-tp-1.grove.test",
		Addons: []*edgev1.DesiredAddonSpec{
			{
				AddonType: "grove_csi",
				Enabled:   true,
				ConfigJson: `{"storage_classes":[` +
					`{"name":"grove-block","volume_type_id":"voltype_gp","volume_type_name":"General Purpose Gen 1","fs_type":"ext4","is_default":true,"min_size_gib":20,"max_size_gib":256,"size_step_gib":1},` +
					`{"name":"grove-block-high-performance-gen-1","volume_type_id":"voltype_hp","volume_type_name":"High Performance Gen 1","fs_type":"ext4","is_default":false,"min_size_gib":10,"max_size_gib":1024,"size_step_gib":1}` +
					`]}`,
			},
			{AddonType: "grove_ccm", Enabled: true},
			{AddonType: "metrics_server", Enabled: true},
		},
	}

	// First reconcile creates TCP; simulate Ready + admin kubeconfig Secret so addons reconcile.
	_, err := drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)
	tcpCR, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Get(ctx, "apiserver", metav1.GetOptions{})
	require.NoError(t, err)
	require.NoError(t, unstructured.SetNestedMap(tcpCR.Object, map[string]any{
		"kubernetes": map[string]any{"version": map[string]any{"status": "Ready", "version": "v1.37.4"}},
	}, "status"))
	_, err = seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Update(ctx, tcpCR, metav1.UpdateOptions{})
	require.NoError(t, err)
	_, err = seedKube.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver-admin-kubeconfig", Namespace: ns},
		Data:       map[string][]byte{"admin.conf": []byte("apiVersion: v1\nkind: Config\n")},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	_, err = drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)

	// 1. Both dynamic StorageClasses exist with metadata annotations from Compute.
	scDef, err := tenantKube.StorageV1().StorageClasses().Get(ctx, "grove-block", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "voltype_gp", scDef.Parameters["volumeTypeId"])
	require.Equal(t, "General Purpose Gen 1", scDef.Parameters["volumeTypeName"])
	require.Equal(t, "true", scDef.Annotations["storageclass.kubernetes.io/is-default-class"])
	require.Equal(t, "20", scDef.Annotations["grove.leaflow.io/min-size-gib"])
	require.Equal(t, "256", scDef.Annotations["grove.leaflow.io/max-size-gib"])

	scHP, err := tenantKube.StorageV1().StorageClasses().Get(ctx, "grove-block-high-performance-gen-1", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "voltype_hp", scHP.Parameters["volumeTypeId"])
	require.Equal(t, "", scHP.Annotations["storageclass.kubernetes.io/is-default-class"])
	require.Equal(t, "10", scHP.Annotations["grove.leaflow.io/min-size-gib"])

	// Tenant flips is-default-class off grove-block; later Compute updates min_size_gib to 10 & adds a 3rd tier.
	scDef.Annotations["storageclass.kubernetes.io/is-default-class"] = "false"
	_, err = tenantKube.StorageV1().StorageClasses().Update(ctx, scDef, metav1.UpdateOptions{})
	require.NoError(t, err)

	desired.Addons[0].ConfigJson = `{"storage_classes":[` +
		`{"name":"grove-block","volume_type_id":"voltype_gp","volume_type_name":"General Purpose Gen 1","fs_type":"ext4","is_default":true,"min_size_gib":10,"max_size_gib":512,"size_step_gib":1},` +
		`{"name":"grove-block-high-performance-gen-1","volume_type_id":"voltype_hp","volume_type_name":"High Performance Gen 1","fs_type":"ext4","is_default":false,"min_size_gib":10,"max_size_gib":1024,"size_step_gib":1},` +
		`{"name":"grove-block-ultra-nvme","volume_type_id":"voltype_nvme","volume_type_name":"Ultra NVMe","fs_type":"ext4","is_default":false,"min_size_gib":50,"max_size_gib":4096,"size_step_gib":10}` +
		`]}`

	// 2. Bump CSI/CCM/metrics-server images on Seed edgeagent and reconcile existing cluster.
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{
		EdgeBaseURL:        "https://grove-edge.test",
		EdgeToken:          "tok_v1",
		CSIImage:           "ghcr.io/leaflownet/grove-edge/csi:v0.1.3",
		CCMImage:           "ghcr.io/leaflownet/grove-edge/ccm:v0.1.3",
		MetricsServerImage: "registry.k8s.io/metrics-server/metrics-server:v0.7.3",
		CSIRegion:          "hk-tp-1",
	})
	_, err = drv.ReconcileCluster(ctx, desired)
	require.NoError(t, err)

	// StorageClass metadata refreshed without clobbering tenant's is-default-class override, and new tier auto-created!
	scDefAfter, err := tenantKube.StorageV1().StorageClasses().Get(ctx, "grove-block", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "false", scDefAfter.Annotations["storageclass.kubernetes.io/is-default-class"], "must preserve tenant default-class override")
	require.Equal(t, "10", scDefAfter.Annotations["grove.leaflow.io/min-size-gib"])
	require.Equal(t, "512", scDefAfter.Annotations["grove.leaflow.io/max-size-gib"])

	scNVMe, err := tenantKube.StorageV1().StorageClasses().Get(ctx, "grove-block-ultra-nvme", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "voltype_nvme", scNVMe.Parameters["volumeTypeId"])
	require.Equal(t, "50", scNVMe.Annotations["grove.leaflow.io/min-size-gib"])
	require.Equal(t, "10", scNVMe.Annotations["grove.leaflow.io/size-step-gib"])

	// All managed workloads automatically rolled to v0.1.3 / v0.7.3!
	csiNodeDS, err := tenantKube.AppsV1().DaemonSets(metav1.NamespaceSystem).Get(ctx, "grove-csi-node", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/leaflownet/grove-edge/csi:v0.1.3", csiNodeDS.Spec.Template.Spec.Containers[0].Image)

	csiCtrlDep, err := seedKube.AppsV1().Deployments(ns).Get(ctx, "grove-csi-controller", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/leaflownet/grove-edge/csi:v0.1.3", csiCtrlDep.Spec.Template.Spec.Containers[0].Image)

	ccmDep, err := seedKube.AppsV1().Deployments(ns).Get(ctx, "grove-ccm", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/leaflownet/grove-edge/ccm:v0.1.3", ccmDep.Spec.Template.Spec.Containers[0].Image)

	msDep, err := tenantKube.AppsV1().Deployments(metav1.NamespaceSystem).Get(ctx, "metrics-server", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "registry.k8s.io/metrics-server/metrics-server:v0.7.3", msDep.Spec.Template.Spec.Containers[0].Image)
}

func TestKamajiDriver_CiliumDevicesNormalizationAndInjectionGuard(t *testing.T) {
	tests := []struct {
		name      string
		config    string
		wantFlag  string
		forbidKey bool
	}{
		{
			name:     "space-separated multi-device list",
			config:   `{"devices":"eth0 ens3 enp1s0"}`,
			wantFlag: "--set-string 'devices=eth0 ens3 enp1s0'",
		},
		{
			name:     "comma-separated list normalized to spaces for Helm safety",
			config:   `{"devices":"eth1,ens4,enp2s0"}`,
			wantFlag: "--set-string 'devices=eth1 ens4 enp2s0'",
		},
		{
			name:     "wildcard and exclusion filter preserved",
			config:   `{"devices":"eth+,!eth0"}`,
			wantFlag: "--set-string 'devices=eth+ !eth0'",
		},
		{
			name:      "shell metacharacters rejected fail-closed",
			config:    `{"devices":"eth0; rm -rf /"}`,
			forbidKey: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			seedKube := kubefake.NewSimpleClientset()
			tenantKube := kubefake.NewSimpleClientset()
			scheme := runtime.NewScheme()
			seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
				driver.TenantControlPlaneGVR: "TenantControlPlaneList",
				driver.DataStoreGVR:          "DataStoreList",
			})
			drv := driver.NewKamajiK8sDriver(
				t.TempDir(),
				seedKube,
				seedDyn,
				func([]byte) (kubernetes.Interface, error) { return tenantKube, nil },
			)
			cid := "gcls_01dev_" + strings.ReplaceAll(tc.name[:4], " ", "")
			ns := driver.TenantNamespace(cid)
			desired := &edgev1.DesiredCluster{
				ClusterId:         cid,
				DesiredGeneration: 1,
				KubernetesVersion: "1.37.4",
				ControlPlaneTier:  typev1.ControlPlaneTier_CONTROL_PLANE_TIER_STANDARD,
				EtcdDatastoreName: "etcd-shared-01",
				PodCidr:           "10.244.0.0/16",
				ServiceCidr:       "10.96.0.0/16",
				CniType:           typev1.CniType_CNI_TYPE_CILIUM_OVERLAY,
				ApiServerDomain:   "dev.k8s.hk-tp-1.grove.leaflow.cloud",
				Addons: []*edgev1.DesiredAddonSpec{
					{AddonType: "cilium", Version: "1.19.1", Enabled: true, ConfigJson: tc.config},
				},
			}
			_, err := drv.ReconcileCluster(ctx, desired)
			require.NoError(t, err)
			tcpCR, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Get(ctx, "apiserver", metav1.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, unstructured.SetNestedMap(tcpCR.Object, map[string]any{
				"kubernetes": map[string]any{"version": map[string]any{"status": "Ready", "version": "v1.37.4"}},
			}, "status"))
			_, err = seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(ns).Update(ctx, tcpCR, metav1.UpdateOptions{})
			require.NoError(t, err)
			_, err = seedKube.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "apiserver-admin-kubeconfig", Namespace: ns},
				Data:       map[string][]byte{"admin.conf": []byte("apiVersion: v1\nkind: Config\n")},
			}, metav1.CreateOptions{})
			require.NoError(t, err)

			_, err = drv.ReconcileCluster(ctx, desired)
			require.NoError(t, err)

			job, err := seedKube.BatchV1().Jobs(ns).Get(ctx, "grove-bootstrap-cilium", metav1.GetOptions{})
			require.NoError(t, err)
			script := strings.Join(job.Spec.Template.Spec.Containers[0].Command, " ")
			if tc.forbidKey {
				require.NotContains(t, script, "devices=")
			} else {
				require.Contains(t, script, tc.wantFlag)
			}
		})
	}
}
