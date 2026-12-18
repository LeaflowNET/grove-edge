package driver_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

func setupSeedAndTenantForDrain(t *testing.T, clusterID string, tenantObjects ...runtime.Object) (*driver.KamajiDriver, *kubefake.Clientset, *kubefake.Clientset, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	ns := driver.TenantNamespace(clusterID)
	seedKube := kubefake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: ns,
			Labels: map[string]string{
				"grove.leaflow.io/cluster-id": clusterID,
				"grove.leaflow.io/managed-by": "grove-edgeagent",
			},
		}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "apiserver-admin-kubeconfig", Namespace: ns},
			Data:       map[string][]byte{"admin.conf": []byte("fake-admin-kubeconfig")},
		},
	)
	scheme := runtime.NewScheme()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	})
	tenantKube := kubefake.NewSimpleClientset(tenantObjects...)
	drv := driver.NewKamajiK8sDriver(t.TempDir(), seedKube, seedDyn, func([]byte) (kubernetes.Interface, error) {
		return tenantKube, nil
	})
	drv.SetDrainPollInterval(10 * time.Millisecond)
	return drv, seedKube, tenantKube, seedDyn
}

func readyNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
}

func TestBoundedDrainExemptsSystemPodsAndReportsPDBBlockers(t *testing.T) {
	ctx := context.Background()
	clusterID := "gcls_01drainpdb0000000000000001"
	nodeName := "worker-drain-1"

	dsPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cilium-abc", Namespace: "kube-system", UID: types.UID("u-ds"),
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "cilium"}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
	mirrorPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "static-pod", Namespace: "kube-system", UID: types.UID("u-mirror"),
			Annotations: map[string]string{corev1.MirrorPodAnnotationKey: "hash"},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
	ignorePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "ignored-pod", Namespace: "default", UID: types.UID("u-ign"),
			Annotations: map[string]string{"grove.leaflow.io/drain-ignore": "true"},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
	succeededPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "job-done", Namespace: "default", UID: types.UID("u-done")},
		Spec:       corev1.PodSpec{NodeName: nodeName},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	pdbPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "stateful-pdb-0", Namespace: "default", UID: types.UID("u-pdb")},
		Spec:       corev1.PodSpec{NodeName: nodeName},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	normalPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "default", UID: types.UID("u-web")},
		Spec:       corev1.PodSpec{NodeName: nodeName},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	drv, _, tenantKube, _ := setupSeedAndTenantForDrain(t, clusterID,
		readyNode(nodeName), dsPod, mirrorPod, ignorePod, succeededPod, pdbPod, normalPod,
	)

	// Simulate real K8s eviction behavior:
	// - stateful-pdb-0 returns 429 TooManyRequests (PDB violation)
	// - web-0 succeeds and deletes the pod
	tenantKube.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		createAct := action.(k8stesting.CreateAction)
		obj := createAct.GetObject().(metav1.Object)
		if obj.GetName() == "stateful-pdb-0" {
			return true, nil, apierrors.NewTooManyRequests("Cannot evict pod as it would violate the pod's disruption budget", 1)
		}
		_ = tenantKube.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), obj.GetNamespace(), obj.GetName())
		return true, createAct.GetObject(), nil
	})

	// 1. Manual drain (force=false, short timeout=1s): must evict web-0, keep exempt pods,
	// apply cordon + draining taint, and return structured PDB_BLOCKED error for stateful-pdb-0.
	_, err := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandId:   "gcmd_drain1",
		ClusterId:   clusterID,
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE,
		PayloadJson: `{"kubernetes_node_name":"worker-drain-1","grace_seconds":1,"drain_timeout_seconds":1,"force":false}`,
	})
	if err == nil {
		t.Fatalf("expected PDB_BLOCKED drain timeout error with force=false, got nil")
	}
	if !strings.Contains(err.Error(), "default/stateful-pdb-0 (PDB_BLOCKED)") {
		t.Fatalf("expected structured PDB_BLOCKED error, got: %v", err)
	}
	// Verify normalPod was evicted despite pdbPod blocking!
	if _, getErr := tenantKube.CoreV1().Pods("default").Get(ctx, "web-0", metav1.GetOptions{}); !apierrors.IsNotFound(getErr) {
		t.Fatalf("expected normal pod web-0 to have been evicted despite sibling PDB block")
	}
	// Verify exempt pods remain untouched.
	for _, pair := range [][2]string{{"kube-system", "cilium-abc"}, {"kube-system", "static-pod"}, {"default", "ignored-pod"}} {
		if _, getErr := tenantKube.CoreV1().Pods(pair[0]).Get(ctx, pair[1], metav1.GetOptions{}); getErr != nil {
			t.Fatalf("exempt pod %s/%s should not be evicted: %v", pair[0], pair[1], getErr)
		}
	}
	// Verify node has unschedulable=true AND grove.leaflow.io/draining taint.
	nodeAfter, err := tenantKube.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get node after drain: %v", err)
	}
	if !nodeAfter.Spec.Unschedulable {
		t.Fatalf("expected node unschedulable=true after drain")
	}
	foundTaint := false
	for _, taint := range nodeAfter.Spec.Taints {
		if taint.Key == "grove.leaflow.io/draining" && taint.Effect == corev1.TaintEffectNoSchedule {
			foundTaint = true
		}
	}
	if !foundTaint {
		t.Fatalf("expected grove.leaflow.io/draining:NoSchedule taint on drained node, got %+v", nodeAfter.Spec.Taints)
	}

	// 2. Automated force drain (force=true, timeout=1s): must force-delete stateful-pdb-0 and succeed!
	resJSON, err := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandId:   "gcmd_drain2",
		ClusterId:   clusterID,
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE,
		PayloadJson: `{"kubernetes_node_name":"worker-drain-1","grace_seconds":1,"drain_timeout_seconds":1,"force":true}`,
	})
	if err != nil {
		t.Fatalf("expected force drain to succeed, got: %v", err)
	}
	var parsed struct {
		Status     string   `json:"status"`
		ForcedPods []string `json:"forced_pods"`
	}
	if err := json.Unmarshal([]byte(resJSON), &parsed); err != nil {
		t.Fatalf("unmarshal force drain result: %v", err)
	}
	if parsed.Status != "forced" || len(parsed.ForcedPods) != 1 || parsed.ForcedPods[0] != "default/stateful-pdb-0" {
		t.Fatalf("unexpected force drain result: %s", resJSON)
	}

	// 3. Uncordon must clear unschedulable AND remove grove.leaflow.io/draining taint.
	if _, err := drv.ExecuteCommand(ctx, &edgev1.EdgeCommand{
		CommandId:   "gcmd_uncordon",
		ClusterId:   clusterID,
		CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_UNCORDON_NODE,
		PayloadJson: `{"kubernetes_node_name":"worker-drain-1"}`,
	}); err != nil {
		t.Fatalf("uncordon failed: %v", err)
	}
	nodeUncordoned, _ := tenantKube.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if nodeUncordoned.Spec.Unschedulable {
		t.Fatalf("expected unschedulable=false after uncordon")
	}
	for _, taint := range nodeUncordoned.Spec.Taints {
		if taint.Key == "grove.leaflow.io/draining" {
			t.Fatalf("expected draining taint removed after uncordon, still present: %+v", nodeUncordoned.Spec.Taints)
		}
	}
}

func TestGCOrphanClustersDeletesOnlyOrphanSeedNamespaces(t *testing.T) {
	ctx := context.Background()
	activeCID := "gcls_01active000000000000000001"
	orphanCID := "gcls_01orphan000000000000000002"
	activeNS := driver.TenantNamespace(activeCID)
	orphanNS := driver.TenantNamespace(orphanCID)

	seedKube := kubefake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: activeNS,
			Labels: map[string]string{
				"grove.leaflow.io/cluster-id": activeCID,
				"grove.leaflow.io/managed-by": "grove-edgeagent",
			},
		}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: orphanNS,
			Labels: map[string]string{
				"grove.leaflow.io/cluster-id": orphanCID,
				"grove.leaflow.io/managed-by": "grove-edgeagent",
			},
		}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
	)
	scheme := runtime.NewScheme()
	seedDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		driver.TenantControlPlaneGVR: "TenantControlPlaneList",
		driver.DataStoreGVR:          "DataStoreList",
	})
	_, _ = seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(orphanNS).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kamaji.clastix.io/v1alpha1",
			"kind":       "TenantControlPlane",
			"metadata":   map[string]any{"name": "apiserver", "namespace": orphanNS},
		},
	}, metav1.CreateOptions{})

	drv := driver.NewKamajiK8sDriver(t.TempDir(), seedKube, seedDyn, nil)
	if err := drv.GCOrphanClusters(ctx, map[string]struct{}{activeCID: {}}); err != nil {
		t.Fatalf("GCOrphanClusters failed: %v", err)
	}
	if _, err := seedKube.CoreV1().Namespaces().Get(ctx, activeNS, metav1.GetOptions{}); err != nil {
		t.Fatalf("active namespace should remain intact: %v", err)
	}
	if _, err := seedKube.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{}); err != nil {
		t.Fatalf("unmanaged kube-system namespace should remain intact: %v", err)
	}
	if _, err := seedKube.CoreV1().Namespaces().Get(ctx, orphanNS, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected orphan namespace %s to be deleted, got err=%v", orphanNS, err)
	}
	if _, err := seedDyn.Resource(driver.TenantControlPlaneGVR).Namespace(orphanNS).Get(ctx, "apiserver", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected orphan TenantControlPlane to be deleted, got err=%v", err)
	}
}
