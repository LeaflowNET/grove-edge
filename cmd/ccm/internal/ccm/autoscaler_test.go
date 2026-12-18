package ccm

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/cache"
	corelisters "k8s.io/client-go/listers/core/v1"
	policylisters "k8s.io/client-go/listers/policy/v1"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
	grovetypev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

type fakeAutoscalerEdge struct {
	edgev1connect.UnimplementedEdgeControlServiceHandler
	poolsResp   *edgev1.ListAutoscalablePoolsResponse
	scaleReqs   []*edgev1.RequestAutoScalePoolRequest
}

func (f *fakeAutoscalerEdge) ListAutoscalablePools(_ context.Context, _ *connect.Request[edgev1.ListAutoscalablePoolsRequest]) (*connect.Response[edgev1.ListAutoscalablePoolsResponse], error) {
	return connect.NewResponse(f.poolsResp), nil
}

func (f *fakeAutoscalerEdge) RequestAutoScalePool(_ context.Context, req *connect.Request[edgev1.RequestAutoScalePoolRequest]) (*connect.Response[edgev1.RequestAutoScalePoolResponse], error) {
	f.scaleReqs = append(f.scaleReqs, req.Msg)
	return connect.NewResponse(&edgev1.RequestAutoScalePoolResponse{
		Accepted:              true,
		EffectiveDesiredCount: req.Msg.GetDesiredCount(),
		Message:               "accepted",
	}), nil
}

type fakeAutoscalerClient struct {
	edgev1connect.EdgeControlServiceClient
	srv *fakeAutoscalerEdge
}

func (c *fakeAutoscalerClient) ListAutoscalablePools(ctx context.Context, req *connect.Request[edgev1.ListAutoscalablePoolsRequest]) (*connect.Response[edgev1.ListAutoscalablePoolsResponse], error) {
	return c.srv.ListAutoscalablePools(ctx, req)
}

func (c *fakeAutoscalerClient) RequestAutoScalePool(ctx context.Context, req *connect.Request[edgev1.RequestAutoScalePoolRequest]) (*connect.Response[edgev1.RequestAutoScalePoolResponse], error) {
	return c.srv.RequestAutoScalePool(ctx, req)
}

func buildListers(nodes []*corev1.Node, pods []*corev1.Pod, pdbs []*policyv1.PodDisruptionBudget) (corelisters.NodeLister, corelisters.PodLister, policylisters.PodDisruptionBudgetLister) {
	nodeIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, n := range nodes {
		_ = nodeIdx.Add(n)
	}
	podIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, p := range pods {
		_ = podIdx.Add(p)
	}
	pdbIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, pdb := range pdbs {
		_ = pdbIdx.Add(pdb)
	}
	return corelisters.NewNodeLister(nodeIdx), corelisters.NewPodLister(podIdx), policylisters.NewPodDisruptionBudgetLister(pdbIdx)
}

func makeReadyNode(name, poolName string, cpuCores, memGiB int64, createdAt time.Time) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			CreationTimestamp: metav1.NewTime(createdAt),
			Labels: map[string]string{
				labelNodePoolName: poolName,
			},
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    *resource.NewQuantity(cpuCores, resource.DecimalSI),
				corev1.ResourceMemory: *resource.NewQuantity(memGiB*1024*1024*1024, resource.BinarySI),
			},
		},
	}
}

func makeUnschedulablePod(name string, cpuMillis, memMiB int64, selector map[string]string, since time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: corev1.PodSpec{
			NodeSelector: selector,
			Containers: []corev1.Container{{
				Name: "app",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    *resource.NewMilliQuantity(cpuMillis, resource.DecimalSI),
						corev1.ResourceMemory: *resource.NewQuantity(memMiB*1024*1024, resource.BinarySI),
					},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionFalse,
				Reason:             corev1.PodReasonUnschedulable,
				LastTransitionTime: metav1.NewTime(since),
			}},
		},
	}
}

func TestAutoscalerScaleUpOnUnschedulablePodAndRespectsTaints(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	srv := &fakeAutoscalerEdge{
		poolsResp: &edgev1.ListAutoscalablePoolsResponse{
			ScaleUpCooldownSeconds: 60,
			ScaleDownDelaySeconds:  300,
			Pools: []*edgev1.AutoscalableNodePool{
				{
					NodePoolId:    "gnp_gpu",
					Name:          "gpu-pool",
					MinCount:      0,
					MaxCount:      4,
					DesiredCount:  0,
					CurrentCount:  0,
					ReadyCount:    0,
					NodeVcpus:     4,
					NodeMemoryMib: 8192,
					NodeLabels:    map[string]string{labelNodePoolName: "gpu-pool", "workload": "gpu"},
					NodeTaints: []*grovetypev1.NodeTaint{{
						Key:    "nvidia.com/gpu",
						Value:  "true",
						Effect: grovetypev1.TaintEffect_TAINT_EFFECT_NO_SCHEDULE,
					}},
					Status: "running",
				},
				{
					NodePoolId:    "gnp_workers",
					Name:          "workers",
					MinCount:      1,
					MaxCount:      5,
					DesiredCount:  1,
					CurrentCount:  1,
					ReadyCount:    1,
					NodeVcpus:     2,
					NodeMemoryMib: 4096,
					NodeLabels:    map[string]string{labelNodePoolName: "workers"},
					Status:        "running",
				},
			},
		},
	}

	nodes := []*corev1.Node{makeReadyNode("w-1", "workers", 2, 4, now.Add(-1*time.Hour))}
	// Two 1200m CPU unschedulable pods without GPU toleration -> must scale "workers" (not tainted "gpu-pool") by +2 nodes (from 1 -> 3).
	pods := []*corev1.Pod{
		makeUnschedulablePod("app-1", 1200, 1024, nil, now.Add(-30*time.Second)),
		makeUnschedulablePod("app-2", 1200, 1024, nil, now.Add(-30*time.Second)),
	}
	nl, pl, pdbl := buildListers(nodes, pods, nil)
	as := NewAutoscaler(NewController("gcls_test", &fakeAutoscalerClient{srv: srv}), nl, pl, pdbl, nil)
	as.now = func() time.Time { return now }

	require.NoError(t, as.ReconcileOnce(context.Background()))
	require.Len(t, srv.scaleReqs, 1)
	require.Equal(t, "gnp_workers", srv.scaleReqs[0].GetNodePoolId())
	require.Equal(t, int32(3), srv.scaleReqs[0].GetDesiredCount())

	// Re-running within cooldown window must NOT trigger a second scale-up.
	as.now = func() time.Time { return now.Add(20 * time.Second) }
	require.NoError(t, as.ReconcileOnce(context.Background()))
	require.Len(t, srv.scaleReqs, 1)
}

func TestAutoscalerScaleDownHonorsDelayAndPDB(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	srv := &fakeAutoscalerEdge{
		poolsResp: &edgev1.ListAutoscalablePoolsResponse{
			ScaleUpCooldownSeconds: 60,
			ScaleDownDelaySeconds:  120,
			Pools: []*edgev1.AutoscalableNodePool{{
				NodePoolId:    "gnp_workers",
				Name:          "workers",
				MinCount:      1,
				MaxCount:      5,
				DesiredCount:  2,
				CurrentCount:  2,
				ReadyCount:    2,
				NodeVcpus:     2,
				NodeMemoryMib: 4096,
				NodeLabels:    map[string]string{labelNodePoolName: "workers"},
				Status:        "running",
			}},
		},
	}

	n1 := makeReadyNode("w-old", "workers", 2, 4, now.Add(-2*time.Hour))
	n2 := makeReadyNode("w-new", "workers", 2, 4, now.Add(-30*time.Minute))
	// Pod on w-new protected by PDB with DisruptionsAllowed=0 must block scale-down!
	blockedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "db-0",
			Namespace:       "default",
			Labels:          map[string]string{"app": "db"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "db"}},
		},
		Spec: corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "db-pdb", Namespace: "default"},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &intstr.IntOrString{Type: intstr.Int, IntVal: 1},
			Selector:     &metav1.LabelSelector{MatchLabels: labels.Set{"app": "db"}},
		},
		Status: policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 0},
	}
	// w-old is empty (0 pods), w-new is PDB-blocked -> w-old should be tracked and scaled down after 120s!
	nl, pl, pdbl := buildListers([]*corev1.Node{n1, n2}, []*corev1.Pod{blockedPod}, []*policyv1.PodDisruptionBudget{pdb})
	as := NewAutoscaler(NewController("gcls_test", &fakeAutoscalerClient{srv: srv}), nl, pl, pdbl, nil)
	as.now = func() time.Time { return now }

	// First tick marks w-old unneeded; must not scale down yet.
	require.NoError(t, as.ReconcileOnce(context.Background()))
	require.Empty(t, srv.scaleReqs)

	// After 125s >= scaleDownDelay(120s), must scale down w-old (NOT PDB-protected w-new!).
	as.now = func() time.Time { return now.Add(125 * time.Second) }
	require.NoError(t, as.ReconcileOnce(context.Background()))
	require.Len(t, srv.scaleReqs, 1)
	require.Equal(t, int32(1), srv.scaleReqs[0].GetDesiredCount())
	require.Equal(t, []string{"w-old"}, srv.scaleReqs[0].GetScaleDownNodeNames())
}
