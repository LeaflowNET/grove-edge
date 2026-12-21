package ccm_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/LeaflowNET/grove-edge/cmd/ccm/internal/ccm"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

type fakeCCMEdgeServer struct {
	edgev1connect.UnimplementedEdgeControlServiceHandler

	mu              sync.Mutex
	existingNodes   map[string]*edgev1.VerifyNodeInstanceResponse
	syncedLBReqs    []*edgev1.SyncLoadBalancerRequest
	deletedLBUIDs   []string
}

func (f *fakeCCMEdgeServer) VerifyNodeInstance(_ context.Context, req *connect.Request[edgev1.VerifyNodeInstanceRequest]) (*connect.Response[edgev1.VerifyNodeInstanceResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if resp, ok := f.existingNodes[req.Msg.GetKubernetesNodeName()]; ok {
		return connect.NewResponse(resp), nil
	}
	return connect.NewResponse(&edgev1.VerifyNodeInstanceResponse{Exists: false}), nil
}

func (f *fakeCCMEdgeServer) SyncLoadBalancer(_ context.Context, req *connect.Request[edgev1.SyncLoadBalancerRequest]) (*connect.Response[edgev1.SyncLoadBalancerResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncedLBReqs = append(f.syncedLBReqs, req.Msg)
	return connect.NewResponse(&edgev1.SyncLoadBalancerResponse{
		ExternalAddress: "198.51.100.42",
		AllocatedPorts:  req.Msg.GetPorts(),
	}), nil
}

func (f *fakeCCMEdgeServer) DeleteLoadBalancer(_ context.Context, req *connect.Request[edgev1.DeleteLoadBalancerRequest]) (*connect.Response[edgev1.DeleteLoadBalancerResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletedLBUIDs = append(f.deletedLBUIDs, req.Msg.GetServiceUid())
	return connect.NewResponse(&edgev1.DeleteLoadBalancerResponse{}), nil
}

func TestCCMRunner_NodeInitializationDeadNodeGCAndLoadBalancerSync(t *testing.T) {
	ctx := context.Background()
	edgeSrv := &fakeCCMEdgeServer{
		existingNodes: map[string]*edgev1.VerifyNodeInstanceResponse{
			"worker-01": {
				Exists:               true,
				Running:              true,
				NodeId:               "gnode_01",
				ProviderId:           "grove://gcls_01/gnode_01",
				RegionCode:           "hk-tp-1",
				AvailabilityZoneCode: "zone_01",
				NodeSpecName:         "g1.standard",
				VpcIp:                "10.10.0.15",
			},
		},
	}
	mux := http.NewServeMux()
	path, handler := edgev1connect.NewEdgeControlServiceHandler(edgeSrv)
	mux.Handle(path, handler)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	edgeClient := edgev1connect.NewEdgeControlServiceClient(httpSrv.Client(), httpSrv.URL)
	ctrl := ccm.NewController("gcls_01", edgeClient)

	kube := kubefake.NewSimpleClientset(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "worker-01",
				Annotations: map[string]string{ccm.AnnotationPlatformIP: "10.200.0.15"},
			},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{
					{Key: ccm.CloudUninitializedTaint, Value: "true", Effect: corev1.TaintEffectNoSchedule},
					{Key: "workload", Value: "sandbox", Effect: corev1.TaintEffectNoSchedule},
				},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "ghost-node-deleted"},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "public-gateway",
				Namespace:   "default",
				UID:         types.UID("svc-uid-123"),
				Annotations: map[string]string{ccm.AnnotationLBMode: "l4_tcp", ccm.AnnotationProxyProtocol: "true"},
			},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeLoadBalancer,
				Ports: []corev1.ServicePort{
					{Name: "https", Protocol: corev1.ProtocolTCP, Port: 443, NodePort: 30443, TargetPort: intstr.FromInt(8443)},
				},
			},
		},
	)

	runner := ccm.NewRunner(ctrl, kube, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Node initialization: providerID, topology labels, InternalIP set, uninitialized taint removed (workload taint preserved).
	require.NoError(t, runner.SyncNode(ctx, "worker-01"))
	n1, err := kube.CoreV1().Nodes().Get(ctx, "worker-01", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, "grove://gcls_01/gnode_01", n1.Spec.ProviderID)
	require.Equal(t, "hk-tp-1", n1.Labels["topology.kubernetes.io/region"])
	require.Equal(t, "zone_01", n1.Labels["topology.kubernetes.io/zone"])
	require.Equal(t, "g1.standard", n1.Labels["node.kubernetes.io/instance-type"])
	require.Len(t, n1.Spec.Taints, 1)
	require.Equal(t, "workload", n1.Spec.Taints[0].Key)
	require.Equal(t, "10.10.0.15", n1.Status.Addresses[0].Address)

	// 2. Dead-node GC: node missing in Compute is deleted from Kubernetes.
	require.NoError(t, runner.SyncNode(ctx, "ghost-node-deleted"))
	_, err = kube.CoreV1().Nodes().Get(ctx, "ghost-node-deleted", metav1.GetOptions{})
	require.Error(t, err)

	// 3. LoadBalancer Service sync: adds finalizer, calls SyncLoadBalancer with ready platform IP, patches Ingress IP.
	require.NoError(t, runner.SyncService(ctx, "default", "public-gateway"))
	svc, err := kube.CoreV1().Services("default").Get(ctx, "public-gateway", metav1.GetOptions{})
	require.NoError(t, err)
	require.Contains(t, svc.Finalizers, ccm.LoadBalancerFinalizer)
	require.Len(t, svc.Status.LoadBalancer.Ingress, 1)
	require.Equal(t, "198.51.100.42", svc.Status.LoadBalancer.Ingress[0].IP)
	require.Len(t, edgeSrv.syncedLBReqs, 1)
	require.Equal(t, []string{"10.200.0.15"}, edgeSrv.syncedLBReqs[0].GetBackendPlatformIps())
	require.True(t, edgeSrv.syncedLBReqs[0].GetProxyProtocol())

	// 4. Service deletion cleanup: calls DeleteLoadBalancer and removes cleanup finalizer.
	now := metav1.Now()
	svc.DeletionTimestamp = &now
	_, err = kube.CoreV1().Services("default").Update(ctx, svc, metav1.UpdateOptions{})
	require.NoError(t, err)
	require.NoError(t, runner.SyncService(ctx, "default", "public-gateway"))

	svcAfter, err := kube.CoreV1().Services("default").Get(ctx, "public-gateway", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotContains(t, svcAfter.Finalizers, ccm.LoadBalancerFinalizer)
	require.Equal(t, []string{"svc-uid-123"}, edgeSrv.deletedLBUIDs)
}

func TestCCMRunner_PlatformNetworkAnnotationReadyNodesAndNodeChangeRequeue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	edgeSrv := &fakeCCMEdgeServer{
		existingNodes: map[string]*edgev1.VerifyNodeInstanceResponse{
			"edge-01": {Exists: true, Running: true, NodeId: "gnode_01", ProviderId: "grove://gcls_01/gnode_01"},
			"edge-02": {Exists: true, Running: true, NodeId: "gnode_02", ProviderId: "grove://gcls_01/gnode_02"},
			"edge-03": {Exists: true, Running: true, NodeId: "gnode_03", ProviderId: "grove://gcls_01/gnode_03"},
		},
	}
	mux := http.NewServeMux()
	path, handler := edgev1connect.NewEdgeControlServiceHandler(edgeSrv)
	mux.Handle(path, handler)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	edgeClient := edgev1connect.NewEdgeControlServiceClient(httpSrv.Client(), httpSrv.URL)
	ctrl := ccm.NewController("gcls_01", edgeClient)

	kube := kubefake.NewSimpleClientset(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "edge-01"},
			Status: corev1.NodeStatus{
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.202.0.101"}},
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "edge-02"},
			Status: corev1.NodeStatus{
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.202.0.102"}},
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "edge-03"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
			Status: corev1.NodeStatus{
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.202.0.103"}},
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "sandbox-edge",
				Namespace: "sandbox",
				UID:       types.UID("svc-uid-pnet"),
				Annotations: map[string]string{
					ccm.AnnotationLBMode:            "public",
					ccm.AnnotationPlatformNetworkID: "platformnetwork_01edge",
				},
			},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeLoadBalancer,
				Ports: []corev1.ServicePort{
					{Name: "https", Protocol: corev1.ProtocolTCP, Port: 443, NodePort: 30443, TargetPort: intstr.FromInt(443)},
				},
			},
		},
	)

	runner := ccm.NewRunner(ctrl, kube, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Direct SyncService forwards platform_network_id and only Ready && !Unschedulable node names.
	require.NoError(t, runner.SyncService(ctx, "sandbox", "sandbox-edge"))
	edgeSrv.mu.Lock()
	require.Len(t, edgeSrv.syncedLBReqs, 1)
	require.Equal(t, "platformnetwork_01edge", edgeSrv.syncedLBReqs[0].GetPlatformNetworkId())
	require.Equal(t, []string{"edge-01", "edge-02"}, edgeSrv.syncedLBReqs[0].GetReadyNodeNames())
	require.True(t, edgeSrv.syncedLBReqs[0].GetReadyNodeNamesAuthoritative())
	edgeSrv.mu.Unlock()

	// 2. Node update filter: routine heartbeat changes MUST NOT trigger requeue; Ready/Unschedulable flips MUST.
	nOld := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "edge-01", ResourceVersion: "1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	nHeartbeat := nOld.DeepCopy()
	nHeartbeat.ResourceVersion = "2"
	require.False(t, ccm.ShouldRequeueLoadBalancersForNodeUpdate(nOld, nHeartbeat))

	nNotReady := nOld.DeepCopy()
	nNotReady.Status.Conditions[0].Status = corev1.ConditionFalse
	require.True(t, ccm.ShouldRequeueLoadBalancersForNodeUpdate(nOld, nNotReady))

	nCordoned := nOld.DeepCopy()
	nCordoned.Spec.Unschedulable = true
	require.True(t, ccm.ShouldRequeueLoadBalancersForNodeUpdate(nOld, nCordoned))

	// 3. Live Informer loop: cordoning edge-02 triggers immediate LoadBalancer re-sync with only ["edge-01"].
	done := make(chan error, 1)
	go func() {
		done <- runner.Run(ctx)
	}()

	require.Eventually(t, func() bool {
		edgeSrv.mu.Lock()
		defer edgeSrv.mu.Unlock()
		return len(edgeSrv.syncedLBReqs) >= 2
	}, 5*time.Second, 50*time.Millisecond)

	node2, err := kube.CoreV1().Nodes().Get(ctx, "edge-02", metav1.GetOptions{})
	require.NoError(t, err)
	node2.Spec.Unschedulable = true
	_, err = kube.CoreV1().Nodes().Update(ctx, node2, metav1.UpdateOptions{})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		edgeSrv.mu.Lock()
		defer edgeSrv.mu.Unlock()
		last := edgeSrv.syncedLBReqs[len(edgeSrv.syncedLBReqs)-1]
		return len(last.GetReadyNodeNames()) == 1 && last.GetReadyNodeNames()[0] == "edge-01"
	}, 5*time.Second, 50*time.Millisecond)

	cancel()
	require.NoError(t, <-done)
}
