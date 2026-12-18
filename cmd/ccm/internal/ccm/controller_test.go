package ccm

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

type stubCCMEdge struct {
	edgev1connect.EdgeControlServiceClient
	exists  bool
	deleted bool
}

func (s *stubCCMEdge) VerifyNodeInstance(_ context.Context, _ *connect.Request[edgev1.VerifyNodeInstanceRequest]) (*connect.Response[edgev1.VerifyNodeInstanceResponse], error) {
	if !s.exists {
		return connect.NewResponse(&edgev1.VerifyNodeInstanceResponse{Exists: false}), nil
	}
	return connect.NewResponse(&edgev1.VerifyNodeInstanceResponse{
		Exists:               true,
		Running:              true,
		NodeId:               "gnode_01test",
		ProviderId:           "grove://gnode_01test",
		RegionCode:           "hk-tp-1",
		AvailabilityZoneCode: "hk-tp-1a",
		NodeSpecName:         "g1.standard",
		VpcIp:                "10.10.1.20",
	}), nil
}

func (s *stubCCMEdge) SyncLoadBalancer(_ context.Context, req *connect.Request[edgev1.SyncLoadBalancerRequest]) (*connect.Response[edgev1.SyncLoadBalancerResponse], error) {
	return connect.NewResponse(&edgev1.SyncLoadBalancerResponse{
		ExternalAddress: "lb.hk-tp-1.leaflow.local",
		AllocatedPorts:  req.Msg.GetPorts(),
	}), nil
}

func (s *stubCCMEdge) DeleteLoadBalancer(_ context.Context, _ *connect.Request[edgev1.DeleteLoadBalancerRequest]) (*connect.Response[edgev1.DeleteLoadBalancerResponse], error) {
	s.deleted = true
	return connect.NewResponse(&edgev1.DeleteLoadBalancerResponse{}), nil
}

func TestCCMController_TopologyGCAndLoadBalancer(t *testing.T) {
	stub := &stubCCMEdge{exists: true}
	ctrl := NewController("gcls_01test", stub)
	ctx := context.Background()

	topo, err := ctrl.ReconcileNode(ctx, "demo-default-1")
	require.NoError(t, err)
	require.True(t, topo.Exists)
	require.False(t, topo.ShouldDelete)
	require.Equal(t, "hk-tp-1", topo.Labels["topology.kubernetes.io/region"])
	require.Equal(t, "g1.standard", topo.Labels["node.kubernetes.io/instance-type"])

	stub.exists = false
	gone, err := ctrl.ReconcileNode(ctx, "demo-default-gone")
	require.NoError(t, err)
	require.True(t, gone.ShouldDelete)

	addr, ports, err := ctrl.ReconcileLoadBalancer(ctx, ServiceLoadBalancerInput{
		Namespace: "default",
		Name:      "web",
		UID:       "svc-uid-1",
		Ports:     []*edgev1.LoadBalancerPortSpec{{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080}},
	})
	require.NoError(t, err)
	require.Equal(t, "lb.hk-tp-1.leaflow.local", addr)
	require.Len(t, ports, 1)

	require.NoError(t, ctrl.RemoveLoadBalancer(ctx, "svc-uid-1"))
	require.True(t, stub.deleted)
}
