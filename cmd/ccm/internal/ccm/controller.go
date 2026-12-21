// Package ccm implements Leaflow Grove's Cloud Controller Manager reconciling Kubernetes
// node topology labels, dead-node garbage collection, and Service type=LoadBalancer routing
// through Grove's EdgeControlService.
package ccm

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

// NodeTopology summarizes authoritative cloud metadata for one Kubernetes worker node.
type NodeTopology struct {
	Exists       bool
	Running      bool
	ProviderID   string
	VPCIP        string
	PodCIDR      string
	Labels       map[string]string
	ShouldDelete bool
}

// ServiceLoadBalancerInput captures a Kubernetes Service type=LoadBalancer spec.
type ServiceLoadBalancerInput struct {
	Namespace          string
	Name               string
	UID                string
	Mode               string
	PlatformNetworkID  string
	Ports              []*edgev1.LoadBalancerPortSpec
	BackendPlatformIPs []string
	ReadyNodeNames     []string
	AllowedSourceCIDRs []string
	ProxyProtocol      bool
}

// Controller drives node topology sync and LoadBalancer reconciliation for one Grove cluster.
type Controller struct {
	clusterID string
	edge      edgev1connect.EdgeControlServiceClient
}

// NewController constructs a Grove CCM controller scoped to clusterID.
func NewController(clusterID string, edge edgev1connect.EdgeControlServiceClient) *Controller {
	return &Controller{clusterID: strings.TrimSpace(clusterID), edge: edge}
}

// ReconcileNode queries Grove central to verify Compute VM existence and populate standard K8s topology labels.
func (c *Controller) ReconcileNode(ctx context.Context, kubernetesNodeName string) (*NodeTopology, error) {
	resp, err := c.edge.VerifyNodeInstance(ctx, connect.NewRequest(&edgev1.VerifyNodeInstanceRequest{
		ClusterId:          c.clusterID,
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	if err != nil {
		return nil, err
	}
	msg := resp.Msg
	if !msg.GetExists() {
		return &NodeTopology{Exists: false, ShouldDelete: true}, nil
	}
	labels := map[string]string{
		"topology.kubernetes.io/region":      msg.GetRegionCode(),
		"topology.kubernetes.io/zone":        msg.GetAvailabilityZoneCode(),
		"node.kubernetes.io/instance-type":   msg.GetNodeSpecName(),
		"grove.leaflow.io/node-id":           msg.GetNodeId(),
	}
	return &NodeTopology{
		Exists:     true,
		Running:    msg.GetRunning(),
		ProviderID: msg.GetProviderId(),
		VPCIP:      msg.GetVpcIp(),
		PodCIDR:    strings.TrimSpace(msg.GetPodCidr()),
		Labels:     labels,
	}, nil
}

// ReconcileLoadBalancer syncs a Kubernetes LoadBalancer Service onto Leaflow Ingress L4/L7 edge nodes.
func (c *Controller) ReconcileLoadBalancer(ctx context.Context, in ServiceLoadBalancerInput) (string, []*edgev1.LoadBalancerPortSpec, error) {
	mode := strings.TrimSpace(in.Mode)
	if mode == "" {
		mode = "l4_tcp"
	}
	req := &edgev1.SyncLoadBalancerRequest{
		ClusterId:                   c.clusterID,
		ServiceNamespace:            in.Namespace,
		ServiceName:                 in.Name,
		ServiceUid:                  in.UID,
		Mode:                        mode,
		Ports:                       in.Ports,
		BackendPlatformIps:          in.BackendPlatformIPs,
		ReadyNodeNames:              in.ReadyNodeNames,
		ReadyNodeNamesAuthoritative: true,
		AllowedSourceCidrs:          in.AllowedSourceCIDRs,
		ProxyProtocol:               in.ProxyProtocol,
	}
	if pnet := strings.TrimSpace(in.PlatformNetworkID); pnet != "" {
		req.PlatformNetworkId = &pnet
	}
	resp, err := c.edge.SyncLoadBalancer(ctx, connect.NewRequest(req))
	if err != nil {
		return "", nil, err
	}
	return resp.Msg.GetExternalAddress(), resp.Msg.GetAllocatedPorts(), nil
}

// RemoveLoadBalancer cleans up Ingress routes when a LoadBalancer Service is deleted.
func (c *Controller) RemoveLoadBalancer(ctx context.Context, serviceUID string) error {
	_, err := c.edge.DeleteLoadBalancer(ctx, connect.NewRequest(&edgev1.DeleteLoadBalancerRequest{
		ClusterId:  c.clusterID,
		ServiceUid: strings.TrimSpace(serviceUID),
	}))
	return err
}

// ListAutoscalablePools fetches active auto-mode node pools and scaling policy windows from Grove central.
func (c *Controller) ListAutoscalablePools(ctx context.Context) (*edgev1.ListAutoscalablePoolsResponse, error) {
	resp, err := c.edge.ListAutoscalablePools(ctx, connect.NewRequest(&edgev1.ListAutoscalablePoolsRequest{
		ClusterId: c.clusterID,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// RequestAutoScalePool requests Grove central to scale an auto-mode node pool up or down.
func (c *Controller) RequestAutoScalePool(ctx context.Context, nodePoolID string, desiredCount int32, reason string, scaleDownNodeNames []string) (*edgev1.RequestAutoScalePoolResponse, error) {
	resp, err := c.edge.RequestAutoScalePool(ctx, connect.NewRequest(&edgev1.RequestAutoScalePoolRequest{
		ClusterId:          c.clusterID,
		NodePoolId:         strings.TrimSpace(nodePoolID),
		DesiredCount:       desiredCount,
		Reason:             strings.TrimSpace(reason),
		ScaleDownNodeNames: scaleDownNodeNames,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}
