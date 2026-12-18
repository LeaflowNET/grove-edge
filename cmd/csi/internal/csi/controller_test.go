package csi

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

type stubEdgeClient struct {
	edgev1connect.EdgeControlServiceClient
	provisioned int
	attached    int
	expanded    int
	detached    int
	deleted     int
}

func (s *stubEdgeClient) ProvisionClusterVolume(_ context.Context, req *connect.Request[edgev1.ProvisionClusterVolumeRequest]) (*connect.Response[edgev1.ProvisionClusterVolumeResponse], error) {
	s.provisioned++
	return connect.NewResponse(&edgev1.ProvisionClusterVolumeResponse{
		ClusterVolumeId:    "gvol_01test",
		ComputeVolumeId:    "vol_01test",
		DeviceSerial:       "cinder-uuid-1234567890abcdef",
		SizeGib:            req.Msg.GetSizeGib(),
		AvailabilityZoneId: req.Msg.GetAvailabilityZoneId(),
	}), nil
}

func (s *stubEdgeClient) AttachClusterVolume(_ context.Context, _ *connect.Request[edgev1.AttachClusterVolumeRequest]) (*connect.Response[edgev1.AttachClusterVolumeResponse], error) {
	s.attached++
	return connect.NewResponse(&edgev1.AttachClusterVolumeResponse{
		DeviceSerial: "cinder-uuid-1234567890abcdef",
	}), nil
}

func (s *stubEdgeClient) ExpandClusterVolume(_ context.Context, req *connect.Request[edgev1.ExpandClusterVolumeRequest]) (*connect.Response[edgev1.ExpandClusterVolumeResponse], error) {
	s.expanded++
	return connect.NewResponse(&edgev1.ExpandClusterVolumeResponse{SizeGib: req.Msg.GetSizeGib()}), nil
}

func (s *stubEdgeClient) DetachClusterVolume(_ context.Context, _ *connect.Request[edgev1.DetachClusterVolumeRequest]) (*connect.Response[edgev1.DetachClusterVolumeResponse], error) {
	s.detached++
	return connect.NewResponse(&edgev1.DetachClusterVolumeResponse{}), nil
}

func (s *stubEdgeClient) DeleteClusterVolume(_ context.Context, _ *connect.Request[edgev1.DeleteClusterVolumeRequest]) (*connect.Response[edgev1.DeleteClusterVolumeResponse], error) {
	s.deleted++
	return connect.NewResponse(&edgev1.DeleteClusterVolumeResponse{}), nil
}

func TestController_VolumeLifecycleThroughEdgeProxy(t *testing.T) {
	stub := &stubEdgeClient{}
	ctrl := NewController("gcls_01test", stub)
	ctx := context.Background()

	vol, err := ctrl.CreateVolume(ctx, CreateVolumeParams{
		Name:               "pvc-123",
		AvailabilityZoneID: "zone_01a",
		VolumeTypeID:       "voltype_01ssd",
		SizeGiB:            20,
		PVCNamespace:       "default",
		PVCName:            "data-0",
	})
	require.NoError(t, err)
	require.Equal(t, "gvol_01test", vol.ClusterVolumeID)

	serial, err := ctrl.PublishVolume(ctx, vol.ClusterVolumeID, "worker-1")
	require.NoError(t, err)
	devPath, err := VirtioDevicePath(serial)
	require.NoError(t, err)
	require.Equal(t, "/dev/disk/by-id/virtio-cinder-uuid-12345678", devPath)

	newSize, err := ctrl.ExpandVolume(ctx, vol.ClusterVolumeID, 40)
	require.NoError(t, err)
	require.Equal(t, int64(40), newSize)

	require.NoError(t, ctrl.UnpublishVolume(ctx, vol.ClusterVolumeID, "worker-1"))
	require.NoError(t, ctrl.DeleteVolume(ctx, vol.ClusterVolumeID))

	require.Equal(t, 1, stub.provisioned)
	require.Equal(t, 1, stub.attached)
	require.Equal(t, 1, stub.expanded)
	require.Equal(t, 1, stub.detached)
	require.Equal(t, 1, stub.deleted)
}
