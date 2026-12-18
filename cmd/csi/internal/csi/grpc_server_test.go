package csi_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/LeaflowNET/grove-edge/cmd/csi/internal/csi"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

type fakeMounter struct {
	staged    map[string]string
	published map[string]string
	resized   []string
}

func (f *fakeMounter) LocateDevice(serial string) (string, error) {
	return "/dev/disk/by-id/virtio-" + serial, nil
}

func (f *fakeMounter) IsMountPoint(path string) (bool, error) {
	if _, ok := f.staged[path]; ok {
		return true, nil
	}
	_, ok := f.published[path]
	return ok, nil
}

func (f *fakeMounter) FormatAndMount(_ context.Context, devicePath, targetPath, fsType string, _ []string) error {
	f.staged[targetPath] = devicePath + ":" + fsType
	return nil
}

func (f *fakeMounter) BindMount(_ context.Context, sourcePath, targetPath string, _ bool, _ []string) error {
	f.published[targetPath] = sourcePath
	return nil
}

func (f *fakeMounter) Unmount(_ context.Context, targetPath string) error {
	delete(f.staged, targetPath)
	delete(f.published, targetPath)
	return nil
}

func (f *fakeMounter) ResizeFS(_ context.Context, _, targetPath string) error {
	f.resized = append(f.resized, targetPath)
	return nil
}

func (f *fakeMounter) VolumeStats(_ string) (csi.VolumeUsage, error) {
	return csi.VolumeUsage{
		TotalBytes:      50 << 30,
		AvailableBytes:  40 << 30,
		UsedBytes:       10 << 30,
		TotalInodes:     100000,
		AvailableInodes: 90000,
		UsedInodes:      10000,
	}, nil
}

type fakeFullEdgeClient struct {
	edgev1connect.EdgeControlServiceClient
	lastSourceSnapID string
	lastReq          *edgev1.ProvisionClusterVolumeRequest
	provisionErr     error
	expandErr        error
}

func (f *fakeFullEdgeClient) ProvisionClusterVolume(_ context.Context, req *connect.Request[edgev1.ProvisionClusterVolumeRequest]) (*connect.Response[edgev1.ProvisionClusterVolumeResponse], error) {
	f.lastReq = req.Msg
	if req.Msg.SourceSnapshotId != nil {
		f.lastSourceSnapID = *req.Msg.SourceSnapshotId
	} else {
		f.lastSourceSnapID = ""
	}
	if f.provisionErr != nil {
		return nil, f.provisionErr
	}
	return connect.NewResponse(&edgev1.ProvisionClusterVolumeResponse{
		ClusterVolumeId:    "gvol_01test",
		ComputeVolumeId:    "vol_01compute",
		DeviceSerial:       "cinder-serial-0123456789abcdef",
		SizeGib:            req.Msg.GetSizeGib(),
		AvailabilityZoneId: req.Msg.GetAvailabilityZoneId(),
	}), nil
}

func (f *fakeFullEdgeClient) CreateClusterVolumeSnapshot(_ context.Context, req *connect.Request[edgev1.CreateClusterVolumeSnapshotRequest]) (*connect.Response[edgev1.CreateClusterVolumeSnapshotResponse], error) {
	return connect.NewResponse(&edgev1.CreateClusterVolumeSnapshotResponse{
		Snapshot: &edgev1.ClusterVolumeSnapshot{
			ClusterVolumeSnapshotId: "gsnap_01test",
			SourceClusterVolumeId:   req.Msg.GetSourceClusterVolumeId(),
			ComputeSnapshotId:       "volsnapshot_01compute",
			CsiSnapshotName:         req.Msg.GetCsiSnapshotName(),
			SizeGib:                 25,
			ReadyToUse:              true,
			CreatedAt:               timestamppb.Now(),
		},
	}), nil
}

func (f *fakeFullEdgeClient) DeleteClusterVolumeSnapshot(_ context.Context, _ *connect.Request[edgev1.DeleteClusterVolumeSnapshotRequest]) (*connect.Response[edgev1.DeleteClusterVolumeSnapshotResponse], error) {
	return connect.NewResponse(&edgev1.DeleteClusterVolumeSnapshotResponse{}), nil
}

func (f *fakeFullEdgeClient) ListClusterVolumeSnapshots(_ context.Context, _ *connect.Request[edgev1.ListClusterVolumeSnapshotsRequest]) (*connect.Response[edgev1.ListClusterVolumeSnapshotsResponse], error) {
	return connect.NewResponse(&edgev1.ListClusterVolumeSnapshotsResponse{
		Snapshots: []*edgev1.ClusterVolumeSnapshot{{
			ClusterVolumeSnapshotId: "gsnap_01test",
			SourceClusterVolumeId:   "gvol_01test",
			ComputeSnapshotId:       "volsnapshot_01compute",
			CsiSnapshotName:         "snap-01",
			SizeGib:                 25,
			ReadyToUse:              true,
			CreatedAt:               timestamppb.Now(),
		}},
	}), nil
}

func (f *fakeFullEdgeClient) AttachClusterVolume(_ context.Context, _ *connect.Request[edgev1.AttachClusterVolumeRequest]) (*connect.Response[edgev1.AttachClusterVolumeResponse], error) {
	return connect.NewResponse(&edgev1.AttachClusterVolumeResponse{
		DeviceSerial: "cinder-serial-0123456789abcdef",
	}), nil
}

func (f *fakeFullEdgeClient) DeleteClusterVolume(_ context.Context, _ *connect.Request[edgev1.DeleteClusterVolumeRequest]) (*connect.Response[edgev1.DeleteClusterVolumeResponse], error) {
	return connect.NewResponse(&edgev1.DeleteClusterVolumeResponse{}), nil
}

func (f *fakeFullEdgeClient) DetachClusterVolume(_ context.Context, _ *connect.Request[edgev1.DetachClusterVolumeRequest]) (*connect.Response[edgev1.DetachClusterVolumeResponse], error) {
	return connect.NewResponse(&edgev1.DetachClusterVolumeResponse{}), nil
}

func (f *fakeFullEdgeClient) ExpandClusterVolume(_ context.Context, req *connect.Request[edgev1.ExpandClusterVolumeRequest]) (*connect.Response[edgev1.ExpandClusterVolumeResponse], error) {
	if f.expandErr != nil {
		return nil, f.expandErr
	}
	return connect.NewResponse(&edgev1.ExpandClusterVolumeResponse{SizeGib: req.Msg.GetSizeGib()}), nil
}

func TestCSI_FullGRPCUnixSocketLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("/tmp", "gcsi-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "csi.sock")
	endpoint := "unix://" + sockPath

	lis, cleanup, err := csi.ListenEndpoint(endpoint)
	require.NoError(t, err)
	defer cleanup()

	mounter := &fakeMounter{
		staged:    map[string]string{},
		published: map[string]string{},
	}
	fakeEdge := &fakeFullEdgeClient{}
	ctrl := csi.NewController("gcls_01grpc", fakeEdge)
	plugin := csi.NewServer(csi.PluginConfig{
		Mode:                      "all",
		Version:                   "1.0.0-test",
		NodeID:                    "worker-01",
		Region:                    "hk-tp-1",
		Zone:                      "az_01a",
		DefaultAvailabilityZoneID: "az_01a",
		DefaultVolumeTypeID:       "voltype_01nvme",
	}, ctrl, mounter)

	grpcSrv := grpc.NewServer()
	plugin.Register(grpcSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.GracefulStop()

	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()

	idClient := csipb.NewIdentityClient(conn)
	ctrlClient := csipb.NewControllerClient(conn)
	nodeClient := csipb.NewNodeClient(conn)

	// 1. Identity RPCs
	info, err := idClient.GetPluginInfo(ctx, &csipb.GetPluginInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, csi.DriverName, info.GetName())

	probe, err := idClient.Probe(ctx, &csipb.ProbeRequest{})
	require.NoError(t, err)
	require.True(t, probe.GetReady().GetValue())

	// 2. Controller RPCs: CreateVolume -> ControllerPublish -> ControllerExpand
	capMount := &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{
			Mount: &csipb.VolumeCapability_MountVolume{FsType: "ext4"},
		},
		AccessMode: &csipb.VolumeCapability_AccessMode{
			Mode: csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
		},
	}
	createResp, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-01-data",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 25 << 30},
		VolumeCapabilities: []*csipb.VolumeCapability{capMount},
		Parameters: map[string]string{
			"csi.storage.k8s.io/pvc/namespace": "app",
			"csi.storage.k8s.io/pvc/name":      "db-data",
		},
	})
	require.NoError(t, err)
	vol := createResp.GetVolume()
	require.Equal(t, "gvol_01test", vol.GetVolumeId())
	require.Equal(t, int64(25<<30), vol.GetCapacityBytes())
	require.Equal(t, "cinder-serial-0123456789abcdef", vol.GetVolumeContext()["deviceSerial"])

	pubResp, err := ctrlClient.ControllerPublishVolume(ctx, &csipb.ControllerPublishVolumeRequest{
		VolumeId:         vol.GetVolumeId(),
		NodeId:           "worker-01",
		VolumeCapability: capMount,
	})
	require.NoError(t, err)
	require.Equal(t, "cinder-serial-0123456789abcdef", pubResp.GetPublishContext()["deviceSerial"])

	// 3. Node RPCs: GetInfo -> Stage -> Publish -> Stats -> Expand -> Unpublish -> Unstage
	nodeInfo, err := nodeClient.NodeGetInfo(ctx, &csipb.NodeGetInfoRequest{})
	require.NoError(t, err)
	require.Equal(t, "worker-01", nodeInfo.GetNodeId())
	require.Equal(t, "az_01a", nodeInfo.GetAccessibleTopology().GetSegments()["topology.kubernetes.io/zone"])

	_, err = nodeClient.NodeStageVolume(ctx, &csipb.NodeStageVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/vol1",
		VolumeCapability:  capMount,
		PublishContext:    pubResp.GetPublishContext(),
	})
	require.NoError(t, err)
	require.Equal(t, "/dev/disk/by-id/virtio-cinder-serial-0123456789abcdef:ext4", mounter.staged["/var/lib/kubelet/staging/vol1"])

	_, err = nodeClient.NodePublishVolume(ctx, &csipb.NodePublishVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/vol1",
		TargetPath:        "/var/lib/kubelet/pods/p1/mount",
		VolumeCapability:  capMount,
	})
	require.NoError(t, err)
	require.Equal(t, "/var/lib/kubelet/staging/vol1", mounter.published["/var/lib/kubelet/pods/p1/mount"])

	statsResp, err := nodeClient.NodeGetVolumeStats(ctx, &csipb.NodeGetVolumeStatsRequest{
		VolumeId:   vol.GetVolumeId(),
		VolumePath: "/var/lib/kubelet/pods/p1/mount",
	})
	require.NoError(t, err)
	require.Len(t, statsResp.GetUsage(), 2)
	require.Equal(t, int64(50<<30), statsResp.GetUsage()[0].GetTotal())

	expCtrlResp, err := ctrlClient.ControllerExpandVolume(ctx, &csipb.ControllerExpandVolumeRequest{
		VolumeId:         vol.GetVolumeId(),
		CapacityRange:    &csipb.CapacityRange{RequiredBytes: 80 << 30},
		VolumeCapability: capMount,
	})
	require.NoError(t, err)
	require.Equal(t, int64(80<<30), expCtrlResp.GetCapacityBytes())
	require.True(t, expCtrlResp.GetNodeExpansionRequired())

	_, err = nodeClient.NodeExpandVolume(ctx, &csipb.NodeExpandVolumeRequest{
		VolumeId:         vol.GetVolumeId(),
		VolumePath:       "/var/lib/kubelet/pods/p1/mount",
		CapacityRange:    &csipb.CapacityRange{RequiredBytes: 80 << 30},
		VolumeCapability: capMount,
	})
	require.NoError(t, err)
	require.Contains(t, mounter.resized, "/var/lib/kubelet/pods/p1/mount")

	_, err = nodeClient.NodeUnpublishVolume(ctx, &csipb.NodeUnpublishVolumeRequest{
		VolumeId:   vol.GetVolumeId(),
		TargetPath: "/var/lib/kubelet/pods/p1/mount",
	})
	require.NoError(t, err)
	require.Empty(t, mounter.published)

	_, err = nodeClient.NodeUnstageVolume(ctx, &csipb.NodeUnstageVolumeRequest{
		VolumeId:          vol.GetVolumeId(),
		StagingTargetPath: "/var/lib/kubelet/staging/vol1",
	})
	require.NoError(t, err)
	require.Empty(t, mounter.staged)

	// 4. Controller Snapshot RPCs + Restore from Snapshot + Cleanup
	capsResp, err := ctrlClient.ControllerGetCapabilities(ctx, &csipb.ControllerGetCapabilitiesRequest{})
	require.NoError(t, err)
	capSet := map[csipb.ControllerServiceCapability_RPC_Type]bool{}
	for _, c := range capsResp.GetCapabilities() {
		capSet[c.GetRpc().GetType()] = true
	}
	require.True(t, capSet[csipb.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT])
	require.True(t, capSet[csipb.ControllerServiceCapability_RPC_LIST_SNAPSHOTS])

	snapResp, err := ctrlClient.CreateSnapshot(ctx, &csipb.CreateSnapshotRequest{
		Name:           "snap-01",
		SourceVolumeId: vol.GetVolumeId(),
		Parameters: map[string]string{
			"csi.storage.k8s.io/volumesnapshot/namespace": "app",
			"csi.storage.k8s.io/volumesnapshot/name":      "db-snap",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "gsnap_01test", snapResp.GetSnapshot().GetSnapshotId())
	require.True(t, snapResp.GetSnapshot().GetReadyToUse())
	require.Equal(t, int64(25<<30), snapResp.GetSnapshot().GetSizeBytes())

	listSnapResp, err := ctrlClient.ListSnapshots(ctx, &csipb.ListSnapshotsRequest{
		SourceVolumeId: vol.GetVolumeId(),
	})
	require.NoError(t, err)
	require.Len(t, listSnapResp.GetEntries(), 1)

	restoreSrc := &csipb.VolumeContentSource{
		Type: &csipb.VolumeContentSource_Snapshot{
			Snapshot: &csipb.VolumeContentSource_SnapshotSource{SnapshotId: "gsnap_01test"},
		},
	}
	restoreResp, err := ctrlClient.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:                "pvc-02-restored",
		CapacityRange:       &csipb.CapacityRange{RequiredBytes: 30 << 30},
		VolumeCapabilities:  []*csipb.VolumeCapability{capMount},
		VolumeContentSource: restoreSrc,
	})
	require.NoError(t, err)
	require.Equal(t, "gsnap_01test", fakeEdge.lastSourceSnapID)
	require.Equal(t, "gsnap_01test", restoreResp.GetVolume().GetContentSource().GetSnapshot().GetSnapshotId())

	_, err = ctrlClient.DeleteSnapshot(ctx, &csipb.DeleteSnapshotRequest{SnapshotId: "gsnap_01test"})
	require.NoError(t, err)

	// 5. Controller Unpublish + Delete
	_, err = ctrlClient.ControllerUnpublishVolume(ctx, &csipb.ControllerUnpublishVolumeRequest{
		VolumeId: vol.GetVolumeId(),
		NodeId:   "worker-01",
	})
	require.NoError(t, err)
	_, err = ctrlClient.DeleteVolume(ctx, &csipb.DeleteVolumeRequest{VolumeId: vol.GetVolumeId()})
	require.NoError(t, err)
}

func TestCSI_CapacityRejectionAndDynamicVolumeTypeForwarding(t *testing.T) {
	ctx := context.Background()
	fakeEdge := &fakeFullEdgeClient{}
	ctrl := csi.NewController("gcls_01cap", fakeEdge)
	srv := csi.NewServer(csi.PluginConfig{
		Mode:   "controller",
		Region: "hk-tp-1",
	}, ctrl, &fakeMounter{staged: map[string]string{}, published: map[string]string{}})

	capMount := []*csipb.VolumeCapability{{
		AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{FsType: "ext4"}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
	}}

	// 1. Dynamic OutOfRange rejection from edgeapi (below min_size_gib) must surface as gRPC codes.OutOfRange
	// with exact size passed through (never silently rounded up).
	fakeEdge.provisionErr = connect.NewError(connect.CodeOutOfRange, errors.New(`requested volume size 8 GiB is below the minimum 20 GiB for volume type "General Purpose Gen 1"`))
	_, err := srv.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-small",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 8 << 30},
		VolumeCapabilities: capMount,
		Parameters:         map[string]string{"volumeTypeName": "General Purpose Gen 1"},
	})
	require.Error(t, err)
	require.Equal(t, codes.OutOfRange, status.Code(err))
	require.Contains(t, err.Error(), "minimum 20 GiB")
	require.Equal(t, int64(8), fakeEdge.lastReq.GetSizeGib())
	require.Equal(t, "General Purpose Gen 1", fakeEdge.lastReq.GetVolumeTypeId())

	// 2. Local CapacityRange limit violation must be rejected with codes.OutOfRange before calling edgeapi.
	fakeEdge.lastReq = nil
	fakeEdge.provisionErr = nil
	_, err = srv.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-over-limit",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 512 << 20, LimitBytes: 512 << 20},
		VolumeCapabilities: capMount,
	})
	require.Error(t, err)
	require.Equal(t, codes.OutOfRange, status.Code(err))
	require.Nil(t, fakeEdge.lastReq)

	// 3. Snapshot restore with RequiredBytes=0 forwards SizeGib=0 so edgeapi inherits snapshot size.
	_, err = srv.CreateVolume(ctx, &csipb.CreateVolumeRequest{
		Name:               "pvc-snap-default-size",
		CapacityRange:      &csipb.CapacityRange{RequiredBytes: 0},
		VolumeCapabilities: capMount,
		VolumeContentSource: &csipb.VolumeContentSource{
			Type: &csipb.VolumeContentSource_Snapshot{
				Snapshot: &csipb.VolumeContentSource_SnapshotSource{SnapshotId: "gsnap_01"},
			},
		},
	})
	require.NoError(t, err)
	require.Equal(t, int64(0), fakeEdge.lastReq.GetSizeGib())

	// 4. ControllerExpandVolume must map edgeapi CodeOutOfRange -> gRPC codes.OutOfRange (not codes.Internal).
	fakeEdge.expandErr = connect.NewError(connect.CodeOutOfRange, errors.New("exceeds maximum 256 GiB"))
	_, err = srv.ControllerExpandVolume(ctx, &csipb.ControllerExpandVolumeRequest{
		VolumeId:      "gvol_01test",
		CapacityRange: &csipb.CapacityRange{RequiredBytes: 512 << 30},
	})
	require.Error(t, err)
	require.Equal(t, codes.OutOfRange, status.Code(err))
	require.Contains(t, err.Error(), "256 GiB")
}
