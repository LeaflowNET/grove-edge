package csi

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	gibBytes = int64(1 << 30)

	topologyRegionKey = "topology.kubernetes.io/region"
	topologyZoneKey   = "topology.kubernetes.io/zone"

	ctxKeyDeviceSerial    = "deviceSerial"
	ctxKeyComputeVolumeID = "computeVolumeId"
)

// PluginConfig configures the Kubernetes CSI v1 gRPC Identity, Controller, and Node services.
type PluginConfig struct {
	Mode                      string
	Version                   string
	NodeID                    string
	Region                    string
	Zone                      string
	DefaultAvailabilityZoneID string
	DefaultVolumeTypeID       string
	MaxVolumesPerNode         int64
}

// Server implements standard Kubernetes CSI v1 IdentityServer, ControllerServer, and NodeServer over gRPC.
type Server struct {
	csipb.UnimplementedIdentityServer
	csipb.UnimplementedControllerServer
	csipb.UnimplementedNodeServer

	cfg     PluginConfig
	ctrl    *Controller
	mounter NodeMounter
}

// NewServer constructs a CSI v1 gRPC Server backed by Grove's Controller proxy and a NodeMounter.
func NewServer(cfg PluginConfig, ctrl *Controller, mounter NodeMounter) *Server {
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "1.0.0"
	}
	if cfg.MaxVolumesPerNode <= 0 {
		cfg.MaxVolumesPerNode = 24
	}
	if mounter == nil {
		mounter = NewOSNodeMounter()
	}
	return &Server{
		cfg:     cfg,
		ctrl:    ctrl,
		mounter: mounter,
	}
}

// Register attaches IdentityServer plus ControllerServer and/or NodeServer onto grpcSrv according to cfg.Mode.
func (s *Server) Register(grpcSrv *grpc.Server) {
	csipb.RegisterIdentityServer(grpcSrv, s)
	mode := strings.ToLower(strings.TrimSpace(s.cfg.Mode))
	if mode == "" || mode == "all" || mode == "controller" {
		csipb.RegisterControllerServer(grpcSrv, s)
	}
	if mode == "" || mode == "all" || mode == "node" {
		csipb.RegisterNodeServer(grpcSrv, s)
	}
}

// ListenEndpoint opens a Unix domain socket (unix://...) or TCP listener (tcp://...) for the CSI gRPC server.
func ListenEndpoint(endpoint string) (net.Listener, func(), error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return nil, nil, fmt.Errorf("CSI endpoint is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CSI endpoint %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "unix":
		sockPath := u.Path
		if u.Host != "" {
			sockPath = filepath.Join(u.Host, u.Path)
		}
		if sockPath == "" {
			return nil, nil, fmt.Errorf("empty unix socket path in %q", raw)
		}
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
			return nil, nil, fmt.Errorf("create socket parent dir: %w", err)
		}
		if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("remove stale socket %s: %w", sockPath, err)
		}
		lis, err := net.Listen("unix", sockPath)
		if err != nil {
			return nil, nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
		}
		return lis, func() { _ = os.Remove(sockPath) }, nil
	case "tcp":
		addr := u.Host
		if addr == "" {
			addr = strings.TrimPrefix(raw, "tcp://")
		}
		lis, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("listen tcp %s: %w", addr, err)
		}
		return lis, func() {}, nil
	default:
		return nil, nil, fmt.Errorf("unsupported CSI endpoint scheme %q (expected unix:// or tcp://)", u.Scheme)
	}
}

// --- CSI IdentityServer ---

func (s *Server) GetPluginInfo(_ context.Context, _ *csipb.GetPluginInfoRequest) (*csipb.GetPluginInfoResponse, error) {
	return &csipb.GetPluginInfoResponse{
		Name:          DriverName,
		VendorVersion: s.cfg.Version,
	}, nil
}

func (s *Server) GetPluginCapabilities(_ context.Context, _ *csipb.GetPluginCapabilitiesRequest) (*csipb.GetPluginCapabilitiesResponse, error) {
	return &csipb.GetPluginCapabilitiesResponse{
		Capabilities: []*csipb.PluginCapability{
			{
				Type: &csipb.PluginCapability_Service_{
					Service: &csipb.PluginCapability_Service{
						Type: csipb.PluginCapability_Service_CONTROLLER_SERVICE,
					},
				},
			},
			{
				Type: &csipb.PluginCapability_Service_{
					Service: &csipb.PluginCapability_Service{
						Type: csipb.PluginCapability_Service_VOLUME_ACCESSIBILITY_CONSTRAINTS,
					},
				},
			},
			{
				Type: &csipb.PluginCapability_VolumeExpansion_{
					VolumeExpansion: &csipb.PluginCapability_VolumeExpansion{
						Type: csipb.PluginCapability_VolumeExpansion_ONLINE,
					},
				},
			},
		},
	}, nil
}

func (s *Server) Probe(_ context.Context, _ *csipb.ProbeRequest) (*csipb.ProbeResponse, error) {
	return &csipb.ProbeResponse{Ready: wrapperspb.Bool(true)}, nil
}

// --- CSI ControllerServer ---

func (s *Server) CreateVolume(ctx context.Context, req *csipb.CreateVolumeRequest) (*csipb.CreateVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "volume name is required")
	}
	if len(req.GetVolumeCapabilities()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "volume capabilities are required")
	}
	if err := validateVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	params := req.GetParameters()
	azID := pickRequestedAZ(req.GetAccessibilityRequirements(), params, s.cfg.DefaultAvailabilityZoneID)
	volTypeID := strings.TrimSpace(params["volumeTypeId"])
	if volTypeID == "" {
		volTypeID = strings.TrimSpace(params["volumeTypeName"])
	}
	if volTypeID == "" {
		volTypeID = strings.TrimSpace(params["type"])
	}
	if volTypeID == "" {
		volTypeID = strings.TrimSpace(s.cfg.DefaultVolumeTypeID)
	}

	var sourceSnapshotID string
	if src := req.GetVolumeContentSource(); src != nil {
		if snap := src.GetSnapshot(); snap != nil {
			sourceSnapshotID = strings.TrimSpace(snap.GetSnapshotId())
			if sourceSnapshotID == "" {
				return nil, status.Error(codes.InvalidArgument, "volume_content_source.snapshot.snapshot_id is required")
			}
		} else if src.GetVolume() != nil {
			return nil, status.Error(codes.InvalidArgument, "direct volume cloning without a snapshot is not supported")
		}
	}

	sizeGiB, err := requestedSizeGiB(req.GetCapacityRange(), sourceSnapshotID != "")
	if err != nil {
		return nil, err
	}

	out, err := s.ctrl.CreateVolume(ctx, CreateVolumeParams{
		Name:               name,
		AvailabilityZoneID: azID,
		VolumeTypeID:       volTypeID,
		SizeGiB:            sizeGiB,
		PVCNamespace:       params["csi.storage.k8s.io/pvc/namespace"],
		PVCName:            params["csi.storage.k8s.io/pvc/name"],
		SourceSnapshotID:   sourceSnapshotID,
	})
	if err != nil {
		return nil, mapConnectToCSIError("provision grove cluster volume", err)
	}

	var accessible []*csipb.Topology
	wantZoneTopo := topologyRequestedKey(req.GetAccessibilityRequirements(), topologyZoneKey)
	if (wantZoneTopo && out.AvailabilityZoneID != "") || s.cfg.Region != "" {
		segs := map[string]string{}
		if wantZoneTopo && out.AvailabilityZoneID != "" {
			segs[topologyZoneKey] = out.AvailabilityZoneID
		}
		if s.cfg.Region != "" {
			segs[topologyRegionKey] = s.cfg.Region
		}
		if len(segs) > 0 {
			accessible = []*csipb.Topology{{Segments: segs}}
		}
	}

	return &csipb.CreateVolumeResponse{
		Volume: &csipb.Volume{
			VolumeId:      out.ClusterVolumeID,
			CapacityBytes: out.SizeGiB * gibBytes,
			VolumeContext: map[string]string{
				ctxKeyDeviceSerial:    out.DeviceSerial,
				ctxKeyComputeVolumeID: out.ComputeVolumeID,
			},
			AccessibleTopology: accessible,
			ContentSource:      req.GetVolumeContentSource(),
		},
	}, nil
}

func (s *Server) DeleteVolume(ctx context.Context, req *csipb.DeleteVolumeRequest) (*csipb.DeleteVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if err := s.ctrl.DeleteVolume(ctx, volID); err != nil {
		return nil, mapConnectToCSIError("delete grove cluster volume", err)
	}
	return &csipb.DeleteVolumeResponse{}, nil
}

func (s *Server) ControllerPublishVolume(ctx context.Context, req *csipb.ControllerPublishVolumeRequest) (*csipb.ControllerPublishVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	nodeID := strings.TrimSpace(req.GetNodeId())
	if volID == "" || nodeID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and node_id are required")
	}
	if req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_capability is required")
	}
	if err := validateVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	serial, err := s.ctrl.PublishVolume(ctx, volID, nodeID)
	if err != nil {
		return nil, mapConnectToCSIError("attach grove cluster volume", err)
	}
	return &csipb.ControllerPublishVolumeResponse{
		PublishContext: map[string]string{
			ctxKeyDeviceSerial: serial,
		},
	}, nil
}

func (s *Server) ControllerUnpublishVolume(ctx context.Context, req *csipb.ControllerUnpublishVolumeRequest) (*csipb.ControllerUnpublishVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	nodeID := strings.TrimSpace(req.GetNodeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if err := s.ctrl.UnpublishVolume(ctx, volID, nodeID); err != nil {
		return nil, mapConnectToCSIError("detach grove cluster volume", err)
	}
	return &csipb.ControllerUnpublishVolumeResponse{}, nil
}

func (s *Server) ValidateVolumeCapabilities(_ context.Context, req *csipb.ValidateVolumeCapabilitiesRequest) (*csipb.ValidateVolumeCapabilitiesResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	if len(req.GetVolumeCapabilities()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "volume_capabilities are required")
	}
	if err := validateVolumeCaps(req.GetVolumeCapabilities()); err != nil {
		return &csipb.ValidateVolumeCapabilitiesResponse{Message: err.Error()}, nil
	}
	return &csipb.ValidateVolumeCapabilitiesResponse{
		Confirmed: &csipb.ValidateVolumeCapabilitiesResponse_Confirmed{
			VolumeContext:      req.GetVolumeContext(),
			VolumeCapabilities: req.GetVolumeCapabilities(),
			Parameters:         req.GetParameters(),
		},
	}, nil
}

func (s *Server) ControllerGetCapabilities(_ context.Context, _ *csipb.ControllerGetCapabilitiesRequest) (*csipb.ControllerGetCapabilitiesResponse, error) {
	capTypes := []csipb.ControllerServiceCapability_RPC_Type{
		csipb.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
		csipb.ControllerServiceCapability_RPC_PUBLISH_UNPUBLISH_VOLUME,
		csipb.ControllerServiceCapability_RPC_EXPAND_VOLUME,
		csipb.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT,
		csipb.ControllerServiceCapability_RPC_LIST_SNAPSHOTS,
	}
	caps := make([]*csipb.ControllerServiceCapability, 0, len(capTypes))
	for _, ct := range capTypes {
		caps = append(caps, &csipb.ControllerServiceCapability{
			Type: &csipb.ControllerServiceCapability_Rpc{
				Rpc: &csipb.ControllerServiceCapability_RPC{Type: ct},
			},
		})
	}
	return &csipb.ControllerGetCapabilitiesResponse{Capabilities: caps}, nil
}

func (s *Server) CreateSnapshot(ctx context.Context, req *csipb.CreateSnapshotRequest) (*csipb.CreateSnapshotResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	name := strings.TrimSpace(req.GetName())
	srcVolID := strings.TrimSpace(req.GetSourceVolumeId())
	if name == "" || srcVolID == "" {
		return nil, status.Error(codes.InvalidArgument, "name and source_volume_id are required")
	}
	params := req.GetParameters()
	out, err := s.ctrl.CreateSnapshot(ctx, CreateSnapshotParams{
		Name:                  name,
		SourceClusterVolumeID: srcVolID,
		SnapshotNamespace:     params["csi.storage.k8s.io/volumesnapshot/namespace"],
		SnapshotName:          params["csi.storage.k8s.io/volumesnapshot/name"],
	})
	if err != nil {
		return nil, mapConnectToCSIError("create grove volume snapshot", err)
	}
	return &csipb.CreateSnapshotResponse{
		Snapshot: toCSISnapshot(out),
	}, nil
}

func (s *Server) DeleteSnapshot(ctx context.Context, req *csipb.DeleteSnapshotRequest) (*csipb.DeleteSnapshotResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	snapID := strings.TrimSpace(req.GetSnapshotId())
	if snapID == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot_id is required")
	}
	if err := s.ctrl.DeleteSnapshot(ctx, snapID); err != nil {
		return nil, mapConnectToCSIError("delete grove volume snapshot", err)
	}
	return &csipb.DeleteSnapshotResponse{}, nil
}

func (s *Server) ListSnapshots(ctx context.Context, req *csipb.ListSnapshotsRequest) (*csipb.ListSnapshotsResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	rows, err := s.ctrl.ListSnapshots(ctx, req.GetSourceVolumeId(), req.GetSnapshotId())
	if err != nil {
		return nil, mapConnectToCSIError("list grove volume snapshots", err)
	}
	entries := make([]*csipb.ListSnapshotsResponse_Entry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, &csipb.ListSnapshotsResponse_Entry{
			Snapshot: toCSISnapshot(r),
		})
	}
	return &csipb.ListSnapshotsResponse{Entries: entries}, nil
}

func toCSISnapshot(s *ProvisionedSnapshot) *csipb.Snapshot {
	if s == nil {
		return nil
	}
	created := s.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return &csipb.Snapshot{
		SnapshotId:     s.ClusterVolumeSnapshotID,
		SourceVolumeId: s.SourceClusterVolumeID,
		SizeBytes:      s.SizeGiB * gibBytes,
		CreationTime:   timestamppb.New(created),
		ReadyToUse:     s.ReadyToUse,
	}
}

func mapConnectToCSIError(op string, err error) error {
	switch connect.CodeOf(err) {
	case connect.CodeInvalidArgument:
		return status.Errorf(codes.InvalidArgument, "%s: %v", op, err)
	case connect.CodeOutOfRange:
		return status.Errorf(codes.OutOfRange, "%s: %v", op, err)
	case connect.CodeNotFound:
		return status.Errorf(codes.NotFound, "%s: %v", op, err)
	case connect.CodeAlreadyExists:
		return status.Errorf(codes.AlreadyExists, "%s: %v", op, err)
	case connect.CodeFailedPrecondition:
		return status.Errorf(codes.FailedPrecondition, "%s: %v", op, err)
	case connect.CodeResourceExhausted:
		return status.Errorf(codes.ResourceExhausted, "%s: %v", op, err)
	case connect.CodePermissionDenied:
		return status.Errorf(codes.PermissionDenied, "%s: %v", op, err)
	case connect.CodeUnauthenticated:
		return status.Errorf(codes.Unauthenticated, "%s: %v", op, err)
	case connect.CodeAborted:
		return status.Errorf(codes.Aborted, "%s: %v", op, err)
	case connect.CodeUnavailable:
		return status.Errorf(codes.Unavailable, "%s: %v", op, err)
	case connect.CodeDeadlineExceeded:
		return status.Errorf(codes.DeadlineExceeded, "%s: %v", op, err)
	default:
		return status.Errorf(codes.Internal, "%s: %v", op, err)
	}
}

func (s *Server) ControllerExpandVolume(ctx context.Context, req *csipb.ControllerExpandVolumeRequest) (*csipb.ControllerExpandVolumeResponse, error) {
	if s.ctrl == nil {
		return nil, status.Error(codes.FailedPrecondition, "CSI controller is not configured")
	}
	volID := strings.TrimSpace(req.GetVolumeId())
	if volID == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	targetGiB, err := requestedSizeGiB(req.GetCapacityRange(), false)
	if err != nil {
		return nil, err
	}
	newGiB, err := s.ctrl.ExpandVolume(ctx, volID, targetGiB)
	if err != nil {
		return nil, mapConnectToCSIError("expand grove cluster volume", err)
	}
	nodeExpansionRequired := true
	if req.GetVolumeCapability() != nil && req.GetVolumeCapability().GetBlock() != nil {
		nodeExpansionRequired = false
	}
	return &csipb.ControllerExpandVolumeResponse{
		CapacityBytes:         newGiB * gibBytes,
		NodeExpansionRequired: nodeExpansionRequired,
	}, nil
}

// --- CSI NodeServer ---

func (s *Server) NodeStageVolume(ctx context.Context, req *csipb.NodeStageVolumeRequest) (*csipb.NodeStageVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required")
	}
	if req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_capability is required")
	}
	if err := validateVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Raw block volumes do not format/mount at staging time.
	if req.GetVolumeCapability().GetBlock() != nil {
		return &csipb.NodeStageVolumeResponse{}, nil
	}

	serial := strings.TrimSpace(req.GetPublishContext()[ctxKeyDeviceSerial])
	if serial == "" {
		serial = strings.TrimSpace(req.GetVolumeContext()[ctxKeyDeviceSerial])
	}
	if serial == "" {
		return nil, status.Error(codes.InvalidArgument, "deviceSerial missing from publish_context and volume_context")
	}
	devPath, err := s.locateDeviceWithRetry(ctx, serial, 10*time.Second)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "locate block device %s: %v", serial, err)
	}
	fsType := "ext4"
	var mountFlags []string
	if mnt := req.GetVolumeCapability().GetMount(); mnt != nil {
		if strings.TrimSpace(mnt.GetFsType()) != "" {
			fsType = strings.TrimSpace(mnt.GetFsType())
		}
		mountFlags = mnt.GetMountFlags()
	}
	if err := s.mounter.FormatAndMount(ctx, devPath, stagingPath, fsType, mountFlags); err != nil {
		return nil, status.Errorf(codes.Internal, "stage volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodeStageVolumeResponse{}, nil
}

func (s *Server) NodeUnstageVolume(ctx context.Context, req *csipb.NodeUnstageVolumeRequest) (*csipb.NodeUnstageVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	stagingPath := strings.TrimSpace(req.GetStagingTargetPath())
	if stagingPath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required")
	}
	if err := s.mounter.Unmount(ctx, stagingPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unstage volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodeUnstageVolumeResponse{}, nil
}

func (s *Server) NodePublishVolume(ctx context.Context, req *csipb.NodePublishVolumeRequest) (*csipb.NodePublishVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if targetPath == "" {
		return nil, status.Error(codes.InvalidArgument, "target_path is required")
	}
	if req.GetVolumeCapability() == nil {
		return nil, status.Error(codes.InvalidArgument, "volume_capability is required")
	}
	if err := validateVolumeCaps([]*csipb.VolumeCapability{req.GetVolumeCapability()}); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	sourcePath := strings.TrimSpace(req.GetStagingTargetPath())
	if req.GetVolumeCapability().GetBlock() != nil {
		serial := strings.TrimSpace(req.GetPublishContext()[ctxKeyDeviceSerial])
		if serial == "" {
			serial = strings.TrimSpace(req.GetVolumeContext()[ctxKeyDeviceSerial])
		}
		devPath, err := s.locateDeviceWithRetry(ctx, serial, 10*time.Second)
		if err != nil {
			return nil, status.Errorf(codes.NotFound, "locate raw block device: %v", err)
		}
		sourcePath = devPath
	}
	if sourcePath == "" {
		return nil, status.Error(codes.InvalidArgument, "staging_target_path is required")
	}
	var mountFlags []string
	if mnt := req.GetVolumeCapability().GetMount(); mnt != nil {
		mountFlags = mnt.GetMountFlags()
	}
	if err := s.mounter.BindMount(ctx, sourcePath, targetPath, req.GetReadonly(), mountFlags); err != nil {
		return nil, status.Errorf(codes.Internal, "publish volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodePublishVolumeResponse{}, nil
}

func (s *Server) NodeUnpublishVolume(ctx context.Context, req *csipb.NodeUnpublishVolumeRequest) (*csipb.NodeUnpublishVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	targetPath := strings.TrimSpace(req.GetTargetPath())
	if targetPath == "" {
		return nil, status.Error(codes.InvalidArgument, "target_path is required")
	}
	if err := s.mounter.Unmount(ctx, targetPath); err != nil {
		return nil, status.Errorf(codes.Internal, "unpublish volume %s: %v", req.GetVolumeId(), err)
	}
	return &csipb.NodeUnpublishVolumeResponse{}, nil
}

func (s *Server) NodeExpandVolume(ctx context.Context, req *csipb.NodeExpandVolumeRequest) (*csipb.NodeExpandVolumeResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id is required")
	}
	volPath := strings.TrimSpace(req.GetVolumePath())
	if volPath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_path is required")
	}
	if req.GetVolumeCapability() != nil && req.GetVolumeCapability().GetBlock() != nil {
		return &csipb.NodeExpandVolumeResponse{CapacityBytes: req.GetCapacityRange().GetRequiredBytes()}, nil
	}
	if err := s.mounter.ResizeFS(ctx, "", volPath); err != nil {
		return nil, status.Errorf(codes.Internal, "expand filesystem on %s: %v", volPath, err)
	}
	return &csipb.NodeExpandVolumeResponse{
		CapacityBytes: req.GetCapacityRange().GetRequiredBytes(),
	}, nil
}

func (s *Server) NodeGetCapabilities(_ context.Context, _ *csipb.NodeGetCapabilitiesRequest) (*csipb.NodeGetCapabilitiesResponse, error) {
	capTypes := []csipb.NodeServiceCapability_RPC_Type{
		csipb.NodeServiceCapability_RPC_STAGE_UNSTAGE_VOLUME,
		csipb.NodeServiceCapability_RPC_EXPAND_VOLUME,
		csipb.NodeServiceCapability_RPC_GET_VOLUME_STATS,
	}
	caps := make([]*csipb.NodeServiceCapability, 0, len(capTypes))
	for _, ct := range capTypes {
		caps = append(caps, &csipb.NodeServiceCapability{
			Type: &csipb.NodeServiceCapability_Rpc{
				Rpc: &csipb.NodeServiceCapability_RPC{Type: ct},
			},
		})
	}
	return &csipb.NodeGetCapabilitiesResponse{Capabilities: caps}, nil
}

func (s *Server) NodeGetInfo(_ context.Context, _ *csipb.NodeGetInfoRequest) (*csipb.NodeGetInfoResponse, error) {
	nodeID := strings.TrimSpace(s.cfg.NodeID)
	if nodeID == "" {
		return nil, status.Error(codes.FailedPrecondition, "CSI node_id is not configured")
	}
	segs := map[string]string{}
	if s.cfg.Region != "" {
		segs[topologyRegionKey] = s.cfg.Region
	}
	if s.cfg.Zone != "" {
		segs[topologyZoneKey] = s.cfg.Zone
	}
	var topo *csipb.Topology
	if len(segs) > 0 {
		topo = &csipb.Topology{Segments: segs}
	}
	return &csipb.NodeGetInfoResponse{
		NodeId:             nodeID,
		MaxVolumesPerNode:  s.cfg.MaxVolumesPerNode,
		AccessibleTopology: topo,
	}, nil
}

func (s *Server) NodeGetVolumeStats(_ context.Context, req *csipb.NodeGetVolumeStatsRequest) (*csipb.NodeGetVolumeStatsResponse, error) {
	if strings.TrimSpace(req.GetVolumeId()) == "" || strings.TrimSpace(req.GetVolumePath()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume_id and volume_path are required")
	}
	stats, err := s.mounter.VolumeStats(req.GetVolumePath())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "stat volume %s: %v", req.GetVolumePath(), err)
	}
	return &csipb.NodeGetVolumeStatsResponse{
		Usage: []*csipb.VolumeUsage{
			{
				Unit:      csipb.VolumeUsage_BYTES,
				Total:     stats.TotalBytes,
				Available: stats.AvailableBytes,
				Used:      stats.UsedBytes,
			},
			{
				Unit:      csipb.VolumeUsage_INODES,
				Total:     stats.TotalInodes,
				Available: stats.AvailableInodes,
				Used:      stats.UsedInodes,
			},
		},
	}, nil
}

func validateVolumeCaps(caps []*csipb.VolumeCapability) error {
	for _, vc := range caps {
		if vc == nil || vc.GetAccessMode() == nil {
			return fmt.Errorf("volume capability missing access_mode")
		}
		switch vc.GetAccessMode().GetMode() {
		case csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER,
			csipb.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER:
		default:
			return fmt.Errorf("ReadWriteMany (RWX) and multi-node access modes are not supported on block storage (got %s); use ReadWriteOnce (RWO) or a shared filesystem backend", vc.GetAccessMode().GetMode().String())
		}
	}
	return nil
}

func requestedSizeGiB(cr *csipb.CapacityRange, allowZero bool) (int64, error) {
	if cr == nil {
		if allowZero {
			return 0, nil
		}
		return 1, nil
	}
	reqBytes := cr.GetRequiredBytes()
	limitBytes := cr.GetLimitBytes()
	if reqBytes < 0 || limitBytes < 0 {
		return 0, status.Error(codes.InvalidArgument, "capacity_range bytes must be non-negative")
	}
	if limitBytes > 0 && reqBytes > limitBytes {
		return 0, status.Errorf(codes.OutOfRange, "capacity_range.required_bytes (%d) exceeds limit_bytes (%d)", reqBytes, limitBytes)
	}
	if reqBytes == 0 && allowZero {
		return 0, nil
	}
	sizeGiB := bytesToGiBCeil(reqBytes)
	if limitBytes > 0 && sizeGiB*gibBytes > limitBytes {
		return 0, status.Errorf(codes.OutOfRange, "requested capacity rounded up to %d GiB exceeds capacity_range.limit_bytes (%d bytes)", sizeGiB, limitBytes)
	}
	return sizeGiB, nil
}

func bytesToGiBCeil(bytes int64) int64 {
	if bytes <= 0 {
		return 1
	}
	gib := (bytes + gibBytes - 1) / gibBytes
	if gib < 1 {
		return 1
	}
	return gib
}

func (s *Server) locateDeviceWithRetry(ctx context.Context, serial string, wait time.Duration) (string, error) {
	devPath, err := s.mounter.LocateDevice(serial)
	if err == nil || wait <= 0 {
		return devPath, err
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if devPath, err = s.mounter.LocateDevice(serial); err == nil {
			return devPath, nil
		}
	}
	return "", err
}

func topologyRequestedKey(req *csipb.TopologyRequirement, key string) bool {
	if req == nil {
		return false
	}
	for _, topo := range req.GetPreferred() {
		if strings.TrimSpace(topo.GetSegments()[key]) != "" {
			return true
		}
	}
	for _, topo := range req.GetRequisite() {
		if strings.TrimSpace(topo.GetSegments()[key]) != "" {
			return true
		}
	}
	return false
}

func pickRequestedAZ(req *csipb.TopologyRequirement, params map[string]string, fallback string) string {
	if req != nil {
		for _, topo := range req.GetPreferred() {
			if z := strings.TrimSpace(topo.GetSegments()[topologyZoneKey]); z != "" {
				return z
			}
		}
		for _, topo := range req.GetRequisite() {
			if z := strings.TrimSpace(topo.GetSegments()[topologyZoneKey]); z != "" {
				return z
			}
		}
	}
	if z := strings.TrimSpace(params["availabilityZoneId"]); z != "" {
		return z
	}
	if z := strings.TrimSpace(params["availability_zone_id"]); z != "" {
		return z
	}
	return strings.TrimSpace(fallback)
}
