// Package csi implements Leaflow Grove's CSI Controller and Node plugin (grove.csi.leaflow.io).
// All block-storage mutations proxy strictly through Grove's EdgeControlService so tenant clusters
// never hold Compute or OpenStack credentials.
package csi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

// DriverName is the registered Kubernetes CSIDriver name for Leaflow Grove block storage.
const DriverName = "grove.csi.leaflow.io"

// CreateVolumeParams carries CSI Controller CreateVolume inputs.
type CreateVolumeParams struct {
	Name               string
	AvailabilityZoneID string
	VolumeTypeID       string
	SizeGiB            int64
	PVCNamespace       string
	PVCName            string
	SourceSnapshotID   string
}

// CreateSnapshotParams carries CSI Controller CreateSnapshot inputs.
type CreateSnapshotParams struct {
	Name                  string
	SourceClusterVolumeID string
	SnapshotNamespace     string
	SnapshotName          string
}

// ProvisionedSnapshot returns identifiers and metadata for a CSI VolumeSnapshot.
type ProvisionedSnapshot struct {
	ClusterVolumeSnapshotID string
	SourceClusterVolumeID   string
	ComputeSnapshotID       string
	CSISnapshotName         string
	SizeGiB                 int64
	ReadyToUse              bool
	CreatedAt               time.Time
}

// ProvisionedVolume returns identifiers bound into the Kubernetes PersistentVolume spec.
type ProvisionedVolume struct {
	ClusterVolumeID    string
	ComputeVolumeID    string
	DeviceSerial       string
	SizeGiB            int64
	AvailabilityZoneID string
}

// Controller proxies CSI Controller RPCs to central Grove EdgeControlService.
type Controller struct {
	clusterID string
	edge      edgev1connect.EdgeControlServiceClient
}

// NewController constructs a Grove CSI Controller bound to clusterID.
func NewController(clusterID string, edge edgev1connect.EdgeControlServiceClient) *Controller {
	return &Controller{clusterID: strings.TrimSpace(clusterID), edge: edge}
}

// CreateVolume idempotently provisions a Compute-leased block volume via Grove EdgeControlService.
func (c *Controller) CreateVolume(ctx context.Context, in CreateVolumeParams) (*ProvisionedVolume, error) {
	sizeGiB := in.SizeGiB
	if sizeGiB <= 0 && strings.TrimSpace(in.SourceSnapshotID) == "" {
		sizeGiB = 1
	}
	req := &edgev1.ProvisionClusterVolumeRequest{
		ClusterId:          c.clusterID,
		CsiVolumeName:      strings.TrimSpace(in.Name),
		AvailabilityZoneId: strings.TrimSpace(in.AvailabilityZoneID),
		VolumeTypeId:       strings.TrimSpace(in.VolumeTypeID),
		SizeGib:            sizeGiB,
	}
	if strings.TrimSpace(in.PVCNamespace) != "" {
		ns := strings.TrimSpace(in.PVCNamespace)
		req.PvcNamespace = &ns
	}
	if strings.TrimSpace(in.PVCName) != "" {
		pvc := strings.TrimSpace(in.PVCName)
		req.PvcName = &pvc
	}
	if strings.TrimSpace(in.SourceSnapshotID) != "" {
		snap := strings.TrimSpace(in.SourceSnapshotID)
		req.SourceSnapshotId = &snap
	}
	resp, err := c.edge.ProvisionClusterVolume(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return &ProvisionedVolume{
		ClusterVolumeID:    resp.Msg.GetClusterVolumeId(),
		ComputeVolumeID:    resp.Msg.GetComputeVolumeId(),
		DeviceSerial:       resp.Msg.GetDeviceSerial(),
		SizeGiB:            resp.Msg.GetSizeGib(),
		AvailabilityZoneID: resp.Msg.GetAvailabilityZoneId(),
	}, nil
}

// DeleteVolume releases the Compute-leased volume backing clusterVolumeID.
func (c *Controller) DeleteVolume(ctx context.Context, clusterVolumeID string) error {
	_, err := c.edge.DeleteClusterVolume(ctx, connect.NewRequest(&edgev1.DeleteClusterVolumeRequest{
		ClusterId:       c.clusterID,
		ClusterVolumeId: strings.TrimSpace(clusterVolumeID),
	}))
	return err
}

// PublishVolume attaches clusterVolumeID to kubernetesNodeName and returns its virtio device serial.
func (c *Controller) PublishVolume(ctx context.Context, clusterVolumeID, kubernetesNodeName string) (string, error) {
	resp, err := c.edge.AttachClusterVolume(ctx, connect.NewRequest(&edgev1.AttachClusterVolumeRequest{
		ClusterId:          c.clusterID,
		ClusterVolumeId:    strings.TrimSpace(clusterVolumeID),
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	if err != nil {
		return "", err
	}
	return resp.Msg.GetDeviceSerial(), nil
}

// UnpublishVolume detaches clusterVolumeID from kubernetesNodeName.
func (c *Controller) UnpublishVolume(ctx context.Context, clusterVolumeID, kubernetesNodeName string) error {
	_, err := c.edge.DetachClusterVolume(ctx, connect.NewRequest(&edgev1.DetachClusterVolumeRequest{
		ClusterId:          c.clusterID,
		ClusterVolumeId:    strings.TrimSpace(clusterVolumeID),
		KubernetesNodeName: strings.TrimSpace(kubernetesNodeName),
	}))
	return err
}

// ExpandVolume online-extends clusterVolumeID to sizeGiB via Compute ResizeLeasedVolume.
func (c *Controller) ExpandVolume(ctx context.Context, clusterVolumeID string, sizeGiB int64) (int64, error) {
	resp, err := c.edge.ExpandClusterVolume(ctx, connect.NewRequest(&edgev1.ExpandClusterVolumeRequest{
		ClusterId:       c.clusterID,
		ClusterVolumeId: strings.TrimSpace(clusterVolumeID),
		SizeGib:         sizeGiB,
	}))
	if err != nil {
		return 0, err
	}
	return resp.Msg.GetSizeGib(), nil
}

// CreateSnapshot idempotently creates a Compute-leased volume snapshot via Grove EdgeControlService.
func (c *Controller) CreateSnapshot(ctx context.Context, in CreateSnapshotParams) (*ProvisionedSnapshot, error) {
	req := &edgev1.CreateClusterVolumeSnapshotRequest{
		ClusterId:             c.clusterID,
		SourceClusterVolumeId: strings.TrimSpace(in.SourceClusterVolumeID),
		CsiSnapshotName:       strings.TrimSpace(in.Name),
	}
	if strings.TrimSpace(in.SnapshotNamespace) != "" {
		ns := strings.TrimSpace(in.SnapshotNamespace)
		req.SnapshotNamespace = &ns
	}
	if strings.TrimSpace(in.SnapshotName) != "" {
		sn := strings.TrimSpace(in.SnapshotName)
		req.SnapshotName = &sn
	}
	resp, err := c.edge.CreateClusterVolumeSnapshot(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return fromEdgeSnapshot(resp.Msg.GetSnapshot()), nil
}

// DeleteSnapshot releases a Compute-leased volume snapshot via Grove EdgeControlService.
func (c *Controller) DeleteSnapshot(ctx context.Context, clusterVolumeSnapshotID string) error {
	_, err := c.edge.DeleteClusterVolumeSnapshot(ctx, connect.NewRequest(&edgev1.DeleteClusterVolumeSnapshotRequest{
		ClusterId:               c.clusterID,
		ClusterVolumeSnapshotId: strings.TrimSpace(clusterVolumeSnapshotID),
	}))
	return err
}

// ListSnapshots lists active volume snapshots scoped to the cluster (with optional source volume or snapshot ID filter).
func (c *Controller) ListSnapshots(ctx context.Context, sourceClusterVolumeID, clusterVolumeSnapshotID string) ([]*ProvisionedSnapshot, error) {
	req := &edgev1.ListClusterVolumeSnapshotsRequest{
		ClusterId: c.clusterID,
	}
	if s := strings.TrimSpace(sourceClusterVolumeID); s != "" {
		req.SourceClusterVolumeId = &s
	}
	if id := strings.TrimSpace(clusterVolumeSnapshotID); id != "" {
		req.ClusterVolumeSnapshotId = &id
	}
	resp, err := c.edge.ListClusterVolumeSnapshots(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	out := make([]*ProvisionedSnapshot, 0, len(resp.Msg.GetSnapshots()))
	for _, s := range resp.Msg.GetSnapshots() {
		out = append(out, fromEdgeSnapshot(s))
	}
	return out, nil
}

func fromEdgeSnapshot(s *edgev1.ClusterVolumeSnapshot) *ProvisionedSnapshot {
	if s == nil {
		return nil
	}
	var createdAt time.Time
	if s.GetCreatedAt() != nil {
		createdAt = s.GetCreatedAt().AsTime()
	}
	return &ProvisionedSnapshot{
		ClusterVolumeSnapshotID: s.GetClusterVolumeSnapshotId(),
		SourceClusterVolumeID:   s.GetSourceClusterVolumeId(),
		ComputeSnapshotID:       s.GetComputeSnapshotId(),
		CSISnapshotName:         s.GetCsiSnapshotName(),
		SizeGiB:                 s.GetSizeGib(),
		ReadyToUse:              s.GetReadyToUse(),
		CreatedAt:               createdAt,
	}
}

// VirtioDevicePath maps a Cinder/Compute volume UUID serial to its Linux /dev/disk/by-id path.
func VirtioDevicePath(deviceSerial string) (string, error) {
	clean := strings.TrimSpace(deviceSerial)
	if clean == "" {
		return "", fmt.Errorf("empty virtio device serial")
	}
	// Linux virtio-blk truncates serial numbers to 20 characters in /dev/disk/by-id/virtio-*.
	short := clean
	if len(short) > 20 {
		short = short[:20]
	}
	noHyphens := strings.ReplaceAll(clean, "-", "")
	shortNoHyphens := noHyphens
	if len(shortNoHyphens) > 20 {
		shortNoHyphens = shortNoHyphens[:20]
	}
	candidates := []string{
		filepath.Join("/dev/disk/by-id", "virtio-"+clean),
		filepath.Join("/dev/disk/by-id", "virtio-"+short),
		filepath.Join("/dev/disk/by-id", "virtio-"+noHyphens),
		filepath.Join("/dev/disk/by-id", "virtio-"+shortNoHyphens),
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	// Fallback scan on Linux when Nova exposes virtio-scsi / scsi-0QEMU_QEMU_HARDDISK_<serial>.
	if entries, err := os.ReadDir("/dev/disk/by-id"); err == nil {
		prefix := short
		if len(prefix) > 16 {
			prefix = prefix[:16]
		}
		prefixNH := shortNoHyphens
		if len(prefixNH) > 16 {
			prefixNH = prefixNH[:16]
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.Contains(name, "-part") {
				continue
			}
			if (prefix != "" && strings.Contains(name, prefix)) || (prefixNH != "" && strings.Contains(name, prefixNH)) {
				return filepath.Join("/dev/disk/by-id", name), nil
			}
		}
	}
	return candidates[1], nil
}
