package csi

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// VolumeUsage captures filesystem capacity and inode utilization reported by CSI NodeGetVolumeStats.
type VolumeUsage struct {
	TotalBytes      int64
	AvailableBytes  int64
	UsedBytes       int64
	TotalInodes     int64
	AvailableInodes int64
	UsedInodes      int64
}

// NodeMounter abstracts Linux block device discovery, formatting, mounting, resizing, and statfs calls
// so CSI NodeServer logic is fully testable across platforms.
type NodeMounter interface {
	LocateDevice(deviceSerial string) (string, error)
	IsMountPoint(targetPath string) (bool, error)
	FormatAndMount(ctx context.Context, devicePath, targetPath, fsType string, mountOptions []string) error
	BindMount(ctx context.Context, sourcePath, targetPath string, readOnly bool, mountOptions []string) error
	Unmount(ctx context.Context, targetPath string) error
	ResizeFS(ctx context.Context, devicePath, targetPath string) error
	VolumeStats(targetPath string) (VolumeUsage, error)
}

// OSNodeMounter executes real Linux storage utilities (blkid, mkfs, mount, umount, resize2fs/xfs_growfs)
// and syscall.Statfs on Grove worker nodes.
type OSNodeMounter struct{}

// NewOSNodeMounter creates a production Linux node mounter.
func NewOSNodeMounter() *OSNodeMounter {
	return &OSNodeMounter{}
}

// LocateDevice resolves a Cinder/Compute virtio serial to its /dev/disk/by-id/virtio-* device path.
func (m *OSNodeMounter) LocateDevice(deviceSerial string) (string, error) {
	return VirtioDevicePath(deviceSerial)
}

// IsMountPoint checks /proc/mounts (with fallback to mountpoint binary) to test whether targetPath is mounted.
func (m *OSNodeMounter) IsMountPoint(targetPath string) (bool, error) {
	cleanTarget := filepath.Clean(targetPath)
	f, err := os.Open("/proc/mounts")
	if err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 2 && filepath.Clean(fields[1]) == cleanTarget {
				return true, nil
			}
		}
		return false, scanner.Err()
	}
	if _, statErr := os.Stat(cleanTarget); os.IsNotExist(statErr) {
		return false, nil
	}
	cmd := exec.Command("mountpoint", "-q", cleanTarget)
	if runErr := cmd.Run(); runErr != nil {
		return false, nil
	}
	return true, nil
}

// FormatAndMount detects any existing filesystem via blkid, formats with mkfs if blank, and mounts onto targetPath.
func (m *OSNodeMounter) FormatAndMount(ctx context.Context, devicePath, targetPath, fsType string, mountOptions []string) error {
	if fsType == "" {
		fsType = "ext4"
	}
	if err := os.MkdirAll(targetPath, 0o750); err != nil {
		return fmt.Errorf("create staging target directory %s: %w", targetPath, err)
	}
	mounted, err := m.IsMountPoint(targetPath)
	if err != nil {
		return err
	}
	if mounted {
		return nil
	}

	existingFS := detectFilesystemType(ctx, devicePath)
	hadExistingFS := existingFS != ""
	if !hadExistingFS {
		if err := formatBlockDevice(ctx, devicePath, fsType); err != nil {
			return err
		}
		existingFS = fsType
	}

	args := []string{"-t", existingFS}
	readOnly := false
	if len(mountOptions) > 0 {
		for _, opt := range mountOptions {
			if strings.TrimSpace(opt) == "ro" {
				readOnly = true
			}
		}
		args = append(args, "-o", strings.Join(mountOptions, ","))
	}
	args = append(args, devicePath, targetPath)
	if out, runErr := exec.CommandContext(ctx, "mount", args...).CombinedOutput(); runErr != nil {
		return fmt.Errorf("mount %s onto %s: %w (%s)", devicePath, targetPath, runErr, strings.TrimSpace(string(out)))
	}
	// When mounting an existing filesystem (for example, a volume restored from a smaller VolumeSnapshot
	// onto a larger Cinder volume), grow the filesystem online to fill the full underlying block device.
	if hadExistingFS && !readOnly {
		_ = m.ResizeFS(ctx, devicePath, targetPath)
	}
	return nil
}

// BindMount bind-mounts a staged directory onto a pod target directory, honoring read-only mode.
func (m *OSNodeMounter) BindMount(ctx context.Context, sourcePath, targetPath string, readOnly bool, mountOptions []string) error {
	if err := os.MkdirAll(targetPath, 0o750); err != nil {
		return fmt.Errorf("create publish target directory %s: %w", targetPath, err)
	}
	mounted, err := m.IsMountPoint(targetPath)
	if err != nil {
		return err
	}
	if mounted {
		return nil
	}
	if out, runErr := exec.CommandContext(ctx, "mount", "--bind", sourcePath, targetPath).CombinedOutput(); runErr != nil {
		return fmt.Errorf("bind mount %s onto %s: %w (%s)", sourcePath, targetPath, runErr, strings.TrimSpace(string(out)))
	}
	remountOpts := append([]string(nil), mountOptions...)
	if readOnly {
		remountOpts = append(remountOpts, "ro")
	}
	if len(remountOpts) > 0 {
		opts := "remount,bind," + strings.Join(remountOpts, ",")
		if out, runErr := exec.CommandContext(ctx, "mount", "-o", opts, targetPath).CombinedOutput(); runErr != nil {
			return fmt.Errorf("remount %s with options %s: %w (%s)", targetPath, opts, runErr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Unmount unmounts targetPath if mounted and removes the mount directory.
func (m *OSNodeMounter) Unmount(ctx context.Context, targetPath string) error {
	mounted, err := m.IsMountPoint(targetPath)
	if err != nil {
		return err
	}
	if mounted {
		if out, runErr := exec.CommandContext(ctx, "umount", targetPath).CombinedOutput(); runErr != nil {
			return fmt.Errorf("umount %s: %w (%s)", targetPath, runErr, strings.TrimSpace(string(out)))
		}
	}
	if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
		return nil
	}
	return nil
}

// ResizeFS expands an ext2/ext3/ext4 or xfs filesystem online after Compute block volume expansion.
func (m *OSNodeMounter) ResizeFS(ctx context.Context, devicePath, targetPath string) error {
	if devicePath == "" {
		devicePath = findDeviceForMount(targetPath)
	}
	fsType := detectFilesystemType(ctx, devicePath)
	switch fsType {
	case "xfs":
		if out, err := exec.CommandContext(ctx, "xfs_growfs", targetPath).CombinedOutput(); err != nil {
			return fmt.Errorf("xfs_growfs %s: %w (%s)", targetPath, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "ext2", "ext3", "ext4", "":
		if devicePath == "" {
			return fmt.Errorf("cannot determine block device for %s", targetPath)
		}
		if out, err := exec.CommandContext(ctx, "resize2fs", devicePath).CombinedOutput(); err != nil {
			return fmt.Errorf("resize2fs %s: %w (%s)", devicePath, err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("unsupported filesystem %q for online resize", fsType)
	}
}

// VolumeStats reads live filesystem capacity and inode utilization via syscall.Statfs.
func (m *OSNodeMounter) VolumeStats(targetPath string) (VolumeUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return VolumeUsage{}, fmt.Errorf("statfs %s: %w", targetPath, err)
	}
	bsize := uint64(st.Bsize)
	totalBytes := int64(st.Blocks * bsize)
	availBytes := int64(st.Bavail * bsize)
	usedBytes := int64((st.Blocks - st.Bfree) * bsize)
	totalInodes := int64(st.Files)
	availInodes := int64(st.Ffree)
	usedInodes := max(totalInodes-availInodes, 0)
	return VolumeUsage{
		TotalBytes:      totalBytes,
		AvailableBytes:  availBytes,
		UsedBytes:       usedBytes,
		TotalInodes:     totalInodes,
		AvailableInodes: availInodes,
		UsedInodes:      usedInodes,
	}, nil
}

func detectFilesystemType(ctx context.Context, devicePath string) string {
	if strings.TrimSpace(devicePath) == "" {
		return ""
	}
	out, err := exec.CommandContext(ctx, "blkid", "-p", "-s", "TYPE", "-o", "value", devicePath).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func formatBlockDevice(ctx context.Context, devicePath, fsType string) error {
	var cmd *exec.Cmd
	switch strings.ToLower(strings.TrimSpace(fsType)) {
	case "xfs":
		cmd = exec.CommandContext(ctx, "mkfs.xfs", "-f", devicePath)
	case "ext4", "":
		cmd = exec.CommandContext(ctx, "mkfs.ext4", "-F", "-m0", devicePath)
	case "ext3":
		cmd = exec.CommandContext(ctx, "mkfs.ext3", "-F", devicePath)
	default:
		return fmt.Errorf("unsupported filesystem type %q", fsType)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("format %s as %s: %w (%s)", devicePath, fsType, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func findDeviceForMount(targetPath string) string {
	cleanTarget := filepath.Clean(targetPath)
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && filepath.Clean(fields[1]) == cleanTarget {
			return fields[0]
		}
	}
	return ""
}
