package driver

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"sort"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

const defaultVolumeSnapshotClassName = "grove-block-snap"

//go:embed manifests/snapshot/*.yaml
var snapshotCRDManifests embed.FS

// reconcileTenantVolumeSnapshotCRDsAndClass idempotently installs the standard Kubernetes
// snapshot.storage.k8s.io/v1 CRDs (VolumeSnapshotClass, VolumeSnapshotContent, VolumeSnapshot)
// and the default Grove VolumeSnapshotClass ("grove-block-snap") into the tenant cluster.
func reconcileTenantVolumeSnapshotCRDsAndClass(ctx context.Context, tClient kubernetes.Interface) error {
	if tClient == nil || tClient.Discovery() == nil {
		return nil
	}
	rc := tClient.Discovery().RESTClient()
	if rc == nil {
		// Unit tests using fake.NewSimpleClientset have a nil RESTClient.
		return nil
	}

	entries, err := snapshotCRDManifests.ReadDir("manifests/snapshot")
	if err != nil {
		return fmt.Errorf("read embedded snapshot CRD manifests: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, file := range names {
		rawYAML, rErr := snapshotCRDManifests.ReadFile("manifests/snapshot/" + file)
		if rErr != nil {
			return fmt.Errorf("read snapshot CRD %s: %w", file, rErr)
		}
		rawJSON, jErr := yaml.YAMLToJSON(rawYAML)
		if jErr != nil {
			return fmt.Errorf("convert snapshot CRD %s to json: %w", file, jErr)
		}
		var meta struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if uErr := json.Unmarshal(rawJSON, &meta); uErr != nil || meta.Metadata.Name == "" {
			return fmt.Errorf("parse snapshot CRD %s metadata.name: %w", file, uErr)
		}
		getErr := rc.Get().
			AbsPath("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", meta.Metadata.Name).
			Do(ctx).Error()
		if getErr == nil {
			continue
		}
		if !apierrors.IsNotFound(getErr) {
			return fmt.Errorf("check snapshot CRD %s: %w", meta.Metadata.Name, getErr)
		}
		postErr := rc.Post().
			AbsPath("/apis/apiextensions.k8s.io/v1/customresourcedefinitions").
			SetHeader("Content-Type", "application/json").
			Body(rawJSON).
			Do(ctx).Error()
		if postErr != nil && !apierrors.IsAlreadyExists(postErr) {
			return fmt.Errorf("create snapshot CRD %s: %w", meta.Metadata.Name, postErr)
		}
	}

	// Ensure default VolumeSnapshotClass ("grove-block-snap") exists once CRD is served.
	vscGetErr := rc.Get().
		AbsPath("/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses", defaultVolumeSnapshotClassName).
		Do(ctx).Error()
	if vscGetErr == nil {
		return nil
	}
	if !apierrors.IsNotFound(vscGetErr) {
		return fmt.Errorf("check VolumeSnapshotClass %s: %w", defaultVolumeSnapshotClassName, vscGetErr)
	}
	vscBody, err := json.Marshal(map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotClass",
		"metadata": map[string]any{
			"name": defaultVolumeSnapshotClassName,
			"annotations": map[string]string{
				"snapshot.storage.kubernetes.io/is-default-class": "true",
			},
			"labels": map[string]string{
				labelGroveManagedBy: "grove-edgeagent",
			},
		},
		"driver":         csiDriverName,
		"deletionPolicy": "Delete",
	})
	if err != nil {
		return err
	}
	vscPostErr := rc.Post().
		AbsPath("/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses").
		SetHeader("Content-Type", "application/json").
		Body(vscBody).
		Do(ctx).Error()
	if vscPostErr != nil && !apierrors.IsAlreadyExists(vscPostErr) {
		return fmt.Errorf("create VolumeSnapshotClass %s: %w", defaultVolumeSnapshotClassName, vscPostErr)
	}
	return nil
}
