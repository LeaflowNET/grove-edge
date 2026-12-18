package driver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	typev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

const (
	csiDriverName              = "grove.csi.leaflow.io"
	defaultStorageClassName    = "grove-block"
	seedEdgeAuthSecretName     = "grove-edge-auth"
	seedTenantInternalKCSecret = "grove-tenant-internal-kubeconfig"
	annotationEdgeAuthHash     = "grove.leaflow.io/edge-auth-hash"
	annotationHATier           = "grove.leaflow.io/ha-tier"
	annotationCSISpecVersion   = "grove.leaflow.io/csi-spec-version"
	annotationSpecHash         = "grove.leaflow.io/spec-hash"
	annotationVolTypeName      = "grove.leaflow.io/volume-type-name"
	annotationMinSizeGiB       = "grove.leaflow.io/min-size-gib"
	annotationMaxSizeGiB       = "grove.leaflow.io/max-size-gib"
	annotationSizeStepGiB      = "grove.leaflow.io/size-step-gib"
	csiControllerSpecVersion   = "v2-snapshot"
)

// StorageClassSpec defines one Grove-managed StorageClass dynamically delivered by
// Grove control plane from Compute's live regional VolumeType catalog.
type StorageClassSpec struct {
	Name           string `json:"name"`
	VolumeTypeID   string `json:"volume_type_id,omitempty"`
	VolumeTypeName string `json:"volume_type_name,omitempty"`
	FSType         string `json:"fs_type,omitempty"`
	IsDefault      bool   `json:"is_default,omitempty"`
	MinSizeGiB     int64  `json:"min_size_gib,omitempty"`
	MaxSizeGiB     int64  `json:"max_size_gib,omitempty"`
	SizeStepGiB    int64  `json:"size_step_gib,omitempty"`
}

func parseDesiredStorageClasses(desired *edgev1.DesiredCluster, cfg SeedAddonConfig) []StorageClassSpec {
	var out []StorageClassSpec
	if desired != nil {
		for _, ad := range desired.GetAddons() {
			if !strings.EqualFold(strings.TrimSpace(ad.GetAddonType()), "grove_csi") {
				continue
			}
			raw := strings.TrimSpace(ad.GetConfigJson())
			if raw == "" || raw == "{}" {
				break
			}
			var payload struct {
				StorageClasses []StorageClassSpec `json:"storage_classes"`
			}
			if err := json.Unmarshal([]byte(raw), &payload); err == nil && len(payload.StorageClasses) > 0 {
				seen := make(map[string]bool, len(payload.StorageClasses))
				for _, sc := range payload.StorageClasses {
					sc.Name = strings.TrimSpace(sc.Name)
					if sc.Name == "" || seen[sc.Name] {
						continue
					}
					seen[sc.Name] = true
					sc.VolumeTypeID = strings.TrimSpace(sc.VolumeTypeID)
					sc.VolumeTypeName = strings.TrimSpace(sc.VolumeTypeName)
					sc.FSType = strings.TrimSpace(sc.FSType)
					if sc.FSType == "" {
						sc.FSType = "ext4"
					}
					out = append(out, sc)
				}
			}
			break
		}
	}
	if len(out) == 0 {
		out = []StorageClassSpec{{
			Name:         defaultStorageClassName,
			VolumeTypeID: strings.TrimSpace(cfg.CSIDefaultVolumeType),
			FSType:       "ext4",
			IsDefault:    true,
		}}
	}
	return out
}

func containersSpecHash(containers []corev1.Container) string {
	h := sha256.New()
	for _, c := range containers {
		_, _ = fmt.Fprintf(h, "%s|%s|%s\n", c.Name, c.Image, strings.Join(c.Args, "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// SeedAddonConfig configures Seed-hosted control-plane addons (grove-csi-controller, grove-ccm),
// tenant-side credential-free node plugins (grove-csi-node, metrics-server), air-gapped CNI overrides,
// and durable etcd backup targets.
type SeedAddonConfig struct {
	EdgeBaseURL               string
	EdgeToken                 string
	CSIImage                  string
	CCMImage                  string
	PodIdentityWebhookImage   string
	CSIProvisionerImage       string
	CSIAttacherImage          string
	CSIResizerImage           string
	CSISnapshotterImage       string
	SnapshotControllerImage   string
	CSINodeRegistrarImage     string
	MetricsServerImage        string
	CiliumHelmImage           string
	CiliumChartRef            string
	CiliumImageRepository     string
	CSIRegion                 string
	CSIDefaultAZID            string
	CSIDefaultVolumeType      string
	EtcdSnapshotS3URI          string
	EtcdSnapshotHostPath       string
	EtcdSnapshotUploaderImage  string
	EtcdSnapshotUploaderSecret string
	EtcdSnapshotUploaderSA     string
	SeedNodeName               string
}

func (c SeedAddonConfig) withDefaults() SeedAddonConfig {
	if strings.TrimSpace(c.CSIProvisionerImage) == "" {
		c.CSIProvisionerImage = "registry.k8s.io/sig-storage/csi-provisioner:v5.1.0"
	}
	if strings.TrimSpace(c.CSIAttacherImage) == "" {
		c.CSIAttacherImage = "registry.k8s.io/sig-storage/csi-attacher:v4.8.0"
	}
	if strings.TrimSpace(c.CSIResizerImage) == "" {
		c.CSIResizerImage = "registry.k8s.io/sig-storage/csi-resizer:v1.13.1"
	}
	if strings.TrimSpace(c.CSISnapshotterImage) == "" {
		c.CSISnapshotterImage = "registry.k8s.io/sig-storage/csi-snapshotter:v8.2.0"
	}
	if strings.TrimSpace(c.SnapshotControllerImage) == "" {
		c.SnapshotControllerImage = "registry.k8s.io/sig-storage/snapshot-controller:v8.2.0"
	}
	if strings.TrimSpace(c.CSINodeRegistrarImage) == "" {
		c.CSINodeRegistrarImage = "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.13.0"
	}
	if strings.TrimSpace(c.MetricsServerImage) == "" {
		c.MetricsServerImage = "registry.k8s.io/metrics-server/metrics-server:v0.7.2"
	}
	if strings.TrimSpace(c.CiliumHelmImage) == "" {
		c.CiliumHelmImage = "alpine/helm:3.17.3"
	}
	return c
}

func edgeAuthHash(cfg SeedAddonConfig) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(cfg.EdgeBaseURL) + "\n" + strings.TrimSpace(cfg.EdgeToken)))
	return hex.EncodeToString(sum[:8])
}

// SetSeedAddonConfig configures Seed-side CSI/CCM deployment images, edge credentials (kept strictly on Seed),
// and durable etcd snapshot storage targets.
func (k *KamajiDriver) SetSeedAddonConfig(cfg SeedAddonConfig) {
	k.mu.Lock()
	k.addonCfg = cfg.withDefaults()
	k.mu.Unlock()
}

func (k *KamajiDriver) getAddonConfig() SeedAddonConfig {
	k.mu.RLock()
	cfg := k.addonCfg
	k.mu.RUnlock()
	return cfg.withDefaults()
}

// reconcileSeedManagedAddons reconciles Seed-hosted control-plane controllers (grove-csi-controller, grove-ccm)
// strictly inside the Seed namespace (so GROVE_EDGE_TOKEN never enters a tenant cluster), plus credential-free
// tenant data-plane resources (CSIDriver, default StorageClass, grove-csi-node DaemonSet, optional metrics-server).
func (k *KamajiDriver) reconcileSeedManagedAddons(ctx context.Context, ns, clusterID string, tClient kubernetes.Interface, desired *edgev1.DesiredCluster) {
	if k.seedKube == nil || tClient == nil || desired == nil {
		return
	}
	cfg := k.getAddonConfig()

	addonEnabled := func(name string) bool {
		for _, ad := range desired.GetAddons() {
			if strings.EqualFold(strings.TrimSpace(ad.GetAddonType()), name) {
				return ad.GetEnabled()
			}
		}
		return false
	}

	wantCSI := addonEnabled("grove_csi")
	wantCCM := addonEnabled("grove_ccm")
	wantMetrics := addonEnabled("metrics_server")
	isHA := desired.GetControlPlaneTier() == typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA

	if wantCSI || wantCCM {
		// Reconcile Seed-internal tenant kubeconfig & Seed-only edge credentials Secret inside ns.
		_ = k.reconcileSeedTenantInternalKubeconfig(ctx, ns)
		if strings.TrimSpace(cfg.EdgeBaseURL) != "" && strings.TrimSpace(cfg.EdgeToken) != "" {
			_ = k.reconcileSeedEdgeAuthSecret(ctx, ns, cfg.EdgeBaseURL, cfg.EdgeToken)
		}
	}

	if wantCSI {
		_ = reconcileTenantCSIDriverAndStorageClass(ctx, tClient, desired, cfg)
		_ = reconcileTenantVolumeSnapshotCRDsAndClass(ctx, tClient)
		if strings.TrimSpace(cfg.CSIImage) != "" {
			_ = reconcileTenantCSINodeDaemonSet(ctx, tClient, clusterID, cfg)
			if strings.TrimSpace(cfg.EdgeBaseURL) != "" && strings.TrimSpace(cfg.EdgeToken) != "" {
				_ = k.reconcileSeedCSIControllerDeployment(ctx, ns, clusterID, cfg, isHA)
			}
		}
	}

	if wantCCM && strings.TrimSpace(cfg.CCMImage) != "" && strings.TrimSpace(cfg.EdgeBaseURL) != "" && strings.TrimSpace(cfg.EdgeToken) != "" {
		_ = k.reconcileSeedCCMDeployment(ctx, ns, clusterID, cfg, isHA)
	}

	if wantMetrics {
		_ = reconcileTenantMetricsServer(ctx, tClient, cfg.MetricsServerImage)
	} else {
		_ = cleanupTenantMetricsServer(ctx, tClient)
	}

	if strings.TrimSpace(cfg.PodIdentityWebhookImage) != "" &&
		strings.TrimSpace(desired.GetOidcIssuerUrl()) != "" &&
		strings.TrimSpace(desired.GetPodIdentityCredentialsUrl()) != "" {
		_ = reconcileTenantPodIdentityWebhook(ctx, tClient, desired, cfg, isHA)
	}
}

func (k *KamajiDriver) reconcileSeedTenantInternalKubeconfig(ctx context.Context, ns string) error {
	src, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, kamajiTCPName+kamajiAdminConfigSuffix, metav1.GetOptions{})
	if err != nil || src == nil {
		return err
	}
	raw := src.Data["super-admin.conf"]
	if len(raw) == 0 {
		raw = src.Data["admin.conf"]
	}
	if len(raw) == 0 {
		return fmt.Errorf("empty admin kubeconfig in %s/%s", ns, kamajiTCPName+kamajiAdminConfigSuffix)
	}
	internalURL := fmt.Sprintf("https://%s.%s.svc.cluster.local:6443", kamajiTCPName, ns)
	rewritten := rewriteKubeconfigServerWithSNI(raw, internalURL, "kubernetes")
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      seedTenantInternalKCSecret,
			Namespace: ns,
			Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"admin.conf": rewritten},
	}
	return upsertSecret(ctx, k.seedKube, ns, sec)
}

func (k *KamajiDriver) reconcileSeedEdgeAuthSecret(ctx context.Context, ns, edgeURL, edgeToken string) error {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      seedEdgeAuthSecretName,
			Namespace: ns,
			Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Type: corev1.SecretTypeOpaque,
		StringData: map[string]string{
			"edge-url":   strings.TrimSpace(edgeURL),
			"edge-token": strings.TrimSpace(edgeToken),
		},
	}
	return upsertSecret(ctx, k.seedKube, ns, sec)
}

func upsertSecret(ctx context.Context, cli kubernetes.Interface, ns string, desired *corev1.Secret) error {
	desiredData := make(map[string][]byte, len(desired.Data)+len(desired.StringData))
	for k, v := range desired.Data {
		desiredData[k] = v
	}
	for k, v := range desired.StringData {
		desiredData[k] = []byte(v)
	}
	desired.Data = desiredData
	desired.StringData = nil

	existing, err := cli.CoreV1().Secrets(ns).Get(ctx, desired.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, createErr := cli.CoreV1().Secrets(ns).Create(ctx, desired, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(createErr) {
			return nil
		}
		return createErr
	}
	if err != nil {
		return err
	}
	// Diff-check bytes before writing so 2s reconcile loops never cause etcd write storms.
	if maps.EqualFunc(existing.Data, desiredData, bytes.Equal) && existing.Type == desired.Type {
		return nil
	}
	desired.ResourceVersion = existing.ResourceVersion
	_, updErr := cli.CoreV1().Secrets(ns).Update(ctx, desired, metav1.UpdateOptions{})
	return updErr
}

func reconcileTenantCSIDriverAndStorageClass(ctx context.Context, tClient kubernetes.Interface, desired *edgev1.DesiredCluster, cfg SeedAddonConfig) error {
	attachRequired := true
	podInfoOnMount := false
	fsGroupPolicy := storagev1.FileFSGroupPolicy
	csiDrv := &storagev1.CSIDriver{
		ObjectMeta: metav1.ObjectMeta{
			Name:   csiDriverName,
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Spec: storagev1.CSIDriverSpec{
			AttachRequired: &attachRequired,
			PodInfoOnMount: &podInfoOnMount,
			FSGroupPolicy:  &fsGroupPolicy,
		},
	}
	if _, err := tClient.StorageV1().CSIDrivers().Get(ctx, csiDrv.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, cErr := tClient.StorageV1().CSIDrivers().Create(ctx, csiDrv, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	}

	allowExpand := true
	reclaim := corev1.PersistentVolumeReclaimDelete
	bindMode := storagev1.VolumeBindingWaitForFirstConsumer
	desiredClasses := parseDesiredStorageClasses(desired, cfg)
	for _, item := range desiredClasses {
		scName := strings.TrimSpace(item.Name)
		if scName == "" {
			continue
		}
		fsType := strings.TrimSpace(item.FSType)
		if fsType == "" {
			fsType = "ext4"
		}
		scParams := map[string]string{"fsType": fsType}
		if vt := strings.TrimSpace(item.VolumeTypeID); vt != "" {
			scParams["volumeTypeId"] = vt
		}
		if vtName := strings.TrimSpace(item.VolumeTypeName); vtName != "" {
			scParams["volumeTypeName"] = vtName
		}
		metaAnnotations := desiredStorageClassMetaAnnotations(item)
		createAnnotations := maps.Clone(metaAnnotations)
		if item.IsDefault {
			if createAnnotations == nil {
				createAnnotations = map[string]string{}
			}
			createAnnotations["storageclass.kubernetes.io/is-default-class"] = "true"
		}
		sc := &storagev1.StorageClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:        scName,
				Annotations: createAnnotations,
				Labels:      map[string]string{labelGroveManagedBy: "grove-edgeagent"},
			},
			Provisioner:          csiDriverName,
			Parameters:           scParams,
			ReclaimPolicy:        &reclaim,
			VolumeBindingMode:    &bindMode,
			AllowVolumeExpansion: &allowExpand,
		}
		existing, err := tClient.StorageV1().StorageClasses().Get(ctx, sc.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			if _, cErr := tClient.StorageV1().StorageClasses().Create(ctx, sc, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
				return cErr
			}
			continue
		}
		if err != nil {
			return err
		}
		// Refresh mutable informational annotations (min/max/step/name) on Grove-managed StorageClasses
		// when Compute's live volume type catalog changes, without touching immutable Parameters or
		// clobbering any tenant override of storageclass.kubernetes.io/is-default-class.
		if existing.Labels[labelGroveManagedBy] == "grove-edgeagent" && len(metaAnnotations) > 0 {
			changed := false
			upd := existing.DeepCopy()
			if upd.Annotations == nil {
				upd.Annotations = map[string]string{}
			}
			for k, v := range metaAnnotations {
				if upd.Annotations[k] != v {
					upd.Annotations[k] = v
					changed = true
				}
			}
			if changed {
				if _, uErr := tClient.StorageV1().StorageClasses().Update(ctx, upd, metav1.UpdateOptions{}); uErr != nil {
					return uErr
				}
			}
		}
	}
	return nil
}

func desiredStorageClassMetaAnnotations(item StorageClassSpec) map[string]string {
	out := map[string]string{}
	if name := strings.TrimSpace(item.VolumeTypeName); name != "" {
		out[annotationVolTypeName] = name
	}
	if item.MinSizeGiB > 0 {
		out[annotationMinSizeGiB] = strconv.FormatInt(item.MinSizeGiB, 10)
	}
	if item.MaxSizeGiB > 0 {
		out[annotationMaxSizeGiB] = strconv.FormatInt(item.MaxSizeGiB, 10)
	}
	if item.SizeStepGiB > 0 {
		out[annotationSizeStepGiB] = strconv.FormatInt(item.SizeStepGiB, 10)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// reconcileTenantCSINodeDaemonSet deploys and upgrades the credential-free grove-csi-node DaemonSet inside tenant kube-system.
// It strictly runs --mode=node with ZERO GROVE_EDGE_TOKEN or GROVE_EDGE_URL.
func reconcileTenantCSINodeDaemonSet(ctx context.Context, tClient kubernetes.Interface, clusterID string, cfg SeedAddonConfig) error {
	privileged := true
	bidir := corev1.MountPropagationBidirectional
	dirOrCreate := corev1.HostPathDirectoryOrCreate
	dirType := corev1.HostPathDirectory
	labels := map[string]string{
		"app.kubernetes.io/name": "grove-csi-node",
		labelGroveManagedBy:      "grove-edgeagent",
	}
	containers := []corev1.Container{
		{
			Name:            "grove-csi-node",
			Image:           cfg.CSIImage,
			ImagePullPolicy: corev1.PullIfNotPresent,
			Args: []string{
				"--mode=node",
				"--endpoint=unix:///csi/csi.sock",
				"--cluster-id=" + clusterID,
				"--node-id=$(NODE_NAME)",
				"--region=" + cfg.CSIRegion,
				"--health-addr=127.0.0.1:8091",
			},
			Env: []corev1.EnvVar{
				{
					Name: "NODE_NAME",
					ValueFrom: &corev1.EnvVarSource{
						FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
					},
				},
			},
			SecurityContext: &corev1.SecurityContext{Privileged: &privileged},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "plugin-dir", MountPath: "/csi"},
				{Name: "kubelet-dir", MountPath: "/var/lib/kubelet", MountPropagation: &bidir},
				{Name: "device-dir", MountPath: "/dev"},
				{Name: "grove-meta", MountPath: "/etc/grove", ReadOnly: true},
			},
		},
		{
			Name:            "node-driver-registrar",
			Image:           cfg.CSINodeRegistrarImage,
			ImagePullPolicy: corev1.PullIfNotPresent,
			Args: []string{
				"--csi-address=/csi/csi.sock",
				"--kubelet-registration-path=/var/lib/kubelet/plugins/" + csiDriverName + "/csi.sock",
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "plugin-dir", MountPath: "/csi"},
				{Name: "registration-dir", MountPath: "/registration"},
			},
		},
	}
	specHash := containersSpecHash(containers)
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "grove-csi-node",
			Namespace: metav1.NamespaceSystem,
			Labels:    labels,
		},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "grove-csi-node"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
					Annotations: map[string]string{
						annotationSpecHash: specHash,
					},
				},
				Spec: corev1.PodSpec{
					HostNetwork: true,
					Tolerations: []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					Containers:  containers,
					Volumes: []corev1.Volume{
						{
							Name: "plugin-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet/plugins/" + csiDriverName,
									Type: &dirOrCreate,
								},
							},
						},
						{
							Name: "registration-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet/plugins_registry",
									Type: &dirType,
								},
							},
						},
						{
							Name: "kubelet-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/var/lib/kubelet",
									Type: &dirType,
								},
							},
						},
						{
							Name: "device-dir",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/dev",
									Type: &dirType,
								},
							},
						},
						{
							Name: "grove-meta",
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: "/etc/grove",
									Type: &dirOrCreate,
								},
							},
						},
					},
				},
			},
		},
	}
	if existing, err := tClient.AppsV1().DaemonSets(metav1.NamespaceSystem).Get(ctx, "grove-csi-node", metav1.GetOptions{}); err == nil {
		if existing.Spec.Template.Annotations[annotationSpecHash] == specHash &&
			containersSpecHash(existing.Spec.Template.Spec.Containers) == specHash {
			return nil
		}
		upd := existing.DeepCopy()
		upd.Spec = ds.Spec
		upd.Spec.Selector = existing.Spec.Selector
		_, updErr := tClient.AppsV1().DaemonSets(metav1.NamespaceSystem).Update(ctx, upd, metav1.UpdateOptions{})
		return updErr
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	_, err := tClient.AppsV1().DaemonSets(metav1.NamespaceSystem).Create(ctx, ds, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

func haHostSpreadConstraints(matchLabels map[string]string) []corev1.TopologySpreadConstraint {
	return []corev1.TopologySpreadConstraint{
		{
			MaxSkew:           1,
			TopologyKey:       "kubernetes.io/hostname",
			WhenUnsatisfiable: corev1.ScheduleAnyway,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: matchLabels},
		},
	}
}

func (k *KamajiDriver) reconcileSeedPodDisruptionBudget(ctx context.Context, ns, pdbName, clusterID string, matchLabels map[string]string, enable bool) error {
	if k.seedKube == nil {
		return nil
	}
	if !enable {
		err := k.seedKube.PolicyV1().PodDisruptionBudgets(ns).Delete(ctx, pdbName, metav1.DeleteOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if _, err := k.seedKube.PolicyV1().PodDisruptionBudgets(ns).Get(ctx, pdbName, metav1.GetOptions{}); err == nil {
		return nil
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	minAvailable := intstr.FromInt32(1)
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      pdbName,
			Namespace: ns,
			Labels: map[string]string{
				labelGroveClusterID: clusterID,
				labelGroveManagedBy: "grove-edgeagent",
			},
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &minAvailable,
			Selector:     &metav1.LabelSelector{MatchLabels: matchLabels},
		},
	}
	_, err := k.seedKube.PolicyV1().PodDisruptionBudgets(ns).Create(ctx, pdb, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// reconcileSeedCSIControllerDeployment deploys grove-csi-controller + Kubernetes CSI sidecars
// strictly inside the L0 Seed namespace (never inside the tenant cluster), holding Seed edge credentials.
func (k *KamajiDriver) reconcileSeedCSIControllerDeployment(ctx context.Context, ns, clusterID string, cfg SeedAddonConfig, isHA bool) error {
	authHash := edgeAuthHash(cfg)
	replicas := int32(1)
	haTier := "standard"
	if isHA {
		replicas = 2
		haTier = "ha"
	}
	matchLabels := map[string]string{"app.kubernetes.io/name": "grove-csi-controller"}
	_ = k.reconcileSeedPodDisruptionBudget(ctx, ns, "grove-csi-controller-pdb", clusterID, matchLabels, isHA)

	labels := map[string]string{
		"app.kubernetes.io/name": "grove-csi-controller",
		labelGroveClusterID:      clusterID,
		labelGroveManagedBy:      "grove-edgeagent",
	}
	provisionerArgs := []string{
		"--csi-address=/csi/csi.sock",
		"--kubeconfig=/etc/tenant/admin.conf",
		"--feature-gates=Topology=true",
		"--extra-create-metadata=true",
		"--default-fstype=ext4",
		"--timeout=210s",
	}
	attacherArgs := []string{
		"--csi-address=/csi/csi.sock",
		"--kubeconfig=/etc/tenant/admin.conf",
		"--timeout=210s",
	}
	resizerArgs := []string{
		"--csi-address=/csi/csi.sock",
		"--kubeconfig=/etc/tenant/admin.conf",
		"--timeout=210s",
	}
	snapshotterArgs := []string{
		"--csi-address=/csi/csi.sock",
		"--kubeconfig=/etc/tenant/admin.conf",
		"--extra-create-metadata=true",
		"--timeout=210s",
	}
	snapshotControllerArgs := []string{
		"--kubeconfig=/etc/tenant/admin.conf",
	}
	if isHA {
		leaderArgs := []string{"--leader-election=true", "--leader-election-namespace=kube-system"}
		provisionerArgs = append(provisionerArgs, leaderArgs...)
		attacherArgs = append(attacherArgs, leaderArgs...)
		resizerArgs = append(resizerArgs, leaderArgs...)
		snapshotterArgs = append(snapshotterArgs, leaderArgs...)
		snapshotControllerArgs = append(snapshotControllerArgs, leaderArgs...)
	}
	podSpec := corev1.PodSpec{
		Containers: []corev1.Container{
			{
				Name:            "grove-csi-controller",
				Image:           cfg.CSIImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args: []string{
					"--mode=controller",
					"--endpoint=unix:///csi/csi.sock",
					"--cluster-id=" + clusterID,
					"--region=" + cfg.CSIRegion,
					"--default-az-id=" + cfg.CSIDefaultAZID,
					"--default-volume-type-id=" + cfg.CSIDefaultVolumeType,
					"--health-addr=:8091",
				},
				Env: []corev1.EnvVar{
					{
						Name: "GROVE_EDGE_URL",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: seedEdgeAuthSecretName},
								Key:                  "edge-url",
							},
						},
					},
					{
						Name: "GROVE_EDGE_TOKEN",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: seedEdgeAuthSecretName},
								Key:                  "edge-token",
							},
						},
					},
				},
				VolumeMounts: []corev1.VolumeMount{{Name: "socket-dir", MountPath: "/csi"}},
			},
			{
				Name:            "csi-provisioner",
				Image:           cfg.CSIProvisionerImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            provisionerArgs,
				VolumeMounts: []corev1.VolumeMount{
					{Name: "socket-dir", MountPath: "/csi"},
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
			{
				Name:            "csi-attacher",
				Image:           cfg.CSIAttacherImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            attacherArgs,
				VolumeMounts: []corev1.VolumeMount{
					{Name: "socket-dir", MountPath: "/csi"},
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
			{
				Name:            "csi-resizer",
				Image:           cfg.CSIResizerImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            resizerArgs,
				VolumeMounts: []corev1.VolumeMount{
					{Name: "socket-dir", MountPath: "/csi"},
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
			{
				Name:            "csi-snapshotter",
				Image:           cfg.CSISnapshotterImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            snapshotterArgs,
				VolumeMounts: []corev1.VolumeMount{
					{Name: "socket-dir", MountPath: "/csi"},
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
			{
				Name:            "snapshot-controller",
				Image:           cfg.SnapshotControllerImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            snapshotControllerArgs,
				VolumeMounts: []corev1.VolumeMount{
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
		},
		Volumes: []corev1.Volume{
			{Name: "socket-dir", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			{
				Name: "tenant-kubeconfig",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: seedTenantInternalKCSecret},
				},
			},
		},
	}
	if isHA {
		podSpec.TopologySpreadConstraints = haHostSpreadConstraints(matchLabels)
	}
	specHash := containersSpecHash(podSpec.Containers)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "grove-csi-controller",
			Namespace: ns,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: matchLabels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
					Annotations: map[string]string{
						annotationEdgeAuthHash:   authHash,
						annotationHATier:         haTier,
						annotationCSISpecVersion: csiControllerSpecVersion,
						annotationSpecHash:       specHash,
					},
				},
				Spec: podSpec,
			},
		},
	}
	if existing, err := k.seedKube.AppsV1().Deployments(ns).Get(ctx, "grove-csi-controller", metav1.GetOptions{}); err == nil {
		if existing.Spec.Template.Annotations[annotationEdgeAuthHash] == authHash &&
			existing.Spec.Template.Annotations[annotationHATier] == haTier &&
			existing.Spec.Template.Annotations[annotationCSISpecVersion] == csiControllerSpecVersion &&
			existing.Spec.Template.Annotations[annotationSpecHash] == specHash &&
			containersSpecHash(existing.Spec.Template.Spec.Containers) == specHash &&
			existing.Spec.Replicas != nil && *existing.Spec.Replicas == replicas {
			return nil
		}
		upd := existing.DeepCopy()
		upd.Spec = dep.Spec
		upd.Spec.Selector = existing.Spec.Selector
		_, updErr := k.seedKube.AppsV1().Deployments(ns).Update(ctx, upd, metav1.UpdateOptions{})
		return updErr
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	_, err := k.seedKube.AppsV1().Deployments(ns).Create(ctx, dep, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// reconcileSeedCCMDeployment deploys grove-ccm strictly inside the L0 Seed namespace,
// connecting to tenant kube-apiserver via Seed-internal ClusterIP and outbound to grove-edgeapi.
func (k *KamajiDriver) reconcileSeedCCMDeployment(ctx context.Context, ns, clusterID string, cfg SeedAddonConfig, isHA bool) error {
	authHash := edgeAuthHash(cfg)
	replicas := int32(1)
	haTier := "standard"
	if isHA {
		replicas = 2
		haTier = "ha"
	}
	matchLabels := map[string]string{"app.kubernetes.io/name": "grove-ccm"}
	_ = k.reconcileSeedPodDisruptionBudget(ctx, ns, "grove-ccm-pdb", clusterID, matchLabels, isHA)

	labels := map[string]string{
		"app.kubernetes.io/name": "grove-ccm",
		labelGroveClusterID:      clusterID,
		labelGroveManagedBy:      "grove-edgeagent",
	}
	ccmArgs := []string{
		"--cluster-id=" + clusterID,
		"--kubeconfig=/etc/tenant/admin.conf",
		"--listen=:8092",
	}
	if isHA {
		ccmArgs = append(ccmArgs, "--leader-elect=true")
	}
	podSpec := corev1.PodSpec{
		Containers: []corev1.Container{
			{
				Name:            "grove-ccm",
				Image:           cfg.CCMImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args:            ccmArgs,
				Env: []corev1.EnvVar{
					{
						Name: "POD_NAME",
						ValueFrom: &corev1.EnvVarSource{
							FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"},
						},
					},
					{
						Name: "GROVE_EDGE_URL",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: seedEdgeAuthSecretName},
								Key:                  "edge-url",
							},
						},
					},
					{
						Name: "GROVE_EDGE_TOKEN",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: seedEdgeAuthSecretName},
								Key:                  "edge-token",
							},
						},
					},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
				},
			},
		},
		Volumes: []corev1.Volume{
			{
				Name: "tenant-kubeconfig",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: seedTenantInternalKCSecret},
				},
			},
		},
	}
	if isHA {
		podSpec.TopologySpreadConstraints = haHostSpreadConstraints(matchLabels)
	}
	ccmSpecHash := containersSpecHash(podSpec.Containers)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "grove-ccm",
			Namespace: ns,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: matchLabels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
					Annotations: map[string]string{
						annotationEdgeAuthHash: authHash,
						annotationHATier:       haTier,
						annotationSpecHash:     ccmSpecHash,
					},
				},
				Spec: podSpec,
			},
		},
	}
	if existing, err := k.seedKube.AppsV1().Deployments(ns).Get(ctx, "grove-ccm", metav1.GetOptions{}); err == nil {
		if existing.Spec.Template.Annotations[annotationEdgeAuthHash] == authHash &&
			existing.Spec.Template.Annotations[annotationHATier] == haTier &&
			existing.Spec.Template.Annotations[annotationSpecHash] == ccmSpecHash &&
			containersSpecHash(existing.Spec.Template.Spec.Containers) == ccmSpecHash &&
			existing.Spec.Replicas != nil && *existing.Spec.Replicas == replicas {
			return nil
		}
		upd := existing.DeepCopy()
		upd.Spec = dep.Spec
		upd.Spec.Selector = existing.Spec.Selector
		_, updErr := k.seedKube.AppsV1().Deployments(ns).Update(ctx, upd, metav1.UpdateOptions{})
		return updErr
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	_, err := k.seedKube.AppsV1().Deployments(ns).Create(ctx, dep, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

func reconcileTenantMetricsServer(ctx context.Context, tClient kubernetes.Interface, image string) error {
	labels := map[string]string{
		"k8s-app":           "metrics-server",
		labelGroveManagedBy: "grove-edgeagent",
	}
	if _, err := tClient.AppsV1().Deployments(metav1.NamespaceSystem).Get(ctx, "metrics-server", metav1.GetOptions{}); apierrors.IsNotFound(err) {
		_, _ = tClient.CoreV1().ServiceAccounts(metav1.NamespaceSystem).Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: "metrics-server", Namespace: metav1.NamespaceSystem, Labels: labels},
		}, metav1.CreateOptions{})
		_, _ = tClient.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "system:grove-metrics-server", Labels: labels},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"nodes/metrics", "nodes/stats", "nodes", "pods", "namespaces"}, Verbs: []string{"get", "list", "watch"}},
			},
		}, metav1.CreateOptions{})
		_, _ = tClient.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "system:grove-metrics-server", Labels: labels},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "metrics-server", Namespace: metav1.NamespaceSystem}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:grove-metrics-server"},
		}, metav1.CreateOptions{})
		_, _ = tClient.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "grove-metrics-server:system:auth-delegator", Labels: labels},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "metrics-server", Namespace: metav1.NamespaceSystem}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:auth-delegator"},
		}, metav1.CreateOptions{})
		_, _ = tClient.RbacV1().RoleBindings(metav1.NamespaceSystem).Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "grove-metrics-server-auth-reader", Namespace: metav1.NamespaceSystem, Labels: labels},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "metrics-server", Namespace: metav1.NamespaceSystem}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "extension-apiserver-authentication-reader"},
		}, metav1.CreateOptions{})
		replicas := int32(1)
		msContainers := []corev1.Container{
			{
				Name:            "metrics-server",
				Image:           image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args: []string{
					"--cert-dir=/tmp",
					"--secure-port=10250",
					"--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname",
					"--kubelet-use-node-status-port",
					"--kubelet-insecure-tls",
					"--metric-resolution=15s",
				},
				Ports: []corev1.ContainerPort{{Name: "https", ContainerPort: 10250}},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("50m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
				},
			},
		}
		msSpecHash := containersSpecHash(msContainers)
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "metrics-server", Namespace: metav1.NamespaceSystem, Labels: labels},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "metrics-server"}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels:      labels,
						Annotations: map[string]string{annotationSpecHash: msSpecHash},
					},
					Spec: corev1.PodSpec{
						ServiceAccountName: "metrics-server",
						Containers:         msContainers,
					},
				},
			},
		}
		if _, cErr := tClient.AppsV1().Deployments(metav1.NamespaceSystem).Create(ctx, dep, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	} else if err == nil {
		// Auto-upgrade metrics-server when its configured container image changes.
		msContainers := []corev1.Container{
			{
				Name:            "metrics-server",
				Image:           image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Args: []string{
					"--cert-dir=/tmp",
					"--secure-port=10250",
					"--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname",
					"--kubelet-use-node-status-port",
					"--kubelet-insecure-tls",
					"--metric-resolution=15s",
				},
				Ports: []corev1.ContainerPort{{Name: "https", ContainerPort: 10250}},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("50m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
				},
			},
		}
		msSpecHash := containersSpecHash(msContainers)
		if existing, gErr := tClient.AppsV1().Deployments(metav1.NamespaceSystem).Get(ctx, "metrics-server", metav1.GetOptions{}); gErr == nil {
			if existing.Spec.Template.Annotations[annotationSpecHash] != msSpecHash ||
				containersSpecHash(existing.Spec.Template.Spec.Containers) != msSpecHash {
				upd := existing.DeepCopy()
				if upd.Spec.Template.Annotations == nil {
					upd.Spec.Template.Annotations = map[string]string{}
				}
				upd.Spec.Template.Annotations[annotationSpecHash] = msSpecHash
				upd.Spec.Template.Spec.Containers = msContainers
				_, _ = tClient.AppsV1().Deployments(metav1.NamespaceSystem).Update(ctx, upd, metav1.UpdateOptions{})
			}
		}
	}
	if _, err := tClient.CoreV1().Services(metav1.NamespaceSystem).Get(ctx, "metrics-server", metav1.GetOptions{}); apierrors.IsNotFound(err) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "metrics-server", Namespace: metav1.NamespaceSystem, Labels: labels},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"k8s-app": "metrics-server"},
				Ports: []corev1.ServicePort{
					{Name: "https", Port: 443, TargetPort: intstr.FromString("https")},
				},
			},
		}
		if _, cErr := tClient.CoreV1().Services(metav1.NamespaceSystem).Create(ctx, svc, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	}
	// Register apiregistration.k8s.io/v1 APIService v1beta1.metrics.k8s.io so `kubectl top` and HPA work out of the box.
	if rc := tClient.Discovery().RESTClient(); rc != nil {
		if getErr := rc.Get().AbsPath("/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io").Do(ctx).Error(); apierrors.IsNotFound(getErr) {
			apiSvcJSON := []byte(`{
  "apiVersion": "apiregistration.k8s.io/v1",
  "kind": "APIService",
  "metadata": {
    "name": "v1beta1.metrics.k8s.io",
    "labels": {
      "k8s-app": "metrics-server",
      "grove.leaflow.io/managed-by": "grove-edgeagent"
    }
  },
  "spec": {
    "service": {
      "name": "metrics-server",
      "namespace": "kube-system",
      "port": 443
    },
    "group": "metrics.k8s.io",
    "version": "v1beta1",
    "insecureSkipTLSVerify": true,
    "groupPriorityMinimum": 100,
    "versionPriority": 100
  }
}`)
			if cErr := rc.Post().AbsPath("/apis/apiregistration.k8s.io/v1/apiservices").
				SetHeader("Content-Type", "application/json").
				Body(apiSvcJSON).
				Do(ctx).Error(); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
				return cErr
			}
		}
	}
	return nil
}

func cleanupTenantMetricsServer(ctx context.Context, tClient kubernetes.Interface) error {
	_ = tClient.AppsV1().Deployments(metav1.NamespaceSystem).Delete(ctx, "metrics-server", metav1.DeleteOptions{})
	_ = tClient.CoreV1().Services(metav1.NamespaceSystem).Delete(ctx, "metrics-server", metav1.DeleteOptions{})
	if rc := tClient.Discovery().RESTClient(); rc != nil {
		_ = rc.Delete().AbsPath("/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io").Do(ctx).Error()
	}
	return nil
}

// seedClusterDialAddr resolves Kubernetes internal *.svc.cluster.local / *.svc hostnames
// via seedKube when grove-edgeagent runs on the Seed Linux host (outside CoreDNS) while preserving
// the original hostname for TLS SNI / certificate verification.
func (k *KamajiDriver) seedClusterDialAddr(ctx context.Context, addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || k.seedKube == nil {
		return addr
	}
	trimmed := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".svc.cluster.local"), ".svc")
	if trimmed == strings.ToLower(strings.TrimSpace(host)) {
		return addr
	}
	parts := strings.Split(trimmed, ".")
	switch len(parts) {
	case 3:
		// StatefulSet headless pod DNS: <pod>.<svc>.<namespace>.svc.cluster.local
		podName, ns := parts[0], parts[2]
		if pod, pErr := k.seedKube.CoreV1().Pods(ns).Get(ctx, podName, metav1.GetOptions{}); pErr == nil && strings.TrimSpace(pod.Status.PodIP) != "" {
			return net.JoinHostPort(strings.TrimSpace(pod.Status.PodIP), port)
		}
	case 2:
		// ClusterIP service DNS: <svc>.<namespace>.svc.cluster.local
		svcName, ns := parts[0], parts[1]
		if svc, sErr := k.seedKube.CoreV1().Services(ns).Get(ctx, svcName, metav1.GetOptions{}); sErr == nil {
			ip := strings.TrimSpace(svc.Spec.ClusterIP)
			if ip != "" && !strings.EqualFold(ip, "None") {
				return net.JoinHostPort(ip, port)
			}
		}
	}
	return addr
}

func parsePrometheusEtcdMetrics(body string) (allocBytes, usedBytes int64, hasLeader bool, parsed bool) {
	hasLeader = true
	sawLeaderMetric := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "etcd_mvcc_db_total_size_in_bytes":
			if v, err := strconv.ParseFloat(fields[1], 64); err == nil && v >= 0 {
				allocBytes = int64(math.Ceil(v))
				parsed = true
			}
		case "etcd_mvcc_db_total_size_in_use_in_bytes":
			if v, err := strconv.ParseFloat(fields[1], 64); err == nil && v >= 0 {
				usedBytes = int64(math.Ceil(v))
				parsed = true
			}
		case "etcd_server_has_leader":
			if v, err := strconv.ParseFloat(fields[1], 64); err == nil {
				sawLeaderMetric = true
				hasLeader = v >= 1
			}
		}
	}
	if sawLeaderMetric && !hasLeader {
		return allocBytes, usedBytes, false, parsed
	}
	return allocBytes, usedBytes, hasLeader, parsed
}

// probeEtcdLiveMetrics queries live etcd mTLS `/metrics` (compatible with etcd 3.5/3.6 client-cert RBAC
// where HTTP/1.1 `/v3/maintenance/status` rejects client-cert CN auth) with automatic Seed K8s Pod/Service
// IP resolution for host-based edgeagents, falling back to `/v3/maintenance/status` when `/metrics` is absent.
func (k *KamajiDriver) probeEtcdLiveMetrics(ctx context.Context, endpoints []string, tlsSpec dataStoreTLSSpec) (usedMiB, allocatedMiB int64, healthy bool, ok bool) {
	if k.seedKube == nil || len(endpoints) == 0 {
		return 0, 0, false, false
	}
	ns := tlsSpec.namespace
	if ns == "" {
		ns = "kamaji-system"
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsSpec.caSecretName != "" {
		sec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, tlsSpec.caSecretName, metav1.GetOptions{})
		if err != nil {
			return 0, 0, false, false
		}
		caPEM := sec.Data[tlsSpec.caKeyPath]
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caPEM) {
				tlsCfg.RootCAs = pool
			}
		}
	}
	if tlsSpec.clientCertSecretName != "" {
		certSec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, tlsSpec.clientCertSecretName, metav1.GetOptions{})
		if err != nil {
			return 0, 0, false, false
		}
		certPEM := certSec.Data[tlsSpec.clientCertKeyPath]
		var keyPEM []byte
		if tlsSpec.clientKeySecretName == "" || tlsSpec.clientKeySecretName == tlsSpec.clientCertSecretName {
			keyPEM = certSec.Data[tlsSpec.clientKeyPath]
		} else if keySec, kErr := k.seedKube.CoreV1().Secrets(ns).Get(ctx, tlsSpec.clientKeySecretName, metav1.GetOptions{}); kErr == nil {
			keyPEM = keySec.Data[tlsSpec.clientKeyPath]
		}
		if len(certPEM) > 0 && len(keyPEM) > 0 {
			if pair, pErr := tls.X509KeyPair(certPEM, keyPEM); pErr == nil {
				tlsCfg.Certificates = []tls.Certificate{pair}
			}
		}
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	httpCli := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(dCtx, network, k.seedClusterDialAddr(dCtx, addr))
			},
		},
	}
	defer httpCli.CloseIdleConnections()

	var maxAlloc, maxUsed int64
	healthyMembers := 0
	for _, rawEP := range endpoints {
		ep := strings.TrimSpace(rawEP)
		if ep == "" {
			continue
		}
		if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
			ep = "https://" + ep
		}
		baseEP := strings.TrimRight(ep, "/")

		// Primary: etcd native mTLS /metrics (works on etcd 3.5 & 3.6 with --client-cert-auth=true).
		var allocBytes, usedBytes int64
		memberHealthy := false
		if mReq, err := http.NewRequestWithContext(ctx, http.MethodGet, baseEP+"/metrics", nil); err == nil {
			if mResp, err := httpCli.Do(mReq); err == nil {
				mBody, _ := io.ReadAll(io.LimitReader(mResp.Body, 512*1024))
				_ = mResp.Body.Close()
				if mResp.StatusCode == http.StatusOK {
					ab, ub, hasLeader, parsed := parsePrometheusEtcdMetrics(string(mBody))
					if parsed {
						allocBytes = ab
						usedBytes = ub
						memberHealthy = hasLeader
					}
				}
			}
		}
		// Fallback: HTTP gRPC-gateway /v3/maintenance/status for non-RBAC etcd endpoints.
		if !memberHealthy && allocBytes == 0 && usedBytes == 0 {
			if req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseEP+"/v3/maintenance/status", strings.NewReader("{}")); err == nil {
				req.Header.Set("Content-Type", "application/json")
				if resp, err := httpCli.Do(req); err == nil {
					body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						var st struct {
							DBSize      string `json:"dbSize"`
							DBSizeInUse string `json:"dbSizeInUse"`
						}
						if json.Unmarshal(body, &st) == nil && (strings.TrimSpace(st.DBSize) != "" || strings.TrimSpace(st.DBSizeInUse) != "") {
							if v, pErr := strconv.ParseInt(strings.TrimSpace(st.DBSize), 10, 64); pErr == nil {
								allocBytes = v
							}
							if v, pErr := strconv.ParseInt(strings.TrimSpace(st.DBSizeInUse), 10, 64); pErr == nil {
								usedBytes = v
							}
							memberHealthy = true
						}
					}
				}
			}
		}
		if !memberHealthy {
			continue
		}
		healthyMembers++
		if mib := (allocBytes + (1 << 20) - 1) >> 20; mib > maxAlloc {
			maxAlloc = mib
		}
		if mib := (usedBytes + (1 << 20) - 1) >> 20; mib > maxUsed {
			maxUsed = mib
		}
	}
	if healthyMembers == 0 {
		return 0, 0, false, false
	}
	if maxUsed == 0 && maxAlloc > 0 {
		maxUsed = maxAlloc
	}
	return maxUsed, maxAlloc, healthyMembers >= (len(endpoints)/2+1), true
}

func (k *KamajiDriver) waitSeedMaintenanceJob(ctx context.Context, ns, jobName string) error {
	k.mu.RLock()
	poll := k.jobPollInterval
	k.mu.RUnlock()
	if poll <= 0 {
		poll = 2 * time.Second
	}
	deadline := time.Now().Add(120 * time.Second)
	for {
		j, err := k.seedKube.BatchV1().Jobs(ns).Get(ctx, jobName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if j.Status.Succeeded > 0 {
			return nil
		}
		for _, cond := range j.Status.Conditions {
			if cond.Status == corev1.ConditionTrue {
				if cond.Type == batchv1.JobComplete {
					return nil
				}
				if cond.Type == batchv1.JobFailed {
					return fmt.Errorf("job %s/%s failed: %s", ns, jobName, cond.Message)
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for job %s/%s to complete", ns, jobName)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}
