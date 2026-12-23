package driver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	typev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

const (
	kamajiTCPName            = "apiserver"
	kamajiCASecretSuffix     = "-ca"
	kamajiAdminConfigSuffix  = "-admin-kubeconfig"
	annotationDesiredGen        = "grove.leaflow.io/desired-generation"
	annotationDefragReqAt       = "grove.leaflow.io/last-defrag-requested-at"
	annotationSnapshotReqAt     = "grove.leaflow.io/last-snapshot-requested-at"
	annotationKonnectivityHeal  = "grove.leaflow.io/konnectivity-heal-at"
	labelGroveClusterID         = "grove.leaflow.io/cluster-id"
	labelGroveManagedBy         = "grove.leaflow.io/managed-by"
	labelGroveAdminRole         = "grove.leaflow.io/role"
	labelGroveCredentialGen     = "grove.leaflow.io/credential-generation"
	tenantAdminRoleLabelValue   = "tenant-cluster-admin"
	tenantAdminGroupPrefix      = "grove:cluster-admin:gen"
	tenantAdminBindingPrefix    = "grove-cluster-admin-gen"
	konnectivityProtectionVAP   = "grove-protect-system-addons"
	drainTaintKey               = "grove.leaflow.io/draining"
	drainIgnoreAnnotation       = "grove.leaflow.io/drain-ignore"
)

var (
	scopedNamespaceNameRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	reservedScopedNS      = map[string]struct{}{
		"kube-system":     {},
		"kube-public":     {},
		"kube-node-lease": {},
		"default":         {},
	}
)

// Kamaji CRD GroupVersionResources reconciled on L0 Seed Kubernetes clusters.
var (
	TenantControlPlaneGVR = schema.GroupVersionResource{
		Group:    "kamaji.clastix.io",
		Version:  "v1alpha1",
		Resource: "tenantcontrolplanes",
	}
	DataStoreGVR = schema.GroupVersionResource{
		Group:    "kamaji.clastix.io",
		Version:  "v1alpha1",
		Resource: "datastores",
	}
)

type (
	k8sSeedClient    = kubernetes.Interface
	k8sDynamicClient = dynamic.Interface
)

// TenantClientFactory builds a client-go Clientset from the raw admin.conf kubeconfig YAML
// stored in a Kamaji TenantControlPlane's admin-kubeconfig Secret.
type TenantClientFactory func(adminKubeconfig []byte) (kubernetes.Interface, error)

// DefaultTenantClientFactory constructs a real client-go Clientset from kubeconfig YAML.
func DefaultTenantClientFactory(adminKubeconfig []byte) (kubernetes.Interface, error) {
	restCfg, err := clientcmd.RESTConfigFromKubeConfig(adminKubeconfig)
	if err != nil {
		return nil, fmt.Errorf("parse tenant admin kubeconfig: %w", err)
	}
	restCfg.Timeout = 15 * time.Second
	restCfg.QPS = 50
	restCfg.Burst = 100
	return kubernetes.NewForConfig(restCfg)
}

// LoadSeedRESTConfig loads L0 Seed Kubernetes REST configuration from an explicit kubeconfig path,
// KUBECONFIG environment variable, or in-cluster ServiceAccount credentials.
func LoadSeedRESTConfig(kubeconfigPath string) (*rest.Config, error) {
	p := strings.TrimSpace(kubeconfigPath)
	if p == "" {
		p = strings.TrimSpace(os.Getenv("KUBECONFIG"))
	}
	if p != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", p)
		if err != nil {
			return nil, fmt.Errorf("load seed kubeconfig %s: %w", p, err)
		}
		cfg.Timeout = 20 * time.Second
		cfg.QPS = 100
		cfg.Burst = 200
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster seed config: %w", err)
	}
	cfg.Timeout = 20 * time.Second
	cfg.QPS = 100
	cfg.Burst = 200
	return cfg, nil
}

// NewKamajiK8sDriver creates a KamajiDriver backed by real L0 Seed client-go clients.
func NewKamajiK8sDriver(
	manifestDir string,
	seedKube kubernetes.Interface,
	seedDyn dynamic.Interface,
	tenantFactory TenantClientFactory,
	pools ...EtcdPoolDescriptor,
) *KamajiDriver {
	if tenantFactory == nil {
		tenantFactory = DefaultTenantClientFactory
	}
	if len(pools) == 0 {
		pools = DefaultEtcdPools()
	}
	return &KamajiDriver{
		clusters:      make(map[string]*clusterPKI),
		pools:         pools,
		defragActive:  make(map[string]bool),
		compactedAt:   make(map[string]time.Time),
		manifestDir:   manifestDir,
		seedKube:      seedKube,
		seedDyn:       seedDyn,
		tenantFactory: tenantFactory,
	}
}

// TenantNamespace maps a Grove cluster TypeID (gcls_...) to its deterministic Kamaji Seed namespace.
func TenantNamespace(clusterID string) string {
	return "grove-" + strings.ReplaceAll(strings.TrimSpace(clusterID), "_", "-")
}

func (k *KamajiDriver) reconcileClusterOnSeed(ctx context.Context, desired *edgev1.DesiredCluster) (*ObservedCluster, error) {
	if desired == nil || strings.TrimSpace(desired.GetClusterId()) == "" {
		return nil, fmt.Errorf("missing cluster_id in desired cluster")
	}
	cid := strings.TrimSpace(desired.GetClusterId())
	ns := TenantNamespace(cid)

	if desired.GetDeleting() {
		if err := k.seedDyn.Resource(TenantControlPlaneGVR).Namespace(ns).Delete(ctx, kamajiTCPName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("delete kamaji TenantControlPlane %s/%s: %w", ns, kamajiTCPName, err)
		}
		if err := k.seedKube.CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("delete tenant namespace %s: %w", ns, err)
		}
		k.mu.Lock()
		delete(k.clusters, cid)
		k.mu.Unlock()
		return &ObservedCluster{
			ClusterID:          cid,
			ObservedGeneration: desired.GetDesiredGeneration(),
			ControlPlaneReady:  false,
			ObservedVersion:    desired.GetKubernetesVersion(),
			StatusMessage:      "Control plane deleted",
		}, nil
	}

	if err := k.reconcileSeedNamespace(ctx, ns, cid); err != nil {
		return nil, err
	}

	k.mu.RLock()
	seedPlatformIP := k.seedPlatformIP
	k.mu.RUnlock()

	tcpObj := buildKamajiTCPUnstructured(ns, desired, seedPlatformIP)
	current, err := k.applyKamajiTCP(ctx, ns, tcpObj)
	if err != nil {
		return nil, err
	}
	isHA := desired.GetControlPlaneTier() == typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA
	_ = k.reconcileSeedPodDisruptionBudget(ctx, ns, "apiserver-pdb", cid, map[string]string{
		"kamaji.clastix.io/name": kamajiTCPName,
	}, isHA && !desired.GetSuspended())

	ready, observedVer, statusMsg := parseKamajiTCPStatus(current, desired)
	caPEM := k.readSeedClusterCA(ctx, ns)

	var (
		observedNodes []*edgev1.ObservedNodeState
		tClient       kubernetes.Interface
		oidcJWKS      string
	)
	if ready && !desired.GetSuspended() {
		if tc, tcErr := k.connectTenantCluster(ctx, ns); tcErr == nil {
			tClient = tc
			k.syncTenantClusterInfoEndpoint(ctx, tClient, desired.GetApiServerDomain())
			credGen := max(desired.GetCredentialGeneration(), 1)
			_ = reconcileTenantAdminRBAC(ctx, tClient, credGen)
			_ = reconcileAccessEntryRBAC(ctx, tClient, desired.GetAccessEntries(), credGen)
			k.reconcileKonnectivityProtectionAndHeal(ctx, ns, current, tClient)
			k.reconcileTenantCNIAddon(ctx, ns, tClient, desired)
			k.reconcileSeedManagedAddons(ctx, ns, cid, tClient, desired)
			k.reconcileUninitializedNodes(ctx, desired, tClient)
			observedNodes = observeTenantNodes(ctx, tClient)
			if strings.TrimSpace(desired.GetOidcIssuerUrl()) != "" {
				oidcJWKS = k.observeTenantOIDCJWKS(ctx, ns, tClient)
			}
		}
	}

	addons := k.observeClusterAddons(ctx, ns, tClient, ready, desired.GetAddons())
	etcdUsedMiB := k.observeClusterEtcdUsedMiB(ctx, current, desired.GetEtcdDatastoreName())

	k.mu.Lock()
	k.clusters[cid] = &clusterPKI{
		clusterID:       cid,
		apiServerDomain: desired.GetApiServerDomain(),
		version:         observedVer,
		credentialGen:   desired.GetCredentialGeneration(),
		datastoreName:   desired.GetEtcdDatastoreName(),
		caPEM:           caPEM,
		etcdUsedMiB:     etcdUsedMiB,
	}
	k.mu.Unlock()

	return &ObservedCluster{
		ClusterID:           cid,
		ObservedGeneration:  desired.GetDesiredGeneration(),
		ControlPlaneReady:   ready,
		ObservedVersion:     observedVer,
		CACertPEM:           caPEM,
		OIDCJWKSJSON:        oidcJWKS,
		ObservedEtcdUsedMiB: etcdUsedMiB,
		Nodes:               observedNodes,
		Addons:              addons,
		StatusMessage:       statusMsg,
	}, nil
}

// GCOrphanClusters deletes any Kamaji TenantControlPlane and Grove-managed Seed namespace
// whose cluster ID is absent from a full desired-state snapshot returned by grove-edgeapi.
// This guarantees offline Seeds reclaim deleted control planes and etcd keys once reconnected.
func (k *KamajiDriver) GCOrphanClusters(ctx context.Context, activeClusterIDs map[string]struct{}) error {
	if k.seedKube == nil || k.seedDyn == nil {
		return nil
	}
	nsList, err := k.seedKube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{
		LabelSelector: labelGroveManagedBy + "=grove-edgeagent",
	})
	if err != nil {
		return fmt.Errorf("list grove-managed seed namespaces: %w", err)
	}
	for _, ns := range nsList.Items {
		if ns.DeletionTimestamp != nil {
			continue
		}
		cid := strings.TrimSpace(ns.Labels[labelGroveClusterID])
		if cid == "" {
			continue
		}
		if _, alive := activeClusterIDs[cid]; alive {
			continue
		}
		_ = k.seedDyn.Resource(TenantControlPlaneGVR).Namespace(ns.Name).Delete(ctx, kamajiTCPName, metav1.DeleteOptions{})
		_ = k.seedKube.CoreV1().Namespaces().Delete(ctx, ns.Name, metav1.DeleteOptions{})
		k.mu.Lock()
		delete(k.clusters, cid)
		k.mu.Unlock()
	}
	return nil
}

func (k *KamajiDriver) reconcileSeedNamespace(ctx context.Context, ns, clusterID string) error {
	_, err := k.seedKube.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("get seed namespace %s: %w", ns, err)
	}
	_, err = k.seedKube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: ns,
			Labels: map[string]string{
				labelGroveClusterID: clusterID,
				labelGroveManagedBy: "grove-edgeagent",
			},
		},
	}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create seed namespace %s: %w", ns, err)
	}
	return nil
}

func buildKamajiTCPUnstructured(ns string, desired *edgev1.DesiredCluster, seedPlatformIP string) *unstructured.Unstructured {
	replicas := int64(1)
	if desired.GetControlPlaneTier() == typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA {
		replicas = 2
	}
	if desired.GetSuspended() {
		replicas = 0
	}
	ds := strings.TrimSpace(desired.GetEtcdDatastoreName())
	if ds == "" {
		ds = "etcd-shared-01"
	}
	seenSANs := make(map[string]struct{})
	certSANs := make([]any, 0, 3+len(desired.GetExtraCertSans()))
	addSAN := func(s string) {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return
		}
		if _, dup := seenSANs[trimmed]; dup {
			return
		}
		seenSANs[trimmed] = struct{}{}
		certSANs = append(certSANs, trimmed)
	}
	advertiseIP := strings.TrimSpace(desired.GetControlPlaneAdvertiseIp())
	if advertiseIP == "" {
		advertiseIP = strings.TrimSpace(seedPlatformIP)
	}
	addSAN(desired.GetApiServerDomain())
	addSAN(fmt.Sprintf("%s.%s.svc.cluster.local", kamajiTCPName, ns))
	addSAN(advertiseIP)
	addSAN(seedPlatformIP)
	extra := slices.Clone(desired.GetExtraCertSans())
	slices.Sort(extra)
	for _, san := range extra {
		addSAN(san)
	}
	addonsSpec := map[string]any{
		"coreDNS": map[string]any{},
		"konnectivity": map[string]any{
			"server": map[string]any{
				"port": int64(8132),
				"extraArgs": []any{
					"--keepalive-time=15s",
					"--frontend-keepalive-time=30s",
					"--backend-dial-timeout=10s",
				},
			},
			"agent": map[string]any{
				"extraArgs": []any{
					"--keepalive-time=15s",
				},
				"resources": map[string]any{
					"requests": map[string]any{
						"cpu":    "25m",
						"memory": "32Mi",
					},
				},
			},
		},
	}
	networkProfile := map[string]any{
		"port":        int64(6443),
		"podCidr":     desired.GetPodCidr(),
		"serviceCidr": desired.GetServiceCidr(),
		"certSANs":    certSANs,
	}
	if advertiseIP != "" {
		networkProfile["address"] = advertiseIP
	}
	deploymentSpec := map[string]any{
		"replicas": replicas,
	}
	extraArgs := map[string]any{}
	if oidcIssuer := strings.TrimRight(strings.TrimSpace(desired.GetOidcIssuerUrl()), "/"); oidcIssuer != "" {
		// Deliberately exclude both https://auth.grove.leaflow.cloud (Grove Pod Identity audience)
		// and https://iam.leaflow.cloud (external OIDC federation audience) from --api-audiences so
		// projected workload tokens can NEVER be replayed as bearer credentials against tenant kube-apiserver.
		// kube-apiserver still mints projected tokens for any requested audience via TokenRequest.
		apiArgs := []any{
			"--service-account-issuer=" + oidcIssuer,
			"--api-audiences=" + oidcIssuer + ",https://kubernetes.default.svc.cluster.local,https://kubernetes.default.svc",
		}
		// kube-apiserver strictly enforces https:// on --service-account-jwks-uri.
		if strings.HasPrefix(oidcIssuer, "https://") {
			apiArgs = append(apiArgs, "--service-account-jwks-uri="+oidcIssuer+"/jwks.json")
		}
		extraArgs["apiServer"] = apiArgs
	}
	if desired.GetCniType() == typev1.CniType_CNI_TYPE_CILIUM_ENI {
		// VPC-native Pod IP delegates explicit per-node /26 OVN prefixes via Compute; disable
		// kube-controller-manager's automatic random /24 allocator so edgeagent stamps the exact leased PodCIDR.
		extraArgs["controllerManager"] = []any{"--allocate-node-cidrs=false"}
	}
	if len(extraArgs) > 0 {
		deploymentSpec["extraArgs"] = extraArgs
	}
	if desired.GetControlPlaneTier() == typev1.ControlPlaneTier_CONTROL_PLANE_TIER_HA {
		// Spread HA control-plane replicas across distinct Seed hosts while allowing scheduling
		// on single-node dev Seeds (ScheduleAnyway).
		deploymentSpec["topologySpreadConstraints"] = []any{
			map[string]any{
				"maxSkew":           int64(1),
				"topologyKey":       "kubernetes.io/hostname",
				"whenUnsatisfiable": "ScheduleAnyway",
			},
		}
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kamaji.clastix.io/v1alpha1",
			"kind":       "TenantControlPlane",
			"metadata": map[string]any{
				"name":      kamajiTCPName,
				"namespace": ns,
				"labels": map[string]any{
					labelGroveClusterID: desired.GetClusterId(),
					labelGroveManagedBy: "grove-edgeagent",
				},
				"annotations": map[string]any{
					annotationDesiredGen: strconv.FormatInt(desired.GetDesiredGeneration(), 10),
				},
			},
			"spec": map[string]any{
				"dataStore": ds,
				"controlPlane": map[string]any{
					"deployment": deploymentSpec,
					"service": map[string]any{
						"serviceType": "ClusterIP",
					},
				},
				"kubernetes": map[string]any{
					"version": "v" + strings.TrimPrefix(strings.TrimSpace(desired.GetKubernetesVersion()), "v"),
					"kubelet": map[string]any{
						"cgroupfs": "systemd",
					},
				},
				"networkProfile": networkProfile,
				"addons":         addonsSpec,
			},
		},
	}
}

func (k *KamajiDriver) applyKamajiTCP(ctx context.Context, ns string, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	res := k.seedDyn.Resource(TenantControlPlaneGVR).Namespace(ns)
	existing, err := res.Get(ctx, obj.GetName(), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		created, createErr := res.Create(ctx, obj, metav1.CreateOptions{})
		if createErr != nil {
			return nil, fmt.Errorf("create Kamaji TenantControlPlane %s/%s: %w", ns, obj.GetName(), createErr)
		}
		return created, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get Kamaji TenantControlPlane %s/%s: %w", ns, obj.GetName(), err)
	}
	// Skip no-op updates when desired generation and key spec fields already match so we never
	// thrash metadata.generation or conflict with Kamaji's own status/defaulting reconciliations.
	if kamajiTCPMatchesDesired(existing, obj) {
		return existing, nil
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	// Preserve existing status subresource on update.
	if status, ok := existing.Object["status"]; ok {
		obj.Object["status"] = status
	}
	updated, updErr := res.Update(ctx, obj, metav1.UpdateOptions{})
	if updErr != nil {
		return nil, fmt.Errorf("update Kamaji TenantControlPlane %s/%s: %w", ns, obj.GetName(), updErr)
	}
	return updated, nil
}

func kamajiTCPMatchesDesired(existing, desired *unstructured.Unstructured) bool {
	if existing == nil || desired == nil {
		return false
	}
	if existing.GetAnnotations()[annotationDesiredGen] != desired.GetAnnotations()[annotationDesiredGen] {
		return false
	}
	ev, _, _ := unstructured.NestedString(existing.Object, "spec", "kubernetes", "version")
	dv, _, _ := unstructured.NestedString(desired.Object, "spec", "kubernetes", "version")
	if ev != dv {
		return false
	}
	er, _, _ := unstructured.NestedInt64(existing.Object, "spec", "controlPlane", "deployment", "replicas")
	dr, _, _ := unstructured.NestedInt64(desired.Object, "spec", "controlPlane", "deployment", "replicas")
	if er != dr {
		return false
	}
	ea, _, _ := unstructured.NestedString(existing.Object, "spec", "networkProfile", "address")
	da, _, _ := unstructured.NestedString(desired.Object, "spec", "networkProfile", "address")
	if da != "" && ea != da {
		return false
	}
	esans, _, _ := unstructured.NestedStringSlice(existing.Object, "spec", "networkProfile", "certSANs")
	dsans, _, _ := unstructured.NestedStringSlice(desired.Object, "spec", "networkProfile", "certSANs")
	if !slices.Equal(esans, dsans) {
		return false
	}
	etsc, _, _ := unstructured.NestedSlice(existing.Object, "spec", "controlPlane", "deployment", "topologySpreadConstraints")
	dtsc, _, _ := unstructured.NestedSlice(desired.Object, "spec", "controlPlane", "deployment", "topologySpreadConstraints")
	if (len(etsc) > 0) != (len(dtsc) > 0) {
		return false
	}
	eapi, _, _ := unstructured.NestedStringSlice(existing.Object, "spec", "controlPlane", "deployment", "extraArgs", "apiServer")
	dapi, _, _ := unstructured.NestedStringSlice(desired.Object, "spec", "controlPlane", "deployment", "extraArgs", "apiServer")
	if !slices.Equal(eapi, dapi) {
		return false
	}
	ecm, _, _ := unstructured.NestedStringSlice(existing.Object, "spec", "controlPlane", "deployment", "extraArgs", "controllerManager")
	dcm, _, _ := unstructured.NestedStringSlice(desired.Object, "spec", "controlPlane", "deployment", "extraArgs", "controllerManager")
	if !slices.Equal(ecm, dcm) {
		return false
	}
	return true
}

func (k *KamajiDriver) observeTenantOIDCJWKS(ctx context.Context, ns string, tClient kubernetes.Interface) string {
	if tClient != nil && tClient.Discovery() != nil && tClient.Discovery().RESTClient() != nil {
		if raw, err := tClient.Discovery().RESTClient().Get().AbsPath("/openid/v1/jwks").DoRaw(ctx); err == nil && len(raw) > 0 {
			var doc struct {
				Keys []json.RawMessage `json:"keys"`
			}
			if json.Unmarshal(raw, &doc) == nil && len(doc.Keys) > 0 {
				return strings.TrimSpace(string(raw))
			}
		}
	}
	// Fallback: derive RFC 7517 JWKS strictly from the public key (sa.pub) in Kamaji's Seed Secret
	// (never reading sa.key). This matches Kubernetes kube-apiserver's exact kid derivation and also
	// supports local HTTP OIDC issuers where kube-apiserver disables /openid/v1/jwks.
	if k.seedKube == nil {
		return ""
	}
	sec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, kamajiTCPName+"-sa-certificate", metav1.GetOptions{})
	if err != nil || sec == nil {
		return ""
	}
	pubPEM := sec.Data["sa.pub"]
	if len(pubPEM) == 0 {
		return ""
	}
	jwks, err := buildJWKSFromPublicKeyPEM(pubPEM)
	if err != nil {
		return ""
	}
	return jwks
}

// buildJWKSFromPublicKeyPEM converts one or more PEM-encoded public keys into an RFC 7517 JWKS JSON
// document using Kubernetes kube-apiserver's exact SHA-256 PKIX DER key ID derivation.
func buildJWKSFromPublicKeyPEM(pemBytes []byte) (string, error) {
	var keys []map[string]any
	rest := pemBytes
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		var pub any
		var err error
		if pub, err = x509.ParsePKIXPublicKey(blk.Bytes); err != nil {
			if rsaPub, rErr := x509.ParsePKCS1PublicKey(blk.Bytes); rErr == nil {
				pub = rsaPub
			} else {
				continue
			}
		}
		pkixDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(pkixDER)
		kid := base64.RawURLEncoding.EncodeToString(sum[:])

		switch key := pub.(type) {
		case *rsa.PublicKey:
			eBytes := big.NewInt(int64(key.E)).Bytes()
			keys = append(keys, map[string]any{
				"use": "sig",
				"kty": "RSA",
				"kid": kid,
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			})
		case *ecdsa.PublicKey:
			byteLen := (key.Curve.Params().BitSize + 7) / 8
			xBuf := make([]byte, byteLen)
			yBuf := make([]byte, byteLen)
			key.X.FillBytes(xBuf)
			key.Y.FillBytes(yBuf)
			alg := "ES256"
			crv := "P-256"
			switch key.Curve {
			case elliptic.P384():
				alg, crv = "ES384", "P-384"
			case elliptic.P521():
				alg, crv = "ES512", "P-521"
			}
			keys = append(keys, map[string]any{
				"use": "sig",
				"kty": "EC",
				"kid": kid,
				"alg": alg,
				"crv": crv,
				"x":   base64.RawURLEncoding.EncodeToString(xBuf),
				"y":   base64.RawURLEncoding.EncodeToString(yBuf),
			})
		case ed25519.PublicKey:
			keys = append(keys, map[string]any{
				"use": "sig",
				"kty": "OKP",
				"kid": kid,
				"alg": "EdDSA",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(key),
			})
		}
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("no supported public keys found in PEM")
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func parseKamajiTCPStatus(obj *unstructured.Unstructured, desired *edgev1.DesiredCluster) (ready bool, observedVer, message string) {
	observedVer = strings.TrimPrefix(desired.GetKubernetesVersion(), "v")
	if v, found, _ := unstructured.NestedString(obj.Object, "status", "kubernetesResources", "version", "version"); found && strings.TrimSpace(v) != "" {
		observedVer = strings.TrimPrefix(strings.TrimSpace(v), "v")
	} else if v, found, _ := unstructured.NestedString(obj.Object, "status", "kubernetes", "version", "version"); found && strings.TrimSpace(v) != "" {
		observedVer = strings.TrimPrefix(strings.TrimSpace(v), "v")
	}
	phase, _, _ := unstructured.NestedString(obj.Object, "status", "kubernetesResources", "version", "status")
	if phase == "" {
		phase, _, _ = unstructured.NestedString(obj.Object, "status", "kubernetes", "version", "status")
	}
	if phase == "" {
		if conds, found, _ := unstructured.NestedSlice(obj.Object, "status", "conditions"); found {
			for _, raw := range conds {
				if m, ok := raw.(map[string]any); ok {
					if t, _ := m["type"].(string); t == "Ready" {
						if st, _ := m["status"].(string); strings.EqualFold(st, "True") {
							phase = "Ready"
						} else if r, _ := m["reason"].(string); r != "" {
							phase = r
						}
						break
					}
				}
			}
		}
	}
	switch {
	case desired.GetSuspended():
		return false, observedVer, "Control plane is suspended"
	case strings.EqualFold(phase, "Ready"):
		return true, observedVer, "Control plane is ready"
	case strings.EqualFold(phase, "Upgrading"):
		return false, observedVer, "Control plane is upgrading"
	case strings.EqualFold(phase, "Scaling"):
		return false, observedVer, "Control plane is scaling"
	case strings.EqualFold(phase, "Sleeping"):
		return false, observedVer, "Control plane is suspended"
	case strings.EqualFold(phase, "NotReady"):
		return false, observedVer, "Control plane is starting"
	default:
		return false, observedVer, "Control plane is provisioning"
	}
}

func (k *KamajiDriver) readSeedClusterCA(ctx context.Context, ns string) string {
	sec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, kamajiTCPName+kamajiCASecretSuffix, metav1.GetOptions{})
	if err != nil || sec == nil {
		return ""
	}
	return string(sec.Data["ca.crt"])
}

func (k *KamajiDriver) readSeedClusterCAAndKey(ctx context.Context, ns string) (*x509.Certificate, crypto.Signer, string, error) {
	sec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, kamajiTCPName+kamajiCASecretSuffix, metav1.GetOptions{})
	if err != nil {
		return nil, nil, "", fmt.Errorf("read Kamaji CA secret %s/%s: %w", ns, kamajiTCPName+kamajiCASecretSuffix, err)
	}
	certPEM := sec.Data["ca.crt"]
	keyPEM := sec.Data["ca.key"]
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, "", fmt.Errorf("invalid PEM in %s/ca.crt", ns)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("parse ca.crt: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, "", fmt.Errorf("invalid PEM in %s/ca.key", ns)
	}
	signer, err := parsePrivateKeySigner(keyBlock.Bytes)
	if err != nil {
		return nil, nil, "", err
	}
	return cert, signer, string(certPEM), nil
}

func parsePrivateKeySigner(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if anyKey, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		switch k := anyKey.(type) {
		case *ecdsa.PrivateKey:
			return k, nil
		case *rsa.PrivateKey:
			return k, nil
		case ed25519.PrivateKey:
			return k, nil
		}
	}
	return nil, fmt.Errorf("unsupported CA private key format")
}

func (k *KamajiDriver) connectTenantCluster(ctx context.Context, ns string) (kubernetes.Interface, error) {
	sec, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, kamajiTCPName+kamajiAdminConfigSuffix, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read tenant admin kubeconfig secret %s/%s: %w", ns, kamajiTCPName+kamajiAdminConfigSuffix, err)
	}
	// Prefer super-admin.conf (system:masters) over admin.conf (kubeadm:cluster-admins) so
	// immediate Day-0 bootstrap token & addon operations never race RBAC ClusterRoleBinding creation.
	raw := sec.Data["super-admin.conf"]
	if len(raw) == 0 {
		raw = sec.Data["admin.conf"]
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty admin.conf in secret %s/%s", ns, kamajiTCPName+kamajiAdminConfigSuffix)
	}
	// When networkProfile.address points at the Seed SNI gateway IP, route Seed-local admin connections
	// directly to the Kamaji Service ClusterIP (with TLS ServerName="kubernetes") to avoid hairpinning
	// through the fail-closed SNI gateway.
	k.mu.RLock()
	hasSeedPlatformIP := k.seedPlatformIP != ""
	k.mu.RUnlock()
	if hasSeedPlatformIP && k.seedKube != nil {
		if svc, sErr := k.seedKube.CoreV1().Services(ns).Get(ctx, kamajiTCPName, metav1.GetOptions{}); sErr == nil && svc != nil {
			if cip := strings.TrimSpace(svc.Spec.ClusterIP); cip != "" && !strings.EqualFold(cip, "None") {
				raw = rewriteKubeconfigServerWithSNI(raw, fmt.Sprintf("https://%s:6443", cip), "kubernetes")
			}
		}
	}
	return k.tenantFactory(raw)
}

func rewriteKubeconfigServerWithSNI(raw []byte, serverURL, tlsServerName string) []byte {
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "tls-server-name:") {
			continue
		}
		if strings.HasPrefix(trimmed, "server:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			out = append(out, indent+"server: "+serverURL)
			if tlsServerName != "" {
				out = append(out, indent+"tls-server-name: "+tlsServerName)
			}
			continue
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n"))
}

func observeTenantNodes(ctx context.Context, tClient kubernetes.Interface) []*edgev1.ObservedNodeState {
	nodeList, err := tClient.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	out := make([]*edgev1.ObservedNodeState, 0, len(nodeList.Items))
	for _, n := range nodeList.Items {
		ready := false
		msg := ""
		for _, cond := range n.Status.Conditions {
			if cond.Type == corev1.NodeReady {
				ready = cond.Status == corev1.ConditionTrue
				msg = cond.Message
				break
			}
		}
		out = append(out, &edgev1.ObservedNodeState{
			KubernetesNodeName: n.Name,
			ProviderId:         n.Spec.ProviderID,
			Ready:              ready,
			Unschedulable:      n.Spec.Unschedulable,
			KubeletVersion:     n.Status.NodeInfo.KubeletVersion,
			StatusMessage:      msg,
		})
	}
	return out
}

func (k *KamajiDriver) observeClusterAddons(ctx context.Context, seedNS string, tClient kubernetes.Interface, cpReady bool, desired []*edgev1.DesiredAddonSpec) []*edgev1.ObservedAddonState {
	out := make([]*edgev1.ObservedAddonState, 0, len(desired))
	for _, ad := range desired {
		addonType := strings.TrimSpace(ad.GetAddonType())
		if !ad.GetEnabled() {
			out = append(out, &edgev1.ObservedAddonState{
				AddonType: addonType,
				Status:    "disabled",
				Message:   "addon disabled by specification",
			})
			continue
		}
		if !cpReady || tClient == nil {
			out = append(out, &edgev1.ObservedAddonState{
				AddonType: addonType,
				Status:    "installing",
				Message:   "waiting for tenant control plane connectivity",
			})
			continue
		}
		st, msg := k.inspectManagedAddonWorkload(ctx, seedNS, tClient, addonType)
		out = append(out, &edgev1.ObservedAddonState{
			AddonType: addonType,
			Status:    st,
			Message:   msg,
		})
	}
	return out
}

func (k *KamajiDriver) inspectManagedAddonWorkload(ctx context.Context, seedNS string, tClient kubernetes.Interface, addonType string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(addonType)) {
	case "grove_csi", "csi":
		if k.seedKube != nil && seedNS != "" {
			if st, msg := checkDeploymentReady(ctx, k.seedKube, seedNS, "grove-csi-controller"); st != "installing" {
				if st == "running" {
					if nodeSt, nodeMsg := checkDaemonSetReady(ctx, tClient, metav1.NamespaceSystem, "grove-csi-node"); nodeSt != "running" && nodeSt != "installing" {
						return nodeSt, "csi-controller ready; " + nodeMsg
					}
				}
				return st, msg
			}
		}
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "grove-csi-controller")
	case "grove_ccm", "ccm":
		if k.seedKube != nil && seedNS != "" {
			if st, msg := checkDeploymentReady(ctx, k.seedKube, seedNS, "grove-ccm"); st != "installing" {
				return st, msg
			}
		}
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "grove-ccm")
	default:
		return inspectTenantAddonWorkload(ctx, tClient, addonType)
	}
}

func inspectTenantAddonWorkload(ctx context.Context, tClient kubernetes.Interface, addonType string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(addonType)) {
	case "cilium":
		return checkDaemonSetReady(ctx, tClient, metav1.NamespaceSystem, "cilium")
	case "kube_proxy", "kube-proxy":
		return checkDaemonSetReady(ctx, tClient, metav1.NamespaceSystem, "kube-proxy")
	case "coredns":
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "coredns")
	case "konnectivity", "konnectivity_agent", "konnectivity-agent":
		return checkDaemonSetReady(ctx, tClient, metav1.NamespaceSystem, "konnectivity-agent")
	case "grove_csi", "csi":
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "grove-csi-controller")
	case "grove_ccm", "ccm":
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "grove-ccm")
	case "metrics_server", "metrics-server":
		return checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, "metrics-server")
	default:
		name := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(addonType)), "_", "-")
		if name == "" {
			return "installing", "unknown addon workload"
		}
		st, msg := checkDeploymentReady(ctx, tClient, metav1.NamespaceSystem, name)
		if st != "installing" {
			return st, msg
		}
		return checkDaemonSetReady(ctx, tClient, metav1.NamespaceSystem, name)
	}
}

func checkDeploymentReady(ctx context.Context, tClient kubernetes.Interface, ns, name string) (string, string) {
	dep, err := tClient.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "installing", fmt.Sprintf("deployment %s/%s not yet created", ns, name)
	}
	if err != nil {
		return "degraded", fmt.Sprintf("query deployment %s/%s failed: %v", ns, name, err)
	}
	desired := int32(1)
	if dep.Spec.Replicas != nil {
		desired = *dep.Spec.Replicas
	}
	if desired == 0 || dep.Status.ReadyReplicas >= desired {
		return "running", fmt.Sprintf("deployment %s/%s ready (%d/%d)", ns, name, dep.Status.ReadyReplicas, desired)
	}
	return "degraded", fmt.Sprintf("deployment %s/%s ready %d/%d", ns, name, dep.Status.ReadyReplicas, desired)
}

func checkDaemonSetReady(ctx context.Context, tClient kubernetes.Interface, ns, name string) (string, string) {
	ds, err := tClient.AppsV1().DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "installing", fmt.Sprintf("daemonset %s/%s not yet created", ns, name)
	}
	if err != nil {
		return "degraded", fmt.Sprintf("query daemonset %s/%s failed: %v", ns, name, err)
	}
	if ds.Status.DesiredNumberScheduled == 0 {
		return "running", fmt.Sprintf("daemonset %s/%s awaiting worker nodes (0 scheduled)", ns, name)
	}
	if ds.Status.NumberReady >= ds.Status.DesiredNumberScheduled {
		return "running", fmt.Sprintf("daemonset %s/%s ready (%d/%d)", ns, name, ds.Status.NumberReady, ds.Status.DesiredNumberScheduled)
	}
	return "degraded", fmt.Sprintf("daemonset %s/%s ready %d/%d", ns, name, ds.Status.NumberReady, ds.Status.DesiredNumberScheduled)
}

func (k *KamajiDriver) observeClusterEtcdUsedMiB(ctx context.Context, tcpObj *unstructured.Unstructured, datastoreName string) int64 {
	if tcpObj != nil {
		if ann := tcpObj.GetAnnotations(); ann != nil {
			if v, err := strconv.ParseInt(strings.TrimSpace(ann["grove.leaflow.io/observed-etcd-used-mib"]), 10, 64); err == nil && v >= 0 {
				return v
			}
		}
		if v, found, err := unstructured.NestedInt64(tcpObj.Object, "status", "storage", "usedMib"); err == nil && found && v >= 0 {
			return v
		}
	}
	dsName := strings.TrimSpace(datastoreName)
	if dsName == "" || k.seedDyn == nil {
		return 0
	}
	dsObj, err := k.seedDyn.Resource(DataStoreGVR).Get(ctx, dsName, metav1.GetOptions{})
	if err != nil || dsObj == nil {
		return 0
	}
	ann := dsObj.GetAnnotations()
	totalUsed, pErr := strconv.ParseInt(strings.TrimSpace(ann["grove.leaflow.io/observed-used-mib"]), 10, 64)
	if pErr != nil || totalUsed <= 0 {
		return 0
	}
	usedBy, _, _ := unstructured.NestedStringSlice(dsObj.Object, "status", "usedBy")
	if len(usedBy) > 0 {
		return max(totalUsed/int64(len(usedBy)), 1)
	}
	return totalUsed
}

func (k *KamajiDriver) executeCommandOnSeed(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	if cmd == nil {
		return "", fmt.Errorf("nil edge command")
	}
	switch cmd.GetCommandType() {
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_BOOTSTRAP_TOKEN:
		return k.issueBootstrapTokenOnTenant(ctx, cmd)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_KUBECONFIG:
		return k.issueKubeconfigOnSeed(ctx, cmd)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_CORDON_NODE:
		return k.setNodeUnschedulableOnTenant(ctx, cmd, true)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_UNCORDON_NODE:
		return k.setNodeUnschedulableOnTenant(ctx, cmd, false)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE:
		return k.drainNodeOnTenant(ctx, cmd)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DELETE_NODE:
		return k.deleteNodeOnTenant(ctx, cmd)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DEFRAG_ETCD_POOL:
		return k.annotateDataStoreMaintenance(ctx, cmd, annotationDefragReqAt, true)
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD:
		return k.annotateDataStoreMaintenance(ctx, cmd, annotationSnapshotReqAt, false)
	default:
		return "", fmt.Errorf("unsupported command type %s", cmd.GetCommandType().String())
	}
}

func (k *KamajiDriver) issueBootstrapTokenOnTenant(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	cid := strings.TrimSpace(cmd.GetClusterId())
	ns := TenantNamespace(cid)
	tClient, err := k.connectTenantCluster(ctx, ns)
	if err != nil {
		return "", err
	}
	tokenID, err := randomLowerAlnum(6)
	if err != nil {
		return "", err
	}
	tokenSecret, err := randomLowerAlnum(16)
	if err != nil {
		return "", err
	}
	exp := time.Now().UTC().Add(30 * time.Minute)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "bootstrap-token-" + tokenID,
			Namespace: metav1.NamespaceSystem,
		},
		Type: corev1.SecretTypeBootstrapToken,
		StringData: map[string]string{
			"token-id":                       tokenID,
			"token-secret":                   tokenSecret,
			"expiration":                     exp.Format(time.RFC3339),
			"usage-bootstrap-authentication": "true",
			"usage-bootstrap-signing":        "true",
			"auth-extra-groups":              "system:bootstrappers:kubeadm:default-node-token",
		},
	}
	if _, err := tClient.CoreV1().Secrets(metav1.NamespaceSystem).Create(ctx, sec, metav1.CreateOptions{}); err != nil {
		return "", fmt.Errorf("create tenant bootstrap token secret: %w", err)
	}
	caHash := ""
	if caCert, _, _, caErr := k.readSeedClusterCAAndKey(ctx, ns); caErr == nil && caCert != nil {
		if spki, mErr := x509.MarshalPKIXPublicKey(caCert.PublicKey); mErr == nil {
			sum := sha256.Sum256(spki)
			caHash = "sha256:" + hex.EncodeToString(sum[:])
		}
	}
	out, err := json.Marshal(map[string]string{
		"bootstrap_token": tokenID + "." + tokenSecret,
		"ca_cert_hash":    caHash,
		"expires_at":      exp.Format(time.RFC3339),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (k *KamajiDriver) issueKubeconfigOnSeed(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	var payload struct {
		ClusterID            string   `json:"cluster_id"`
		Endpoint             string   `json:"endpoint"`
		ServerURL            string   `json:"server_url"`
		TTLSeconds           int64    `json:"ttl_seconds"`
		Subject              string   `json:"subject"`
		Groups               []string `json:"groups"`
		AllowedNamespaces    []string `json:"allowed_namespaces"`
		AccessRole           string   `json:"access_role"`
		RBACGroup            string   `json:"rbac_group"`
		CredentialGeneration int64    `json:"credential_generation"`
		BreakGlass           bool     `json:"break_glass"`
		RevokeOnly           bool     `json:"revoke_only"`
	}
	if err := json.Unmarshal([]byte(cmd.GetPayloadJson()), &payload); err != nil {
		return "", fmt.Errorf("invalid issue_kubeconfig payload: %w", err)
	}
	cid := strings.TrimSpace(payload.ClusterID)
	if cid == "" {
		cid = strings.TrimSpace(cmd.GetClusterId())
	}
	ns := TenantNamespace(cid)
	gen := max(payload.CredentialGeneration, 1)

	// Immediate revocation path: delete all older tenant-cluster-admin ClusterRoleBindings (< gen)
	// so previously issued client certificates lose all cluster-admin permissions immediately.
	if payload.RevokeOnly {
		tClient, tcErr := k.connectTenantCluster(ctx, ns)
		if tcErr != nil {
			return "", fmt.Errorf("connect tenant cluster for credential revocation: %w", tcErr)
		}
		if err := reconcileTenantAdminRBAC(ctx, tClient, gen); err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{
			"status":                "revoked",
			"credential_generation": gen,
		})
		return string(out), nil
	}

	caCert, caSigner, caPEM, err := k.readSeedClusterCAAndKey(ctx, ns)
	if err != nil {
		return "", err
	}

	serverURL := strings.TrimSpace(payload.Endpoint)
	if serverURL == "" {
		serverURL = strings.TrimSpace(payload.ServerURL)
	}
	if serverURL == "" {
		serverURL = fmt.Sprintf("https://%s.%s.svc.cluster.local:6443", kamajiTCPName, ns)
	}
	subject := strings.TrimSpace(payload.Subject)
	if subject == "" {
		subject = fmt.Sprintf("grove-admin-gen%d", gen)
	}
	groups := cleanCertGroups(payload.Groups)

	ttlSec := payload.TTLSeconds
	if ttlSec < 300 {
		ttlSec = 86400
	}
	if payload.BreakGlass {
		// Operator emergency break-glass credentials stay strictly short-lived (max 1h).
		if ttlSec > 3600 {
			ttlSec = 3600
		}
	} else if strings.TrimSpace(payload.AccessRole) != "" {
		// IAM-to-RBAC least-privilege kubeconfig (cluster_admin / cluster_edit / cluster_view / namespace_*).
		rbacGroup := strings.TrimSpace(payload.RBACGroup)
		if rbacGroup == "" {
			rbacGroup = fmt.Sprintf("grove:role:%s:gen%d", strings.TrimSpace(payload.AccessRole), gen)
		}
		groups = []string{rbacGroup}
		tClient, tcErr := k.connectTenantCluster(ctx, ns)
		if tcErr != nil {
			return "", fmt.Errorf("connect tenant cluster for access-entry RBAC: %w", tcErr)
		}
		if rbacErr := reconcileSingleRoleRBAC(ctx, tClient, payload.AccessRole, rbacGroup, payload.AllowedNamespaces, gen); rbacErr != nil {
			return "", rbacErr
		}
	} else if len(payload.AllowedNamespaces) > 0 {
		// Namespace-scoped internal service credentials (e.g. run/sandbox on shared platform cluster).
		groups = slices.DeleteFunc(groups, func(g string) bool { return g == "system:masters" })
		if len(groups) == 0 {
			groups = []string{"grove:service:" + subject}
		}
		tClient, tcErr := k.connectTenantCluster(ctx, ns)
		if tcErr != nil {
			return "", fmt.Errorf("connect tenant cluster for scoped RBAC: %w", tcErr)
		}
		if rbacErr := reconcileTenantScopedRBAC(ctx, tClient, subject, groups, payload.AllowedNamespaces); rbacErr != nil {
			return "", rbacErr
		}
	} else {
		// Standard tenant/leased admin kubeconfigs MUST NOT carry unrevocable system:masters.
		// Bind to generation-scoped group grove:cluster-admin:gen<N> so RotateCredentials immediately
		// revokes all older generation certificates by deleting their ClusterRoleBindings.
		groups = []string{tenantAdminGroup(gen)}
		tClient, tcErr := k.connectTenantCluster(ctx, ns)
		if tcErr != nil {
			return "", fmt.Errorf("connect tenant cluster for revocable admin RBAC: %w", tcErr)
		}
		if rbacErr := reconcileTenantAdminRBAC(ctx, tClient, gen); rbacErr != nil {
			return "", rbacErr
		}
	}

	ttl := time.Duration(ttlSec) * time.Second
	expiresAt := time.Now().UTC().Add(ttl)

	clientCertPEM, clientKeyPEM, err := signClientCertWithSigner(caCert, caSigner, subject, groups, ttl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := kubeconfigTmpl.Execute(&buf, struct {
		ClusterName   string
		ServerURL     string
		CADataB64     string
		UserName      string
		ClientCertB64 string
		ClientKeyB64  string
	}{
		ClusterName:   cid,
		ServerURL:     serverURL,
		CADataB64:     base64.StdEncoding.EncodeToString([]byte(caPEM)),
		UserName:      subject,
		ClientCertB64: base64.StdEncoding.EncodeToString([]byte(clientCertPEM)),
		ClientKeyB64:  base64.StdEncoding.EncodeToString([]byte(clientKeyPEM)),
	}); err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{
		"kubeconfig_yaml": buf.String(),
		"expires_at":      expiresAt.Format(time.RFC3339),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func tenantAdminGroup(gen int64) string {
	return fmt.Sprintf("%s%d", tenantAdminGroupPrefix, max(gen, 1))
}

func tenantAdminBindingName(gen int64) string {
	return fmt.Sprintf("%s%d", tenantAdminBindingPrefix, max(gen, 1))
}

// reconcileTenantAdminRBAC ensures the active credential generation's ClusterRoleBinding exists
// and immediately deletes all older generation ClusterRoleBindings so revoked certificates are
// rejected by kube-apiserver RBAC on their very next request.
func reconcileTenantAdminRBAC(ctx context.Context, tClient kubernetes.Interface, currentGen int64) error {
	if tClient == nil {
		return nil
	}
	gen := max(currentGen, 1)
	desiredName := tenantAdminBindingName(gen)
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: desiredName,
			Labels: map[string]string{
				labelGroveManagedBy:     "grove-edgeagent",
				labelGroveAdminRole:     tenantAdminRoleLabelValue,
				labelGroveCredentialGen: strconv.FormatInt(gen, 10),
			},
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:     rbacv1.GroupKind,
				APIGroup: rbacv1.GroupName,
				Name:     tenantAdminGroup(gen),
			},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     "cluster-admin",
		},
	}
	if existing, getErr := tClient.RbacV1().ClusterRoleBindings().Get(ctx, desiredName, metav1.GetOptions{}); apierrors.IsNotFound(getErr) {
		if _, err := tClient.RbacV1().ClusterRoleBindings().Create(ctx, crb, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create tenant admin ClusterRoleBinding %s: %w", desiredName, err)
		}
	} else if getErr == nil {
		// Skip no-op updates so 2s reconcile cycles do not create etcd write storms on tenant APIServer.
		if existing.RoleRef == crb.RoleRef &&
			slices.Equal(existing.Subjects, crb.Subjects) &&
			existing.Labels[labelGroveCredentialGen] == crb.Labels[labelGroveCredentialGen] {
			// Already converged.
		} else {
			crb.ResourceVersion = existing.ResourceVersion
			if _, err := tClient.RbacV1().ClusterRoleBindings().Update(ctx, crb, metav1.UpdateOptions{}); err != nil {
				return fmt.Errorf("update tenant admin ClusterRoleBinding %s: %w", desiredName, err)
			}
		}
	} else {
		return fmt.Errorf("get tenant admin ClusterRoleBinding %s: %w", desiredName, getErr)
	}

	// Purge every older generation binding immediately.
	list, listErr := tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s,%s=%s", labelGroveManagedBy, "grove-edgeagent", labelGroveAdminRole, tenantAdminRoleLabelValue),
	})
	if listErr != nil {
		return fmt.Errorf("list tenant admin ClusterRoleBindings: %w", listErr)
	}
	for _, item := range list.Items {
		if item.Name == desiredName {
			continue
		}
		itemGen, parseErr := strconv.ParseInt(item.Labels[labelGroveCredentialGen], 10, 64)
		if parseErr != nil || itemGen < gen {
			if delErr := tClient.RbacV1().ClusterRoleBindings().Delete(ctx, item.Name, metav1.DeleteOptions{}); delErr != nil && !apierrors.IsNotFound(delErr) {
				return fmt.Errorf("revoke stale ClusterRoleBinding %s: %w", item.Name, delErr)
			}
		}
	}
	return purgeStaleRoleBindings(ctx, tClient, gen)
}

// reconcileKonnectivityProtectionAndHeal enforces two layers of defense for critical managed system addons:
// 1. Native in-process CEL ValidatingAdmissionPolicy blocking accidental deletion of konnectivity-agent
//    by non-system:masters users (including tenant cluster-admins).
// 2. Active drift self-healing: if konnectivity-agent DaemonSet is missing from kube-system, immediately
//    annotates the Kamaji TenantControlPlane so Kamaji re-creates it within seconds.
func (k *KamajiDriver) reconcileKonnectivityProtectionAndHeal(ctx context.Context, ns string, currentTCP *unstructured.Unstructured, tClient kubernetes.Interface) {
	if tClient == nil {
		return
	}
	// Layer 1: Reconcile CEL ValidatingAdmissionPolicy + Binding (K8s 1.30+ native, zero webhook deadlock).
	failPolicy := admissionregistrationv1.Ignore
	matchPolicy := admissionregistrationv1.Equivalent
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:   konnectivityProtectionVAP,
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &failPolicy,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				MatchPolicy: &matchPolicy,
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
					{
						RuleWithOperations: admissionregistrationv1.RuleWithOperations{
							Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Delete},
							Rule: admissionregistrationv1.Rule{
								APIGroups:   []string{"apps"},
								APIVersions: []string{"v1"},
								Resources:   []string{"daemonsets"},
							},
						},
					},
				},
			},
			Validations: []admissionregistrationv1.Validation{
				{
					Expression: `!(oldObject.metadata.namespace == 'kube-system' && (oldObject.metadata.name == 'konnectivity-agent' || oldObject.metadata.name == 'grove-csi-node') && !('system:masters' in request.userInfo.groups))`,
					Message:    "konnectivity-agent and grove-csi-node are managed by Leaflow Grove and cannot be deleted",
				},
			},
		},
	}
	if _, err := tClient.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, policy.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		_, _ = tClient.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, policy, metav1.CreateOptions{})
	}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   konnectivityProtectionVAP + "-binding",
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        policy.Name,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
	if _, err := tClient.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, binding.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		_, _ = tClient.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, binding, metav1.CreateOptions{})
	}

	// Layer 2: Active drift self-healing — if konnectivity-agent DS is missing, poke Kamaji TCP to re-sync immediately.
	if k.seedDyn == nil || currentTCP == nil {
		return
	}
	if _, err := tClient.AppsV1().DaemonSets(metav1.NamespaceSystem).Get(ctx, "konnectivity-agent", metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if lastHeal := currentTCP.GetAnnotations()[annotationKonnectivityHeal]; lastHeal != "" {
			if t, parseErr := time.Parse(time.RFC3339, lastHeal); parseErr == nil && time.Since(t) < 30*time.Second {
				return
			}
		}
		patchBytes, _ := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					annotationKonnectivityHeal: time.Now().UTC().Format(time.RFC3339),
				},
			},
		})
		_, _ = k.seedDyn.Resource(TenantControlPlaneGVR).Namespace(ns).Patch(ctx, kamajiTCPName, types.MergePatchType, patchBytes, metav1.PatchOptions{})
	}
}

func signClientCertWithSigner(caCert *x509.Certificate, caSigner crypto.Signer, subject string, groups []string, ttl time.Duration) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   subject,
			Organization: cleanCertGroups(groups),
		},
		NotBefore:   now.Add(-2 * time.Minute),
		NotAfter:    now.Add(ttl),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caSigner)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, nil
}

func reconcileTenantScopedRBAC(ctx context.Context, tClient kubernetes.Interface, subject string, groups, namespaces []string) error {
	bindingName := "grove-scoped-" + strings.NewReplacer(":", "-", "_", "-").Replace(subject)
	subjects := []rbacv1.Subject{
		{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: subject},
	}
	for _, g := range groups {
		subjects = append(subjects, rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: g})
	}
	for _, rawNS := range namespaces {
		nsName := strings.TrimSpace(rawNS)
		if nsName == "" {
			continue
		}
		if !scopedNamespaceNameRe.MatchString(nsName) {
			return fmt.Errorf("invalid scoped namespace %q: must be a lowercase DNS-1123 label", nsName)
		}
		if _, reserved := reservedScopedNS[nsName]; reserved {
			return fmt.Errorf("forbidden scoped namespace %q: system namespaces cannot be delegated", nsName)
		}
		if _, err := tClient.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   nsName,
				Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
			},
		}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create tenant namespace %s: %w", nsName, err)
		}

		role := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "grove-service-namespace-admin",
				Namespace: nsName,
				Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
			},
			Rules: []rbacv1.PolicyRule{
				{
					APIGroups: []string{"", "apps", "batch", "networking.k8s.io", "autoscaling", "policy", "discovery.k8s.io"},
					Resources: []string{"*"},
					Verbs:     []string{"*"},
				},
			},
		}
		if existing, getErr := tClient.RbacV1().Roles(nsName).Get(ctx, role.Name, metav1.GetOptions{}); apierrors.IsNotFound(getErr) {
			if _, err := tClient.RbacV1().Roles(nsName).Create(ctx, role, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("create scoped role in %s: %w", nsName, err)
			}
		} else if getErr == nil {
			role.ResourceVersion = existing.ResourceVersion
			if _, err := tClient.RbacV1().Roles(nsName).Update(ctx, role, metav1.UpdateOptions{}); err != nil {
				return fmt.Errorf("update scoped role in %s: %w", nsName, err)
			}
		} else {
			return fmt.Errorf("get scoped role in %s: %w", nsName, getErr)
		}

		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      bindingName,
				Namespace: nsName,
				Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
			},
			Subjects: subjects,
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "Role",
				Name:     role.Name,
			},
		}
		if existing, getErr := tClient.RbacV1().RoleBindings(nsName).Get(ctx, rb.Name, metav1.GetOptions{}); apierrors.IsNotFound(getErr) {
			if _, err := tClient.RbacV1().RoleBindings(nsName).Create(ctx, rb, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("create scoped rolebinding in %s: %w", nsName, err)
			}
		} else if getErr == nil {
			rb.ResourceVersion = existing.ResourceVersion
			if _, err := tClient.RbacV1().RoleBindings(nsName).Update(ctx, rb, metav1.UpdateOptions{}); err != nil {
				return fmt.Errorf("update scoped rolebinding in %s: %w", nsName, err)
			}
		} else {
			return fmt.Errorf("get scoped rolebinding in %s: %w", nsName, getErr)
		}
	}
	return nil
}

func (k *KamajiDriver) setNodeUnschedulableOnTenant(ctx context.Context, cmd *edgev1.EdgeCommand, unschedulable bool) (string, error) {
	var payload struct {
		KubernetesNodeName string `json:"kubernetes_node_name"`
	}
	if err := json.Unmarshal([]byte(cmd.GetPayloadJson()), &payload); err != nil {
		return "", fmt.Errorf("invalid node command payload: %w", err)
	}
	nodeName := strings.TrimSpace(payload.KubernetesNodeName)
	if nodeName == "" {
		return "", fmt.Errorf("missing kubernetes_node_name")
	}
	tClient, err := k.connectTenantCluster(ctx, TenantNamespace(cmd.GetClusterId()))
	if err != nil {
		return "", err
	}
	nodeObj, getErr := tClient.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if getErr != nil {
		return "", fmt.Errorf("get node %s: %w", nodeName, getErr)
	}
	specPatch := map[string]any{"unschedulable": unschedulable}
	if !unschedulable {
		cleaned := make([]corev1.Taint, 0, len(nodeObj.Spec.Taints))
		changedTaints := false
		for _, t := range nodeObj.Spec.Taints {
			if t.Key == drainTaintKey {
				changedTaints = true
				continue
			}
			cleaned = append(cleaned, t)
		}
		if changedTaints {
			specPatch["taints"] = cleaned
		}
	}
	patchBytes, _ := json.Marshal(map[string]any{"spec": specPatch})
	if _, err := tClient.CoreV1().Nodes().Patch(ctx, nodeName, types.MergePatchType, patchBytes, metav1.PatchOptions{}); err != nil {
		return "", fmt.Errorf("patch node %s unschedulable=%t: %w", nodeName, unschedulable, err)
	}
	out, _ := json.Marshal(map[string]any{
		"status":        "ok",
		"node":          nodeName,
		"unschedulable": unschedulable,
		"completed_at":  time.Now().UTC().Format(time.RFC3339),
	})
	return string(out), nil
}

type drainBlocker struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
}

func (k *KamajiDriver) drainNodeOnTenant(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	var payload struct {
		KubernetesNodeName  string `json:"kubernetes_node_name"`
		GraceSeconds        int64  `json:"grace_seconds"`
		DrainTimeoutSeconds int64  `json:"drain_timeout_seconds"`
		Force               bool   `json:"force"`
	}
	if err := json.Unmarshal([]byte(cmd.GetPayloadJson()), &payload); err != nil {
		return "", fmt.Errorf("invalid drain_node payload: %w", err)
	}
	nodeName := strings.TrimSpace(payload.KubernetesNodeName)
	if nodeName == "" {
		return "", fmt.Errorf("missing kubernetes_node_name")
	}
	tClient, err := k.connectTenantCluster(ctx, TenantNamespace(cmd.GetClusterId()))
	if err != nil {
		return "", err
	}

	// 1. Inspect Node; if already deleted in K8s, drain is idempotently complete.
	nodeObj, getErr := tClient.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(getErr) {
		out, _ := json.Marshal(map[string]any{
			"status":          "ok",
			"node":            nodeName,
			"already_deleted": true,
			"evicted_pods":    0,
			"completed_at":    time.Now().UTC().Format(time.RFC3339),
		})
		return string(out), nil
	}
	if getErr != nil {
		return "", fmt.Errorf("get node %s before drain: %w", nodeName, getErr)
	}

	// 2. Cordon AND add grove.leaflow.io/draining=true:NoSchedule taint so custom schedulers/controllers
	// cannot keep recreating pods on this node while draining.
	taints := slices.Clone(nodeObj.Spec.Taints)
	hasDrainTaint := false
	for _, t := range taints {
		if t.Key == drainTaintKey && t.Effect == corev1.TaintEffectNoSchedule {
			hasDrainTaint = true
			break
		}
	}
	if !hasDrainTaint {
		taints = append(taints, corev1.Taint{
			Key:    drainTaintKey,
			Value:  "true",
			Effect: corev1.TaintEffectNoSchedule,
		})
	}
	patchBytes, _ := json.Marshal(map[string]any{
		"spec": map[string]any{
			"unschedulable": true,
			"taints":        taints,
		},
	})
	if _, err := tClient.CoreV1().Nodes().Patch(ctx, nodeName, types.MergePatchType, patchBytes, metav1.PatchOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("cordon/taint node %s before drain: %w", nodeName, err)
	}

	grace := payload.GraceSeconds
	if grace <= 0 {
		grace = 30
	}
	if grace > 300 {
		grace = 300
	}
	drainTimeoutSec := payload.DrainTimeoutSeconds
	if drainTimeoutSec <= 0 {
		drainTimeoutSec = max(grace, int64(120))
	}
	if drainTimeoutSec > 600 {
		drainTimeoutSec = 600
	}
	drainTimeout := time.Duration(drainTimeoutSec) * time.Second
	// Fast-path: when the node is already NotReady, kubelet cannot gracefully terminate pods,
	// so bound the wait tightly to avoid stalling auto-repair / scale-down.
	if !isK8sNodeReady(nodeObj) && drainTimeout > 15*time.Second {
		drainTimeout = 15 * time.Second
	}

	k.mu.RLock()
	pollInterval := k.drainPollInterval
	k.mu.RUnlock()
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}

	deadline := time.Now().Add(drainTimeout)
	evictedUIDs := make(map[types.UID]struct{})
	seenByKey := make(map[string]types.UID)
	var lastBlockers []drainBlocker

	for {
		pods, listErr := tClient.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName,
		})
		if listErr != nil {
			return "", fmt.Errorf("list pods on node %s: %w", nodeName, listErr)
		}

		var remaining []corev1.Pod
		blockers := make([]drainBlocker, 0)
		for _, pod := range pods.Items {
			if isDrainExemptPod(&pod) {
				continue
			}
			remaining = append(remaining, pod)
			key := pod.Namespace + "/" + pod.Name
			if prevUID, seen := seenByKey[key]; seen && prevUID != pod.UID && pod.UID != "" {
				blockers = append(blockers, drainBlocker{
					Namespace: pod.Namespace,
					Pod:       pod.Name,
					Reason:    "RECREATED_ON_NODE",
					Detail:    "pod was recreated on cordoned node",
				})
			}
			if pod.UID != "" {
				seenByKey[key] = pod.UID
			}
			if pod.DeletionTimestamp != nil {
				reason := "TERMINATING_TIMEOUT"
				detail := "pod still terminating"
				if len(pod.Finalizers) > 0 {
					reason = "FINALIZER_STUCK"
					detail = "finalizers: " + strings.Join(pod.Finalizers, ",")
				}
				blockers = append(blockers, drainBlocker{
					Namespace: pod.Namespace,
					Pod:       pod.Name,
					Reason:    reason,
					Detail:    detail,
				})
				continue
			}

			evictErr := tClient.PolicyV1().Evictions(pod.Namespace).Evict(ctx, &policyv1.Eviction{
				ObjectMeta:    metav1.ObjectMeta{Name: pod.Name, Namespace: pod.Namespace},
				DeleteOptions: &metav1.DeleteOptions{GracePeriodSeconds: &grace},
			})
			switch {
			case evictErr == nil:
				evictedUIDs[pod.UID] = struct{}{}
			case apierrors.IsNotFound(evictErr):
				// Already gone.
			case apierrors.IsTooManyRequests(evictErr):
				// PDB blocked: record and continue evicting all other pods instead of deadlocking!
				blockers = append(blockers, drainBlocker{
					Namespace: pod.Namespace,
					Pod:       pod.Name,
					Reason:    "PDB_BLOCKED",
					Detail:    evictErr.Error(),
				})
			default:
				blockers = append(blockers, drainBlocker{
					Namespace: pod.Namespace,
					Pod:       pod.Name,
					Reason:    "EVICTION_ERROR",
					Detail:    evictErr.Error(),
				})
			}
		}

		if len(remaining) == 0 {
			out, _ := json.Marshal(map[string]any{
				"status":       "ok",
				"node":         nodeName,
				"evicted_pods": len(evictedUIDs),
				"forced_pods":  []string{},
				"completed_at": time.Now().UTC().Format(time.RFC3339),
			})
			return string(out), nil
		}
		lastBlockers = blockers

		if time.Now().After(deadline) || ctx.Err() != nil {
			if payload.Force {
				zero := int64(0)
				forced := make([]string, 0, len(remaining))
				for _, pod := range remaining {
					delErr := tClient.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, metav1.DeleteOptions{
						GracePeriodSeconds: &zero,
					})
					if delErr == nil || apierrors.IsNotFound(delErr) {
						forced = append(forced, pod.Namespace+"/"+pod.Name)
					}
				}
				out, _ := json.Marshal(map[string]any{
					"status":       "forced",
					"node":         nodeName,
					"evicted_pods": len(evictedUIDs),
					"forced_pods":  forced,
					"blockers":     lastBlockers,
					"completed_at": time.Now().UTC().Format(time.RFC3339),
				})
				return string(out), nil
			}
			// Manual drain (force=false): fail cleanly with exact blocking pod diagnostics.
			summaries := make([]string, 0, len(remaining))
			blockerByPod := make(map[string]drainBlocker, len(lastBlockers))
			for _, b := range lastBlockers {
				blockerByPod[b.Namespace+"/"+b.Pod] = b
			}
			for _, pod := range remaining {
				key := pod.Namespace + "/" + pod.Name
				if b, ok := blockerByPod[key]; ok {
					summaries = append(summaries, fmt.Sprintf("%s (%s)", key, b.Reason))
				} else {
					summaries = append(summaries, fmt.Sprintf("%s (TERMINATING_TIMEOUT)", key))
				}
			}
			return "", fmt.Errorf("drain timeout on node %s: %d pod(s) still blocking [%s]",
				nodeName, len(remaining), strings.Join(summaries, ", "))
		}

		sleepFor := min(pollInterval, time.Until(deadline))
		if sleepFor < 5*time.Millisecond {
			sleepFor = 5 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("drain cancelled on node %s: %w", nodeName, ctx.Err())
		case <-time.After(sleepFor):
		}
	}
}

func isDrainExemptPod(pod *corev1.Pod) bool {
	if pod == nil {
		return true
	}
	if _, isMirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; isMirror {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(pod.Annotations[drainIgnoreAnnotation]), "true") {
		return true
	}
	if ownedByDaemonSet(pod.OwnerReferences) {
		return true
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return true
	}
	return false
}

func isK8sNodeReady(node *corev1.Node) bool {
	if node == nil {
		return false
	}
	for _, cond := range node.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

func ownedByDaemonSet(refs []metav1.OwnerReference) bool {
	for _, ref := range refs {
		if ref.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

func (k *KamajiDriver) deleteNodeOnTenant(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	var payload struct {
		KubernetesNodeName string `json:"kubernetes_node_name"`
	}
	if err := json.Unmarshal([]byte(cmd.GetPayloadJson()), &payload); err != nil {
		return "", fmt.Errorf("invalid delete_node payload: %w", err)
	}
	nodeName := strings.TrimSpace(payload.KubernetesNodeName)
	if nodeName == "" {
		return "", fmt.Errorf("missing kubernetes_node_name")
	}
	tClient, err := k.connectTenantCluster(ctx, TenantNamespace(cmd.GetClusterId()))
	if err != nil {
		return "", err
	}
	// Gracefully terminate konnectivity-agent on the outgoing node so it sends a clean
	// TCP/gRPC close to konnectivity-server before the VM is destroyed, preventing half-open
	// backend tunnel hangs during scale-down and node replacement.
	if pods, pErr := tClient.CoreV1().Pods(metav1.NamespaceSystem).List(ctx, metav1.ListOptions{
		LabelSelector: "k8s-app=konnectivity-agent",
		FieldSelector: "spec.nodeName=" + nodeName,
	}); pErr == nil {
		grace := int64(5)
		deletedAny := false
		for i := range pods.Items {
			if dErr := tClient.CoreV1().Pods(metav1.NamespaceSystem).Delete(ctx, pods.Items[i].Name, metav1.DeleteOptions{
				GracePeriodSeconds: &grace,
			}); dErr == nil {
				deletedAny = true
			}
		}
		if deletedAny {
			select {
			case <-ctx.Done():
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}
	if err := tClient.CoreV1().Nodes().Delete(ctx, nodeName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("delete tenant node %s: %w", nodeName, err)
	}
	out, _ := json.Marshal(map[string]any{
		"status":       "ok",
		"node":         nodeName,
		"deleted":      true,
		"completed_at": time.Now().UTC().Format(time.RFC3339),
	})
	return string(out), nil
}

func (k *KamajiDriver) annotateDataStoreMaintenance(ctx context.Context, cmd *edgev1.EdgeCommand, annotationKey string, isDefrag bool) (string, error) {
	var payload struct {
		DatastoreName string `json:"datastore_name"`
		EtcdPoolID    string `json:"etcd_pool_id"`
	}
	_ = json.Unmarshal([]byte(cmd.GetPayloadJson()), &payload)
	ds := strings.TrimSpace(payload.DatastoreName)
	action := "snapshot"
	if isDefrag {
		action = "defrag"
	}
	if ds == "" {
		return "", fmt.Errorf("etcd %s command requires non-empty datastore_name", action)
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	dsObj, getErr := k.seedDyn.Resource(DataStoreGVR).Get(ctx, ds, metav1.GetOptions{})
	if getErr != nil {
		return "", fmt.Errorf("get Kamaji DataStore %s: %w", ds, getErr)
	}
	if dsObj == nil {
		return "", fmt.Errorf("Kamaji DataStore %s not found on Seed", ds)
	}

	endpoints, _, _ := unstructured.NestedStringSlice(dsObj.Object, "spec", "endpoints")
	tlsSpec := parseDataStoreTLSConfig(dsObj.Object)
	jobNS := "kamaji-system"
	if tlsSpec.namespace != "" {
		jobNS = tlsSpec.namespace
	}
	if nsAnn := strings.TrimSpace(dsObj.GetAnnotations()["grove.leaflow.io/maintenance-namespace"]); nsAnn != "" {
		jobNS = nsAnn
	}
	cfg := k.getAddonConfig()

	var (
		script           string
		extraVolumes     []corev1.Volume
		extraMounts      []corev1.VolumeMount
		initContainers   []corev1.Container
		mainContainer    *corev1.Container
		httpUploadLocal  string
		httpUploadTarget string
	)
	if isDefrag {
		// Compact current revision FIRST so etcdctl defrag actually reclaims free space,
		// then defragment one member at a time to preserve Raft quorum.
		script = `set -eu
REV=$(etcdctl endpoint status --write-out=json | sed -n 's/.*"revision":\([0-9]*\).*/\1/p' | head -n1)
if [ -n "$REV" ] && [ "$REV" -gt 1 ]; then
  etcdctl compact "$REV" || true
fi
for ep in $(echo "$ETCDCTL_ENDPOINTS" | tr ',' ' '); do
  etcdctl --endpoints="$ep" defrag --command-timeout=60s
done`
	} else {
		// Snapshot MUST target durable off-pod storage (hostPath backup dir, HTTP/HTTPS PUT via pure Go,
		// or s3:// via a dedicated uploader container image); NEVER invoke curl inside registry.k8s.io/etcd!
		snapFile := fmt.Sprintf("%s-%d.db", strings.ReplaceAll(ds, "_", "-"), now.Unix())
		switch {
		case strings.TrimSpace(cfg.EtcdSnapshotHostPath) != "":
			dirType := corev1.HostPathDirectoryOrCreate
			extraVolumes = append(extraVolumes, corev1.Volume{
				Name: "etcd-snapshots",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: strings.TrimSpace(cfg.EtcdSnapshotHostPath),
						Type: &dirType,
					},
				},
			})
			extraMounts = append(extraMounts, corev1.VolumeMount{
				Name:      "etcd-snapshots",
				MountPath: "/backups",
			})
			script = fmt.Sprintf(`set -eu
etcdctl snapshot save "/backups/%s"
etcdctl snapshot status "/backups/%s" --write-out=table`, snapFile, snapFile)
		case strings.TrimSpace(cfg.EtcdSnapshotS3URI) != "":
			rawURI := strings.TrimRight(strings.TrimSpace(cfg.EtcdSnapshotS3URI), "/")
			parsedURI, parseErr := url.Parse(rawURI)
			if parseErr != nil {
				return "", fmt.Errorf("invalid GROVE_ETCD_SNAPSHOT_S3_URI: %w", parseErr)
			}
			destURI := rawURI + "/" + snapFile
			switch strings.ToLower(parsedURI.Scheme) {
			case "http", "https":
				// Stage the verified snapshot file on the Seed host and upload directly from grove-edgeagent in pure Go.
				stageDir := "/var/lib/grove/etcd-snapshot-staging"
				if mkErr := os.MkdirAll(stageDir, 0o700); mkErr != nil {
					return "", fmt.Errorf("prepare snapshot staging dir %s: %w", stageDir, mkErr)
				}
				dirType := corev1.HostPathDirectoryOrCreate
				extraVolumes = append(extraVolumes, corev1.Volume{
					Name: "etcd-snapshots",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: stageDir,
							Type: &dirType,
						},
					},
				})
				extraMounts = append(extraMounts, corev1.VolumeMount{
					Name:      "etcd-snapshots",
					MountPath: "/backups",
				})
				script = fmt.Sprintf(`set -eu
etcdctl snapshot save "/backups/%s"
etcdctl snapshot status "/backups/%s" --write-out=table`, snapFile, snapFile)
				httpUploadLocal = filepath.Join(stageDir, snapFile)
				httpUploadTarget = destURI
			case "s3":
				uploaderImg := strings.TrimSpace(cfg.EtcdSnapshotUploaderImage)
				if uploaderImg == "" {
					return "", fmt.Errorf("s3:// snapshot target requires GROVE_ETCD_SNAPSHOT_UPLOADER_IMAGE (e.g. amazon/aws-cli) because registry.k8s.io/etcd does not ship aws/curl")
				}
				extraVolumes = append(extraVolumes, corev1.Volume{
					Name:         "etcd-snapshots",
					VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
				})
				extraMounts = append(extraMounts, corev1.VolumeMount{
					Name:      "etcd-snapshots",
					MountPath: "/backups",
				})
				script = fmt.Sprintf(`set -eu
etcdctl snapshot save "/backups/%s"
etcdctl snapshot status "/backups/%s" --write-out=table`, snapFile, snapFile)
				mainContainer = &corev1.Container{
					Name:         "snapshot-uploader",
					Image:        uploaderImg,
					Command:      []string{"sh", "-c", fmt.Sprintf("set -eu\naws s3 cp \"/backups/%s\" %q", snapFile, destURI)},
					VolumeMounts: []corev1.VolumeMount{{Name: "etcd-snapshots", MountPath: "/backups", ReadOnly: true}},
				}
				if secretName := strings.TrimSpace(cfg.EtcdSnapshotUploaderSecret); secretName != "" {
					mainContainer.EnvFrom = []corev1.EnvFromSource{{
						SecretRef: &corev1.SecretEnvSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
						},
					}}
				}
			default:
				return "", fmt.Errorf("unsupported GROVE_ETCD_SNAPSHOT_S3_URI scheme %q (use https://, http://, or s3://)", parsedURI.Scheme)
			}
		default:
			return "", fmt.Errorf("etcd snapshot destination not configured on Seed (set GROVE_ETCD_SNAPSHOT_HOST_PATH or GROVE_ETCD_SNAPSHOT_S3_URI)")
		}
	}
	jobName := fmt.Sprintf("grove-etcd-%s-%s-%d", action, strings.ReplaceAll(ds, "_", "-"), now.Unix())
	if len(jobName) > 63 {
		jobName = strings.TrimRight(jobName[:63], "-")
	}
	envVars := []corev1.EnvVar{
		{Name: "ETCDCTL_API", Value: "3"},
		{Name: "ETCDCTL_ENDPOINTS", Value: strings.Join(endpoints, ",")},
	}
	volumes := append([]corev1.Volume{}, extraVolumes...)
	volumeMounts := append([]corev1.VolumeMount{}, extraMounts...)
	if tlsSpec.caSecretName != "" {
		volumes = append(volumes, corev1.Volume{
			Name: "etcd-ca",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: tlsSpec.caSecretName},
			},
		})
		volumeMounts = append(volumeMounts, corev1.VolumeMount{
			Name:      "etcd-ca",
			MountPath: "/etc/etcd-tls/ca",
			ReadOnly:  true,
		})
		envVars = append(envVars, corev1.EnvVar{
			Name:  "ETCDCTL_CACERT",
			Value: "/etc/etcd-tls/ca/" + tlsSpec.caKeyPath,
		})
	}
	if tlsSpec.clientCertSecretName != "" {
		volumes = append(volumes, corev1.Volume{
			Name: "etcd-client",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: tlsSpec.clientCertSecretName},
			},
		})
		volumeMounts = append(volumeMounts, corev1.VolumeMount{
			Name:      "etcd-client",
			MountPath: "/etc/etcd-tls/client",
			ReadOnly:  true,
		})
		envVars = append(envVars, corev1.EnvVar{
			Name:  "ETCDCTL_CERT",
			Value: "/etc/etcd-tls/client/" + tlsSpec.clientCertKeyPath,
		})
		if tlsSpec.clientKeySecretName == "" || tlsSpec.clientKeySecretName == tlsSpec.clientCertSecretName {
			envVars = append(envVars, corev1.EnvVar{
				Name:  "ETCDCTL_KEY",
				Value: "/etc/etcd-tls/client/" + tlsSpec.clientKeyPath,
			})
		}
	}
	if tlsSpec.clientKeySecretName != "" && tlsSpec.clientKeySecretName != tlsSpec.clientCertSecretName {
		volumes = append(volumes, corev1.Volume{
			Name: "etcd-client-key",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: tlsSpec.clientKeySecretName},
			},
		})
		volumeMounts = append(volumeMounts, corev1.VolumeMount{
			Name:      "etcd-client-key",
			MountPath: "/etc/etcd-tls/client-key",
			ReadOnly:  true,
		})
		envVars = append(envVars, corev1.EnvVar{
			Name:  "ETCDCTL_KEY",
			Value: "/etc/etcd-tls/client-key/" + tlsSpec.clientKeyPath,
		})
	}

	etcdContainer := corev1.Container{
		Name:         "etcd-maint",
		Image:        "registry.k8s.io/etcd:3.5.17-0",
		Command:      []string{"sh", "-c", script},
		Env:          envVars,
		VolumeMounts: volumeMounts,
	}
	var containers []corev1.Container
	if mainContainer != nil {
		initContainers = append(initContainers, etcdContainer)
		containers = []corev1.Container{*mainContainer}
	} else {
		containers = []corev1.Container{etcdContainer}
	}

	ttlSec := int32(3600)
	backoff := int32(1)
	podSpec := corev1.PodSpec{
		RestartPolicy:  corev1.RestartPolicyNever,
		Volumes:        volumes,
		InitContainers: initContainers,
		Containers:     containers,
	}
	if httpUploadLocal != "" {
		// Pin HTTP/HTTPS staging Jobs onto the exact Seed node running grove-edgeagent
		// so multi-node Seed clusters never hit cross-node hostPath ENOENT.
		nodeName := strings.TrimSpace(cfg.SeedNodeName)
		if nodeName == "" {
			nodeName, _ = os.Hostname()
		}
		if nodeName != "" {
			podSpec.NodeName = nodeName
		}
	}
	if mainContainer != nil {
		if saName := strings.TrimSpace(cfg.EtcdSnapshotUploaderSA); saName != "" {
			podSpec.ServiceAccountName = saName
		}
	}
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: jobNS,
			Labels: map[string]string{
				labelGroveManagedBy:         "grove-edgeagent",
				"grove.leaflow.io/datastore": ds,
				"grove.leaflow.io/action":    action,
			},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoff,
			TTLSecondsAfterFinished: &ttlSec,
			Template: corev1.PodTemplateSpec{
				Spec: podSpec,
			},
		},
	}
	if _, jobErr := k.seedKube.BatchV1().Jobs(jobNS).Create(ctx, job, metav1.CreateOptions{}); jobErr != nil && !apierrors.IsAlreadyExists(jobErr) {
		return "", fmt.Errorf("create seed etcd %s job for %s: %w", action, ds, jobErr)
	}
	if waitErr := k.waitSeedMaintenanceJob(ctx, jobNS, jobName); waitErr != nil {
		return "", fmt.Errorf("seed etcd %s job %s/%s failed: %w", action, jobNS, jobName, waitErr)
	}
	if httpUploadLocal != "" && httpUploadTarget != "" {
		defer func() { _ = os.Remove(httpUploadLocal) }()
		if upErr := uploadSnapshotFileHTTP(ctx, httpUploadLocal, httpUploadTarget); upErr != nil {
			return "", fmt.Errorf("upload etcd snapshot to %s: %w", httpUploadTarget, upErr)
		}
	}

	patchBytes, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{annotationKey: nowStr},
		},
	})
	_, err := k.seedDyn.Resource(DataStoreGVR).Patch(ctx, ds, types.MergePatchType, patchBytes, metav1.PatchOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("patch Kamaji DataStore %s: %w", ds, err)
	}
	if isDefrag {
		k.mu.Lock()
		k.compactedAt[ds] = now
		k.mu.Unlock()
	}
	out, _ := json.Marshal(map[string]any{
		"defragmented":   isDefrag,
		"datastore_name": ds,
		"etcd_pool_id":   payload.EtcdPoolID,
		"seed_job_name":  jobName,
		"completed_at":   nowStr,
	})
	return string(out), nil
}

func uploadSnapshotFileHTTP(ctx context.Context, localPath, targetURL string) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, f)
	if err != nil {
		return err
	}
	req.ContentLength = st.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	cli := &http.Client{Timeout: 90 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("snapshot HTTP PUT returned status %d", resp.StatusCode)
	}
	return nil
}

// collectSeedDataStoreMetrics discovers Kamaji DataStore CRs directly from the L0 Seed Kubernetes API.
func (k *KamajiDriver) collectSeedDataStoreMetrics(ctx context.Context) []*edgev1.EtcdPoolMetrics {
	list, err := k.seedDyn.Resource(DataStoreGVR).List(ctx, metav1.ListOptions{})
	if err != nil || len(list.Items) == 0 {
		return nil
	}
	metrics := make([]*edgev1.EtcdPoolMetrics, 0, len(list.Items))
	for _, item := range list.Items {
		dsName := item.GetName()
		ann := item.GetAnnotations()
		poolType := "shared"
		maxDB := int64(8192)
		maxCls := int64(30)
		soft := int64(256)
		hard := int64(512)
		if strings.Contains(strings.ToLower(dsName), "dedicated") || strings.EqualFold(ann["grove.leaflow.io/pool-type"], "dedicated") {
			poolType = "dedicated"
			maxDB = 16384
			maxCls = 1
			soft = 8192
			hard = 16384
		}
		if v, pErr := strconv.ParseInt(ann["grove.leaflow.io/max-db-size-mib"], 10, 64); pErr == nil && v > 0 {
			maxDB = v
		}
		if v, pErr := strconv.ParseInt(ann["grove.leaflow.io/max-clusters"], 10, 64); pErr == nil && v > 0 {
			maxCls = v
		}
		endpoints, _, _ := unstructured.NestedStringSlice(item.Object, "spec", "endpoints")
		members := int64(len(endpoints))
		// Fail-closed etcd health reporting: NEVER fabricate healthy=true or synthetic MiB formulas
		// when all etcd endpoints are unreachable or missing, so placement never schedules onto a dead pool.
		var usedMiB, allocMiB int64
		healthy := false
		if len(endpoints) > 0 {
			if liveUsed, liveAlloc, liveHealthy, ok := k.probeEtcdLiveMetrics(ctx, endpoints, parseDataStoreTLSConfig(item.Object)); ok {
				usedMiB = liveUsed
				allocMiB = liveAlloc
				healthy = liveHealthy
			}
		}
		metrics = append(metrics, &edgev1.EtcdPoolMetrics{
			DatastoreName:      dsName,
			Name:               strings.TrimPrefix(dsName, "etcd-"),
			PoolType:           poolType,
			MaxDbSizeMib:       maxDB,
			MaxClusters:        maxCls,
			TenantSoftQuotaMib: soft,
			TenantHardQuotaMib: hard,
			UsedMib:            usedMiB,
			AllocatedMib:       allocMiB,
			MemberCount:        members,
			Healthy:            healthy,
		})
	}
	slices.SortFunc(metrics, func(a, b *edgev1.EtcdPoolMetrics) int {
		return strings.Compare(a.GetDatastoreName(), b.GetDatastoreName())
	})
	return metrics
}

type dataStoreTLSSpec struct {
	namespace            string
	caSecretName         string
	caKeyPath            string
	clientCertSecretName string
	clientCertKeyPath    string
	clientKeySecretName  string
	clientKeyPath        string
}

func parseDataStoreTLSConfig(obj map[string]any) dataStoreTLSSpec {
	spec := dataStoreTLSSpec{
		caKeyPath:         "ca.crt",
		clientCertKeyPath: "tls.crt",
		clientKeyPath:     "tls.key",
	}
	caName, caNS, caKey := extractSecretRef(obj, "spec", "tlsConfig", "certificateAuthority", "certificate", "secretReference")
	if caName == "" {
		caName, caNS, caKey = extractSecretRef(obj, "spec", "tlsConfig", "certificateAuthority", "secretReference")
	}
	if caName != "" {
		spec.caSecretName = caName
		if caKey != "" {
			spec.caKeyPath = caKey
		}
		if spec.namespace == "" && caNS != "" {
			spec.namespace = caNS
		}
	}

	certName, certNS, certKey := extractSecretRef(obj, "spec", "tlsConfig", "clientCertificate", "certificate", "secretReference")
	if certName == "" {
		certName, certNS, certKey = extractSecretRef(obj, "spec", "tlsConfig", "clientCertificate", "secretReference")
	}
	if certName != "" {
		spec.clientCertSecretName = certName
		if certKey != "" {
			spec.clientCertKeyPath = certKey
		}
		if spec.namespace == "" && certNS != "" {
			spec.namespace = certNS
		}
	}

	keyName, keyNS, keyPath := extractSecretRef(obj, "spec", "tlsConfig", "clientCertificate", "privateKey", "secretReference")
	if keyName != "" {
		spec.clientKeySecretName = keyName
		if keyPath != "" {
			spec.clientKeyPath = keyPath
		}
		if spec.namespace == "" && keyNS != "" {
			spec.namespace = keyNS
		}
	} else if spec.clientCertSecretName != "" {
		spec.clientKeySecretName = spec.clientCertSecretName
	}
	return spec
}

func extractSecretRef(obj map[string]any, fields ...string) (name, namespace, keyPath string) {
	m, found, err := unstructured.NestedMap(obj, fields...)
	if err != nil || !found || m == nil {
		return "", "", ""
	}
	name, _ = m["name"].(string)
	namespace, _ = m["namespace"].(string)
	keyPath, _ = m["keyPath"].(string)
	return strings.TrimSpace(name), strings.TrimSpace(namespace), strings.TrimSpace(keyPath)
}

// syncTenantClusterInfoEndpoint rewrites the server URL inside kube-public/cluster-info to the
// cluster's SNI domain (https://<apiServerDomain>:6443) so OpenStack Worker VMs running kubeadm join
// connect through the L0 Seed SNI gateway rather than Kamaji's Seed-internal ClusterIP.
func (k *KamajiDriver) syncTenantClusterInfoEndpoint(ctx context.Context, tClient kubernetes.Interface, apiServerDomain string) {
	domain := strings.TrimSpace(apiServerDomain)
	if tClient == nil || domain == "" {
		return
	}
	cm, err := tClient.CoreV1().ConfigMaps("kube-public").Get(ctx, "cluster-info", metav1.GetOptions{})
	if err != nil || cm == nil {
		return
	}
	kc := cm.Data["kubeconfig"]
	if kc == "" {
		return
	}
	desiredServer := "https://" + domain + ":6443"
	if strings.Contains(kc, desiredServer) {
		return
	}
	lines := strings.Split(kc, "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "server:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "server: " + desiredServer
			changed = true
		}
	}
	if !changed {
		return
	}
	cm.Data["kubeconfig"] = strings.Join(lines, "\n")
	_, _ = tClient.CoreV1().ConfigMaps("kube-public").Update(ctx, cm, metav1.UpdateOptions{})
}

// reconcileTenantCNIAddon launches an idempotent one-shot Helm Job on the L0 Seed cluster to install
// Cilium CNI into a newly provisioned tenant cluster when cilium is enabled and not yet deployed.
func (k *KamajiDriver) reconcileTenantCNIAddon(ctx context.Context, ns string, tClient kubernetes.Interface, desired *edgev1.DesiredCluster) {
	if k.seedKube == nil || tClient == nil || desired == nil {
		return
	}
	ciliumEnabled := false
	ciliumVersion := ""
	ciliumDevices := ""
	for _, ad := range desired.GetAddons() {
		if strings.EqualFold(strings.TrimSpace(ad.GetAddonType()), "cilium") && ad.GetEnabled() {
			ciliumEnabled = true
			ciliumVersion = strings.TrimSpace(ad.GetVersion())
			if rawCfg := strings.TrimSpace(ad.GetConfigJson()); rawCfg != "" {
				var cfgMap map[string]any
				if json.Unmarshal([]byte(rawCfg), &cfgMap) == nil {
					if dev, ok := cfgMap["devices"].(string); ok {
						ciliumDevices = normalizeCiliumDevices(dev)
					}
				}
			}
			break
		}
	}
	if !ciliumEnabled {
		return
	}
	if _, err := tClient.AppsV1().DaemonSets("kube-system").Get(ctx, "cilium", metav1.GetOptions{}); err == nil {
		return
	} else if !apierrors.IsNotFound(err) {
		return
	}
	adminSecretName := kamajiTCPName + kamajiAdminConfigSuffix
	if _, err := k.seedKube.CoreV1().Secrets(ns).Get(ctx, adminSecretName, metav1.GetOptions{}); err != nil {
		return
	}
	const jobName = "grove-bootstrap-cilium"
	if _, err := k.seedKube.BatchV1().Jobs(ns).Get(ctx, jobName, metav1.GetOptions{}); err == nil {
		return
	} else if !apierrors.IsNotFound(err) {
		return
	}
	podCIDR := strings.TrimSpace(desired.GetPodCidr())
	if podCIDR == "" {
		podCIDR = "10.244.0.0/16"
	}
	domain := strings.TrimSpace(desired.GetApiServerDomain())
	if domain == "" {
		domain = fmt.Sprintf("apiserver.%s.svc.cluster.local", ns)
	}
	cfg := k.getAddonConfig()
	versionFlag := ""
	if ciliumVersion != "" {
		versionFlag = fmt.Sprintf("--version %q ", strings.TrimPrefix(ciliumVersion, "v"))
	}
	extraSet := ""
	if ciliumDevices != "" {
		// Space-separated values avoid Helm --set splitting on commas while Cilium's chart
		// renders strings directly into cilium-config.devices.
		extraSet += fmt.Sprintf("--set-string 'devices=%s' ", ciliumDevices)
	}
	if repo := strings.TrimRight(strings.TrimSpace(cfg.CiliumImageRepository), "/"); repo != "" {
		extraSet += fmt.Sprintf("--set image.repository=%q --set operator.image.repository=%q ", repo+"/cilium", repo+"/operator")
	}
	internalServer := fmt.Sprintf("https://%s.%s.svc.cluster.local:6443", kamajiTCPName, ns)
	chartRef := strings.TrimSpace(cfg.CiliumChartRef)
	var repoSetup string
	if chartRef == "" {
		repoSetup = "helm repo add cilium https://helm.cilium.io/ >/dev/null\n"
		chartRef = "cilium/cilium"
	}
	cniModeFlags := buildCiliumCNIModeHelmFlags(desired, podCIDR)
	script := fmt.Sprintf(
		"set -eu\n%s"+
			"helm upgrade --install cilium %q %s"+
			"--kubeconfig /etc/tenant/admin.conf "+
			"--kube-apiserver %q --kube-tls-server-name kubernetes "+
			"--namespace kube-system "+
			"--set k8sServiceHost=%q --set k8sServicePort=6443 "+
			"%s "+
			"--set operator.replicas=1 "+
			"--set kubeProxyReplacement=true %s\n",
		repoSetup, chartRef, versionFlag, internalServer, domain, cniModeFlags, extraSet,
	)
	backoff := int32(3)
	ttl := int32(600)
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      jobName,
			Namespace: ns,
			Labels: map[string]string{
				labelGroveClusterID: desired.GetClusterId(),
				labelGroveManagedBy: "grove-edgeagent",
			},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoff,
			TTLSecondsAfterFinished: &ttl,
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyOnFailure,
					Containers: []corev1.Container{
						{
							Name:            "helm",
							Image:           cfg.CiliumHelmImage,
							ImagePullPolicy: corev1.PullIfNotPresent,
							Command:         []string{"/bin/sh", "-c", script},
							VolumeMounts: []corev1.VolumeMount{
								{Name: "tenant-kubeconfig", MountPath: "/etc/tenant", ReadOnly: true},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "tenant-kubeconfig",
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{SecretName: adminSecretName},
							},
						},
					},
				},
			},
		},
	}
	_, _ = k.seedKube.BatchV1().Jobs(ns).Create(ctx, job, metav1.CreateOptions{})
}

const cloudProviderUninitializedTaint = "node.cloudprovider.kubernetes.io/uninitialized"

// reconcileUninitializedNodes performs Seed-side Cloud Controller Manager node initialization for
// kubelet --cloud-provider=external nodes: it verifies the backing Compute VM via central
var ciliumDeviceTokenRe = regexp.MustCompile(`^!?[a-zA-Z0-9._-]+\+?$`)

// normalizeCiliumDevices parses comma- or space-separated Cilium device filter tokens
// (supporting exact names, '+' prefix wildcards, and '!' exclusions) and returns a
// space-separated string safe to pass to Helm --set-string. Any invalid token rejects the
// entire value fail-closed.
func normalizeCiliumDevices(raw string) string {
	tokens := strings.FieldsFunc(strings.TrimSpace(raw), func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	if len(tokens) == 0 {
		return ""
	}
	for _, tok := range tokens {
		if !ciliumDeviceTokenRe.MatchString(tok) {
			return ""
		}
	}
	return strings.Join(tokens, " ")
}

// buildCiliumCNIModeHelmFlags builds Cilium Helm --set flags for either cilium_overlay (VXLAN cluster-pool)
// or cilium_eni (VPC-native Pod IP routing backed by Compute OVN static routes + eBPF ip-masq-agent).
func buildCiliumCNIModeHelmFlags(desired *edgev1.DesiredCluster, podCIDR string) string {
	if desired == nil || desired.GetCniType() != typev1.CniType_CNI_TYPE_CILIUM_ENI {
		return fmt.Sprintf("--set ipam.operator.clusterPoolIPv4PodCIDRList[0]=%q", podCIDR)
	}
	parts := []string{
		"--set routingMode=native",
		fmt.Sprintf("--set ipv4NativeRoutingCIDR=%q", podCIDR),
		"--set autoDirectNodeRoutes=false",
		"--set ipam.mode=kubernetes",
		"--set k8s.requireIPv4PodCIDR=true",
		"--set enableIPv4Masquerade=true",
		"--set bpf.masquerade=true",
		"--set ipMasqAgent.enabled=true",
		fmt.Sprintf("--set 'ipMasqAgent.config.nonMasqueradeCIDRs[0]=%s'", podCIDR),
	}
	if vpcCIDR := strings.TrimSpace(desired.GetVpcCidr()); vpcCIDR != "" {
		if pfx, err := netip.ParsePrefix(vpcCIDR); err == nil && pfx.Addr().Is4() {
			parts = append(parts, fmt.Sprintf("--set 'ipMasqAgent.config.nonMasqueradeCIDRs[1]=%s'", pfx.Masked().String()))
		}
	}
	return strings.Join(parts, " ")
}

// reconcileUninitializedNodes ensures newly joined worker nodes receive their authoritative VPC IP,
// delegated PodCIDR (in cilium_eni mode), topology/instance labels, and providerID before clearing
// the node.cloudprovider.kubernetes.io/uninitialized taint so CoreDNS and user workloads can schedule.
func (k *KamajiDriver) reconcileUninitializedNodes(ctx context.Context, desired *edgev1.DesiredCluster, tClient kubernetes.Interface) {
	if tClient == nil || desired == nil {
		return
	}
	clusterID := strings.TrimSpace(desired.GetClusterId())
	isVPCNative := desired.GetCniType() == typev1.CniType_CNI_TYPE_CILIUM_ENI
	nodeList, err := tClient.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || len(nodeList.Items) == 0 {
		return
	}
	k.mu.RLock()
	verifier := k.nodeVerifier
	k.mu.RUnlock()

	for i := range nodeList.Items {
		node := nodeList.Items[i].DeepCopy()
		hasUninitialized := false
		filteredTaints := make([]corev1.Taint, 0, len(node.Spec.Taints))
		for _, t := range node.Spec.Taints {
			if t.Key == cloudProviderUninitializedTaint {
				hasUninitialized = true
				continue
			}
			filteredTaints = append(filteredTaints, t)
		}
		currentInternalIP := ""
		for _, addr := range node.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP && strings.TrimSpace(addr.Address) != "" {
				currentInternalIP = strings.TrimSpace(addr.Address)
				break
			}
		}
		hasNodeIDLabel := node.Labels != nil && strings.TrimSpace(node.Labels["grove.leaflow.io/node-id"]) != ""
		needsPodCIDR := isVPCNative && strings.TrimSpace(node.Spec.PodCIDR) == ""
		if !hasUninitialized && currentInternalIP != "" && hasNodeIDLabel && !needsPodCIDR {
			continue
		}
		var verifiedIP string
		var stampedPodCIDR bool
		if node.Labels == nil {
			node.Labels = make(map[string]string)
		}
		if verifier != nil {
			resp, vErr := verifier(ctx, clusterID, node.Name)
			if vErr != nil || resp == nil || !resp.GetExists() {
				continue
			}
			verifiedIP = strings.TrimSpace(resp.GetVpcIp())
			if r := strings.TrimSpace(resp.GetRegionCode()); r != "" {
				node.Labels["topology.kubernetes.io/region"] = r
			}
			if z := strings.TrimSpace(resp.GetAvailabilityZoneCode()); z != "" {
				node.Labels["topology.kubernetes.io/zone"] = z
			}
			if st := strings.TrimSpace(resp.GetNodeSpecName()); st != "" {
				node.Labels["node.kubernetes.io/instance-type"] = st
			}
			if nid := strings.TrimSpace(resp.GetNodeId()); nid != "" {
				node.Labels["grove.leaflow.io/node-id"] = nid
			}
			if strings.TrimSpace(node.Spec.ProviderID) == "" && strings.TrimSpace(resp.GetProviderId()) != "" {
				node.Spec.ProviderID = strings.TrimSpace(resp.GetProviderId())
			}
			if needsPodCIDR {
				if pcidr := strings.TrimSpace(resp.GetPodCidr()); pcidr != "" {
					node.Spec.PodCIDR = pcidr
					node.Spec.PodCIDRs = []string{pcidr}
					stampedPodCIDR = true
				}
			}
		}
		// In cilium_eni mode, never strip the uninitialized taint before PodCIDR is stamped onto the Node.
		canClearUninitialized := hasUninitialized && (!needsPodCIDR || stampedPodCIDR)
		if canClearUninitialized || !hasNodeIDLabel || stampedPodCIDR {
			if canClearUninitialized {
				node.Spec.Taints = filteredTaints
			}
			updated, uErr := tClient.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{})
			if uErr != nil && apierrors.IsConflict(uErr) {
				if fresh, gErr := tClient.CoreV1().Nodes().Get(ctx, node.Name, metav1.GetOptions{}); gErr == nil && fresh != nil {
					if fresh.Labels == nil {
						fresh.Labels = make(map[string]string)
					}
					for k, v := range node.Labels {
						fresh.Labels[k] = v
					}
					if fresh.Spec.ProviderID == "" && node.Spec.ProviderID != "" {
						fresh.Spec.ProviderID = node.Spec.ProviderID
					}
					if strings.TrimSpace(fresh.Spec.PodCIDR) == "" && strings.TrimSpace(node.Spec.PodCIDR) != "" {
						fresh.Spec.PodCIDR = node.Spec.PodCIDR
						fresh.Spec.PodCIDRs = append([]string(nil), node.Spec.PodCIDRs...)
					}
					if canClearUninitialized {
						kept := make([]corev1.Taint, 0, len(fresh.Spec.Taints))
						for _, t := range fresh.Spec.Taints {
							if t.Key != "node.cloudprovider.kubernetes.io/uninitialized" {
								kept = append(kept, t)
							}
						}
						fresh.Spec.Taints = kept
					}
					if retryUpd, rErr := tClient.CoreV1().Nodes().Update(ctx, fresh, metav1.UpdateOptions{}); rErr == nil && retryUpd != nil {
						updated = retryUpd
						uErr = nil
					}
				}
			}
			if uErr == nil && updated != nil {
				node = updated
			}
		}
		if verifiedIP != "" && currentInternalIP != verifiedIP {
			addrs := make([]corev1.NodeAddress, 0, len(node.Status.Addresses)+1)
			addrs = append(addrs, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: verifiedIP})
			hasHost := false
			for _, a := range node.Status.Addresses {
				if a.Type == corev1.NodeInternalIP {
					continue
				}
				if a.Type == corev1.NodeHostName {
					hasHost = true
				}
				addrs = append(addrs, a)
			}
			if !hasHost {
				addrs = append(addrs, corev1.NodeAddress{Type: corev1.NodeHostName, Address: node.Name})
			}
			node.Status.Addresses = addrs
			_, _ = tClient.CoreV1().Nodes().UpdateStatus(ctx, node, metav1.UpdateOptions{})
		}
	}
}
