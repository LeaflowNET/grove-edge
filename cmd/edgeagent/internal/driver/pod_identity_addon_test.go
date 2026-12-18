package driver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

func TestKamajiTCP_OIDCExtraArgsAndMatch(t *testing.T) {
	desiredNoOIDC := &edgev1.DesiredCluster{
		ClusterId:         "gcls_01test",
		DesiredGeneration: 1,
		KubernetesVersion: "1.37.4",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/12",
		ApiServerDomain:   "gcls-01test.k8s.test",
	}
	tcpNoOIDC := buildKamajiTCPUnstructured("grove-gcls-01test", desiredNoOIDC, "10.200.0.10")
	args, found, _ := unstructured.NestedStringSlice(tcpNoOIDC.Object, "spec", "controlPlane", "deployment", "extraArgs", "apiServer")
	if found || len(args) != 0 {
		t.Fatalf("expected no apiServer extraArgs when OidcIssuerUrl empty, got %v", args)
	}

	desiredWithOIDC := &edgev1.DesiredCluster{
		ClusterId:         "gcls_01test",
		DesiredGeneration: 1,
		KubernetesVersion: "1.37.4",
		PodCidr:           "10.244.0.0/16",
		ServiceCidr:       "10.96.0.0/12",
		ApiServerDomain:   "gcls-01test.k8s.test",
		OidcIssuerUrl:     "https://oidc.grove.leaflow.cloud/clusters/gcls_01test",
	}
	tcpWithOIDC := buildKamajiTCPUnstructured("grove-gcls-01test", desiredWithOIDC, "10.200.0.10")
	args, found, _ = unstructured.NestedStringSlice(tcpWithOIDC.Object, "spec", "controlPlane", "deployment", "extraArgs", "apiServer")
	if !found || len(args) != 3 {
		t.Fatalf("expected 3 apiServer extraArgs for OIDC, got %v", args)
	}
	if args[0] != "--service-account-issuer=https://oidc.grove.leaflow.cloud/clusters/gcls_01test" {
		t.Fatalf("unexpected issuer flag: %s", args[0])
	}
	if args[2] != "--service-account-jwks-uri=https://oidc.grove.leaflow.cloud/clusters/gcls_01test/jwks.json" {
		t.Fatalf("unexpected jwks flag: %s", args[2])
	}
	if kamajiTCPMatchesDesired(tcpNoOIDC, tcpWithOIDC) {
		t.Fatalf("expected kamajiTCPMatchesDesired to detect extraArgs.apiServer change")
	}
	if !kamajiTCPMatchesDesired(tcpWithOIDC, tcpWithOIDC) {
		t.Fatalf("expected identical TCP to match")
	}
}

func TestReconcileTenantPodIdentityWebhook(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewSimpleClientset()
	desired := &edgev1.DesiredCluster{
		ClusterId:                 "gcls_01test",
		OidcIssuerUrl:             "https://oidc.grove.leaflow.cloud/clusters/gcls_01test",
		PodIdentityCredentialsUrl: "https://auth.grove.leaflow.cloud/auth/v1/clusters/gcls_01test/token",
		PodIdentityAudience:       "https://auth.grove.leaflow.cloud",
	}
	cfg := SeedAddonConfig{
		PodIdentityWebhookImage: "registry.test/grove-podidentity:v2.0.0",
	}

	if err := reconcileTenantPodIdentityWebhook(ctx, kube, desired, cfg, false); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	if err := reconcileTenantPodIdentityWebhook(ctx, kube, desired, cfg, false); err != nil {
		t.Fatalf("second idempotent reconcile failed: %v", err)
	}

	dep, err := kube.AppsV1().Deployments("kube-system").Get(ctx, podIdentityWebhookName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected webhook deployment: %v", err)
	}
	if *dep.Spec.Replicas != 1 {
		t.Fatalf("expected 1 replica, got %d", *dep.Spec.Replicas)
	}
	wantArgs := []string{
		"--listen=:8443",
		"--tls-cert=/tls/tls.crt",
		"--tls-key=/tls/tls.key",
		"--credentials-url=https://auth.grove.leaflow.cloud/auth/v1/clusters/gcls_01test/token",
		"--audience=https://auth.grove.leaflow.cloud",
	}
	gotArgs := dep.Spec.Template.Spec.Containers[0].Args
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("unexpected webhook args: got %v want %v", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("arg[%d] mismatch: got %q want %q", i, gotArgs[i], wantArgs[i])
		}
	}

	// Updating credentials URL / HA tier updates the existing Deployment spec cleanly.
	desired.PodIdentityCredentialsUrl = "https://auth.staging.grove.leaflow.cloud/auth/v1/clusters/gcls_01test/token"
	if err := reconcileTenantPodIdentityWebhook(ctx, kube, desired, cfg, true); err != nil {
		t.Fatalf("third reconcile after config change failed: %v", err)
	}
	depUpdated, err := kube.AppsV1().Deployments("kube-system").Get(ctx, podIdentityWebhookName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get updated deployment: %v", err)
	}
	if *depUpdated.Spec.Replicas != 2 {
		t.Fatalf("expected 2 replicas for HA, got %d", *depUpdated.Spec.Replicas)
	}
	if depUpdated.Spec.Template.Spec.Containers[0].Args[3] != "--credentials-url="+desired.PodIdentityCredentialsUrl {
		t.Fatalf("expected updated credentials-url arg, got %v", depUpdated.Spec.Template.Spec.Containers[0].Args)
	}

	sec, err := kube.CoreV1().Secrets("kube-system").Get(ctx, podIdentityTLSSecretName, metav1.GetOptions{})
	if err != nil || len(sec.Data["ca.crt"]) == 0 || len(sec.Data["tls.crt"]) == 0 {
		t.Fatalf("expected TLS secret populated, err=%v", err)
	}
	mwc, err := kube.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, podIdentityWebhookName, metav1.GetOptions{})
	if err != nil || len(mwc.Webhooks) != 1 || len(mwc.Webhooks[0].ClientConfig.CABundle) == 0 {
		t.Fatalf("expected MutatingWebhookConfiguration with caBundle, err=%v", err)
	}
	if string(mwc.Webhooks[0].ClientConfig.CABundle) != string(sec.Data["ca.crt"]) {
		t.Fatalf("caBundle mismatch between Secret and MutatingWebhookConfiguration")
	}
}

func TestBuildJWKSFromPublicKeyPEM(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pkix pub: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	raw, err := buildJWKSFromPublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("buildJWKSFromPublicKeyPEM failed: %v", err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0]["kty"] != "RSA" || doc.Keys[0]["alg"] != "RS256" || doc.Keys[0]["kid"] == "" {
		t.Fatalf("unexpected jwks payload: %s", raw)
	}
}
