package webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func sendReview(t *testing.T, mutator *Mutator, pod *corev1.Pod) *admissionv1.AdmissionResponse {
	t.Helper()
	rawPod, err := json.Marshal(pod)
	if err != nil {
		t.Fatalf("marshal pod: %v", err)
	}
	review := admissionv1.AdmissionReview{
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID("req-1"),
			Namespace: pod.Namespace,
			Object:    runtime.RawExtension{Raw: rawPod},
		},
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatalf("marshal review: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(body))
	mutator.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	return out.Response
}

func TestMutator_InjectsProjectedTokenAndCredentialsEnvFromServiceAccount(t *testing.T) {
	kube := fake.NewSimpleClientset(&corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "orders-sa",
			Namespace: "prod",
			Annotations: map[string]string{
				AnnotationWorkloadIdentity: "true",
				AnnotationTokenExpiration:  "7200",
			},
		},
	})
	credsURI := "https://auth.grove.leaflow.cloud/auth/v1/clusters/gcls_01test/token"
	mut := NewMutator(kube, Config{
		CredentialsURL: credsURI,
	}, nil)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-0", Namespace: "prod"},
		Spec: corev1.PodSpec{
			ServiceAccountName: "orders-sa",
			InitContainers:     []corev1.Container{{Name: "init", Image: "busybox"}},
			Containers: []corev1.Container{{
				Name:  "app",
				Image: "nginx",
				Env:   []corev1.EnvVar{{Name: "EXISTING", Value: "1"}},
			}},
		},
	}

	resp := sendReview(t, mut, pod)
	if !resp.Allowed {
		t.Fatalf("expected allowed response")
	}
	if resp.PatchType == nil || *resp.PatchType != admissionv1.PatchTypeJSONPatch {
		t.Fatalf("expected JSONPatch response, got %v", resp.PatchType)
	}
	var ops []jsonPatchOp
	if err := json.Unmarshal(resp.Patch, &ops); err != nil {
		t.Fatalf("unmarshal patch: %v", err)
	}
	// Expect: 1 volume add + initContainer (mount + env) + app container (mount + 2 env appends) = 6 ops
	if len(ops) != 6 {
		t.Fatalf("expected 6 patch ops, got %d: %s", len(ops), string(resp.Patch))
	}
	if ops[0].Path != "/spec/volumes" {
		t.Fatalf("expected /spec/volumes, got %s", ops[0].Path)
	}
	patchStr := string(resp.Patch)
	for _, want := range []string{
		DefaultAudience,
		EnvCredentialsURI,
		credsURI,
		EnvCredentialsAuthTokenFile,
		TokenFile,
	} {
		if !strings.Contains(patchStr, want) {
			t.Fatalf("expected patch to contain %q, got %s", want, patchStr)
		}
	}
	if strings.Contains(patchStr, "LEAFLOW_SERVICE_ACCOUNT_ID") || strings.Contains(patchStr, "LEAFLOW_PROJECT_ID") {
		t.Fatalf("patch must not inject legacy IRSA env vars, got %s", patchStr)
	}

	// Verify Pod-level opt-out overrides SA-level opt-in.
	optOutPod := pod.DeepCopy()
	optOutPod.Annotations = map[string]string{AnnotationWorkloadIdentity: "false"}
	respOptOut := sendReview(t, mut, optOutPod)
	if !respOptOut.Allowed || len(respOptOut.Patch) != 0 {
		t.Fatalf("expected pod-level opt-out to produce no-op patch, got %s", string(respOptOut.Patch))
	}

	// Verify already-injected Pod is skipped idempotently.
	pod.Spec.Volumes = []corev1.Volume{{Name: VolumeName}}
	resp2 := sendReview(t, mut, pod)
	if !resp2.Allowed || len(resp2.Patch) != 0 {
		t.Fatalf("expected no-op patch for already-injected pod, got %s", string(resp2.Patch))
	}
}

func TestMutator_SkipsUnannotatedOrUnconfigured(t *testing.T) {
	kube := fake.NewSimpleClientset(&corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "default"},
	})
	mut := NewMutator(kube, Config{
		CredentialsURL: "https://auth.grove.leaflow.cloud/auth/v1/clusters/gcls_01test/token",
	}, nil)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "default"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
		},
	}
	resp := sendReview(t, mut, pod)
	if !resp.Allowed || len(resp.Patch) != 0 {
		t.Fatalf("expected allowed no-op for unannotated SA, got patch=%s", string(resp.Patch))
	}

	// Pod-level opt-in works even when SA is unannotated.
	podOptIn := pod.DeepCopy()
	podOptIn.Annotations = map[string]string{AnnotationWorkloadIdentity: "true"}
	respOptIn := sendReview(t, mut, podOptIn)
	if !respOptIn.Allowed || len(respOptIn.Patch) == 0 {
		t.Fatalf("expected patch when pod explicitly opts in")
	}

	// Missing CredentialsURL skips cleanly.
	unconfigured := NewMutator(kube, Config{}, nil)
	respUnconf := sendReview(t, unconfigured, podOptIn)
	if !respUnconf.Allowed || len(respUnconf.Patch) != 0 {
		t.Fatalf("expected no-op when credentials URL is empty, got %s", string(respUnconf.Patch))
	}
}
