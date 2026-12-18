package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestMutator_InjectsProjectedTokenAndEnvFromServiceAccount(t *testing.T) {
	kube := fake.NewSimpleClientset(&corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "orders-sa",
			Namespace: "prod",
			Annotations: map[string]string{
				AnnotationServiceAccountID: "019a0000-0000-7000-8000-000000000001",
				AnnotationTokenExpiration:  "7200",
			},
		},
	})
	mut := NewMutator(kube, Config{
		ProjectID:        "019a0000-0000-7000-8000-000000000099",
		TokenExchangeURL: "https://account.leaflow.cloud/api/v1/oauth/token",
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
	// Expect: 1 volume add + initContainer (mount + env) + app container (mount + 4 env appends)
	if len(ops) != 8 {
		t.Fatalf("expected 8 patch ops, got %d: %s", len(ops), string(resp.Patch))
	}
	if ops[0].Path != "/spec/volumes" {
		t.Fatalf("expected /spec/volumes, got %s", ops[0].Path)
	}

	// Verify already-injected Pod is skipped idempotently.
	pod.Spec.Volumes = []corev1.Volume{{Name: VolumeName}}
	resp2 := sendReview(t, mut, pod)
	if !resp2.Allowed || len(resp2.Patch) != 0 {
		t.Fatalf("expected no-op patch for already-injected pod, got %s", string(resp2.Patch))
	}
}

func TestMutator_SkipsUnannotatedServiceAccount(t *testing.T) {
	kube := fake.NewSimpleClientset(&corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "default"},
	})
	mut := NewMutator(kube, Config{ProjectID: "proj-1"}, nil)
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
	_ = context.Background()
}
