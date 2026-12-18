// Package webhook implements the tenant-side MutatingAdmissionWebhook that injects
// projected Kubernetes ServiceAccount tokens and unified Leaflow Workload Identity
// credentials environment variables into Pods opted in via
// iam.leaflow.cloud/workload-identity: "true" on the ServiceAccount or Pod.
package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	AnnotationWorkloadIdentity = "iam.leaflow.cloud/workload-identity"
	AnnotationAudience         = "iam.leaflow.cloud/audience"
	AnnotationTokenExpiration  = "iam.leaflow.cloud/token-expiration"

	DefaultAudience        = "https://auth.grove.leaflow.cloud"
	DefaultTokenExpiration = int64(3600)
	MinTokenExpiration     = int64(600)
	MaxTokenExpiration     = int64(86400)

	VolumeName = "leaflow-iam-token"
	MountPath  = "/var/run/secrets/leaflow.cloud/serviceaccount"
	TokenFile  = MountPath + "/token"

	EnvCredentialsURI           = "LEAFLOW_CREDENTIALS_URI"
	EnvCredentialsAuthTokenFile = "LEAFLOW_CREDENTIALS_AUTH_TOKEN_FILE"

	maxAdmissionBodyBytes = 1 << 20
)

// Config configures the Pod Identity Mutator.
type Config struct {
	CredentialsURL  string
	DefaultAudience string
}

// Mutator handles Kubernetes MutatingAdmissionWebhook requests for Pod creation.
type Mutator struct {
	kube kubernetes.Interface
	cfg  Config
	log  *slog.Logger
}

// NewMutator constructs a Mutator with optional in-cluster Kubernetes client.
func NewMutator(kube kubernetes.Interface, cfg Config, log *slog.Logger) *Mutator {
	cfg.CredentialsURL = strings.TrimSpace(cfg.CredentialsURL)
	if strings.TrimSpace(cfg.DefaultAudience) == "" {
		cfg.DefaultAudience = DefaultAudience
	} else {
		cfg.DefaultAudience = strings.TrimSpace(cfg.DefaultAudience)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Mutator{
		kube: kube,
		cfg:  cfg,
		log:  log,
	}
}

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// ServeHTTP handles POST /mutate AdmissionReview requests.
func (m *Mutator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAdmissionBodyBytes+1))
	if err != nil || len(body) > maxAdmissionBodyBytes {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
		http.Error(w, "invalid AdmissionReview payload", http.StatusBadRequest)
		return
	}
	resp := m.admit(r.Context(), review.Request)
	out := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionv1.SchemeGroupVersion.String(),
			Kind:       "AdmissionReview",
		},
		Response: resp,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (m *Mutator) admit(ctx context.Context, req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	resp := &admissionv1.AdmissionResponse{
		UID:     req.UID,
		Allowed: true,
	}
	if m.cfg.CredentialsURL == "" || len(req.Object.Raw) == 0 {
		return resp
	}
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		m.log.WarnContext(ctx, "failed decoding Pod in AdmissionReview", "error", err)
		return resp
	}
	ns := strings.TrimSpace(pod.Namespace)
	if ns == "" {
		ns = strings.TrimSpace(req.Namespace)
	}
	if ns == "" {
		ns = "default"
	}

	enabled, audience, expSec := m.resolveInjectionTarget(ctx, ns, &pod)
	if !enabled {
		return resp
	}

	ops := m.buildPodPatches(&pod, audience, expSec)
	if len(ops) == 0 {
		return resp
	}
	patchBytes, err := json.Marshal(ops)
	if err != nil {
		m.log.WarnContext(ctx, "failed marshaling JSONPatch for Pod", "error", err)
		return resp
	}
	patchType := admissionv1.PatchTypeJSONPatch
	resp.PatchType = &patchType
	resp.Patch = patchBytes
	return resp
}

func (m *Mutator) resolveInjectionTarget(ctx context.Context, ns string, pod *corev1.Pod) (enabled bool, audience string, expSec int64) {
	audience = m.cfg.DefaultAudience
	expSec = DefaultTokenExpiration

	var ann map[string]string
	saName := strings.TrimSpace(pod.Spec.ServiceAccountName)
	if saName == "" {
		saName = strings.TrimSpace(pod.Spec.DeprecatedServiceAccount)
	}
	if saName == "" {
		saName = "default"
	}
	if m.kube != nil {
		if sa, err := m.kube.CoreV1().ServiceAccounts(ns).Get(ctx, saName, metav1.GetOptions{}); err == nil && sa != nil {
			ann = sa.Annotations
		}
	}
	if ann != nil {
		if parsed, ok := parseBoolAnnotation(ann[AnnotationWorkloadIdentity]); ok {
			enabled = parsed
		}
		if v := strings.TrimSpace(ann[AnnotationAudience]); v != "" {
			audience = v
		}
		if v := strings.TrimSpace(ann[AnnotationTokenExpiration]); v != "" {
			expSec = clampExpiration(v)
		}
	}
	// Pod annotations can explicitly opt in ("true") or opt out ("false"), and override audience/expiration.
	if pod.Annotations != nil {
		if parsed, ok := parseBoolAnnotation(pod.Annotations[AnnotationWorkloadIdentity]); ok {
			enabled = parsed
		}
		if v := strings.TrimSpace(pod.Annotations[AnnotationAudience]); v != "" {
			audience = v
		}
		if v := strings.TrimSpace(pod.Annotations[AnnotationTokenExpiration]); v != "" {
			expSec = clampExpiration(v)
		}
	}
	return enabled, audience, expSec
}

func parseBoolAnnotation(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func clampExpiration(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return DefaultTokenExpiration
	}
	if v < MinTokenExpiration {
		return MinTokenExpiration
	}
	if v > MaxTokenExpiration {
		return MaxTokenExpiration
	}
	return v
}

func (m *Mutator) buildPodPatches(pod *corev1.Pod, audience string, expSec int64) []jsonPatchOp {
	for _, vol := range pod.Spec.Volumes {
		if vol.Name == VolumeName {
			return nil
		}
	}

	var ops []jsonPatchOp
	mode := int32(0o444)
	projVol := corev1.Volume{
		Name: VolumeName,
		VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{
				DefaultMode: &mode,
				Sources: []corev1.VolumeProjection{{
					ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
						Audience:          audience,
						ExpirationSeconds: &expSec,
						Path:              "token",
					},
				}},
			},
		},
	}
	if len(pod.Spec.Volumes) == 0 {
		ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/volumes", Value: []corev1.Volume{projVol}})
	} else {
		ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/volumes/-", Value: projVol})
	}

	desiredEnvs := []corev1.EnvVar{
		{Name: EnvCredentialsURI, Value: m.cfg.CredentialsURL},
		{Name: EnvCredentialsAuthTokenFile, Value: TokenFile},
	}

	ops = append(ops, patchContainers("initContainers", pod.Spec.InitContainers, desiredEnvs)...)
	ops = append(ops, patchContainers("containers", pod.Spec.Containers, desiredEnvs)...)
	return ops
}

func patchContainers(field string, containers []corev1.Container, desiredEnvs []corev1.EnvVar) []jsonPatchOp {
	var ops []jsonPatchOp
	mount := corev1.VolumeMount{
		Name:      VolumeName,
		MountPath: MountPath,
		ReadOnly:  true,
	}
	for idx, c := range containers {
		base := fmt.Sprintf("/spec/%s/%d", field, idx)

		hasMount := false
		for _, vm := range c.VolumeMounts {
			if vm.Name == VolumeName || vm.MountPath == MountPath {
				hasMount = true
				break
			}
		}
		if !hasMount {
			if len(c.VolumeMounts) == 0 {
				ops = append(ops, jsonPatchOp{Op: "add", Path: base + "/volumeMounts", Value: []corev1.VolumeMount{mount}})
			} else {
				ops = append(ops, jsonPatchOp{Op: "add", Path: base + "/volumeMounts/-", Value: mount})
			}
		}

		existingEnv := make(map[string]struct{}, len(c.Env))
		for _, ev := range c.Env {
			existingEnv[ev.Name] = struct{}{}
		}
		var missing []corev1.EnvVar
		for _, ev := range desiredEnvs {
			if _, ok := existingEnv[ev.Name]; !ok {
				missing = append(missing, ev)
			}
		}
		if len(missing) > 0 {
			if len(c.Env) == 0 {
				ops = append(ops, jsonPatchOp{Op: "add", Path: base + "/env", Value: missing})
			} else {
				for _, ev := range missing {
					ops = append(ops, jsonPatchOp{Op: "add", Path: base + "/env/-", Value: ev})
				}
			}
		}
	}
	return ops
}
