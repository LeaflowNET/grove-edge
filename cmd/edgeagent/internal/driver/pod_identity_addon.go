package driver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

const (
	podIdentityWebhookName      = "grove-pod-identity-webhook"
	podIdentityTLSSecretName    = "grove-pod-identity-webhook-tls"
	podIdentityWebhookNamespace = "kube-system"
)

// reconcileTenantPodIdentityWebhook reconciles a credential-free MutatingAdmissionWebhook inside
// the tenant's kube-system namespace so pods opted into Workload Identity
// (iam.leaflow.cloud/workload-identity: "true") automatically receive projected ServiceAccount
// tokens and LEAFLOW_CREDENTIALS_URI / LEAFLOW_CREDENTIALS_AUTH_TOKEN_FILE env vars.
func reconcileTenantPodIdentityWebhook(
	ctx context.Context,
	tClient kubernetes.Interface,
	desired *edgev1.DesiredCluster,
	cfg SeedAddonConfig,
	isHA bool,
) error {
	if tClient == nil || desired == nil || strings.TrimSpace(cfg.PodIdentityWebhookImage) == "" || strings.TrimSpace(desired.GetPodIdentityCredentialsUrl()) == "" {
		return nil
	}

	// 1. ServiceAccount + read-only ClusterRole (serviceaccounts get/list/watch ONLY).
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podIdentityWebhookName,
			Namespace: podIdentityWebhookNamespace,
			Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
	}
	if _, err := tClient.CoreV1().ServiceAccounts(podIdentityWebhookNamespace).Get(ctx, sa.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, cErr := tClient.CoreV1().ServiceAccounts(podIdentityWebhookNamespace).Create(ctx, sa, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	}

	cr := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:   podIdentityWebhookName,
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""},
			Resources: []string{"serviceaccounts"},
			Verbs:     []string{"get", "list", "watch"},
		}},
	}
	if existing, err := tClient.RbacV1().ClusterRoles().Get(ctx, cr.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, cErr := tClient.RbacV1().ClusterRoles().Create(ctx, cr, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	} else if err == nil {
		cr.ResourceVersion = existing.ResourceVersion
		_, _ = tClient.RbacV1().ClusterRoles().Update(ctx, cr, metav1.UpdateOptions{})
	}

	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   podIdentityWebhookName,
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     podIdentityWebhookName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      podIdentityWebhookName,
			Namespace: podIdentityWebhookNamespace,
		}},
	}
	if _, err := tClient.RbacV1().ClusterRoleBindings().Get(ctx, crb.Name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, cErr := tClient.RbacV1().ClusterRoleBindings().Create(ctx, crb, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	}

	// 2. Self-signed TLS Secret (created once and reused so caBundle stays stable).
	caBundle, err := reconcilePodIdentityTLSSecret(ctx, tClient)
	if err != nil {
		return err
	}

	// 3. Deployment.
	replicas := int32(1)
	if isHA {
		replicas = 2
	}
	args := []string{
		"--listen=:8443",
		"--tls-cert=/tls/tls.crt",
		"--tls-key=/tls/tls.key",
		"--credentials-url=" + strings.TrimSpace(desired.GetPodIdentityCredentialsUrl()),
	}
	if aud := strings.TrimSpace(desired.GetPodIdentityAudience()); aud != "" {
		args = append(args, "--audience="+aud)
	}

	labels := map[string]string{
		"app.kubernetes.io/name": podIdentityWebhookName,
		labelGroveManagedBy:      "grove-edgeagent",
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podIdentityWebhookName,
			Namespace: podIdentityWebhookNamespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": podIdentityWebhookName}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: podIdentityWebhookName,
					Containers: []corev1.Container{{
						Name:            "webhook",
						Image:           strings.TrimSpace(cfg.PodIdentityWebhookImage),
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            args,
						Ports: []corev1.ContainerPort{{
							Name:          "https",
							ContainerPort: 8443,
							Protocol:      corev1.ProtocolTCP,
						}},
						ReadinessProbe: &corev1.Probe{
							ProbeHandler: corev1.ProbeHandler{
								HTTPGet: &corev1.HTTPGetAction{
									Path:   "/healthz",
									Port:   intstr.FromInt32(8443),
									Scheme: corev1.URISchemeHTTPS,
								},
							},
							InitialDelaySeconds: 2,
							PeriodSeconds:       5,
						},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("20m"),
								corev1.ResourceMemory: resource.MustParse("32Mi"),
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("200m"),
								corev1.ResourceMemory: resource.MustParse("128Mi"),
							},
						},
						VolumeMounts: []corev1.VolumeMount{{
							Name:      "tls",
							MountPath: "/tls",
							ReadOnly:  true,
						}},
					}},
					Volumes: []corev1.Volume{{
						Name: "tls",
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{SecretName: podIdentityTLSSecretName},
						},
					}},
				},
			},
		},
	}
	if existing, gErr := tClient.AppsV1().Deployments(podIdentityWebhookNamespace).Get(ctx, dep.Name, metav1.GetOptions{}); apierrors.IsNotFound(gErr) {
		if _, cErr := tClient.AppsV1().Deployments(podIdentityWebhookNamespace).Create(ctx, dep, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	} else if gErr == nil {
		if deploymentSpecDiffers(existing, dep) {
			dep.ResourceVersion = existing.ResourceVersion
			_, _ = tClient.AppsV1().Deployments(podIdentityWebhookNamespace).Update(ctx, dep, metav1.UpdateOptions{})
		}
	}

	// 4. Service :443 -> :8443.
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podIdentityWebhookName,
			Namespace: podIdentityWebhookNamespace,
			Labels:    labels,
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app.kubernetes.io/name": podIdentityWebhookName},
			Ports: []corev1.ServicePort{{
				Name:       "https",
				Port:       443,
				TargetPort: intstr.FromInt32(8443),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
	if _, gErr := tClient.CoreV1().Services(podIdentityWebhookNamespace).Get(ctx, svc.Name, metav1.GetOptions{}); apierrors.IsNotFound(gErr) {
		if _, cErr := tClient.CoreV1().Services(podIdentityWebhookNamespace).Create(ctx, svc, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	}

	// 5. MutatingWebhookConfiguration (fail-open Ignore, excludes kube-system so control addons never deadlock).
	failPolicy := admissionregistrationv1.Ignore
	sideEffects := admissionregistrationv1.SideEffectClassNone
	timeoutSec := int32(5)
	mutatePath := "/mutate"
	svcPort := int32(443)
	mwc := &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name:   podIdentityWebhookName,
			Labels: map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name:                    "pod-identity.grove.leaflow.cloud",
			AdmissionReviewVersions: []string{"v1"},
			SideEffects:             &sideEffects,
			FailurePolicy:           &failPolicy,
			TimeoutSeconds:          &timeoutSec,
			NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      "kubernetes.io/metadata.name",
					Operator: metav1.LabelSelectorOpNotIn,
					Values:   []string{"kube-system", "kube-public", "kube-node-lease"},
				}},
			},
			ClientConfig: admissionregistrationv1.WebhookClientConfig{
				Service: &admissionregistrationv1.ServiceReference{
					Namespace: podIdentityWebhookNamespace,
					Name:      podIdentityWebhookName,
					Path:      &mutatePath,
					Port:      &svcPort,
				},
				CABundle: caBundle,
			},
			Rules: []admissionregistrationv1.RuleWithOperations{{
				Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
				Rule: admissionregistrationv1.Rule{
					APIGroups:   []string{""},
					APIVersions: []string{"v1"},
					Resources:   []string{"pods"},
				},
			}},
		}},
	}
	if existing, gErr := tClient.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, mwc.Name, metav1.GetOptions{}); apierrors.IsNotFound(gErr) {
		if _, cErr := tClient.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, mwc, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return cErr
		}
	} else if gErr == nil {
		if len(existing.Webhooks) == 0 || string(existing.Webhooks[0].ClientConfig.CABundle) != string(caBundle) {
			mwc.ResourceVersion = existing.ResourceVersion
			_, _ = tClient.AdmissionregistrationV1().MutatingWebhookConfigurations().Update(ctx, mwc, metav1.UpdateOptions{})
		}
	}
	return nil
}

func deploymentSpecDiffers(existing, desired *appsv1.Deployment) bool {
	if existing == nil || desired == nil {
		return true
	}
	if existing.Spec.Replicas == nil || desired.Spec.Replicas == nil || *existing.Spec.Replicas != *desired.Spec.Replicas {
		return true
	}
	if len(existing.Spec.Template.Spec.Containers) != 1 || len(desired.Spec.Template.Spec.Containers) != 1 {
		return true
	}
	ec := existing.Spec.Template.Spec.Containers[0]
	dc := desired.Spec.Template.Spec.Containers[0]
	if ec.Image != dc.Image {
		return true
	}
	if strings.Join(ec.Args, "\x00") != strings.Join(dc.Args, "\x00") {
		return true
	}
	return false
}

func reconcilePodIdentityTLSSecret(ctx context.Context, tClient kubernetes.Interface) ([]byte, error) {
	existing, err := tClient.CoreV1().Secrets(podIdentityWebhookNamespace).Get(ctx, podIdentityTLSSecretName, metav1.GetOptions{})
	if err == nil && len(existing.Data["ca.crt"]) > 0 && len(existing.Data["tls.crt"]) > 0 && len(existing.Data["tls.key"]) > 0 {
		return existing.Data["ca.crt"], nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "grove-pod-identity-webhook-ca"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: podIdentityWebhookName},
		DNSNames: []string{
			podIdentityWebhookName,
			fmt.Sprintf("%s.%s.svc", podIdentityWebhookName, podIdentityWebhookNamespace),
			fmt.Sprintf("%s.%s.svc.cluster.local", podIdentityWebhookName, podIdentityWebhookNamespace),
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return nil, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podIdentityTLSSecretName,
			Namespace: podIdentityWebhookNamespace,
			Labels:    map[string]string{labelGroveManagedBy: "grove-edgeagent"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"ca.crt":  caPEM,
			"tls.crt": srvPEM,
			"tls.key": keyPEM,
		},
	}
	if _, cErr := tClient.CoreV1().Secrets(podIdentityWebhookNamespace).Create(ctx, sec, metav1.CreateOptions{}); cErr != nil {
		if apierrors.IsAlreadyExists(cErr) {
			fresh, gErr := tClient.CoreV1().Secrets(podIdentityWebhookNamespace).Get(ctx, podIdentityTLSSecretName, metav1.GetOptions{})
			if gErr != nil {
				return nil, gErr
			}
			return fresh.Data["ca.crt"], nil
		}
		return nil, cErr
	}
	return caPEM, nil
}
