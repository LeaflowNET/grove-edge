package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

const (
	labelGroveAccessEntry   = "grove.leaflow.io/access-entry"
	labelGroveAccessEntryID = "grove.leaflow.io/access-entry-id"
	labelGroveRoleBinding   = "grove.leaflow.io/role-binding"
)

func k8sClusterRoleForAccessRole(accessRole string) (clusterRoleName string, namespaceScoped bool, ok bool) {
	switch strings.TrimSpace(accessRole) {
	case "cluster_admin":
		return "cluster-admin", false, true
	case "cluster_edit":
		return "edit", false, true
	case "cluster_view":
		return "view", false, true
	case "namespace_admin":
		return "admin", true, true
	case "namespace_edit":
		return "edit", true, true
	case "namespace_view":
		return "view", true, true
	default:
		return "", false, false
	}
}

func sanitizeBindingName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 120 {
		sum := sha256.Sum256([]byte(out))
		out = out[:100] + "-" + hex.EncodeToString(sum[:6])
	}
	return out
}

// reconcileAccessEntryRBAC synchronizes desired IAM-to-RBAC access entries into ClusterRoleBindings
// and namespace-scoped RoleBindings on the tenant cluster, and immediately prunes removed or
// stale-generation bindings so revoked principals lose Kubernetes access immediately.
func reconcileAccessEntryRBAC(ctx context.Context, tClient kubernetes.Interface, entries []*edgev1.DesiredAccessEntry, currentGen int64) error {
	if tClient == nil {
		return nil
	}
	gen := max(currentGen, 1)
	desiredCRBs := make(map[string]struct{})
	desiredRBs := make(map[string]struct{}) // key: "<ns>/<name>"

	for _, e := range entries {
		if e == nil {
			continue
		}
		entryID := strings.TrimSpace(e.GetEntryId())
		groupName := strings.TrimSpace(e.GetRbacGroup())
		roleRefName, nsScoped, valid := k8sClusterRoleForAccessRole(e.GetAccessRole())
		if entryID == "" || groupName == "" || !valid {
			continue
		}
		bindingName := sanitizeBindingName(fmt.Sprintf("grove-access-%s-gen%d", entryID, gen))
		labels := map[string]string{
			labelGroveManagedBy:     "grove-edgeagent",
			labelGroveAccessEntry:   "true",
			labelGroveAccessEntryID: sanitizeBindingName(entryID),
			labelGroveCredentialGen: strconv.FormatInt(gen, 10),
		}
		subject := rbacv1.Subject{
			Kind:     rbacv1.GroupKind,
			APIGroup: rbacv1.GroupName,
			Name:     groupName,
		}
		roleRef := rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     roleRefName,
		}

		if !nsScoped {
			desiredCRBs[bindingName] = struct{}{}
			if err := upsertManagedClusterRoleBinding(ctx, tClient, bindingName, labels, subject, roleRef); err != nil {
				return err
			}
		} else {
			for _, rawNS := range e.GetNamespaces() {
				ns := strings.TrimSpace(rawNS)
				if ns == "" {
					continue
				}
				desiredRBs[ns+"/"+bindingName] = struct{}{}
				if err := ensureNamespaceExists(ctx, tClient, ns); err != nil {
					return err
				}
				if err := upsertManagedRoleBinding(ctx, tClient, ns, bindingName, labels, subject, roleRef); err != nil {
					return err
				}
			}
		}
	}

	// Prune any managed access-entry ClusterRoleBindings no longer desired or from older generations.
	crbList, crbErr := tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s,%s=true", labelGroveManagedBy, "grove-edgeagent", labelGroveAccessEntry),
	})
	if crbErr != nil {
		return fmt.Errorf("list managed access ClusterRoleBindings: %w", crbErr)
	}
	for _, item := range crbList.Items {
		if _, keep := desiredCRBs[item.Name]; keep {
			continue
		}
		if delErr := tClient.RbacV1().ClusterRoleBindings().Delete(ctx, item.Name, metav1.DeleteOptions{}); delErr != nil && !apierrors.IsNotFound(delErr) {
			return fmt.Errorf("delete stale access ClusterRoleBinding %s: %w", item.Name, delErr)
		}
	}

	// Prune any managed access-entry RoleBindings across all namespaces no longer desired or from older generations.
	rbList, rbErr := tClient.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s,%s=true", labelGroveManagedBy, "grove-edgeagent", labelGroveAccessEntry),
	})
	if rbErr != nil {
		return fmt.Errorf("list managed access RoleBindings: %w", rbErr)
	}
	for _, item := range rbList.Items {
		if _, keep := desiredRBs[item.Namespace+"/"+item.Name]; keep {
			continue
		}
		if delErr := tClient.RbacV1().RoleBindings(item.Namespace).Delete(ctx, item.Name, metav1.DeleteOptions{}); delErr != nil && !apierrors.IsNotFound(delErr) {
			return fmt.Errorf("delete stale access RoleBinding %s/%s: %w", item.Namespace, item.Name, delErr)
		}
	}
	return nil
}

// reconcileSingleRoleRBAC ensures the exact RBAC binding for a newly issued least-privilege kubeconfig
// exists immediately before returning the kubeconfig to the caller.
func reconcileSingleRoleRBAC(ctx context.Context, tClient kubernetes.Interface, accessRole, rbacGroup string, namespaces []string, currentGen int64) error {
	if tClient == nil {
		return nil
	}
	roleRefName, nsScoped, valid := k8sClusterRoleForAccessRole(accessRole)
	if !valid || strings.TrimSpace(rbacGroup) == "" {
		return fmt.Errorf("invalid access role %q or rbac group %q", accessRole, rbacGroup)
	}
	gen := max(currentGen, 1)
	isExplicitEntry := strings.HasPrefix(rbacGroup, "grove:access:")
	bindingName := sanitizeBindingName(strings.ReplaceAll(rbacGroup, ":", "-"))
	labels := map[string]string{
		labelGroveManagedBy:     "grove-edgeagent",
		labelGroveCredentialGen: strconv.FormatInt(gen, 10),
	}
	if isExplicitEntry {
		labels[labelGroveAccessEntry] = "true"
		parts := strings.Split(rbacGroup, ":")
		if len(parts) >= 3 {
			labels[labelGroveAccessEntryID] = sanitizeBindingName(parts[2])
		}
	} else {
		labels[labelGroveRoleBinding] = "true"
	}
	subject := rbacv1.Subject{
		Kind:     rbacv1.GroupKind,
		APIGroup: rbacv1.GroupName,
		Name:     rbacGroup,
	}
	roleRef := rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     "ClusterRole",
		Name:     roleRefName,
	}
	if !nsScoped {
		return upsertManagedClusterRoleBinding(ctx, tClient, bindingName, labels, subject, roleRef)
	}
	for _, rawNS := range namespaces {
		ns := strings.TrimSpace(rawNS)
		if ns == "" {
			continue
		}
		if err := ensureNamespaceExists(ctx, tClient, ns); err != nil {
			return err
		}
		if err := upsertManagedRoleBinding(ctx, tClient, ns, bindingName, labels, subject, roleRef); err != nil {
			return err
		}
	}
	return nil
}

// purgeStaleRoleBindings deletes older-generation built-in role bindings (< currentGen) on credential rotation.
func purgeStaleRoleBindings(ctx context.Context, tClient kubernetes.Interface, currentGen int64) error {
	if tClient == nil {
		return nil
	}
	gen := max(currentGen, 1)
	sel := fmt.Sprintf("%s=%s,%s=true", labelGroveManagedBy, "grove-edgeagent", labelGroveRoleBinding)
	if crbs, err := tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{LabelSelector: sel}); err == nil {
		for _, item := range crbs.Items {
			itemGen, pErr := strconv.ParseInt(item.Labels[labelGroveCredentialGen], 10, 64)
			if pErr != nil || itemGen < gen {
				_ = tClient.RbacV1().ClusterRoleBindings().Delete(ctx, item.Name, metav1.DeleteOptions{})
			}
		}
	}
	if rbs, err := tClient.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{LabelSelector: sel}); err == nil {
		for _, item := range rbs.Items {
			itemGen, pErr := strconv.ParseInt(item.Labels[labelGroveCredentialGen], 10, 64)
			if pErr != nil || itemGen < gen {
				_ = tClient.RbacV1().RoleBindings(item.Namespace).Delete(ctx, item.Name, metav1.DeleteOptions{})
			}
		}
	}
	return nil
}

func ensureNamespaceExists(ctx context.Context, tClient kubernetes.Interface, ns string) error {
	if _, err := tClient.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		if _, cErr := tClient.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return fmt.Errorf("create namespace %s: %w", ns, cErr)
		}
	} else if err != nil {
		return fmt.Errorf("get namespace %s: %w", ns, err)
	}
	return nil
}

func upsertManagedClusterRoleBinding(ctx context.Context, tClient kubernetes.Interface, name string, labels map[string]string, subject rbacv1.Subject, roleRef rbacv1.RoleRef) error {
	desired := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Subjects:   []rbacv1.Subject{subject},
		RoleRef:    roleRef,
	}
	existing, err := tClient.RbacV1().ClusterRoleBindings().Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, cErr := tClient.RbacV1().ClusterRoleBindings().Create(ctx, desired, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return fmt.Errorf("create ClusterRoleBinding %s: %w", name, cErr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("get ClusterRoleBinding %s: %w", name, err)
	}
	if existing.RoleRef == desired.RoleRef && slices.Equal(existing.Subjects, desired.Subjects) &&
		existing.Labels[labelGroveCredentialGen] == labels[labelGroveCredentialGen] {
		return nil
	}
	// RoleRef is immutable in Kubernetes RBAC; recreate cleanly when roleRef changed.
	if existing.RoleRef != desired.RoleRef {
		_ = tClient.RbacV1().ClusterRoleBindings().Delete(ctx, name, metav1.DeleteOptions{})
		if _, cErr := tClient.RbacV1().ClusterRoleBindings().Create(ctx, desired, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return fmt.Errorf("recreate ClusterRoleBinding %s: %w", name, cErr)
		}
		return nil
	}
	desired.ResourceVersion = existing.ResourceVersion
	if _, uErr := tClient.RbacV1().ClusterRoleBindings().Update(ctx, desired, metav1.UpdateOptions{}); uErr != nil {
		return fmt.Errorf("update ClusterRoleBinding %s: %w", name, uErr)
	}
	return nil
}

func upsertManagedRoleBinding(ctx context.Context, tClient kubernetes.Interface, ns, name string, labels map[string]string, subject rbacv1.Subject, roleRef rbacv1.RoleRef) error {
	desired := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Subjects:   []rbacv1.Subject{subject},
		RoleRef:    roleRef,
	}
	existing, err := tClient.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, cErr := tClient.RbacV1().RoleBindings(ns).Create(ctx, desired, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return fmt.Errorf("create RoleBinding %s/%s: %w", ns, name, cErr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("get RoleBinding %s/%s: %w", ns, name, err)
	}
	if existing.RoleRef == desired.RoleRef && slices.Equal(existing.Subjects, desired.Subjects) &&
		existing.Labels[labelGroveCredentialGen] == labels[labelGroveCredentialGen] {
		return nil
	}
	if existing.RoleRef != desired.RoleRef {
		_ = tClient.RbacV1().RoleBindings(ns).Delete(ctx, name, metav1.DeleteOptions{})
		if _, cErr := tClient.RbacV1().RoleBindings(ns).Create(ctx, desired, metav1.CreateOptions{}); cErr != nil && !apierrors.IsAlreadyExists(cErr) {
			return fmt.Errorf("recreate RoleBinding %s/%s: %w", ns, name, cErr)
		}
		return nil
	}
	desired.ResourceVersion = existing.ResourceVersion
	if _, uErr := tClient.RbacV1().RoleBindings(ns).Update(ctx, desired, metav1.UpdateOptions{}); uErr != nil {
		return fmt.Errorf("update RoleBinding %s/%s: %w", ns, name, uErr)
	}
	return nil
}
