package driver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

func TestReconcileAccessEntryRBACCreateUpdateAndImmediateRevoke(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tClient := fake.NewSimpleClientset()

	// 1. Reconcile one cluster_view entry + one namespace_edit entry across two namespaces.
	entries := []*edgev1.DesiredAccessEntry{
		{
			EntryId:       "gacc_01m9z000000000000000000001",
			PrincipalType: "user",
			PrincipalId:   "11111111-1111-7111-8111-111111111111",
			AccessRole:    "cluster_view",
			RbacGroup:     "grove:access:gacc_01m9z000000000000000000001:gen1",
		},
		{
			EntryId:       "gacc_01m9z000000000000000000002",
			PrincipalType: "service_account",
			PrincipalId:   "22222222-2222-7222-8222-222222222222",
			AccessRole:    "namespace_edit",
			Namespaces:    []string{"team-a", "team-b"},
			RbacGroup:     "grove:access:gacc_01m9z000000000000000000002:gen1",
		},
	}
	require.NoError(t, reconcileAccessEntryRBAC(ctx, tClient, entries, 1))

	crbs, err := tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, crbs.Items, 1)
	require.Equal(t, "view", crbs.Items[0].RoleRef.Name)
	require.Equal(t, "grove:access:gacc_01m9z000000000000000000001:gen1", crbs.Items[0].Subjects[0].Name)

	rbs, err := tClient.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, rbs.Items, 2)

	// 2. Downgrade entry 2 to only team-a and role namespace_view; remove entry 1 -> entry 1 CRB and team-b RB must be purged immediately!
	updated := []*edgev1.DesiredAccessEntry{
		{
			EntryId:       "gacc_01m9z000000000000000000002",
			PrincipalType: "service_account",
			PrincipalId:   "22222222-2222-7222-8222-222222222222",
			AccessRole:    "namespace_view",
			Namespaces:    []string{"team-a"},
			RbacGroup:     "grove:access:gacc_01m9z000000000000000000002:gen1",
		},
	}
	require.NoError(t, reconcileAccessEntryRBAC(ctx, tClient, updated, 1))

	crbs, err = tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Empty(t, crbs.Items, "deleted access entry CRB must be immediately revoked")

	rbs, err = tClient.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, rbs.Items, 1)
	require.Equal(t, "team-a", rbs.Items[0].Namespace)
	require.Equal(t, "view", rbs.Items[0].RoleRef.Name)

	// 3. Test built-in role binding + credential rotation purge.
	require.NoError(t, reconcileSingleRoleRBAC(ctx, tClient, "cluster_view", "grove:role:cluster_view:gen1", nil, 1))
	require.NoError(t, purgeStaleRoleBindings(ctx, tClient, 2))
	crbs, err = tClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	require.NoError(t, err)
	require.Empty(t, crbs.Items, "gen1 role binding must be purged when credential generation rotates to gen2")
}
