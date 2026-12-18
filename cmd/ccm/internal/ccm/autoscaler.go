package ccm

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	corelisters "k8s.io/client-go/listers/core/v1"
	policylisters "k8s.io/client-go/listers/policy/v1"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	grovetypev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/type/v1"
)

const (
	labelNodePoolName            = "grove.leaflow.io/node-pool"
	annotationSafeToEvict        = "cluster-autoscaler.kubernetes.io/safe-to-evict"
	defaultAutoscalerEvalPeriod  = 15 * time.Second
	defaultUnschedulableGrace    = 15 * time.Second
	defaultScaleDownUtilization  = 0.50
	allocatableHeadroomFactor    = 0.85
)

// Autoscaler evaluates Pending Unschedulable Pods and underutilized worker nodes against
// auto-mode Grove NodePools, invoking Grove central's quota- and billing-guarded autoscaling RPC.
type Autoscaler struct {
	ctrl       *Controller
	nodeLister corelisters.NodeLister
	podLister  corelisters.PodLister
	pdbLister  policylisters.PodDisruptionBudgetLister
	log        *slog.Logger
	now        func() time.Time

	unschedulableGrace time.Duration

	mu            sync.Mutex
	lastScaleUp   map[string]time.Time
	unneededSince map[string]time.Time
}

// NewAutoscaler constructs a Pod-driven cluster autoscaler backed by SharedInformer listers.
func NewAutoscaler(
	ctrl *Controller,
	nodeLister corelisters.NodeLister,
	podLister corelisters.PodLister,
	pdbLister policylisters.PodDisruptionBudgetLister,
	log *slog.Logger,
) *Autoscaler {
	if log == nil {
		log = slog.Default()
	}
	return &Autoscaler{
		ctrl:               ctrl,
		nodeLister:         nodeLister,
		podLister:          podLister,
		pdbLister:          pdbLister,
		log:                log,
		now:                func() time.Time { return time.Now().UTC() },
		unschedulableGrace: defaultUnschedulableGrace,
		lastScaleUp:        make(map[string]time.Time),
		unneededSince:      make(map[string]time.Time),
	}
}

// Run executes the autoscaling reconciliation loop until ctx is cancelled.
func (a *Autoscaler) Run(ctx context.Context, period time.Duration) {
	if period <= 0 {
		period = defaultAutoscalerEvalPeriod
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evalCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			if err := a.ReconcileOnce(evalCtx); err != nil {
				a.log.WarnContext(ctx, "autoscaler reconcile failed", "cluster_id", a.ctrl.clusterID, "error", err)
			}
			cancel()
		}
	}
}

// ReconcileOnce runs a single deterministic scale-up / scale-down evaluation pass.
func (a *Autoscaler) ReconcileOnce(ctx context.Context) error {
	resp, err := a.ctrl.ListAutoscalablePools(ctx)
	if err != nil {
		return err
	}
	pools := resp.GetPools()
	if len(pools) == 0 {
		return nil
	}

	now := a.now()
	scaleUpCooldown := time.Duration(max(resp.GetScaleUpCooldownSeconds(), 10)) * time.Second
	scaleDownDelay := time.Duration(max(resp.GetScaleDownDelaySeconds(), 30)) * time.Second

	nodes, err := a.nodeLister.List(labels.Everything())
	if err != nil {
		return err
	}
	pods, err := a.podLister.List(labels.Everything())
	if err != nil {
		return err
	}
	var pdbs []*policyv1.PodDisruptionBudget
	if a.pdbLister != nil {
		pdbs, _ = a.pdbLister.List(labels.Everything())
	}

	// 1. Collect Pods that are Pending and have been Unschedulable past unschedulableGrace.
	unschedulable := collectUnschedulablePods(pods, now, a.unschedulableGrace)

	// 2. Scale-Up pass: match unschedulable pods to eligible auto-mode pools.
	scaledUpPool := make(map[string]bool)
	if len(unschedulable) > 0 {
		poolPending := make(map[string][]*corev1.Pod)
		for _, pod := range unschedulable {
			if target := selectPoolForPod(pod, pools); target != nil {
				poolPending[target.GetNodePoolId()] = append(poolPending[target.GetNodePoolId()], pod)
			}
		}
		for _, pool := range pools {
			pid := pool.GetNodePoolId()
			pendingForPool := poolPending[pid]
			if len(pendingForPool) == 0 {
				continue
			}
			// Never double-scale while pool is already provisioning/scaling nodes.
			if pool.GetStatus() == "scaling" || pool.GetStatus() == "provisioning" || pool.GetStatus() == "upgrading" ||
				pool.GetReadyCount() < pool.GetDesiredCount() || pool.GetCurrentCount() < pool.GetDesiredCount() {
				continue
			}
			if pool.GetDesiredCount() >= pool.GetMaxCount() {
				continue
			}
			a.mu.Lock()
			inCooldown := now.Sub(a.lastScaleUp[pid]) < scaleUpCooldown
			a.mu.Unlock()
			if inCooldown {
				continue
			}

			addCount := computeNodesNeeded(pendingForPool, pool)
			if addCount <= 0 {
				continue
			}
			targetCount := min(pool.GetMaxCount(), pool.GetDesiredCount()+addCount)
			if targetCount <= pool.GetDesiredCount() {
				continue
			}
			reason := fmt.Sprintf("%d unschedulable pending pod(s) matched pool %s", len(pendingForPool), pool.GetName())
			res, reqErr := a.ctrl.RequestAutoScalePool(ctx, pid, targetCount, reason, nil)
			if reqErr != nil {
				a.log.WarnContext(ctx, "autoscaler scale-up request failed", "pool", pool.GetName(), "target", targetCount, "error", reqErr)
				continue
			}
			if res.GetAccepted() {
				a.mu.Lock()
				a.lastScaleUp[pid] = now
				a.mu.Unlock()
				scaledUpPool[pid] = true
				a.log.InfoContext(ctx, "autoscaler triggered scale-up",
					"pool", pool.GetName(), "from", pool.GetDesiredCount(), "to", res.GetEffectiveDesiredCount(), "reason", reason)
			}
		}
	}

	// 3. Scale-Down pass: when a pool has zero pending pods and desired > min, drain & release 1 idle node after scaleDownDelay.
	activeNodesByName := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		activeNodesByName[n.Name] = struct{}{}
	}
	a.pruneUnneededTracker(activeNodesByName)

	podsByNode := groupScheduledPodsByNode(pods)

	for _, pool := range pools {
		pid := pool.GetNodePoolId()
		if scaledUpPool[pid] || hasMatchingPendingPod(unschedulable, pool) {
			a.clearPoolUnneeded(nodes, pool.GetName())
			continue
		}
		if pool.GetDesiredCount() <= pool.GetMinCount() {
			a.clearPoolUnneeded(nodes, pool.GetName())
			continue
		}
		if pool.GetStatus() != "running" || pool.GetReadyCount() != pool.GetDesiredCount() || pool.GetCurrentCount() != pool.GetDesiredCount() {
			continue
		}
		a.mu.Lock()
		recentlyScaledUp := now.Sub(a.lastScaleUp[pid]) < scaleDownDelay
		a.mu.Unlock()
		if recentlyScaledUp {
			continue
		}

		poolNodes := nodesInPool(nodes, pool.GetName())
		if len(poolNodes) <= int(pool.GetMinCount()) {
			continue
		}

		var candidate *corev1.Node
		for _, node := range poolNodes {
			if !isNodeReadyAndSchedulable(node) {
				a.forgetUnneeded(node.Name)
				continue
			}
			nodePods := podsByNode[node.Name]
			if !isNodeUnderutilizedAndSafeToDrain(node, nodePods, poolNodes, podsByNode, pdbs) {
				a.forgetUnneeded(node.Name)
				continue
			}
			since := a.markUnneeded(node.Name, now)
			if now.Sub(since) >= scaleDownDelay {
				candidate = node
				break
			}
		}
		if candidate == nil {
			continue
		}

		targetCount := max(pool.GetMinCount(), pool.GetDesiredCount()-1)
		reason := fmt.Sprintf("node %s underutilized (<50%%) for >= %s", candidate.Name, scaleDownDelay.Round(time.Second))
		res, reqErr := a.ctrl.RequestAutoScalePool(ctx, pid, targetCount, reason, []string{candidate.Name})
		if reqErr != nil {
			a.log.WarnContext(ctx, "autoscaler scale-down request failed", "pool", pool.GetName(), "node", candidate.Name, "error", reqErr)
			continue
		}
		if res.GetAccepted() {
			a.forgetUnneeded(candidate.Name)
			a.log.InfoContext(ctx, "autoscaler triggered scale-down",
				"pool", pool.GetName(), "node", candidate.Name, "from", pool.GetDesiredCount(), "to", res.GetEffectiveDesiredCount())
		}
	}
	return nil
}

func (a *Autoscaler) markUnneeded(nodeName string, now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.unneededSince[nodeName]; ok {
		return existing
	}
	a.unneededSince[nodeName] = now
	return now
}

func (a *Autoscaler) forgetUnneeded(nodeName string) {
	a.mu.Lock()
	delete(a.unneededSince, nodeName)
	a.mu.Unlock()
}

func (a *Autoscaler) clearPoolUnneeded(nodes []*corev1.Node, poolName string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range nodes {
		if n.Labels[labelNodePoolName] == poolName {
			delete(a.unneededSince, n.Name)
		}
	}
}

func (a *Autoscaler) pruneUnneededTracker(active map[string]struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for name := range a.unneededSince {
		if _, ok := active[name]; !ok {
			delete(a.unneededSince, name)
		}
	}
}

func collectUnschedulablePods(pods []*corev1.Pod, now time.Time, grace time.Duration) []*corev1.Pod {
	var out []*corev1.Pod
	for _, pod := range pods {
		if pod == nil || pod.DeletionTimestamp != nil || pod.Spec.NodeName != "" || pod.Status.Phase != corev1.PodPending {
			continue
		}
		if isDaemonSetPod(pod) || isMirrorPod(pod) {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse && cond.Reason == corev1.PodReasonUnschedulable {
				if grace <= 0 || cond.LastTransitionTime.IsZero() || now.Sub(cond.LastTransitionTime.Time) >= grace {
					out = append(out, pod)
				}
				break
			}
		}
	}
	return out
}

func podMatchesPool(pod *corev1.Pod, pool *edgev1.AutoscalableNodePool) bool {
	if pod == nil || pool == nil {
		return false
	}
	// Check nodeSelector against pool labels.
	poolLabels := pool.GetNodeLabels()
	for k, v := range pod.Spec.NodeSelector {
		if poolLabels[k] != v {
			return false
		}
	}
	// Check pool taints against pod tolerations.
	for _, taint := range pool.GetNodeTaints() {
		effect := taintEffectToCore(taint.GetEffect())
		if effect != corev1.TaintEffectNoSchedule && effect != corev1.TaintEffectNoExecute {
			continue
		}
		if !podTolerates(pod.Spec.Tolerations, taint.GetKey(), taint.GetValue(), effect) {
			return false
		}
	}
	// Verify a single node of this pool can actually fit the pod's resource request.
	reqCPU, reqMem := podResourceRequests(pod)
	allocCPU := poolAllocatableCPUMillis(pool)
	allocMem := poolAllocatableMemBytes(pool)
	return reqCPU <= allocCPU && reqMem <= allocMem
}

func selectPoolForPod(pod *corev1.Pod, pools []*edgev1.AutoscalableNodePool) *edgev1.AutoscalableNodePool {
	var best *edgev1.AutoscalableNodePool
	for _, pool := range pools {
		if pool.GetDesiredCount() >= pool.GetMaxCount() {
			continue
		}
		if !podMatchesPool(pod, pool) {
			continue
		}
		// Prefer smallest node spec that fits the pod (least waste), breaking ties by pool name.
		if best == nil ||
			pool.GetNodeVcpus() < best.GetNodeVcpus() ||
			(pool.GetNodeVcpus() == best.GetNodeVcpus() && pool.GetNodeMemoryMib() < best.GetNodeMemoryMib()) ||
			(pool.GetNodeVcpus() == best.GetNodeVcpus() && pool.GetNodeMemoryMib() == best.GetNodeMemoryMib() && pool.GetName() < best.GetName()) {
			best = pool
		}
	}
	return best
}

func hasMatchingPendingPod(pods []*corev1.Pod, pool *edgev1.AutoscalableNodePool) bool {
	for _, pod := range pods {
		if podMatchesPool(pod, pool) {
			return true
		}
	}
	return false
}

func computeNodesNeeded(pods []*corev1.Pod, pool *edgev1.AutoscalableNodePool) int32 {
	var totalCPU, totalMem int64
	for _, pod := range pods {
		c, m := podResourceRequests(pod)
		if c == 0 && m == 0 {
			// Give zero-request unschedulable pods a modest default footprint so they still trigger 1 node.
			c = 100
		}
		totalCPU += c
		totalMem += m
	}
	allocCPU := max(poolAllocatableCPUMillis(pool), int64(500))
	allocMem := max(poolAllocatableMemBytes(pool), int64(512*1024*1024))
	cpuNodes := int32(math.Ceil(float64(totalCPU) / float64(allocCPU)))
	memNodes := int32(math.Ceil(float64(totalMem) / float64(allocMem)))
	return max(int32(1), max(cpuNodes, memNodes))
}

func poolAllocatableCPUMillis(pool *edgev1.AutoscalableNodePool) int64 {
	return int64(float64(max(pool.GetNodeVcpus(), 1)*1000) * allocatableHeadroomFactor)
}

func poolAllocatableMemBytes(pool *edgev1.AutoscalableNodePool) int64 {
	return int64(float64(max(pool.GetNodeMemoryMib(), 1024)*1024*1024) * allocatableHeadroomFactor)
}

func podResourceRequests(pod *corev1.Pod) (cpuMillis int64, memBytes int64) {
	for _, c := range pod.Spec.Containers {
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			cpuMillis += q.MilliValue()
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			memBytes += q.Value()
		}
	}
	for _, ic := range pod.Spec.InitContainers {
		if q, ok := ic.Resources.Requests[corev1.ResourceCPU]; ok && q.MilliValue() > cpuMillis {
			cpuMillis = q.MilliValue()
		}
		if q, ok := ic.Resources.Requests[corev1.ResourceMemory]; ok && q.Value() > memBytes {
			memBytes = q.Value()
		}
	}
	return cpuMillis, memBytes
}

func taintEffectToCore(eff grovetypev1.TaintEffect) corev1.TaintEffect {
	switch eff {
	case grovetypev1.TaintEffect_TAINT_EFFECT_NO_SCHEDULE:
		return corev1.TaintEffectNoSchedule
	case grovetypev1.TaintEffect_TAINT_EFFECT_PREFER_NO_SCHEDULE:
		return corev1.TaintEffectPreferNoSchedule
	case grovetypev1.TaintEffect_TAINT_EFFECT_NO_EXECUTE:
		return corev1.TaintEffectNoExecute
	default:
		return ""
	}
}

func podTolerates(tolerations []corev1.Toleration, key, value string, effect corev1.TaintEffect) bool {
	for _, t := range tolerations {
		if t.Effect != "" && t.Effect != effect {
			continue
		}
		if t.Key == "" && t.Operator == corev1.TolerationOpExists {
			return true
		}
		if t.Key != key {
			continue
		}
		if t.Operator == corev1.TolerationOpExists {
			return true
		}
		if t.Value == value {
			return true
		}
	}
	return false
}

func nodesInPool(nodes []*corev1.Node, poolName string) []*corev1.Node {
	var out []*corev1.Node
	for _, n := range nodes {
		if n != nil && n.Labels[labelNodePoolName] == poolName {
			out = append(out, n)
		}
	}
	// Deterministic order: newest nodes considered first for gentle scale-down.
	slices.SortFunc(out, func(a, b *corev1.Node) int {
		if a.CreationTimestamp.After(b.CreationTimestamp.Time) {
			return -1
		}
		if a.CreationTimestamp.Before(&b.CreationTimestamp) {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func groupScheduledPodsByNode(pods []*corev1.Pod) map[string][]*corev1.Pod {
	res := make(map[string][]*corev1.Pod)
	for _, p := range pods {
		if p == nil || p.Spec.NodeName == "" || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		res[p.Spec.NodeName] = append(res[p.Spec.NodeName], p)
	}
	return res
}

func isNodeReadyAndSchedulable(node *corev1.Node) bool {
	if node == nil || node.Spec.Unschedulable {
		return false
	}
	for _, cond := range node.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isNodeUnderutilizedAndSafeToDrain(
	candidate *corev1.Node,
	nodePods []*corev1.Pod,
	poolNodes []*corev1.Node,
	podsByNode map[string][]*corev1.Pod,
	pdbs []*policyv1.PodDisruptionBudget,
) bool {
	allocCPU := candidate.Status.Allocatable.Cpu().MilliValue()
	allocMem := candidate.Status.Allocatable.Memory().Value()
	if allocCPU <= 0 || allocMem <= 0 {
		return false
	}

	var movableCPU, movableMem int64
	for _, pod := range nodePods {
		if isDaemonSetPod(pod) || isMirrorPod(pod) {
			continue
		}
		// Respect explicit Cluster Autoscaler opt-out annotation.
		if strings.EqualFold(pod.Annotations[annotationSafeToEvict], "false") {
			return false
		}
		// Protect non-DaemonSet kube-system pods (e.g. CoreDNS / metrics-server) unless explicitly marked safe.
		if pod.Namespace == metav1.NamespaceSystem && !strings.EqualFold(pod.Annotations[annotationSafeToEvict], "true") {
			return false
		}
		// Protect standalone controller-less Pods unless explicitly marked safe.
		if len(pod.OwnerReferences) == 0 && !strings.EqualFold(pod.Annotations[annotationSafeToEvict], "true") {
			return false
		}
		// Enforce PodDisruptionBudgets: never evict a Pod whose matching PDB has 0 DisruptionsAllowed.
		if podBlockedByPDB(pod, pdbs) {
			return false
		}
		c, m := podResourceRequests(pod)
		movableCPU += c
		movableMem += m
	}

	cpuUtil := float64(movableCPU) / float64(allocCPU)
	memUtil := float64(movableMem) / float64(allocMem)
	if cpuUtil >= defaultScaleDownUtilization || memUtil >= defaultScaleDownUtilization {
		return false
	}

	// Verify remaining Ready schedulable nodes in the pool have enough free CPU + Memory to absorb movable pods.
	if movableCPU == 0 && movableMem == 0 {
		return true
	}
	var freeCPU, freeMem int64
	for _, other := range poolNodes {
		if other.Name == candidate.Name || !isNodeReadyAndSchedulable(other) {
			continue
		}
		oAllocCPU := other.Status.Allocatable.Cpu().MilliValue()
		oAllocMem := other.Status.Allocatable.Memory().Value()
		var usedCPU, usedMem int64
		for _, p := range podsByNode[other.Name] {
			c, m := podResourceRequests(p)
			usedCPU += c
			usedMem += m
		}
		if oAllocCPU > usedCPU {
			freeCPU += oAllocCPU - usedCPU
		}
		if oAllocMem > usedMem {
			freeMem += oAllocMem - usedMem
		}
	}
	return freeCPU >= movableCPU && freeMem >= movableMem
}

func podBlockedByPDB(pod *corev1.Pod, pdbs []*policyv1.PodDisruptionBudget) bool {
	for _, pdb := range pdbs {
		if pdb == nil || pdb.Namespace != pod.Namespace || pdb.Spec.Selector == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			continue
		}
		if sel.Matches(labels.Set(pod.Labels)) && pdb.Status.DisruptionsAllowed <= 0 {
			return true
		}
	}
	return false
}

func isDaemonSetPod(pod *corev1.Pod) bool {
	for _, ref := range pod.OwnerReferences {
		if ref.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

func isMirrorPod(pod *corev1.Pod) bool {
	_, ok := pod.Annotations[corev1.MirrorPodAnnotationKey]
	return ok
}
