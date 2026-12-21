package ccm

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/workqueue"

	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

const (
	LoadBalancerFinalizer       = "grove.leaflow.io/load-balancer-cleanup"
	CloudUninitializedTaint     = "node.cloudprovider.kubernetes.io/uninitialized"
	AnnotationLBMode            = "grove.leaflow.io/lb-mode"
	AnnotationLBModeAlt         = "grove.leaflow.io/load-balancer-mode"
	AnnotationPlatformNetworkID = "grove.leaflow.io/platform-network-id"
	AnnotationProxyProtocol     = "grove.leaflow.io/proxy-protocol"
	AnnotationPlatformIP        = "grove.leaflow.io/platform-ip"
)

// LoadClusterRESTConfig loads the target tenant Kubernetes REST config from kubeconfigPath
// or in-cluster ServiceAccount credentials.
func LoadClusterRESTConfig(kubeconfigPath string) (*rest.Config, error) {
	if p := strings.TrimSpace(kubeconfigPath); p != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", p)
		if err != nil {
			return nil, fmt.Errorf("load ccm kubeconfig %s: %w", p, err)
		}
		cfg.Timeout = 20 * time.Second
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster ccm config: %w", err)
	}
	cfg.Timeout = 20 * time.Second
	return cfg, nil
}

// Runner drives real client-go SharedInformer loops for Kubernetes Nodes and LoadBalancer Services.
type Runner struct {
	ctrl         *Controller
	kube         kubernetes.Interface
	log          *slog.Logger
	resyncPeriod time.Duration
}

// NewRunner constructs a client-go Informer-backed CCM controller runner.
func NewRunner(ctrl *Controller, kube kubernetes.Interface, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	return &Runner{
		ctrl:         ctrl,
		kube:         kube,
		log:          log,
		resyncPeriod: 30 * time.Second,
	}
}

// Run starts Node and Service Informers and processes reconciliation queues until ctx cancels.
func (r *Runner) Run(ctx context.Context) error {
	factory := informers.NewSharedInformerFactory(r.kube, r.resyncPeriod)
	nodeInformer := factory.Core().V1().Nodes().Informer()
	svcInformer := factory.Core().V1().Services().Informer()
	podInformer := factory.Core().V1().Pods().Informer()
	pdbInformer := factory.Policy().V1().PodDisruptionBudgets().Informer()

	nodeLister := factory.Core().V1().Nodes().Lister()
	svcLister := factory.Core().V1().Services().Lister()
	podLister := factory.Core().V1().Pods().Lister()
	pdbLister := factory.Policy().V1().PodDisruptionBudgets().Lister()

	nodeQueue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	svcQueue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	defer nodeQueue.ShutDown()
	defer svcQueue.ShutDown()

	enqueueKey := func(q workqueue.TypedRateLimitingInterface[string], obj any) {
		if key, err := cache.MetaNamespaceKeyFunc(obj); err == nil && key != "" {
			q.Add(key)
		}
	}
	enqueueAllLoadBalancerServices := func() {
		svcs, listErr := svcLister.List(labels.Everything())
		if listErr != nil {
			return
		}
		for _, svc := range svcs {
			if svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
				enqueueKey(svcQueue, svc)
			}
		}
	}

	if _, err := nodeInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			enqueueKey(nodeQueue, obj)
			if nodeInformer.HasSynced() {
				enqueueAllLoadBalancerServices()
			}
		},
		UpdateFunc: func(oldObj, newObj any) {
			enqueueKey(nodeQueue, newObj)
			if ShouldRequeueLoadBalancersForNodeUpdate(oldObj, newObj) {
				enqueueAllLoadBalancerServices()
			}
		},
		DeleteFunc: func(obj any) {
			enqueueAllLoadBalancerServices()
		},
	}); err != nil {
		return err
	}
	if _, err := svcInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { enqueueKey(svcQueue, obj) },
		UpdateFunc: func(_, newObj any) { enqueueKey(svcQueue, newObj) },
		DeleteFunc: func(obj any) {
			if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tombstone.Obj
			}
			enqueueKey(svcQueue, obj)
		},
	}); err != nil {
		return err
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), nodeInformer.HasSynced, svcInformer.HasSynced, podInformer.HasSynced, pdbInformer.HasSynced) {
		return fmt.Errorf("ccm informer caches failed to sync before cancellation")
	}
	r.log.InfoContext(ctx, "grove-ccm informers synced", "cluster_id", r.ctrl.clusterID)

	var wg sync.WaitGroup
	startWorker := func(name string, timeout time.Duration, q workqueue.TypedRateLimitingInterface[string], handler func(context.Context, string) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				key, shutdown := q.Get()
				if shutdown {
					return
				}
				func() {
					defer q.Done(key)
					workCtx, cancel := context.WithTimeout(ctx, timeout)
					defer cancel()
					if err := handler(workCtx, key); err != nil {
						r.log.WarnContext(ctx, "ccm reconcile failed; requeuing", "controller", name, "key", key, "error", err)
						q.AddRateLimited(key)
						return
					}
					q.Forget(key)
				}()
			}
		}()
	}

	startWorker("node", 25*time.Second, nodeQueue, r.SyncNode)
	startWorker("service-lb", 90*time.Second, svcQueue, func(c context.Context, key string) error {
		ns, name, err := cache.SplitMetaNamespaceKey(key)
		if err != nil {
			return nil
		}
		return r.SyncService(c, ns, name)
	})
	autoscaler := NewAutoscaler(r.ctrl, nodeLister, podLister, pdbLister, r.log)
	wg.Add(1)
	go func() {
		defer wg.Done()
		autoscaler.Run(ctx, defaultAutoscalerEvalPeriod)
	}()

	<-ctx.Done()
	nodeQueue.ShutDown()
	svcQueue.ShutDown()
	wg.Wait()
	return nil
}

// SyncNode reconciles one Kubernetes Node's providerID, standard topology labels, InternalIP,
// cloud-uninitialized taint removal, and dead-node garbage collection against Grove central.
func (r *Runner) SyncNode(ctx context.Context, nodeName string) error {
	node, err := r.kube.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}

	topo, err := r.ctrl.ReconcileNode(ctx, node.Name)
	if err != nil {
		return err
	}
	if topo.ShouldDelete {
		if delErr := r.kube.CoreV1().Nodes().Delete(ctx, node.Name, metav1.DeleteOptions{}); delErr != nil && !apierrors.IsNotFound(delErr) {
			return delErr
		}
		r.log.InfoContext(ctx, "garbage-collected deleted Compute worker node", "node", node.Name)
		return nil
	}

	updated := node.DeepCopy()
	specChanged := false
	if updated.Labels == nil {
		updated.Labels = make(map[string]string)
	}
	for k, v := range topo.Labels {
		if v == "" {
			continue
		}
		if updated.Labels[k] != v {
			updated.Labels[k] = v
			specChanged = true
		}
	}
	if topo.ProviderID != "" && updated.Spec.ProviderID != topo.ProviderID {
		updated.Spec.ProviderID = topo.ProviderID
		specChanged = true
	}
	// In cilium_eni (VPC-native Pod IP) mode, stamp the leased per-node /26 PodCIDR onto the Node
	// BEFORE stripping the cloud-uninitialized taint so Cilium IPAM and Pod scheduling never race.
	if pcidr := strings.TrimSpace(topo.PodCIDR); pcidr != "" && strings.TrimSpace(updated.Spec.PodCIDR) == "" {
		updated.Spec.PodCIDR = pcidr
		updated.Spec.PodCIDRs = []string{pcidr}
		specChanged = true
	}
	filteredTaints := make([]corev1.Taint, 0, len(updated.Spec.Taints))
	for _, t := range updated.Spec.Taints {
		if t.Key == CloudUninitializedTaint {
			specChanged = true
			continue
		}
		filteredTaints = append(filteredTaints, t)
	}
	updated.Spec.Taints = filteredTaints

	if specChanged {
		saved, updErr := r.kube.CoreV1().Nodes().Update(ctx, updated, metav1.UpdateOptions{})
		if updErr != nil {
			return updErr
		}
		updated = saved
	}

	if ip := strings.TrimSpace(topo.VPCIP); ip != "" && !hasInternalIP(updated.Status.Addresses, ip) {
		statusCopy := updated.DeepCopy()
		statusCopy.Status.Addresses = upsertNodeAddress(statusCopy.Status.Addresses, corev1.NodeInternalIP, ip)
		if _, stErr := r.kube.CoreV1().Nodes().UpdateStatus(ctx, statusCopy, metav1.UpdateOptions{}); stErr != nil {
			return stErr
		}
	}
	return nil
}

// SyncService reconciles one Kubernetes Service of type=LoadBalancer against Leaflow Ingress
// via Grove EdgeControlService, managing the cleanup finalizer and Service.Status.LoadBalancer.
func (r *Runner) SyncService(ctx context.Context, namespace, name string) error {
	svc, err := r.kube.CoreV1().Services(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}

	isLB := svc.Spec.Type == corev1.ServiceTypeLoadBalancer
	deleting := !svc.DeletionTimestamp.IsZero()

	if deleting || !isLB {
		if slices.Contains(svc.Finalizers, LoadBalancerFinalizer) {
			if err := r.ctrl.RemoveLoadBalancer(ctx, string(svc.UID)); err != nil {
				return err
			}
			svcCopy := svc.DeepCopy()
			svcCopy.Finalizers = removeString(svcCopy.Finalizers, LoadBalancerFinalizer)
			saved, updErr := r.kube.CoreV1().Services(namespace).Update(ctx, svcCopy, metav1.UpdateOptions{})
			if updErr != nil {
				return updErr
			}
			if !deleting && len(saved.Status.LoadBalancer.Ingress) > 0 {
				stCopy := saved.DeepCopy()
				stCopy.Status.LoadBalancer.Ingress = nil
				_, _ = r.kube.CoreV1().Services(namespace).UpdateStatus(ctx, stCopy, metav1.UpdateOptions{})
			}
		}
		return nil
	}

	// Add finalizer before provisioning external Ingress L4/L7 routing.
	if !slices.Contains(svc.Finalizers, LoadBalancerFinalizer) {
		svcCopy := svc.DeepCopy()
		svcCopy.Finalizers = append(svcCopy.Finalizers, LoadBalancerFinalizer)
		saved, updErr := r.kube.CoreV1().Services(namespace).Update(ctx, svcCopy, metav1.UpdateOptions{})
		if updErr != nil {
			return updErr
		}
		svc = saved
	}

	backends, readyNodeNames, err := r.collectReadyBackendNodes(ctx)
	if err != nil {
		return err
	}
	ports := make([]*edgev1.LoadBalancerPortSpec, 0, len(svc.Spec.Ports))
	for _, p := range svc.Spec.Ports {
		proto := strings.ToLower(string(p.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		ports = append(ports, &edgev1.LoadBalancerPortSpec{
			Name:     p.Name,
			Protocol: proto,
			Port:     p.Port,
			NodePort: p.NodePort,
		})
	}
	mode := strings.TrimSpace(svc.Annotations[AnnotationLBMode])
	if mode == "" {
		mode = strings.TrimSpace(svc.Annotations[AnnotationLBModeAlt])
	}
	if mode == "" {
		mode = "public"
	}
	platformNetID := strings.TrimSpace(svc.Annotations[AnnotationPlatformNetworkID])
	proxyProto := strings.EqualFold(strings.TrimSpace(svc.Annotations[AnnotationProxyProtocol]), "true")

	extAddr, _, err := r.ctrl.ReconcileLoadBalancer(ctx, ServiceLoadBalancerInput{
		Namespace:          svc.Namespace,
		Name:               svc.Name,
		UID:                string(svc.UID),
		Mode:               mode,
		PlatformNetworkID:  platformNetID,
		Ports:              ports,
		BackendPlatformIPs: backends,
		ReadyNodeNames:     readyNodeNames,
		AllowedSourceCIDRs: svc.Spec.LoadBalancerSourceRanges,
		ProxyProtocol:      proxyProto,
	})
	if err != nil {
		return err
	}

	extAddr = strings.TrimSpace(extAddr)
	if extAddr == "" {
		return nil
	}
	var desiredIngress corev1.LoadBalancerIngress
	if net.ParseIP(extAddr) != nil {
		desiredIngress.IP = extAddr
	} else {
		desiredIngress.Hostname = extAddr
	}
	if len(svc.Status.LoadBalancer.Ingress) == 1 &&
		svc.Status.LoadBalancer.Ingress[0].IP == desiredIngress.IP &&
		svc.Status.LoadBalancer.Ingress[0].Hostname == desiredIngress.Hostname {
		return nil
	}
	stCopy := svc.DeepCopy()
	stCopy.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{desiredIngress}
	_, err = r.kube.CoreV1().Services(namespace).UpdateStatus(ctx, stCopy, metav1.UpdateOptions{})
	return err
}

// ShouldRequeueLoadBalancersForNodeUpdate reports whether a Node update changed LB backend eligibility
// (Ready condition or Unschedulable state), ignoring routine kubelet status heartbeats.
func ShouldRequeueLoadBalancersForNodeUpdate(oldObj, newObj any) bool {
	oldNode, okOld := oldObj.(*corev1.Node)
	newNode, okNew := newObj.(*corev1.Node)
	if !okOld || !okNew || oldNode == nil || newNode == nil {
		return false
	}
	return isNodeReady(oldNode) != isNodeReady(newNode) || oldNode.Spec.Unschedulable != newNode.Spec.Unschedulable
}

func (r *Runner) collectReadyBackendNodes(ctx context.Context) ([]string, []string, error) {
	nodeList, err := r.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, err
	}
	ips := make([]string, 0, len(nodeList.Items))
	names := make([]string, 0, len(nodeList.Items))
	for _, n := range nodeList.Items {
		if n.Spec.Unschedulable {
			continue
		}
		if !isNodeReady(&n) {
			continue
		}
		if trimmedName := strings.TrimSpace(n.Name); trimmedName != "" {
			names = append(names, trimmedName)
		}
		if annIP := strings.TrimSpace(n.Annotations[AnnotationPlatformIP]); annIP != "" {
			ips = append(ips, annIP)
			continue
		}
		for _, addr := range n.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP && strings.TrimSpace(addr.Address) != "" {
				ips = append(ips, strings.TrimSpace(addr.Address))
				break
			}
		}
	}
	slices.Sort(ips)
	slices.Sort(names)
	return slices.Compact(ips), slices.Compact(names), nil
}

func isNodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func hasInternalIP(addrs []corev1.NodeAddress, ip string) bool {
	for _, a := range addrs {
		if a.Type == corev1.NodeInternalIP && a.Address == ip {
			return true
		}
	}
	return false
}

func upsertNodeAddress(addrs []corev1.NodeAddress, typ corev1.NodeAddressType, addr string) []corev1.NodeAddress {
	out := make([]corev1.NodeAddress, 0, len(addrs)+1)
	replaced := false
	for _, a := range addrs {
		if a.Type == typ {
			if !replaced {
				out = append(out, corev1.NodeAddress{Type: typ, Address: addr})
				replaced = true
			}
			continue
		}
		out = append(out, a)
	}
	if !replaced {
		out = append(out, corev1.NodeAddress{Type: typ, Address: addr})
	}
	return out
}

func removeString(items []string, target string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}
