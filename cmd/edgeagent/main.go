// edgeagent runs on each regional L0 Seed Cell, syncing desired hosted control planes,
// fail-closed Envoy SNI allowlists, and operational commands outbound-only to central grove-edgeapi over gRPC.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/agent"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/sni"
	"github.com/LeaflowNET/grove-edge/internal/obs"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

func main() {
	log := obs.NewLogger()
	slog.SetDefault(log)

	edgeURL := flag.String("edge-url", envOr("GROVE_EDGE_URL", "http://grove-edgeapi:8083"), "Central Grove edgeapi URL")
	token := flag.String("token", envOr("GROVE_EDGE_TOKEN", ""), "Seed agent bearer token")
	sniOut := flag.String("sni-output", envOr("GROVE_EDGE_SNI_OUTPUT", "/tmp/grove-sni-allowlist.json"), "Atomic Envoy SNI allowlist snapshot output file")
	sniListen := flag.String("sni-listen", envOr("GROVE_EDGE_SNI_LISTEN", ""), "Optional built-in fail-closed L4 TLS SNI gateway listen address (e.g. :6443)")
	konnectivityListen := flag.String("konnectivity-listen", envOr("GROVE_EDGE_KONNECTIVITY_LISTEN", ""), "Optional built-in fail-closed L4 Konnectivity gateway listen address (e.g. :8132)")
	seedPlatformIP := flag.String("seed-platform-ip", envOr("GROVE_EDGE_SEED_PLATFORM_IP", ""), "Reachable PlatformNetwork IPv4 of this L0 Seed SNI gateway advertised to tenant clusters")
	manifestDir := flag.String("manifest-dir", envOr("GROVE_EDGE_MANIFEST_DIR", "/tmp/grove-kamaji-manifests"), "Kamaji TenantControlPlane manifest output directory")
	seedKubeconfig := flag.String("seed-kubeconfig", envOr("GROVE_EDGE_SEED_KUBECONFIG", ""), "L0 Seed Kubernetes kubeconfig path (falls back to KUBECONFIG or in-cluster ServiceAccount)")
	etcdPoolsEnv := flag.String("etcd-pools", envOr("GROVE_EDGE_ETCD_POOLS", ""), "Optional comma-separated datastore names or JSON array of etcd pool descriptors")
	csiImage := flag.String("csi-image", envOr("GROVE_CSI_IMAGE", ""), "Container image for Seed grove-csi-controller & tenant grove-csi-node")
	ccmImage := flag.String("ccm-image", envOr("GROVE_CCM_IMAGE", ""), "Container image for Seed grove-ccm")
	podIdentityImage := flag.String("pod-identity-webhook-image", envOr("GROVE_POD_IDENTITY_WEBHOOK_IMAGE", ""), "Container image for tenant kube-system grove-pod-identity-webhook")
	csiRegion := flag.String("csi-region", envOr("GROVE_CSI_REGION", ""), "Region code passed to Seed-hosted CSI controller/node")
	csiDefaultAZ := flag.String("csi-default-az-id", envOr("GROVE_CSI_DEFAULT_AZ_ID", ""), "Fallback AvailabilityZone TypeID for CSI")
	csiDefaultVolType := flag.String("csi-default-volume-type-id", envOr("GROVE_CSI_DEFAULT_VOLUME_TYPE_ID", ""), "Optional fallback Compute VolumeType TypeID for CSI when control plane omits dynamic StorageClasses")
	etcdSnapS3 := flag.String("etcd-snapshot-s3-uri", envOr("GROVE_ETCD_SNAPSHOT_S3_URI", ""), "Durable S3/HTTP PUT destination URI for etcd snapshots")
	etcdSnapHostPath := flag.String("etcd-snapshot-host-path", envOr("GROVE_ETCD_SNAPSHOT_HOST_PATH", ""), "Durable Seed hostPath directory for etcd snapshots")
	etcdSnapUploader := flag.String("etcd-snapshot-uploader-image", envOr("GROVE_ETCD_SNAPSHOT_UPLOADER_IMAGE", ""), "Container image with aws CLI for s3:// etcd snapshot uploads")
	etcdSnapUploaderSecret := flag.String("etcd-snapshot-uploader-secret", envOr("GROVE_ETCD_SNAPSHOT_UPLOADER_SECRET", ""), "Optional Seed Kubernetes Secret name injected via envFrom into s3:// snapshot uploader container")
	etcdSnapUploaderSA := flag.String("etcd-snapshot-uploader-sa", envOr("GROVE_ETCD_SNAPSHOT_UPLOADER_SA", ""), "Optional Seed Kubernetes ServiceAccount name for s3:// snapshot uploader Job (e.g. IRSA / Workload Identity)")
	defaultNodeName, _ := os.Hostname()
	seedNodeName := flag.String("seed-node-name", envOr("GROVE_EDGE_NODE_NAME", defaultNodeName), "Seed Kubernetes node name where this edgeagent runs (pins hostPath HTTP snapshot staging Jobs)")
	ciliumHelmImg := flag.String("cilium-helm-image", envOr("GROVE_CILIUM_HELM_IMAGE", ""), "Helm runner image for Seed Cilium installation Jobs")
	ciliumChartRef := flag.String("cilium-chart-ref", envOr("GROVE_CILIUM_CHART_REF", ""), "Optional air-gapped OCI/local Cilium Helm chart reference")
	ciliumImageRepo := flag.String("cilium-image-repository", envOr("GROVE_CILIUM_IMAGE_REPOSITORY", ""), "Optional regional private registry mirror prefix for Cilium images")
	healthAddr := flag.String("health-addr", envOr("GROVE_EDGE_HEALTH_ADDR", ":8089"), "Healthz probe listen address")
	leaderElection := flag.Bool("leader-election", strings.EqualFold(os.Getenv("GROVE_EDGE_LEADER_ELECTION"), "true"), "Enable Kubernetes Lease leader election for HA multi-replica Seed deployments (all replicas serve SNI; only the leader reconciles Kamaji/commands)")
	leaderNamespace := flag.String("leader-election-namespace", envOr("GROVE_EDGE_LEADER_ELECTION_NAMESPACE", "grove-system"), "Seed Kubernetes namespace holding the leader election Lease")
	leaderName := flag.String("leader-election-name", envOr("GROVE_EDGE_LEADER_ELECTION_NAME", "grove-edgeagent-leader"), "Seed Kubernetes Lease name for leader election")
	defaultLeaderID := envOr("GROVE_EDGE_LEADER_ELECTION_ID", envOr("POD_NAME", fmt.Sprintf("%s-%d", defaultNodeName, os.Getpid())))
	leaderID := flag.String("leader-election-id", defaultLeaderID, "Unique holder identity for leader election Lease")
	flag.Parse()

	if strings.TrimSpace(*token) == "" {
		log.Error("GROVE_EDGE_TOKEN / --token is required")
		os.Exit(1)
	}
	if err := checkEdgeTransportURL(*edgeURL, strings.EqualFold(os.Getenv("GROVE_EDGE_INSECURE_HTTP"), "true"), log); err != nil {
		log.Error("insecure GROVE_EDGE_URL rejected", "edge_url", *edgeURL, "error", err)
		os.Exit(1)
	}

	restCfg, cfgErr := driver.LoadSeedRESTConfig(*seedKubeconfig)
	if cfgErr != nil {
		log.Error("L0 Seed Kubernetes config is required (fail-closed; pass --seed-kubeconfig, KUBECONFIG, or run in-cluster)", "error", cfgErr)
		os.Exit(1)
	}
	seedKube, kErr := kubernetes.NewForConfig(restCfg)
	seedDyn, dErr := dynamic.NewForConfig(restCfg)
	if kErr != nil || dErr != nil {
		log.Error("failed initializing Seed Kubernetes clients", "kube_err", kErr, "dyn_err", dErr)
		os.Exit(1)
	}
	discoveredPools := driver.ParseEtcdPoolsEnv(*etcdPoolsEnv)
	drv := driver.NewKamajiK8sDriver(*manifestDir, seedKube, seedDyn, nil, discoveredPools...)
	if ip := strings.TrimSpace(*seedPlatformIP); ip != "" {
		drv.SetSeedPlatformIP(ip)
	}
	drv.SetSeedAddonConfig(driver.SeedAddonConfig{
		EdgeBaseURL:               *edgeURL,
		EdgeToken:                 *token,
		CSIImage:                  *csiImage,
		CCMImage:                  *ccmImage,
		PodIdentityWebhookImage:   *podIdentityImage,
		CiliumHelmImage:           *ciliumHelmImg,
		CiliumChartRef:            *ciliumChartRef,
		CiliumImageRepository:     *ciliumImageRepo,
		CSIRegion:                 *csiRegion,
		CSIDefaultAZID:            *csiDefaultAZ,
		CSIDefaultVolumeType:      strings.TrimSpace(*csiDefaultVolType),
		EtcdSnapshotS3URI:          *etcdSnapS3,
		EtcdSnapshotHostPath:       *etcdSnapHostPath,
		EtcdSnapshotUploaderImage:  *etcdSnapUploader,
		EtcdSnapshotUploaderSecret: *etcdSnapUploaderSecret,
		EtcdSnapshotUploaderSA:     *etcdSnapUploaderSA,
		SeedNodeName:               *seedNodeName,
	})
	log.Info("kamaji driver connected to live L0 Seed Kubernetes API", "host", restCfg.Host, "seed_platform_ip", strings.TrimSpace(*seedPlatformIP))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var sniSynced atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !sniSynced.Load() {
			http.Error(w, "waiting for initial SNI allowlist sync\n", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthSrv := &http.Server{
		Addr:              *healthAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Warn("edgeagent health server stopped", "error", err)
		}
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutCtx)
	}()

	var gateways []*sni.Gateway
	if addr := strings.TrimSpace(*sniListen); addr != "" {
		gw := sni.NewGateway(sni.NewSeedServiceResolverForPort(seedKube, 6443), log)
		ln, lnErr := net.Listen("tcp", addr)
		if lnErr != nil {
			log.Error("failed binding L4 SNI pass-through gateway", "addr", addr, "error", lnErr)
			os.Exit(1)
		}
		gateways = append(gateways, gw)
		go func() {
			log.Info("grove L4 TLS SNI gateway listening", "addr", addr)
			if err := gw.Serve(ctx, ln); err != nil {
				log.Warn("grove L4 TLS SNI gateway exited", "error", err)
			}
		}()
	}
	if addr := strings.TrimSpace(*konnectivityListen); addr != "" {
		gw := sni.NewGatewayWithMode(sni.NewSeedServiceResolverForPort(seedKube, 8132), sni.ModeKonnectivity, log)
		ln, lnErr := net.Listen("tcp", addr)
		if lnErr != nil {
			log.Error("failed binding L4 Konnectivity gateway", "addr", addr, "error", lnErr)
			os.Exit(1)
		}
		gateways = append(gateways, gw)
		go func() {
			log.Info("grove L4 Konnectivity gateway listening", "addr", addr)
			if err := gw.Serve(ctx, ln); err != nil {
				log.Warn("grove L4 Konnectivity gateway exited", "error", err)
			}
		}()
	}

	agentCfg := agent.Config{
		EdgeBaseURL:   *edgeURL,
		Token:         *token,
		SNIOutputPath: *sniOut,
		OnSNIUpdate: func(entries []*edgev1.SniClusterEntry) {
			for _, gw := range gateways {
				gw.UpdateSnapshot(entries)
			}
			sniSynced.Store(true)
		},
	}
	ag := agent.New(agentCfg, drv, log)
	log.Info("grove edgeagent started",
		"edge_url", *edgeURL,
		"health_addr", *healthAddr,
		"sni_listen", *sniListen,
		"konnectivity_listen", *konnectivityListen,
		"leader_election", *leaderElection,
	)
	if !*leaderElection {
		if err := ag.Run(ctx); err != nil {
			log.Error("grove edgeagent exited with error", "error", err)
			os.Exit(1)
		}
		return
	}

	var runWG sync.WaitGroup
	runWG.Add(1)
	go func() {
		defer runWG.Done()
		_ = ag.RunDataPlane(ctx)
	}()

	lock := &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Name:      strings.TrimSpace(*leaderName),
			Namespace: strings.TrimSpace(*leaderNamespace),
		},
		Client: seedKube.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: strings.TrimSpace(*leaderID),
		},
	}
	for ctx.Err() == nil {
		var cpDoneMu sync.Mutex
		var cpDone chan struct{}
		leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
			Lock:            lock,
			ReleaseOnCancel: true,
			LeaseDuration:   15 * time.Second,
			RenewDeadline:   10 * time.Second,
			RetryPeriod:     2 * time.Second,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(leaderCtx context.Context) {
					done := make(chan struct{})
					cpDoneMu.Lock()
					cpDone = done
					cpDoneMu.Unlock()
					defer close(done)
					log.Info("acquired edgeagent leader election lease; starting control-plane loops",
						"lease", lock.LeaseMeta.Namespace+"/"+lock.LeaseMeta.Name,
						"identity", lock.LockConfig.Identity,
					)
					_ = ag.RunControlPlane(leaderCtx)
				},
				OnStoppedLeading: func() {
					if ctx.Err() == nil {
						log.Warn("lost edgeagent leader election lease; continuing active SNI data-plane serving while re-entering election",
							"identity", lock.LockConfig.Identity,
						)
					}
				},
				OnNewLeader: func(identity string) {
					if identity != lock.LockConfig.Identity {
						log.Info("observed edgeagent leader", "leader", identity, "self", lock.LockConfig.Identity)
					}
				},
			},
		})
		// Always wait for any previous RunControlPlane term to finish draining before re-entering election.
		cpDoneMu.Lock()
		done := cpDone
		cpDoneMu.Unlock()
		if done != nil {
			<-done
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(1 * time.Second):
		}
	}
	runWG.Wait()
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func checkEdgeTransportURL(rawURL string, allowInsecure bool, log *slog.Logger) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	if isLoopback {
		return nil
	}
	if allowInsecure {
		log.Warn("GROVE_EDGE_INSECURE_HTTP=true enabled; Seed agent bearer token will be sent over cleartext HTTP", "edge_url", rawURL)
		return nil
	}
	return net.InvalidAddrError("GROVE_EDGE_URL must use https:// for non-loopback hosts (set GROVE_EDGE_INSECURE_HTTP=true only for isolated internal dev networks)")
}
