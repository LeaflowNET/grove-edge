// ccm runs Leaflow Grove's Cloud Controller Manager reconciling node topology labels,
// dead-node GC, and Service type=LoadBalancer routing through Grove EdgeControlService.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"github.com/LeaflowNET/grove-edge/cmd/ccm/internal/ccm"
	rpc "github.com/LeaflowNET/grove-edge/internal/rpcclient"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	clusterID := flag.String("cluster-id", envOr("GROVE_CLUSTER_ID", ""), "Target Grove Cluster TypeID")
	edgeURL := flag.String("edge-url", envOr("GROVE_EDGE_URL", "http://grove-edgeapi:8083"), "Grove edgeapi gRPC URL")
	token := flag.String("token", envOr("GROVE_EDGE_TOKEN", ""), "EdgeControlService bearer token")
	kubeconfig := flag.String("kubeconfig", envOr("GROVE_CCM_KUBECONFIG", ""), "Optional tenant cluster kubeconfig path (defaults to in-cluster ServiceAccount)")
	listenAddr := flag.String("listen", envOr("GROVE_CCM_LISTEN", ":8092"), "HTTP health and CCM status listen address")
	leaderElect := flag.Bool("leader-elect", strings.EqualFold(envOr("GROVE_CCM_LEADER_ELECT", "false"), "true"), "Enable Kubernetes Lease leader election for HA multi-replica CCM")
	defaultID, _ := os.Hostname()
	leaderID := flag.String("leader-elect-id", envOr("POD_NAME", defaultID), "Unique holder identity for Lease leader election")
	flag.Parse()

	httpClient := rpc.NewHTTPClient(rpc.WithTimeout(20 * time.Second))
	authInterceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if tok := strings.TrimSpace(*token); tok != "" {
				req.Header().Set("Authorization", "Bearer "+tok)
			}
			return next(ctx, req)
		}
	})
	edgeClient := edgev1connect.NewEdgeControlServiceClient(httpClient, strings.TrimRight(*edgeURL, "/"), connect.WithInterceptors(authInterceptor))
	ctrl := ccm.NewController(*clusterID, edgeClient)

	mux := http.NewServeMux()
	healthHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"component":  "grove-ccm",
			"cluster_id": *clusterID,
			"status":     "ok",
		})
	}
	mux.HandleFunc("/healthz", healthHandler)
	mux.HandleFunc("/readyz", healthHandler)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if restCfg, cfgErr := ccm.LoadClusterRESTConfig(*kubeconfig); cfgErr != nil {
		log.Warn("no Kubernetes cluster config detected; grove-ccm running in HTTP-only probe mode", "error", cfgErr)
	} else {
		kubeClient, kErr := kubernetes.NewForConfig(restCfg)
		if kErr != nil {
			log.Error("failed building tenant Kubernetes client for grove-ccm", "error", kErr)
			os.Exit(1)
		}
		runner := ccm.NewRunner(ctrl, kubeClient, log)
		runInformers := func(runCtx context.Context) {
			if runErr := runner.Run(runCtx); runErr != nil && runCtx.Err() == nil {
				log.Error("grove-ccm informer runner stopped", "error", runErr)
			}
		}
		if *leaderElect {
			holder := strings.TrimSpace(*leaderID)
			if holder == "" {
				holder = "grove-ccm-unknown"
			}
			lock := &resourcelock.LeaseLock{
				LeaseMeta: metav1.ObjectMeta{
					Name:      "grove-ccm-leader",
					Namespace: metav1.NamespaceSystem,
				},
				Client: kubeClient.CoordinationV1(),
				LockConfig: resourcelock.ResourceLockConfig{
					Identity: holder,
				},
			}
			go leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
				Lock:            lock,
				ReleaseOnCancel: true,
				LeaseDuration:   15 * time.Second,
				RenewDeadline:   10 * time.Second,
				RetryPeriod:     2 * time.Second,
				Callbacks: leaderelection.LeaderCallbacks{
					OnStartedLeading: func(leadCtx context.Context) {
						log.Info("grove-ccm acquired leadership; starting Node & LoadBalancer Informers", "cluster_id", *clusterID, "identity", holder)
						runInformers(leadCtx)
					},
					OnStoppedLeading: func() {
						if ctx.Err() == nil {
							log.Error("grove-ccm lost leadership; exiting for clean restart", "cluster_id", *clusterID, "identity", holder)
							os.Exit(1)
						}
					},
					OnNewLeader: func(identity string) {
						if identity != holder {
							log.Info("grove-ccm observed active leader", "cluster_id", *clusterID, "leader", identity)
						}
					},
				},
			})
			log.Info("grove-ccm HA leader election enabled", "cluster_id", *clusterID, "identity", holder, "host", restCfg.Host)
		} else {
			go runInformers(ctx)
			log.Info("grove-ccm Kubernetes Node & LoadBalancer Informers started", "cluster_id", *clusterID, "host", restCfg.Host)
		}
	}

	srv := &http.Server{Addr: *listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Info("grove-ccm started", "cluster_id", *clusterID, "listen", *listenAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("grove-ccm exited with error", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
