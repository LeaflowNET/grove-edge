// csi runs the Leaflow Grove Kubernetes CSI v1 gRPC plugin (grove.csi.leaflow.io),
// serving Identity, Controller, and Node services over a Unix domain socket while proxying
// block-storage mutations through central grove-edgeapi over gRPC (zero Compute credentials in tenant clusters).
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
	"google.golang.org/grpc"

	"github.com/LeaflowNET/grove-edge/cmd/csi/internal/csi"
	rpc "github.com/LeaflowNET/grove-edge/internal/rpcclient"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	hostName, _ := os.Hostname()

	mode := flag.String("mode", envOr("GROVE_CSI_MODE", "all"), "CSI plugin mode: controller, node, or all")
	endpoint := flag.String("endpoint", envOr("GROVE_CSI_ENDPOINT", "unix:///var/lib/csi/sockets/pluginproxy/csi.sock"), "CSI gRPC Unix socket or TCP endpoint")
	clusterID := flag.String("cluster-id", envOr("GROVE_CLUSTER_ID", ""), "Target Grove Cluster TypeID")
	nodeID := flag.String("node-id", envOr("GROVE_NODE_ID", hostName), "Kubernetes Node name for CSI NodeGetInfo")
	region := flag.String("region", envOr("GROVE_CSI_REGION", ""), "Topology region label (topology.kubernetes.io/region)")
	zone := flag.String("zone", envOr("GROVE_CSI_ZONE", ""), "Topology zone label (topology.kubernetes.io/zone)")
	defaultAZ := flag.String("default-az-id", envOr("GROVE_CSI_DEFAULT_AZ_ID", ""), "Fallback AvailabilityZone TypeID when StorageClass omits topology")
	defaultVolType := flag.String("default-volume-type-id", envOr("GROVE_CSI_DEFAULT_VOLUME_TYPE_ID", ""), "Fallback Compute VolumeType TypeID")
	edgeURL := flag.String("edge-url", envOr("GROVE_EDGE_URL", "http://grove-edgeapi:8083"), "Central Grove edgeapi gRPC URL")
	token := flag.String("token", envOr("GROVE_EDGE_TOKEN", ""), "EdgeControlService bearer token")
	healthAddr := flag.String("health-addr", envOr("GROVE_CSI_HEALTH_ADDR", ":8091"), "HTTP liveness/readiness probe listen address")
	flag.Parse()

	resolvedZone := strings.TrimSpace(*zone)
	if resolvedZone == "" {
		if rawZone, zErr := os.ReadFile("/etc/grove/node-zone"); zErr == nil {
			resolvedZone = strings.TrimSpace(string(rawZone))
		}
	}

	var ctrl *csi.Controller
	if !strings.EqualFold(strings.TrimSpace(*mode), "node") {
		// Exceeds edgeapi's 45s/90s Cinder waits and 180s Compute timeout so client cancellation
		// never aborts in-flight Cinder volume/snapshot provisioning and orphans leases.
		httpClient := rpc.NewHTTPClient(rpc.WithTimeout(210 * time.Second))
		authInterceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if tok := strings.TrimSpace(*token); tok != "" {
					req.Header().Set("Authorization", "Bearer "+tok)
				}
				return next(ctx, req)
			}
		})
		edgeClient := edgev1connect.NewEdgeControlServiceClient(httpClient, strings.TrimRight(*edgeURL, "/"), connect.WithInterceptors(authInterceptor))
		ctrl = csi.NewController(*clusterID, edgeClient)
	}

	lis, cleanupSock, err := csi.ListenEndpoint(*endpoint)
	if err != nil {
		log.Error("failed binding CSI gRPC endpoint", "endpoint", *endpoint, "error", err)
		os.Exit(1)
	}
	defer cleanupSock()

	grpcSrv := grpc.NewServer()
	plugin := csi.NewServer(csi.PluginConfig{
		Mode:                      *mode,
		Version:                   "1.0.0",
		NodeID:                    *nodeID,
		Region:                    *region,
		Zone:                      resolvedZone,
		DefaultAvailabilityZoneID: *defaultAZ,
		DefaultVolumeTypeID:       *defaultVolType,
	}, ctrl, csi.NewOSNodeMounter())
	plugin.Register(grpcSrv)

	mux := http.NewServeMux()
	probeHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"driver":     csi.DriverName,
			"mode":       *mode,
			"endpoint":   *endpoint,
			"cluster_id": *clusterID,
			"node_id":    *nodeID,
			"status":     "ok",
		})
	}
	mux.HandleFunc("/healthz", probeHandler)
	mux.HandleFunc("/readyz", probeHandler)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	healthSrv := &http.Server{Addr: *healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if hErr := healthSrv.ListenAndServe(); hErr != nil && !errors.Is(hErr, http.ErrServerClosed) {
			log.Warn("grove-csi health server stopped", "error", hErr)
		}
	}()
	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutCtx)
	}()

	log.Info("grove-csi v1 gRPC plugin started",
		"driver", csi.DriverName, "mode", *mode, "endpoint", *endpoint,
		"edge_url", *edgeURL, "cluster_id", *clusterID, "node_id", *nodeID, "health_addr", *healthAddr)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Error("grove-csi gRPC server exited with error", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
