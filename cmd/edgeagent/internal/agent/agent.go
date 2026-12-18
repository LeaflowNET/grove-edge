// Package agent runs the regional L0 Seed reconciliation, command execution,
// heartbeat, and fail-closed Envoy SNI allowlist sync loops against central grove-edgeapi over gRPC.
package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	rpc "github.com/LeaflowNET/grove-edge/internal/rpcclient"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

// Config controls the Seed edgeagent control loops.
type Config struct {
	EdgeBaseURL        string
	Token              string
	AgentVersion       string
	SNIOutputPath      string
	OnSNIUpdate        func(entries []*edgev1.SniClusterEntry)
	HeartbeatInterval  time.Duration
	ReconcileInterval  time.Duration
	CommandInterval    time.Duration
	SNISyncInterval    time.Duration
}

// Agent runs all Seed control loops communicating outbound-only over HTTPS/ConnectRPC.
type Agent struct {
	cfg      Config
	log      *slog.Logger
	drv      driver.Driver
	client   edgev1connect.EdgeControlServiceClient
	etagMu   sync.Mutex
	lastETag string
	fastSem  chan struct{}
	slowSem  chan struct{}
	cmdWG    sync.WaitGroup
	inFlight sync.Map
}

// New constructs a Seed Agent wired to central EdgeControlService with bearer authentication.
func New(cfg Config, drv driver.Driver, log *slog.Logger) *Agent {
	if log == nil {
		log = slog.Default()
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = "0.1.0-local"
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 5 * time.Second
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = 2 * time.Second
	}
	if cfg.CommandInterval <= 0 {
		cfg.CommandInterval = 500 * time.Millisecond
	}
	if cfg.SNISyncInterval <= 0 {
		cfg.SNISyncInterval = 5 * time.Second
	}
	httpClient := rpc.NewHTTPClient(rpc.WithTimeout(15 * time.Second))
	authInterceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if tok := strings.TrimSpace(cfg.Token); tok != "" {
				req.Header().Set("Authorization", "Bearer "+tok)
			}
			return next(ctx, req)
		}
	})
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.EdgeBaseURL), "/")
	if parsed, pErr := url.Parse(baseURL); pErr == nil && strings.EqualFold(parsed.Scheme, "http") {
		host := strings.ToLower(parsed.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" && !strings.HasSuffix(host, ".svc.cluster.local") && !strings.HasSuffix(host, ".local") {
			log.Warn("GROVE_EDGE_BASE_URL uses plaintext HTTP for a non-local endpoint; use HTTPS in production to protect bearer tokens and kubeconfigs", "url", baseURL)
		}
	}
	// Use native Connect binary protobuf protocol (application/proto) rather than gRPC framing so
	// outbound Seed -> edgeapi links traverse Cloudflare/CDN/L7 reverse proxies cleanly over HTTPS.
	cli := edgev1connect.NewEdgeControlServiceClient(httpClient, baseURL, connect.WithInterceptors(authInterceptor))
	if setter, ok := drv.(interface{ SetNodeVerifier(driver.NodeVerifier) }); ok {
		setter.SetNodeVerifier(func(ctx context.Context, clusterID, nodeName string) (*edgev1.VerifyNodeInstanceResponse, error) {
			resp, err := cli.VerifyNodeInstance(ctx, connect.NewRequest(&edgev1.VerifyNodeInstanceRequest{
				ClusterId:          clusterID,
				KubernetesNodeName: nodeName,
			}))
			if err != nil {
				return nil, err
			}
			return resp.Msg, nil
		})
	}
	return &Agent{
		cfg:     cfg,
		log:     log,
		drv:     drv,
		client:  cli,
		fastSem: make(chan struct{}, 16),
		slowSem: make(chan struct{}, 4),
	}
}

// Run executes heartbeat, desired-state sync, command polling, and SNI allowlist sync until ctx cancels.
func (a *Agent) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = a.RunDataPlane(ctx)
	}()
	go func() {
		defer wg.Done()
		_ = a.RunControlPlane(ctx)
	}()
	wg.Wait()
	return nil
}

// RunDataPlane runs ONLY the read-only SNI allowlist refresh loop so every HA Seed replica
// keeps its L4 TLS SNI and Konnectivity pass-through gateways synchronized and ready.
func (a *Agent) RunDataPlane(ctx context.Context) error {
	a.syncSNIAllowlist(ctx)
	ticker := time.NewTicker(a.cfg.SNISyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			a.syncSNIAllowlist(ctx)
		}
	}
}

// RunControlPlane runs the single-leader Seed control loops (heartbeat, Kamaji desired-state
// reconciliation, and operational command polling) until ctx cancels (shutdown or leadership loss).
func (a *Agent) RunControlPlane(ctx context.Context) error {
	a.sendHeartbeat(ctx)
	a.reconcileDesired(ctx)

	var (
		wg    sync.WaitGroup
		cmdWG sync.WaitGroup
	)
	startLoop := func(interval time.Duration, fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					fn(ctx)
				}
			}
		}()
	}

	startLoop(a.cfg.HeartbeatInterval, a.sendHeartbeat)
	startLoop(a.cfg.ReconcileInterval, a.reconcileDesired)
	startLoop(a.cfg.CommandInterval, func(c context.Context) {
		a.pollCommandsWithWG(c, &cmdWG)
	})

	<-ctx.Done()
	wg.Wait()
	cmdWG.Wait()
	return nil
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	hbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := a.client.Heartbeat(hbCtx, connect.NewRequest(&edgev1.HeartbeatRequest{
		AgentVersion:   a.cfg.AgentVersion,
		ActiveTcpCount: a.drv.ActiveCount(),
		EtcdPools:      a.drv.CollectEtcdMetrics(hbCtx),
	}))
	if err != nil {
		a.log.WarnContext(ctx, "edgeagent heartbeat failed", "error", err)
	}
}

func (a *Agent) reconcileDesired(ctx context.Context) {
	listCtx, listCancel := context.WithTimeout(ctx, 15*time.Second)
	resp, err := a.client.ListDesiredClusters(listCtx, connect.NewRequest(&edgev1.ListDesiredClustersRequest{}))
	listCancel()
	if err != nil {
		a.log.WarnContext(ctx, "edgeagent list desired clusters failed", "error", err)
		return
	}
	clusters := resp.Msg.GetClusters()
	activeIDs := make(map[string]struct{}, len(clusters))
	for _, desired := range clusters {
		if cid := strings.TrimSpace(desired.GetClusterId()); cid != "" {
			activeIDs[cid] = struct{}{}
		}
	}

	// Isolate each cluster reconciliation with its own 30s context and bounded concurrency (max 8)
	// so one unreachable/slow tenant cluster can never starve other clusters on the same L0 Seed.
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, d := range clusters {
		desired := d
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			clusterCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			obs, drvErr := a.drv.ReconcileCluster(clusterCtx, desired)
			cancel()
			if drvErr != nil {
				a.log.WarnContext(ctx, "edgeagent reconcile cluster failed", "cluster_id", desired.GetClusterId(), "error", drvErr)
				return
			}
			report := &edgev1.ReportClusterStateRequest{
				ClusterId:                 obs.ClusterID,
				ObservedGeneration:        obs.ObservedGeneration,
				ControlPlaneReady:         obs.ControlPlaneReady,
				ObservedKubernetesVersion: obs.ObservedVersion,
				ObservedEtcdUsedMib:       obs.ObservedEtcdUsedMiB,
				Nodes:                     obs.Nodes,
				Addons:                    obs.Addons,
				StatusMessage:             obs.StatusMessage,
			}
			if obs.CACertPEM != "" {
				ca := obs.CACertPEM
				report.CaCertPem = &ca
			}
			if obs.OIDCJWKSJSON != "" {
				jwks := obs.OIDCJWKSJSON
				report.OidcJwksJson = &jwks
			}
			repCtx, repCancel := context.WithTimeout(ctx, 10*time.Second)
			_, repErr := a.client.ReportClusterState(repCtx, connect.NewRequest(report))
			repCancel()
			if repErr != nil {
				a.log.WarnContext(ctx, "edgeagent report cluster state failed", "cluster_id", obs.ClusterID, "error", repErr)
			}
		}()
	}
	wg.Wait()

	if resp.Msg.GetFullSnapshot() {
		gcCtx, gcCancel := context.WithTimeout(ctx, 20*time.Second)
		gcErr := a.drv.GCOrphanClusters(gcCtx, activeIDs)
		gcCancel()
		if gcErr != nil {
			a.log.WarnContext(ctx, "edgeagent orphan cluster GC warning", "error", gcErr)
		}
	}
}

func (a *Agent) pollCommands(ctx context.Context) {
	a.pollCommandsWithWG(ctx, &a.cmdWG)
}

func (a *Agent) pollCommandsWithWG(ctx context.Context, cmdWG *sync.WaitGroup) {
	pollCtx, pollCancel := context.WithTimeout(ctx, 10*time.Second)
	resp, err := a.client.PollEdgeCommands(pollCtx, connect.NewRequest(&edgev1.PollEdgeCommandsRequest{MaxCommands: 10}))
	pollCancel()
	if err != nil {
		return
	}
	cmds := resp.Msg.GetCommands()
	if len(cmds) == 0 {
		return
	}
	// Dispatch polled commands asynchronously across isolated fast/slow concurrency pools so a
	// long-running DrainNode or etcd maintenance command on one tenant cluster can NEVER block
	// subsequent pollCommands ticks or starve fast IssueKubeconfig / IssueBootstrapToken calls.
	for _, c := range cmds {
		cmd := c
		cmdID := strings.TrimSpace(cmd.GetCommandId())
		if cmdID != "" {
			if _, loaded := a.inFlight.LoadOrStore(cmdID, struct{}{}); loaded {
				continue
			}
		}
		sem := a.fastSem
		if isSlowCommand(cmd.GetCommandType()) {
			sem = a.slowSem
		}
		cmdWG.Add(1)
		go func() {
			defer cmdWG.Done()
			if cmdID != "" {
				defer a.inFlight.Delete(cmdID)
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			// Guard against executing stale commands that already expired while waiting behind semaphore slots.
			if exp := cmd.GetExpiresAt(); exp != nil && time.Now().UTC().After(exp.AsTime()) {
				a.log.WarnContext(ctx, "skipping expired edge command after queue wait", "command_id", cmd.GetCommandId(), "command_type", cmd.GetCommandType().String())
				repCtx, repCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				_, _ = a.client.CompleteEdgeCommand(repCtx, connect.NewRequest(&edgev1.CompleteEdgeCommandRequest{
					CommandId:    cmd.GetCommandId(),
					Succeeded:    false,
					ErrorMessage: "command expired while queued on Seed edgeagent",
				}))
				repCancel()
				return
			}

			cmdTimeout := commandExecutionTimeout(cmd)
			execCtx, execCancel := context.WithTimeout(ctx, cmdTimeout)
			resJSON, execErr := a.drv.ExecuteCommand(execCtx, cmd)
			execCancel()

			comp := &edgev1.CompleteEdgeCommandRequest{
				CommandId: cmd.GetCommandId(),
				Succeeded: execErr == nil,
			}
			if execErr != nil {
				comp.ErrorMessage = execErr.Error()
			} else {
				comp.ResultJson = resJSON
			}
			compCtx, compCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_, compErr := a.client.CompleteEdgeCommand(compCtx, connect.NewRequest(comp))
			compCancel()
			if compErr != nil {
				a.log.WarnContext(ctx, "edgeagent complete command failed", "command_id", cmd.GetCommandId(), "error", compErr)
			}
		}()
	}
}

func isSlowCommand(ct edgev1.EdgeCommandType) bool {
	switch ct {
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE,
		edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DEFRAG_ETCD_POOL,
		edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD:
		return true
	default:
		return false
	}
}

func commandExecutionTimeout(cmd *edgev1.EdgeCommand) time.Duration {
	switch cmd.GetCommandType() {
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE:
		var p struct {
			GraceSeconds        int64 `json:"grace_seconds"`
			DrainTimeoutSeconds int64 `json:"drain_timeout_seconds"`
		}
		_ = json.Unmarshal([]byte(cmd.GetPayloadJson()), &p)
		d := max(p.DrainTimeoutSeconds, p.GraceSeconds)
		if d < 150 {
			d = 150
		}
		if d > 630 {
			d = 630
		}
		return time.Duration(d+30) * time.Second
	case edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DEFRAG_ETCD_POOL,
		edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_SNAPSHOT_ETCD:
		return 150 * time.Second
	default:
		return 30 * time.Second
	}
}

func (a *Agent) syncSNIAllowlist(ctx context.Context) {
	if strings.TrimSpace(a.cfg.SNIOutputPath) == "" && a.cfg.OnSNIUpdate == nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	a.etagMu.Lock()
	etag := a.lastETag
	a.etagMu.Unlock()

	resp, err := a.client.GetSniAllowlistSnapshot(reqCtx, connect.NewRequest(&edgev1.GetSniAllowlistSnapshotRequest{
		IfNoneMatch: etag,
	}))
	if err != nil {
		a.log.WarnContext(ctx, "edgeagent SNI snapshot sync failed", "error", err)
		return
	}
	if resp.Msg.GetNotModified() {
		return
	}
	if a.cfg.OnSNIUpdate != nil {
		a.cfg.OnSNIUpdate(resp.Msg.GetEntries())
	}
	if strings.TrimSpace(a.cfg.SNIOutputPath) != "" {
		payload := map[string]any{
			"etag":       resp.Msg.GetEtag(),
			"updated_at": time.Now().UTC().Format(time.RFC3339),
			"entries":    resp.Msg.GetEntries(),
		}
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return
		}
		if err := os.MkdirAll(filepath.Dir(a.cfg.SNIOutputPath), 0o755); err != nil {
			return
		}
		tmp := a.cfg.SNIOutputPath + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return
		}
		if err := os.Rename(tmp, a.cfg.SNIOutputPath); err != nil {
			return
		}
	}
	a.etagMu.Lock()
	a.lastETag = resp.Msg.GetEtag()
	a.etagMu.Unlock()
	a.log.InfoContext(ctx, "updated SNI allowlist snapshot", "etag", resp.Msg.GetEtag(), "entries", len(resp.Msg.GetEntries()))
}
