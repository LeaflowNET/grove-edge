package agent

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
	"github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1/edgev1connect"
)

type fakeEdgeClient struct {
	edgev1connect.EdgeControlServiceClient
	mu          sync.Mutex
	pollBatches [][]*edgev1.EdgeCommand
	completed   map[string]time.Time
	lastReq     map[string]*edgev1.CompleteEdgeCommandRequest
	compCh      chan string
	sniCalls    atomic.Int32
	hbCalls     atomic.Int32
	syncCalls   atomic.Int32
}

func (f *fakeEdgeClient) Heartbeat(_ context.Context, _ *connect.Request[edgev1.HeartbeatRequest]) (*connect.Response[edgev1.HeartbeatResponse], error) {
	f.hbCalls.Add(1)
	return connect.NewResponse(&edgev1.HeartbeatResponse{}), nil
}

func (f *fakeEdgeClient) ListDesiredClusters(_ context.Context, _ *connect.Request[edgev1.ListDesiredClustersRequest]) (*connect.Response[edgev1.ListDesiredClustersResponse], error) {
	f.syncCalls.Add(1)
	return connect.NewResponse(&edgev1.ListDesiredClustersResponse{}), nil
}

func (f *fakeEdgeClient) GetSniAllowlistSnapshot(_ context.Context, _ *connect.Request[edgev1.GetSniAllowlistSnapshotRequest]) (*connect.Response[edgev1.GetSniAllowlistSnapshotResponse], error) {
	f.sniCalls.Add(1)
	return connect.NewResponse(&edgev1.GetSniAllowlistSnapshotResponse{
		Etag: "etag-v1",
		Entries: []*edgev1.SniClusterEntry{
			{ClusterId: "gcls_01test", SniHostname: "gcls-01test.hk.grove.local"},
		},
	}), nil
}

func (f *fakeEdgeClient) PollEdgeCommands(_ context.Context, _ *connect.Request[edgev1.PollEdgeCommandsRequest]) (*connect.Response[edgev1.PollEdgeCommandsResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pollBatches) == 0 {
		return connect.NewResponse(&edgev1.PollEdgeCommandsResponse{}), nil
	}
	batch := f.pollBatches[0]
	f.pollBatches = f.pollBatches[1:]
	return connect.NewResponse(&edgev1.PollEdgeCommandsResponse{Commands: batch}), nil
}

func (f *fakeEdgeClient) CompleteEdgeCommand(_ context.Context, req *connect.Request[edgev1.CompleteEdgeCommandRequest]) (*connect.Response[edgev1.CompleteEdgeCommandResponse], error) {
	f.mu.Lock()
	f.completed[req.Msg.GetCommandId()] = time.Now()
	if f.lastReq != nil {
		f.lastReq[req.Msg.GetCommandId()] = req.Msg
	}
	f.mu.Unlock()
	select {
	case f.compCh <- req.Msg.GetCommandId():
	default:
	}
	return connect.NewResponse(&edgev1.CompleteEdgeCommandResponse{}), nil
}

type blockingDrainDriver struct {
	drainStarted chan struct{}
	drainRelease chan struct{}
	fastCount    atomic.Int32
}

func (d *blockingDrainDriver) ReconcileCluster(context.Context, *edgev1.DesiredCluster) (*driver.ObservedCluster, error) {
	return nil, nil
}
func (d *blockingDrainDriver) GCOrphanClusters(context.Context, map[string]struct{}) error {
	return nil
}
func (d *blockingDrainDriver) CollectEtcdMetrics(context.Context) []*edgev1.EtcdPoolMetrics {
	return nil
}
func (d *blockingDrainDriver) ActiveCount() int64 { return 0 }
func (d *blockingDrainDriver) ExecuteCommand(ctx context.Context, cmd *edgev1.EdgeCommand) (string, error) {
	if cmd.GetCommandType() == edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE {
		close(d.drainStarted)
		select {
		case <-d.drainRelease:
			return `{"drained":true}`, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	d.fastCount.Add(1)
	return `{"kubeconfig_yaml":"ok"}`, nil
}

func TestSlowDrainDoesNotBlockFastPollCommands(t *testing.T) {
	drv := &blockingDrainDriver{
		drainStarted: make(chan struct{}),
		drainRelease: make(chan struct{}),
	}
	cli := &fakeEdgeClient{
		pollBatches: [][]*edgev1.EdgeCommand{
			{
				{
					CommandId:   "cmd-slow-drain",
					CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_DRAIN_NODE,
					PayloadJson: `{"grace_seconds":300}`,
				},
			},
			{
				{
					CommandId:   "cmd-fast-kubeconfig",
					CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_KUBECONFIG,
					PayloadJson: `{}`,
				},
			},
		},
		completed: make(map[string]time.Time),
		compCh:    make(chan string, 4),
	}
	ag := &Agent{
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		drv:     drv,
		client:  cli,
		fastSem: make(chan struct{}, 16),
		slowSem: make(chan struct{}, 4),
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Tick 1 dispatches slow DrainNode and MUST return immediately without waiting for DrainNode to finish.
	t0 := time.Now()
	ag.pollCommands(ctx)
	require.Less(t, time.Since(t0), 100*time.Millisecond, "pollCommands must not block on slow DrainNode")

	<-drv.drainStarted

	// Tick 2 while DrainNode is still blocked MUST dispatch and complete fast IssueKubeconfig immediately.
	ag.pollCommands(ctx)
	select {
	case id := <-cli.compCh:
		require.Equal(t, "cmd-fast-kubeconfig", id)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("fast IssueKubeconfig was starved by in-flight slow DrainNode")
	}

	// Release DrainNode and verify clean shutdown wait.
	close(drv.drainRelease)
	select {
	case id := <-cli.compCh:
		require.Equal(t, "cmd-slow-drain", id)
	case <-time.After(time.Second):
		t.Fatal("slow DrainNode did not complete after release")
	}
	ag.cmdWG.Wait()
}

func TestQueuedCommandExpiredBeforeExecutionIsSkipped(t *testing.T) {
	drv := &blockingDrainDriver{}
	cli := &fakeEdgeClient{
		pollBatches: [][]*edgev1.EdgeCommand{
			{
				{
					CommandId:   "cmd-expired-token",
					CommandType: edgev1.EdgeCommandType_EDGE_COMMAND_TYPE_ISSUE_KUBECONFIG,
					PayloadJson: `{}`,
					ExpiresAt:   timestamppb.New(time.Now().UTC().Add(-5 * time.Second)),
				},
			},
		},
		completed: make(map[string]time.Time),
		lastReq:   make(map[string]*edgev1.CompleteEdgeCommandRequest),
		compCh:    make(chan string, 2),
	}
	ag := &Agent{
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		drv:     drv,
		client:  cli,
		fastSem: make(chan struct{}, 16),
		slowSem: make(chan struct{}, 4),
	}

	ag.pollCommands(t.Context())
	select {
	case id := <-cli.compCh:
		require.Equal(t, "cmd-expired-token", id)
	case <-time.After(time.Second):
		t.Fatal("expired command was not reported completed")
	}
	ag.cmdWG.Wait()

	require.Zero(t, drv.fastCount.Load(), "expired command must NOT invoke driver.ExecuteCommand")
	cli.mu.Lock()
	comp := cli.lastReq["cmd-expired-token"]
	cli.mu.Unlock()
	require.NotNil(t, comp)
	require.False(t, comp.GetSucceeded())
	require.Contains(t, comp.GetErrorMessage(), "expired while queued")
}

func TestRunDataPlaneAndControlPlaneIsolationForLeaderElection(t *testing.T) {
	drv := &blockingDrainDriver{}
	cli := &fakeEdgeClient{
		completed: make(map[string]time.Time),
	}
	var gotSNI atomic.Int32
	ag := &Agent{
		cfg: Config{
			HeartbeatInterval: 20 * time.Millisecond,
			ReconcileInterval: 20 * time.Millisecond,
			CommandInterval:   20 * time.Millisecond,
			SNISyncInterval:   20 * time.Millisecond,
			OnSNIUpdate: func(entries []*edgev1.SniClusterEntry) {
				if len(entries) == 1 {
					gotSNI.Add(1)
				}
			},
		},
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		drv:     drv,
		client:  cli,
		fastSem: make(chan struct{}, 16),
		slowSem: make(chan struct{}, 4),
	}

	// Non-leader replica runs ONLY RunDataPlane: SNI syncs immediately, zero heartbeat/reconcile calls.
	dpCtx, dpCancel := context.WithCancel(t.Context())
	dpDone := make(chan struct{})
	go func() {
		defer close(dpDone)
		_ = ag.RunDataPlane(dpCtx)
	}()
	require.Eventually(t, func() bool { return gotSNI.Load() >= 1 }, time.Second, 10*time.Millisecond)
	dpCancel()
	<-dpDone
	require.Zero(t, cli.hbCalls.Load(), "non-leader RunDataPlane must not send heartbeats")
	require.Zero(t, cli.syncCalls.Load(), "non-leader RunDataPlane must not reconcile Kamaji state")

	// Elected leader runs RunControlPlane: sends heartbeat & reconciles, exits cleanly on leadership loss.
	cpCtx, cpCancel := context.WithCancel(t.Context())
	cpDone := make(chan struct{})
	go func() {
		defer close(cpDone)
		_ = ag.RunControlPlane(cpCtx)
	}()
	require.Eventually(t, func() bool {
		return cli.hbCalls.Load() >= 1 && cli.syncCalls.Load() >= 1
	}, time.Second, 10*time.Millisecond)
	cpCancel()
	<-cpDone
}
