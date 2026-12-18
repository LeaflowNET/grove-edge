// endpointproxy is Grove's ultra-lightweight pure L4 TCP pass-through proxy running inside
// each cluster's VPC Private Endpoint micro-VM. It holds zero TLS keys and forwards raw TLS
// connections from the Compute VirtualIP (eth1) directly over the ControlPlane PlatformNetwork (eth0)
// to the regional L0 Seed's SNI gateways (:6443 kube-apiserver and optional :8132 Konnectivity).
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxProxyConns = 4096

// Proxy forwards raw L4 TCP streams from listenAddr to upstreamAddr without TLS termination.
type Proxy struct {
	listenAddr   string
	upstreamAddr string
	dialTimeout  time.Duration
	log          *slog.Logger
	connSem      chan struct{}
	activeConns  atomic.Int64
}

// NewProxy constructs an L4 TCP pass-through proxy.
func NewProxy(listenAddr, upstreamAddr string, log *slog.Logger) *Proxy {
	if log == nil {
		log = slog.Default()
	}
	return &Proxy{
		listenAddr:   listenAddr,
		upstreamAddr: upstreamAddr,
		dialTimeout:  5 * time.Second,
		log:          log,
		connSem:      make(chan struct{}, maxProxyConns),
	}
}

// Serve accepts incoming TCP connections on ln and splices each stream to upstreamAddr until ctx cancels.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			p.log.Warn("endpoint proxy accept error", "error", err)
			continue
		}
		select {
		case p.connSem <- struct{}{}:
		default:
			p.log.Warn("endpoint proxy connection limit reached; rejecting", "remote", conn.RemoteAddr())
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-p.connSem }()
			p.forward(ctx, c)
		}(conn)
	}
}

func (p *Proxy) forward(ctx context.Context, client net.Conn) {
	p.activeConns.Add(1)
	defer p.activeConns.Add(-1)
	defer client.Close()

	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	dialer := &net.Dialer{Timeout: p.dialTimeout, KeepAlive: 30 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", p.upstreamAddr)
	if err != nil {
		p.log.WarnContext(ctx, "upstream dial failed", "upstream", p.upstreamAddr, "error", err)
		return
	}
	defer upstream.Close()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = client.SetDeadline(time.Now())
		_ = upstream.SetDeadline(time.Now())
	})
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go pipe(upstream, client)
	go pipe(client, upstream)
	wg.Wait()
}

// CheckUpstream verifies TCP connectivity to the Seed Envoy platform endpoint.
func (p *Proxy) CheckUpstream(ctx context.Context) error {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", p.upstreamAddr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	listenAddr := flag.String("listen", envOr("GROVE_PROXY_LISTEN", ":6443"), "Primary API server TCP listen address")
	upstreamAddr := flag.String("upstream", envOr("GROVE_PROXY_UPSTREAM", ""), "Seed API server platform endpoint (host:port)")
	konnListenAddr := flag.String("konnectivity-listen", envOr("GROVE_PROXY_KONNECTIVITY_LISTEN", ":8132"), "Optional Konnectivity TCP listen address")
	konnUpstreamAddr := flag.String("konnectivity-upstream", envOr("GROVE_PROXY_KONNECTIVITY_UPSTREAM", ""), "Optional Seed Konnectivity platform endpoint (host:port)")
	healthAddr := flag.String("health-listen", envOr("GROVE_PROXY_HEALTH", "127.0.0.1:8081"), "HTTP healthz listen address")
	flag.Parse()

	if strings.TrimSpace(*upstreamAddr) == "" {
		log.Error("GROVE_PROXY_UPSTREAM / --upstream is required")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	apiProxy := NewProxy(*listenAddr, strings.TrimSpace(*upstreamAddr), log)
	apiLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Error("endpoint proxy listen failed", "addr", *listenAddr, "error", err)
		os.Exit(1)
	}

	var konnProxy *Proxy
	var konnLn net.Listener
	if ku := strings.TrimSpace(*konnUpstreamAddr); ku != "" {
		kl := strings.TrimSpace(*konnListenAddr)
		if kl == "" {
			kl = ":8132"
		}
		konnLn, err = net.Listen("tcp", kl)
		if err != nil {
			_ = apiLn.Close()
			log.Error("endpoint proxy konnectivity listen failed", "addr", kl, "error", err)
			os.Exit(1)
		}
		konnProxy = NewProxy(kl, ku, log)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := apiProxy.CheckUpstream(r.Context()); err != nil {
			http.Error(w, "api upstream unreachable: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		if konnProxy != nil {
			if err := konnProxy.CheckUpstream(r.Context()); err != nil {
				http.Error(w, "konnectivity upstream unreachable: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthSrv := &http.Server{Addr: *healthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("endpoint proxy health server exited", "error", err)
		}
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = healthSrv.Shutdown(shutCtx)
	}()

	log.Info("grove endpointproxy started",
		"listen", *listenAddr,
		"upstream", strings.TrimSpace(*upstreamAddr),
		"konnectivity_listen", strings.TrimSpace(*konnListenAddr),
		"konnectivity_upstream", strings.TrimSpace(*konnUpstreamAddr),
		"health", *healthAddr,
	)

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if sErr := apiProxy.Serve(ctx, apiLn); sErr != nil {
			errCh <- sErr
		}
	}()
	if konnProxy != nil && konnLn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sErr := konnProxy.Serve(ctx, konnLn); sErr != nil {
				errCh <- sErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for sErr := range errCh {
		if sErr != nil {
			log.Error("endpoint proxy exited with error", "error", sErr)
			os.Exit(1)
		}
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
