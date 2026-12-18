// Package sni implements Grove's fail-closed L4 TLS SNI pass-through gateway for L0 Seed cells.
// It holds zero tenant TLS keys: it peeks the raw TLS ClientHello SNI (or dedicated EndpointProxy
// source IP for raw-IP VPC Private VIP connections), enforces the central SNIAllowlist + source-IP
// bindings, and splices raw TCP bytes directly to the tenant's Kamaji kube-apiserver Service.
package sni

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/driver"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

// UpstreamResolver resolves a Grove cluster ID (gcls_...) to its live Seed-local kube-apiserver host:port.
type UpstreamResolver func(ctx context.Context, clusterID string) (string, error)

// NewSeedServiceResolver looks up the live ClusterIP:6443 of the Kamaji apiserver Service in the
// tenant's Seed namespace so connections work identically in-cluster and on hostNetwork Seed nodes.
func NewSeedServiceResolver(seedKube kubernetes.Interface) UpstreamResolver {
	return NewSeedServiceResolverForPort(seedKube, 6443)
}

// NewSeedServiceResolverForPort looks up the live ClusterIP:<targetPort> of the Kamaji apiserver Service
// (e.g. 6443 for kube-apiserver or 8132 for Konnectivity server).
func NewSeedServiceResolverForPort(seedKube kubernetes.Interface, targetPort int32) UpstreamResolver {
	var (
		mu    sync.RWMutex
		cache = make(map[string]cachedAddr)
	)
	return func(ctx context.Context, clusterID string) (string, error) {
		mu.RLock()
		if item, ok := cache[clusterID]; ok && time.Now().Before(item.expiresAt) {
			mu.RUnlock()
			return item.addr, nil
		}
		mu.RUnlock()

		ns := driver.TenantNamespace(clusterID)
		svc, err := seedKube.CoreV1().Services(ns).Get(ctx, "apiserver", metav1.GetOptions{})
		if err != nil {
			return "", fmt.Errorf("lookup Kamaji apiserver Service %s/apiserver: %w", ns, err)
		}
		ip := strings.TrimSpace(svc.Spec.ClusterIP)
		if ip == "" || strings.EqualFold(ip, "None") {
			return "", fmt.Errorf("Kamaji apiserver Service %s/apiserver has no ClusterIP", ns)
		}
		port := targetPort
		for _, p := range svc.Spec.Ports {
			if p.Port == targetPort {
				port = p.Port
				break
			}
		}
		addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
		mu.Lock()
		cache[clusterID] = cachedAddr{addr: addr, expiresAt: time.Now().Add(15 * time.Second)}
		mu.Unlock()
		return addr, nil
	}
}

type cachedAddr struct {
	addr      string
	expiresAt time.Time
}

type compiledEntry struct {
	clusterID        string
	sniHostname      string
	upstreamHint     string
	publicAccess     bool
	suspended        bool
	publicCIDRs      []netip.Prefix
	workerIPs        map[netip.Addr]struct{}
	endpointProxyIPs map[netip.Addr]struct{}
}

// Mode controls which callers and upstreams a Gateway instance authorizes.
type Mode int

const (
	// ModeAPIServer serves Kubernetes API Server (:6443) for workers, private EndpointProxies, and optional public CIDRs.
	ModeAPIServer Mode = iota
	// ModeKonnectivity serves Konnectivity reverse-tunnel (:8132) strictly for registered cluster workers
	// (platform internal clusters) and each cluster's dedicated VPC EndpointProxy (single-NIC tenant VPC clusters),
	// never public Internet clients.
	ModeKonnectivity
)

const (
	// maxTLSRecordSize + 5-byte TLS record header with margin for post-quantum ML-KEM ClientHello payloads.
	clientHelloBufSize = 20 * 1024
	defaultMaxConns    = 8192
)

type activeConn struct {
	conn     net.Conn
	upstream net.Conn
	src      netip.Addr
	sniHost  string
}

// Gateway is a fail-closed L4 TLS SNI pass-through proxy fed atomically by edgeagent's allowlist sync.
type Gateway struct {
	resolver UpstreamResolver
	mode     Mode
	log      *slog.Logger
	connSem  chan struct{}

	mu          sync.RWMutex
	bySNI       map[string]*compiledEntry
	byProxyIP   map[netip.Addr]*compiledEntry
	byWorkerIP  map[netip.Addr]*compiledEntry
	activeConns map[string]map[*activeConn]struct{}
	dialTimeout time.Duration
	peekTimeout time.Duration
}

// NewGateway constructs a fail-closed API Server SNI Gateway backed by resolver.
func NewGateway(resolver UpstreamResolver, log *slog.Logger) *Gateway {
	return NewGatewayWithMode(resolver, ModeAPIServer, log)
}

// NewGatewayWithMode constructs a fail-closed L4 gateway operating in ModeAPIServer or ModeKonnectivity.
func NewGatewayWithMode(resolver UpstreamResolver, mode Mode, log *slog.Logger) *Gateway {
	if log == nil {
		log = slog.Default()
	}
	return &Gateway{
		resolver:    resolver,
		mode:        mode,
		log:         log,
		connSem:     make(chan struct{}, defaultMaxConns),
		bySNI:       make(map[string]*compiledEntry),
		byProxyIP:   make(map[netip.Addr]*compiledEntry),
		byWorkerIP:  make(map[netip.Addr]*compiledEntry),
		activeConns: make(map[string]map[*activeConn]struct{}),
		dialTimeout: 5 * time.Second,
		peekTimeout: 5 * time.Second,
	}
}

// UpdateSnapshot atomically replaces the active SNI allowlist table from grove-edgeapi
// and immediately severs active streams whose cluster was removed, suspended, or whose source IP lost authorization.
func (g *Gateway) UpdateSnapshot(entries []*edgev1.SniClusterEntry) {
	nextSNI := make(map[string]*compiledEntry, len(entries))
	nextByID := make(map[string]*compiledEntry, len(entries))
	nextProxy := make(map[netip.Addr]*compiledEntry)
	nextWorker := make(map[netip.Addr]*compiledEntry)
	workerConflicts := make(map[netip.Addr]struct{})
	proxyConflicts := make(map[netip.Addr]struct{})

	for _, e := range entries {
		if e == nil || strings.TrimSpace(e.GetClusterId()) == "" {
			continue
		}
		ce := &compiledEntry{
			clusterID:        strings.TrimSpace(e.GetClusterId()),
			sniHostname:      strings.ToLower(strings.TrimSpace(e.GetSniHostname())),
			upstreamHint:     strings.TrimSpace(e.GetUpstreamApiserverAddr()),
			publicAccess:     e.GetPublicAccess(),
			suspended:        e.GetSuspended(),
			workerIPs:        make(map[netip.Addr]struct{}, len(e.GetAllowedWorkerPlatformIps())),
			endpointProxyIPs: make(map[netip.Addr]struct{}, len(e.GetAllowedEndpointProxyPlatformIps())),
		}
		for _, raw := range e.GetPublicAllowedCidrs() {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				ce.publicCIDRs = append(ce.publicCIDRs, p)
			}
		}
		for _, raw := range e.GetAllowedWorkerPlatformIps() {
			if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				unmapped := addr.Unmap()
				ce.workerIPs[unmapped] = struct{}{}
				if existing, exists := nextWorker[unmapped]; exists && existing.clusterID != ce.clusterID {
					workerConflicts[unmapped] = struct{}{}
				} else {
					nextWorker[unmapped] = ce
				}
			}
		}
		for _, raw := range e.GetAllowedEndpointProxyPlatformIps() {
			if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				unmapped := addr.Unmap()
				ce.endpointProxyIPs[unmapped] = struct{}{}
				if existing, exists := nextProxy[unmapped]; exists && existing.clusterID != ce.clusterID {
					proxyConflicts[unmapped] = struct{}{}
				} else {
					nextProxy[unmapped] = ce
				}
			}
		}
		if ce.sniHostname != "" {
			nextSNI[ce.sniHostname] = ce
		}
		nextByID[ce.clusterID] = ce
	}
	for conflicted := range workerConflicts {
		delete(nextWorker, conflicted)
	}
	for conflicted := range proxyConflicts {
		delete(nextProxy, conflicted)
	}

	var toClose []net.Conn
	g.mu.Lock()
	g.bySNI = nextSNI
	g.byProxyIP = nextProxy
	g.byWorkerIP = nextWorker
	for clusterID, conns := range g.activeConns {
		ce := nextByID[clusterID]
		for ac := range conns {
			if ce == nil || !g.entryAuthorizes(ce, ac.sniHost, ac.src) {
				toClose = append(toClose, ac.conn)
				if ac.upstream != nil {
					toClose = append(toClose, ac.upstream)
				}
				delete(conns, ac)
			}
		}
		if len(conns) == 0 {
			delete(g.activeConns, clusterID)
		}
	}
	g.mu.Unlock()

	for _, c := range toClose {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	}
}

// Serve accepts incoming TLS TCP connections on ln and transparently forwards authorized streams.
func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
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
			g.log.WarnContext(ctx, "sni gateway accept error", "error", err)
			continue
		}
		select {
		case g.connSem <- struct{}{}:
		default:
			g.log.WarnContext(ctx, "sni gateway connection limit reached; rejecting connection", "remote", conn.RemoteAddr())
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-g.connSem }()
			g.handleConn(ctx, c)
		}(conn)
	}
}

func (g *Gateway) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	srcAddr, ok := remoteIP(client.RemoteAddr())
	if !ok {
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(g.peekTimeout))
	br := bufio.NewReaderSize(client, clientHelloBufSize)
	sniHost, peekErr := peekTLSClientHelloSNI(br)
	_ = client.SetReadDeadline(time.Time{})
	if peekErr != nil && !errors.Is(peekErr, errNoSNI) {
		g.log.DebugContext(ctx, "sni gateway rejected non-TLS connection", "src", srcAddr.String(), "error", peekErr)
		return
	}

	entry, allowed := g.authorize(sniHost, srcAddr)
	if !allowed || entry == nil {
		g.log.WarnContext(ctx, "sni gateway rejected unauthorized connection (fail-closed)", "mode", g.mode, "sni", sniHost, "src", srcAddr.String())
		return
	}

	upstreamAddr, err := g.lookupUpstream(ctx, entry)
	if err != nil {
		g.log.WarnContext(ctx, "sni gateway upstream resolution failed", "mode", g.mode, "cluster_id", entry.clusterID, "sni", sniHost, "error", err)
		return
	}

	dialer := &net.Dialer{Timeout: g.dialTimeout, KeepAlive: 30 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", upstreamAddr)
	if err != nil {
		g.log.WarnContext(ctx, "sni gateway upstream dial failed", "cluster_id", entry.clusterID, "upstream", upstreamAddr, "error", err)
		return
	}
	defer upstream.Close()

	tracked := &activeConn{conn: client, upstream: upstream, src: srcAddr, sniHost: sniHost}
	g.mu.Lock()
	// Re-check authorization atomically under g.mu before registering activeConns so a cluster
	// suspension or CIDR revocation that arrived during the DialContext window cannot leak through.
	curEntry, stillAllowed := g.authorizeLocked(sniHost, srcAddr)
	if !stillAllowed || curEntry == nil || curEntry.clusterID != entry.clusterID {
		g.mu.Unlock()
		g.log.WarnContext(ctx, "sni gateway dropped connection revoked during upstream dial", "mode", g.mode, "cluster_id", entry.clusterID, "src", srcAddr.String())
		return
	}
	if g.activeConns[entry.clusterID] == nil {
		g.activeConns[entry.clusterID] = make(map[*activeConn]struct{})
	}
	g.activeConns[entry.clusterID][tracked] = struct{}{}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if set := g.activeConns[entry.clusterID]; set != nil {
			delete(set, tracked)
			if len(set) == 0 {
				delete(g.activeConns, entry.clusterID)
			}
		}
		g.mu.Unlock()
	}()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = client.SetDeadline(time.Now())
		_ = upstream.SetDeadline(time.Now())
	})
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, br)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (g *Gateway) lookupUpstream(ctx context.Context, entry *compiledEntry) (string, error) {
	if g.resolver != nil {
		addr, err := g.resolver(ctx, entry.clusterID)
		if err == nil && addr != "" {
			return addr, nil
		}
		if g.mode == ModeKonnectivity {
			return "", fmt.Errorf("konnectivity upstream resolution failed (fail-closed): %w", err)
		}
	}
	if g.mode == ModeKonnectivity {
		return "", fmt.Errorf("konnectivity gateway requires live Seed Service resolver")
	}
	if entry.upstreamHint != "" {
		return entry.upstreamHint, nil
	}
	return fmt.Sprintf("apiserver.%s.svc.cluster.local:6443", driver.TenantNamespace(entry.clusterID)), nil
}

func (g *Gateway) authorize(sniHost string, src netip.Addr) (*compiledEntry, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.authorizeLocked(sniHost, src)
}

func (g *Gateway) authorizeLocked(sniHost string, src netip.Addr) (*compiledEntry, bool) {
	src = src.Unmap()
	host := strings.ToLower(strings.TrimSpace(sniHost))

	if g.mode == ModeKonnectivity {
		// Konnectivity :8132 strictly accepts registered cluster worker platform IPs (internal platform clusters),
		// each cluster's dedicated VPC EndpointProxy platform IP (single-NIC tenant VPC clusters), or Seed loopback;
		// never public Internet clients and never cross-cluster IPs.
		if host != "" {
			ce, ok := g.bySNI[host]
			if !ok || !g.entryAuthorizes(ce, host, src) {
				return nil, false
			}
			return ce, true
		}
		if ce, ok := g.byProxyIP[src]; ok && g.entryAuthorizes(ce, "", src) {
			return ce, true
		}
		if ce, ok := g.byWorkerIP[src]; ok && g.entryAuthorizes(ce, "", src) {
			return ce, true
		}
		return nil, false
	}

	if host == "" || isInClusterKubernetesSNI(host) {
		// Raw-IP TLS or standard in-cluster Kubernetes API Service DNS (kubernetes / kubernetes.default.svc[.cluster.local])
		// arriving via a cluster's dedicated EndpointProxy or Worker platform IP is strictly bound by source IP.
		if ce, ok := g.byProxyIP[src]; ok && !ce.suspended {
			return ce, true
		}
		if ce, ok := g.byWorkerIP[src]; ok && !ce.suspended {
			return ce, true
		}
		return nil, false
	}

	ce, ok := g.bySNI[host]
	if !ok || !g.entryAuthorizes(ce, host, src) {
		return nil, false
	}
	return ce, true
}

func (g *Gateway) entryAuthorizes(ce *compiledEntry, sniHost string, src netip.Addr) bool {
	if ce == nil || ce.suspended {
		return false
	}
	src = src.Unmap()
	if src.IsLoopback() {
		return true
	}
	if _, ok := ce.workerIPs[src]; ok {
		return true
	}
	if _, ok := ce.endpointProxyIPs[src]; ok {
		return true
	}
	if g.mode == ModeKonnectivity {
		return false
	}
	if sni := strings.TrimSpace(sniHost); sni != "" && !isInClusterKubernetesSNI(sni) && ce.publicAccess {
		if len(ce.publicCIDRs) == 0 {
			return true
		}
		for _, pfx := range ce.publicCIDRs {
			if pfx.Contains(src) {
				return true
			}
		}
	}
	return false
}

func isInClusterKubernetesSNI(host string) bool {
	switch host {
	case "kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local":
		return true
	default:
		return false
	}
}

func remoteIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

var errNoSNI = errors.New("tls client hello contains no server_name extension")

// peekTLSClientHelloSNI peeks a single TLS ClientHello record from br without consuming any bytes.
func peekTLSClientHelloSNI(br *bufio.Reader) (string, error) {
	hdr, err := br.Peek(5)
	if err != nil {
		return "", err
	}
	if hdr[0] != 0x16 { // TLS Handshake record
		return "", fmt.Errorf("not a TLS handshake record (type=0x%02x)", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > 16384 {
		return "", fmt.Errorf("invalid TLS ClientHello record length %d", recLen)
	}
	rec, err := br.Peek(5 + recLen)
	if err != nil {
		return "", err
	}
	p := rec[5:]
	if p[0] != 0x01 { // HandshakeType ClientHello
		return "", fmt.Errorf("not a ClientHello (type=0x%02x)", p[0])
	}
	hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if len(p) < 4+hsLen {
		return "", fmt.Errorf("truncated ClientHello")
	}
	p = p[4 : 4+hsLen]
	// Skip legacy_version (2) + random (32)
	if len(p) < 34 {
		return "", fmt.Errorf("short ClientHello header")
	}
	p = p[34:]
	// Skip session_id
	if len(p) < 1 || len(p) < 1+int(p[0]) {
		return "", fmt.Errorf("short session_id")
	}
	p = p[1+int(p[0]):]
	// Skip cipher_suites
	if len(p) < 2 {
		return "", fmt.Errorf("short cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(p[0:2]))
	if len(p) < 2+csLen {
		return "", fmt.Errorf("truncated cipher_suites")
	}
	p = p[2+csLen:]
	// Skip compression_methods
	if len(p) < 1 || len(p) < 1+int(p[0]) {
		return "", fmt.Errorf("short compression_methods")
	}
	p = p[1+int(p[0]):]
	// Parse extensions
	if len(p) < 2 {
		return "", errNoSNI
	}
	extLen := int(binary.BigEndian.Uint16(p[0:2]))
	p = p[2:]
	if len(p) < extLen {
		extLen = len(p)
	}
	p = p[:extLen]
	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p[0:2])
		eLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < eLen {
			return "", errNoSNI
		}
		if extType == 0x0000 { // server_name
			ext := p[:eLen]
			if len(ext) < 5 {
				return "", errNoSNI
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ext = ext[2:]
			if len(ext) < listLen {
				listLen = len(ext)
			}
			ext = ext[:listLen]
			for len(ext) >= 3 {
				nameType := ext[0]
				nameLen := int(binary.BigEndian.Uint16(ext[1:3]))
				ext = ext[3:]
				if len(ext) < nameLen {
					break
				}
				if nameType == 0x00 { // host_name
					return string(ext[:nameLen]), nil
				}
				ext = ext[nameLen:]
			}
		}
		p = p[eLen:]
	}
	return "", errNoSNI
}
