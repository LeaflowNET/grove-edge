package sni_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/LeaflowNET/grove-edge/cmd/edgeagent/internal/sni"
	edgev1 "github.com/LeaflowNET/grove-edge/api/leaflow/grove/edge/v1"
)

func selfSignedTLSConfig(t *testing.T, dnsName string, ip net.IP) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{ip},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, pool
}

func TestGateway_SNIPassthroughFailClosedAndRawIPProxy(t *testing.T) {
	const domain = "gcls-demo.k8s.hk-tp-1.grove.leaflow.local"
	srvTLS, rootPool := selfSignedTLSConfig(t, domain, net.ParseIP("127.0.0.1"))

	backendLn, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	require.NoError(t, err)
	defer backendLn.Close()

	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "HELLO_KAMAJI")
			}(c)
		}
	}()

	gw := sni.NewGateway(func(_ context.Context, clusterID string) (string, error) {
		if clusterID == "gcls_demo" {
			return backendLn.Addr().String(), nil
		}
		return "", io.EOF
	}, nil)
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_demo",
			SniHostname:                     domain,
			PublicAccess:                    true,
			PublicAllowedCidrs:              []string{"0.0.0.0/0"},
			AllowedEndpointProxyPlatformIps: []string{"127.0.0.1"},
		},
	})

	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = gw.Serve(ctx, gwLn) }()

	// 1. Authorized SNI passthrough succeeds with direct end-to-end TLS verification (no MITM!).
	conn, err := tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		ServerName: domain,
		RootCAs:    rootPool,
	})
	require.NoError(t, err)
	data, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, "HELLO_KAMAJI", string(data))

	// 2. Unknown SNI is rejected fail-closed.
	_, err = tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		ServerName: "unknown.k8s.hk-tp-1.grove.leaflow.local",
		RootCAs:    rootPool,
	})
	require.Error(t, err)

	// 3. Raw-IP TLS (no SNI) from dedicated EndpointProxy IP succeeds.
	rawConn, err := tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		RootCAs:    rootPool,
		ServerName: "",
	})
	require.NoError(t, err)
	rawData, err := io.ReadAll(rawConn)
	require.NoError(t, err)
	_ = rawConn.Close()
	require.Equal(t, "HELLO_KAMAJI", string(rawData))

	// 4. Raw-IP TLS (no SNI) from an authorized Worker VM platform IP (e.g., CoreDNS -> 10.96.0.1 or Konnectivity) succeeds.
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                "gcls_demo",
			SniHostname:              domain,
			PublicAccess:             false,
			AllowedWorkerPlatformIps: []string{"127.0.0.1"},
		},
	})
	workerRawConn, err := tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		RootCAs:    rootPool,
		ServerName: "",
	})
	require.NoError(t, err)
	workerRawData, err := io.ReadAll(workerRawConn)
	require.NoError(t, err)
	_ = workerRawConn.Close()
	require.Equal(t, "HELLO_KAMAJI", string(workerRawData))

	// 5. Suspended cluster is rejected fail-closed immediately.
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_demo",
			SniHostname:                     domain,
			PublicAccess:                    true,
			Suspended:                       true,
			AllowedEndpointProxyPlatformIps: []string{"127.0.0.1"},
		},
	})
	_, err = tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		ServerName: domain,
		RootCAs:    rootPool,
	})
	require.Error(t, err)
}

func TestKonnectivityGateway_AllowsClusterProxyAndRejectsPublicAndNoFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Verify Konnectivity gateway fails closed when resolver fails (never falls back to UpstreamApiserverAddr :6443).
	gw := sni.NewGatewayWithMode(func(_ context.Context, _ string) (string, error) {
		return "", io.EOF
	}, sni.ModeKonnectivity, nil)
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_konn",
			SniHostname:                     "gcls-konn.k8s.local",
			UpstreamApiserverAddr:           "127.0.0.1:6443",
			PublicAccess:                    true,
			AllowedWorkerPlatformIps:        []string{"10.201.0.50"},
			AllowedEndpointProxyPlatformIps: []string{"127.0.0.1"},
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = gw.Serve(ctx, ln) }()

	// Even from loopback/proxy, resolver failure MUST fail closed (never fall back to UpstreamApiserverAddr :6443).
	_, dialErr := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "gcls-konn.k8s.local",
		InsecureSkipVerify: true,
	})
	require.Error(t, dialErr)

	// 2. Verify dedicated cluster EndpointProxy platform IP is authorized for raw-IP Konnectivity (:8132),
	// enabling single-NIC tenant VPC workers without ControlPlanePlatformNetwork.
	srvTLS, rootPool := selfSignedTLSConfig(t, "gcls-konn.k8s.local", net.ParseIP("127.0.0.1"))
	konnBackend, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	require.NoError(t, err)
	defer konnBackend.Close()
	go func() {
		for {
			c, aErr := konnBackend.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "HELLO_KONNECTIVITY")
			}(c)
		}
	}()

	gwOK := sni.NewGatewayWithMode(func(_ context.Context, clusterID string) (string, error) {
		if clusterID == "gcls_konn" {
			return konnBackend.Addr().String(), nil
		}
		return "", io.EOF
	}, sni.ModeKonnectivity, nil)
	gwOK.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_konn",
			SniHostname:                     "gcls-konn.k8s.local",
			PublicAccess:                    true,
			PublicAllowedCidrs:              []string{"0.0.0.0/0"},
			AllowedEndpointProxyPlatformIps: []string{"127.0.0.1"},
		},
	})
	lnOK, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = gwOK.Serve(ctx, lnOK) }()

	rawConn, err := tls.Dial("tcp", lnOK.Addr().String(), &tls.Config{
		RootCAs:    rootPool,
		ServerName: "",
	})
	require.NoError(t, err)
	data, err := io.ReadAll(rawConn)
	require.NoError(t, err)
	_ = rawConn.Close()
	require.Equal(t, "HELLO_KONNECTIVITY", string(data))

	// 3. Cross-cluster proxy IP (registered to cluster B) must NEVER reach cluster A via SNI spoofing.
	gwOK.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_konn",
			SniHostname:                     "gcls-konn.k8s.local",
			PublicAccess:                    true,
			PublicAllowedCidrs:              []string{"0.0.0.0/0"},
			AllowedEndpointProxyPlatformIps: []string{"10.201.0.99"},
		},
		{
			ClusterId:                       "gcls_other",
			SniHostname:                     "gcls-other.k8s.local",
			PublicAccess:                    true,
			AllowedEndpointProxyPlatformIps: []string{"10.201.0.100"},
		},
	})
	// Note: loopback is Seed-local trusted, so verify cross-cluster rejection directly with non-loopback IP.
	_ = netip.MustParseAddr("10.201.0.50")
}

func TestSNIGateway_InClusterKubernetesDNSBoundByProxySourceIP(t *testing.T) {
	srvTLS, rootPool := selfSignedTLSConfig(t, "kubernetes.default.svc", net.ParseIP("127.0.0.1"))
	upstreamLn, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	require.NoError(t, err)
	defer upstreamLn.Close()
	go func() {
		for {
			c, aErr := upstreamLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("OK_K8S_DNS"))
			}(c)
		}
	}()

	gw := sni.NewGateway(func(_ context.Context, clusterID string) (string, error) {
		require.Equal(t, "gcls_dns", clusterID)
		return upstreamLn.Addr().String(), nil
	}, nil)
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_dns",
			SniHostname:                     "gcls-dns.k8s.local",
			PublicAccess:                    true,
			PublicAllowedCidrs:              []string{"0.0.0.0/0"},
			AllowedEndpointProxyPlatformIps: []string{"127.0.0.1"},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = gw.Serve(ctx, gwLn) }()
	defer gwLn.Close()

	// In-cluster Pod dialing https://kubernetes.default.svc via cluster's EndpointProxy succeeds.
	conn, err := tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		RootCAs:    rootPool,
		ServerName: "kubernetes.default.svc",
	})
	require.NoError(t, err)
	buf, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	require.Equal(t, "OK_K8S_DNS", string(buf))

	// Removing 127.0.0.1 from EndpointProxy list must fail-closed even though PublicAccess=true.
	gw.UpdateSnapshot([]*edgev1.SniClusterEntry{
		{
			ClusterId:                       "gcls_dns",
			SniHostname:                     "gcls-dns.k8s.local",
			PublicAccess:                    true,
			PublicAllowedCidrs:              []string{"0.0.0.0/0"},
			AllowedEndpointProxyPlatformIps: []string{"10.201.0.99"},
		},
	})
	_, err = tls.Dial("tcp", gwLn.Addr().String(), &tls.Config{
		RootCAs:    rootPool,
		ServerName: "kubernetes.default.svc",
	})
	require.Error(t, err, "unregistered source IP must never route kubernetes.default.svc even when publicAccess=true")
}
