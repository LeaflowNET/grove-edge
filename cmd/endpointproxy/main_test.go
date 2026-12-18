package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEndpointProxy_TransparentTLSPassthrough(t *testing.T) {
	// Generate an upstream self-signed TLS server mimicking Seed kube-apiserver.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "kube-apiserver-passthrough-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	upstreamLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	require.NoError(t, err)
	defer upstreamLn.Close()

	go func() {
		conn, aErr := upstreamLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "hello-from-hosted-apiserver")
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxy := NewProxy(proxyLn.Addr().String(), upstreamLn.Addr().String(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan error, 1)
	go func() { done <- proxy.Serve(ctx, proxyLn) }()

	// Connect via TLS through L4 proxy verifying exact upstream certificate arrives untouched.
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	clientConn, err := tls.Dial("tcp", proxyLn.Addr().String(), &tls.Config{
		RootCAs:    roots,
		ServerName: "127.0.0.1",
	})
	require.NoError(t, err)
	defer clientConn.Close()

	require.Equal(t, "kube-apiserver-passthrough-test", clientConn.ConnectionState().PeerCertificates[0].Subject.CommonName)
	data, err := io.ReadAll(clientConn)
	require.NoError(t, err)
	require.Equal(t, "hello-from-hosted-apiserver", string(data))
	require.NoError(t, clientConn.Close())

	cancel()
	require.NoError(t, <-done)
}
