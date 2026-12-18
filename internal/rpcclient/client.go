// Package rpcclient constructs ConnectRPC/gRPC-compatible HTTP/2 + h2c clients.
package rpcclient

import (
	"net"
	"net/http"
	"time"
)

const defaultDialTimeout = 5 * time.Second

// Option configures NewHTTPClient.
type Option func(*settings)

type settings struct {
	dialTimeout time.Duration
	timeout     time.Duration
}

// WithDialTimeout overrides the TCP dial timeout (default 5s).
func WithDialTimeout(timeout time.Duration) Option {
	return func(s *settings) {
		if timeout > 0 {
			s.dialTimeout = timeout
		}
	}
}

// WithTimeout sets the overall HTTP request timeout (0 = unlimited).
func WithTimeout(timeout time.Duration) Option {
	return func(s *settings) {
		if timeout >= 0 {
			s.timeout = timeout
		}
	}
}

// NewHTTPClient returns an HTTP client supporting both HTTPS HTTP/2 and cleartext h2c.
func NewHTTPClient(options ...Option) *http.Client {
	s := settings{dialTimeout: defaultDialTimeout}
	for _, opt := range options {
		if opt != nil {
			opt(&s)
		}
	}
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	dialer := &net.Dialer{
		Timeout:   s.dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport.DialContext = dialer.DialContext

	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	transport.Protocols = protocols

	return &http.Client{
		Transport: transport,
		Timeout:   s.timeout,
	}
}
