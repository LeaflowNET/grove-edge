// podidentity runs inside tenant kube-system as a credential-free MutatingAdmissionWebhook
// injecting projected Kubernetes ServiceAccount tokens and unified Leaflow Workload Identity
// credentials environment variables (LEAFLOW_CREDENTIALS_URI, LEAFLOW_CREDENTIALS_AUTH_TOKEN_FILE).
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/LeaflowNET/grove-edge/cmd/podidentity/internal/webhook"
	"github.com/LeaflowNET/grove-edge/internal/obs"
)

func main() {
	log := obs.NewLogger()
	slog.SetDefault(log)

	listenAddr := flag.String("listen", envOr("GROVE_POD_IDENTITY_LISTEN", ":8443"), "HTTPS listen address")
	tlsCert := flag.String("tls-cert", envOr("GROVE_POD_IDENTITY_TLS_CERT", "/tls/tls.crt"), "TLS server certificate path")
	tlsKey := flag.String("tls-key", envOr("GROVE_POD_IDENTITY_TLS_KEY", "/tls/tls.key"), "TLS private key path")
	credentialsURL := flag.String("credentials-url", envOr("LEAFLOW_CREDENTIALS_URI", ""), "Grove Pod Auth credentials endpoint URL injected as LEAFLOW_CREDENTIALS_URI")
	audience := flag.String("audience", envOr("LEAFLOW_POD_IDENTITY_AUDIENCE", webhook.DefaultAudience), "Default projected ServiceAccountToken audience")
	flag.Parse()

	var kube kubernetes.Interface
	if restCfg, err := rest.InClusterConfig(); err == nil {
		if c, cErr := kubernetes.NewForConfig(restCfg); cErr == nil {
			kube = c
		} else {
			log.Warn("failed creating in-cluster k8s client; falling back to pod annotations only", "error", cErr)
		}
	} else {
		log.Warn("in-cluster k8s config unavailable; falling back to pod annotations only", "error", err)
	}

	mutator := webhook.NewMutator(kube, webhook.Config{
		CredentialsURL:  strings.TrimSpace(*credentialsURL),
		DefaultAudience: strings.TrimSpace(*audience),
	}, log)

	mux := http.NewServeMux()
	mux.Handle("/mutate", mutator)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Info("grove-pod-identity-webhook listening",
			"addr", *listenAddr,
			"credentials_url", strings.TrimSpace(*credentialsURL),
			"audience", strings.TrimSpace(*audience),
		)
		if err := srv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
			log.Error("webhook server exited with error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
