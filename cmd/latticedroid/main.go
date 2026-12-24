// Command latticedroid runs the PQC-assessment demo API: a realistic customer
// data service whose cryptography can be inventoried (assessed) and, seam by
// seam, migrated to post-quantum.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Aadil-Nabi/latticedroid/internal/config"
	"github.com/Aadil-Nabi/latticedroid/internal/crypto"
	"github.com/Aadil-Nabi/latticedroid/internal/httpapi"
	"github.com/Aadil-Nabi/latticedroid/internal/store"
)

// buildTLSConfig returns a TLS 1.3 config when a server cert+key are set, and
// enforces mutual TLS when a client CA is also set. Returns nil for plain HTTP.
//
// The key exchange is pinned to classical X25519 for v1. v2 flips this to
// post-quantum by prepending tls.X25519MLKEM768 to CurvePreferences.
func buildTLSConfig(cfg config.Config) (*tls.Config, error) {
	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("server cert/key: %w", err)
	}
	// v1: classical X25519 only. v2: offer hybrid X25519+ML-KEM-768 first, with
	// classical X25519 as fallback for clients that cannot do PQC yet.
	curves := []tls.CurveID{tls.X25519}
	if cfg.TLSPQCHybrid {
		curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}
	c := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
	}
	if cfg.TLSClientCAFile != "" {
		pem, err := os.ReadFile(cfg.TLSClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("client CA %q: no certificates parsed", cfg.TLSClientCAFile)
		}
		c.ClientCAs = pool
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

func main() {
	cfg := config.Load()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	st, err := store.Open(ctx, cfg.DatabaseURL)
	cancel()
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	suite, err := crypto.NewSuite(crypto.SuiteConfig{
		FieldProvider:          cfg.FieldProvider,
		KeystoreDir:            cfg.KeystoreDir,
		CRDPBaseURL:            cfg.CRDPBaseURL,
		CRDPPolicy:             cfg.CRDPPolicy,
		CRDPUsername:           cfg.CRDPUsername,
		CRDPCAFile:             cfg.CRDPCAFile,
		CRDPClientCertFile:     cfg.CRDPClientCertFile,
		CRDPClientKeyFile:      cfg.CRDPClientKeyFile,
		CRDPInsecureSkipVerify: cfg.CRDPInsecureSkipVerify,
		SignerProvider:         cfg.SignerProvider,
		CRDPSigningPolicy:      cfg.CRDPSigningPolicy,
		KeyWrapProvider:        cfg.KeyWrapProvider,
		TLSCertFile:            cfg.TLSCertFile,
		TLSClientCAFile:        cfg.TLSClientCAFile,
		TLSPQCHybrid:           cfg.TLSPQCHybrid,
	})
	if err != nil {
		log.Fatalf("crypto: %v", err)
	}

	safe, vulnerable := suite.Summary()
	log.Printf("latticedroid starting | field provider=%s | crypto inventory: %d safe, %d quantum-vulnerable",
		suite.Provider, safe, vulnerable)

	router := httpapi.NewRouter(&httpapi.Handlers{Store: st, Suite: suite})

	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	// Pick the TLS key-exchange curves per connection from the live PQC mode, so
	// the console's toggle affects real handshakes without a restart.
	if tlsCfg != nil {
		base := tlsCfg
		base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			c := base.Clone()
			c.GetConfigForClient = nil
			if suite.TLSHybrid() {
				c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
			} else {
				c.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			return c, nil
		}
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsCfg,
	}

	go func() {
		if tlsCfg != nil {
			mtls := tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert
			log.Printf("listening on :%s (HTTPS, TLS 1.3, mTLS=%t)", cfg.Port, mtls)
			if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatalf("server: %v", err)
			}
			return
		}
		log.Printf("listening on :%s (HTTP)", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	// Graceful shutdown.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("shutting down")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}
