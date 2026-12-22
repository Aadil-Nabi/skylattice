// Command latticedroid runs the PQC-assessment demo API: a realistic customer
// data service whose cryptography can be inventoried (assessed) and, seam by
// seam, migrated to post-quantum.
package main

import (
	"context"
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
	})
	if err != nil {
		log.Fatalf("crypto: %v", err)
	}

	safe, vulnerable := suite.Summary()
	log.Printf("latticedroid starting | field provider=%s | crypto inventory: %d safe, %d quantum-vulnerable",
		suite.Provider, safe, vulnerable)

	router := httpapi.NewRouter(&httpapi.Handlers{Store: st, Suite: suite})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("listening on :%s", cfg.Port)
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
