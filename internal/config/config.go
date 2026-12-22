// Package config loads Skylattice settings from the environment, with
// sensible defaults so the service runs out of the box for local teaching.
package config

import "os"

// Config holds everything the service needs to start.
type Config struct {
	Port        string
	DatabaseURL string

	// KeystoreDir is where the dev KEK and signing key are persisted. In a real
	// deployment these keys live in an HSM or CipherTrust Manager, not on disk.
	KeystoreDir string

	// FieldProvider selects how sensitive fields are encrypted:
	//   "local" (default) -> in-process envelope encryption (AES-GCM + wrapped DEK)
	//   "crdp"            -> delegate to Thales CipherTrust RESTful Data Protection
	FieldProvider string
	CRDPBaseURL   string
	CRDPPolicy    string
}

// Load reads configuration from the environment.
func Load() Config {
	return Config{
		Port:        env("PORT", "8080"),
		DatabaseURL: env("DATABASE_URL", "postgres://skylattice:skylattice@localhost:5432/skylattice?sslmode=disable"),
		KeystoreDir: env("KEYSTORE_DIR", "./.keystore"),

		FieldProvider: env("CRYPTO_FIELD_PROVIDER", "local"),
		CRDPBaseURL:   env("CRDP_BASE_URL", "http://localhost:8090"),
		CRDPPolicy:    env("CRDP_PROTECTION_POLICY", "skylattice-pii"),
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
