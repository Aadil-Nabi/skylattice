// Package config loads LatticeDroid settings from the environment, with
// sensible defaults so the service runs out of the box for local teaching.
package config

import "os"

// Config holds everything the service needs to start.
type Config struct {
	Port        string
	DatabaseURL string

	// TLS for the backend's own API. When cert + key are set, the server runs
	// HTTPS (TLS 1.3); when the client CA is also set, it enforces mTLS. All unset
	// => plain HTTP (dev convenience).
	TLSCertFile     string
	TLSKeyFile      string
	TLSClientCAFile string

	// v2 PQC: when true, the TLS key exchange offers hybrid X25519 + ML-KEM-768
	// (classical stays as fallback). The whole v1->v2 flip is this one toggle.
	TLSPQCHybrid bool

	// KeystoreDir is where the dev KEK and signing key are persisted. In a real
	// deployment these keys live in an HSM or CipherTrust Manager, not on disk.
	KeystoreDir string

	// FieldProvider selects how sensitive fields are encrypted:
	//   "local" (default) -> in-process envelope encryption (AES-GCM + wrapped DEK)
	//   "crdp"            -> delegate to Thales CipherTrust RESTful Data Protection
	FieldProvider string
	CRDPBaseURL   string
	CRDPPolicy    string

	// CRDP transport security (used when CRDP serves HTTPS / mTLS).
	//   CRDPCAFile            -> PEM CA bundle that signed CRDP's SERVER cert, so the app trusts CRDP.
	//   CRDPClientCertFile    -> the app's CLIENT cert, presented to CRDP for mTLS.
	//   CRDPClientKeyFile     -> private key for the client cert.
	//   CRDPInsecureSkipVerify-> skip server cert verification (LOCAL DEBUG ONLY).
	CRDPCAFile             string
	CRDPClientCertFile     string
	CRDPClientKeyFile      string
	CRDPInsecureSkipVerify bool

	// CRDPUsername is sent on /v1/reveal. CRDP decides the reveal format
	// (plaintext / masked / ciphertext) from the access policy for this user.
	// Blank means CRDP uses the policy's default format.
	CRDPUsername string

	// SignerProvider selects how audit records are signed:
	//   "local" (default) -> in-process Ed25519 (the PQC-migration target)
	//   "crdp"            -> a CipherTrust Manager signing policy via CRDP
	SignerProvider    string
	CRDPSigningPolicy string

	// KeyWrapProvider: "classical" (RSA-OAEP) or "hybrid" (X25519 + ML-KEM-768).
	// Only used by the local envelope field provider.
	KeyWrapProvider string
}

// Load reads configuration from the environment.
func Load() Config {
	return Config{
		Port:        env("PORT", "8080"),
		DatabaseURL: env("DATABASE_URL", "postgres://latticedroid:latticedroid@localhost:5432/latticedroid?sslmode=disable"),
		KeystoreDir: env("KEYSTORE_DIR", "./.keystore"),

		TLSCertFile:     env("TLS_CERT_FILE", ""),
		TLSKeyFile:      env("TLS_KEY_FILE", ""),
		TLSClientCAFile: env("TLS_CLIENT_CA_FILE", ""),
		TLSPQCHybrid:    env("TLS_PQC_HYBRID", "") == "true",

		FieldProvider: env("CRYPTO_FIELD_PROVIDER", "local"),
		CRDPBaseURL:   env("CRDP_BASE_URL", "http://localhost:8090"),
		CRDPPolicy:    env("CRDP_PROTECTION_POLICY", "latticedroid-pii"),

		CRDPCAFile:             env("CRDP_CA_FILE", ""),
		CRDPClientCertFile:     env("CRDP_CLIENT_CERT_FILE", ""),
		CRDPClientKeyFile:      env("CRDP_CLIENT_KEY_FILE", ""),
		CRDPInsecureSkipVerify: env("CRDP_INSECURE_SKIP_VERIFY", "") == "true",
		CRDPUsername:           env("CRDP_USERNAME", ""),

		SignerProvider:    env("CRYPTO_SIGNER", "local"),
		CRDPSigningPolicy: env("CRDP_SIGNING_POLICY", "latticedroid-audit"),

		KeyWrapProvider: env("CRYPTO_KEYWRAP", "classical"),
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
