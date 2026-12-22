package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
)

// oaepLabel binds wrapped DEKs to this application (domain separation).
var oaepLabel = []byte("latticedroid-dek")

// rsaKeyWrapper is the CLASSICAL key-wrap seam: RSA-3072 OAEP wrapping the DEK.
// It is quantum-vulnerable by design, so the assessment flags it and a later
// lesson swaps it for a hybrid ML-KEM wrapper behind the same interface.
type rsaKeyWrapper struct {
	priv *rsa.PrivateKey
}

// NewRSAKeyWrapper loads a persisted dev KEK from keystoreDir, or generates and
// saves one on first run. A real KEK would never sit on disk; it would live in
// an HSM or CipherTrust Manager. This is a teaching keystore.
func NewRSAKeyWrapper(keystoreDir string) (KeyWrapper, error) {
	path := filepath.Join(keystoreDir, "kek_rsa.pem")
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("kek: could not decode PEM")
		}
		key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("kek: stored key is not RSA")
		}
		return &rsaKeyWrapper{priv: rk}, nil
	}

	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keystoreDir, 0o700); err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return &rsaKeyWrapper{priv: priv}, nil
}

func (w *rsaKeyWrapper) WrapDEK(dek []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, &w.priv.PublicKey, dek, oaepLabel)
}

func (w *rsaKeyWrapper) UnwrapDEK(wrapped []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, w.priv, wrapped, oaepLabel)
}

func (w *rsaKeyWrapper) Describe() []Component {
	return []Component{{
		Name:      "KEK key-wrap",
		Purpose:   "Wraps per-record AES data-encryption keys (envelope encryption)",
		Algorithm: "RSA-3072 OAEP (SHA-256)",
		Family:    Asymmetric,
		Quantum:   RiskVulnerable,
		MigrateTo: "Hybrid X25519 + ML-KEM-768",
		Notes:     "Classical asymmetric key wrap. Broken by Shor on a large quantum computer. This is the seam the PQC migration replaces.",
	}}
}
