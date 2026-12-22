package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
)

// ed25519Signer is the CLASSICAL signatures seam: it signs audit-log integrity
// receipts with Ed25519. Quantum-vulnerable (Shor breaks the underlying curve),
// so the assessment flags it and a later lesson swaps it for ML-DSA behind the
// same Signer interface.
type ed25519Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewEd25519Signer loads a persisted dev signing key or generates one on first
// run. A production signing key would live in an HSM.
func NewEd25519Signer(keystoreDir string) (Signer, error) {
	path := filepath.Join(keystoreDir, "sign_ed25519.pem")
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("signer: could not decode PEM")
		}
		key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pk, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("signer: stored key is not Ed25519")
		}
		return &ed25519Signer{priv: pk, pub: pk.Public().(ed25519.PublicKey)}, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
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
	return &ed25519Signer{priv: priv, pub: pub}, nil
}

func (s *ed25519Signer) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, msg), nil
}

func (s *ed25519Signer) Verify(msg, sig []byte) bool {
	return ed25519.Verify(s.pub, msg, sig)
}

func (s *ed25519Signer) PublicKey() []byte {
	return s.pub
}

func (s *ed25519Signer) Describe() []Component {
	return []Component{{
		Name:      "Integrity signatures",
		Purpose:   "Signs audit-log records so they cannot be altered undetectably",
		Algorithm: "Ed25519",
		Family:    Asymmetric,
		Quantum:   RiskVulnerable,
		MigrateTo: "ML-DSA-65 (FIPS 204)",
		Notes:     "Classical signature scheme. Broken by Shor. Signatures are the slow half of a PQC migration.",
	}}
}
