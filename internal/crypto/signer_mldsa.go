package crypto

import (
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"path/filepath"
)

// mldsaSigner is the v2 post-quantum signer: it signs audit-log records with
// ML-DSA-65 (FIPS 204), the lattice-based signature standard, using the Go
// standard library's crypto/mldsa (Go 1.27+). It replaces the classical Ed25519
// signer and is resistant to Shor's algorithm. No third-party dependency.
type mldsaSigner struct {
	priv *mldsa.PrivateKey
	pub  *mldsa.PublicKey
}

var mldsaOpts = &mldsa.Options{} // pure ML-DSA, empty context

// NewMLDSASigner loads a persisted ML-DSA seed from keystoreDir, or generates and
// saves one on first run. A production signing key would live in an HSM.
func NewMLDSASigner(keystoreDir string) (Signer, error) {
	params := mldsa.MLDSA65()
	path := filepath.Join(keystoreDir, "sign_mldsa65.seed")

	if seed, err := os.ReadFile(path); err == nil {
		priv, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, err
		}
		return &mldsaSigner{priv: priv, pub: priv.PublicKey()}, nil
	}

	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keystoreDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, priv.Bytes(), 0o600); err != nil {
		return nil, err
	}
	return &mldsaSigner{priv: priv, pub: priv.PublicKey()}, nil
}

func (s *mldsaSigner) Sign(msg []byte) ([]byte, error) {
	return s.priv.Sign(rand.Reader, msg, mldsaOpts)
}

func (s *mldsaSigner) Verify(msg, sig []byte) bool {
	return mldsa.Verify(s.pub, msg, sig, mldsaOpts) == nil
}

func (s *mldsaSigner) PublicKey() []byte {
	return s.pub.Bytes()
}

func (s *mldsaSigner) Describe() []Component {
	return []Component{{
		Name:      "Integrity signatures",
		Purpose:   "Signs audit-log records so they cannot be altered undetectably",
		Algorithm: "ML-DSA-65 (FIPS 204)",
		Family:    Asymmetric,
		Quantum:   RiskSafe,
		Notes:     "Post-quantum signature scheme (lattice-based, FIPS 204), via the Go standard library crypto/mldsa. Replaces Ed25519 and resists Shor.",
	}}
}
