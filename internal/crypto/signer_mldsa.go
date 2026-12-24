package crypto

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// mldsaSigner is the v2 post-quantum signer: it signs audit-log records with
// ML-DSA-65 (FIPS 204), the lattice-based signature standard. It replaces the
// classical Ed25519 signer and is resistant to Shor's algorithm.
type mldsaSigner struct {
	scheme sign.Scheme
	pub    sign.PublicKey
	priv   sign.PrivateKey
}

// NewMLDSASigner loads a persisted ML-DSA key from keystoreDir, or generates and
// saves one on first run. A production signing key would live in an HSM.
func NewMLDSASigner(keystoreDir string) (Signer, error) {
	scheme := mldsa65.Scheme()
	path := filepath.Join(keystoreDir, "sign_mldsa65.key")

	if b, err := os.ReadFile(path); err == nil {
		priv, err := scheme.UnmarshalBinaryPrivateKey(b)
		if err != nil {
			return nil, err
		}
		pub, ok := priv.Public().(sign.PublicKey)
		if !ok {
			return nil, errors.New("mldsa: unexpected public key type")
		}
		return &mldsaSigner{scheme: scheme, priv: priv, pub: pub}, nil
	}

	pub, priv, err := scheme.GenerateKey()
	if err != nil {
		return nil, err
	}
	b, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keystoreDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return &mldsaSigner{scheme: scheme, pub: pub, priv: priv}, nil
}

func (s *mldsaSigner) Sign(msg []byte) ([]byte, error) {
	return s.scheme.Sign(s.priv, msg, nil), nil
}

func (s *mldsaSigner) Verify(msg, sig []byte) bool {
	return s.scheme.Verify(s.pub, msg, sig, nil)
}

func (s *mldsaSigner) PublicKey() []byte {
	b, _ := s.pub.MarshalBinary()
	return b
}

func (s *mldsaSigner) Describe() []Component {
	return []Component{{
		Name:      "Integrity signatures",
		Purpose:   "Signs audit-log records so they cannot be altered undetectably",
		Algorithm: "ML-DSA-65 (FIPS 204)",
		Family:    Asymmetric,
		Quantum:   RiskSafe,
		Notes:     "Post-quantum signature scheme (lattice-based, FIPS 204). Replaces Ed25519 and resists Shor.",
	}}
}
