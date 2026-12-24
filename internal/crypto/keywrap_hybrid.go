package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// hybridKeyWrapper is the v2 post-quantum KEK: it wraps a data-encryption key by
// combining a classical X25519 secret with a post-quantum ML-KEM-768 secret
// (KEM-DEM). To unwrap you must break BOTH, so it stays safe if a quantum
// computer breaks X25519, and stays safe if a flaw is found in ML-KEM. The two
// shared secrets are mixed with HKDF-SHA256 into an AES-256-GCM key.
type hybridKeyWrapper struct {
	dk      *mlkem.DecapsulationKey768 // ML-KEM private key
	xPriv   *ecdh.PrivateKey          // static X25519 private key
}

const hkdfInfo = "latticedroid/hybrid-kek/v1"

type hybridKEK struct {
	MLKEMSeed string `json:"mlkem_seed"` // 64-byte ML-KEM seed
	X25519    string `json:"x25519"`     // 32-byte X25519 private scalar
}

// NewHybridKeyWrapper loads a persisted hybrid KEK from keystoreDir, or generates
// and saves one on first run. In production both halves would live in an HSM.
func NewHybridKeyWrapper(keystoreDir string) (KeyWrapper, error) {
	path := filepath.Join(keystoreDir, "kek_hybrid.json")
	if b, err := os.ReadFile(path); err == nil {
		var k hybridKEK
		if err := json.Unmarshal(b, &k); err != nil {
			return nil, err
		}
		seed, err := base64.StdEncoding.DecodeString(k.MLKEMSeed)
		if err != nil {
			return nil, err
		}
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		xb, err := base64.StdEncoding.DecodeString(k.X25519)
		if err != nil {
			return nil, err
		}
		xPriv, err := ecdh.X25519().NewPrivateKey(xb)
		if err != nil {
			return nil, err
		}
		return &hybridKeyWrapper{dk: dk, xPriv: xPriv}, nil
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := hybridKEK{
		MLKEMSeed: base64.StdEncoding.EncodeToString(dk.Bytes()),
		X25519:    base64.StdEncoding.EncodeToString(xPriv.Bytes()),
	}
	b, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keystoreDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return &hybridKeyWrapper{dk: dk, xPriv: xPriv}, nil
}

type hybridEnvelope struct {
	Alg    string `json:"alg"`
	KEMct  string `json:"kem_ct"`   // ML-KEM ciphertext
	XEph   string `json:"x_eph"`    // ephemeral X25519 public key
	Nonce  string `json:"nonce"`    // AES-GCM nonce
	CT     string `json:"ct"`       // AES-GCM wrapped DEK
}

func (w *hybridKeyWrapper) WrapDEK(dek []byte) ([]byte, error) {
	// ML-KEM: encapsulate to our own encapsulation key.
	kemSS, kemCT := w.dk.EncapsulationKey().Encapsulate()

	// X25519: ephemeral key, ECDH against our static public key.
	xEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xSS, err := xEph.ECDH(w.xPriv.PublicKey())
	if err != nil {
		return nil, err
	}

	aesKey, err := deriveHybridKey(kemSS, xSS)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, dek, nil)

	env := hybridEnvelope{
		Alg:   "X25519+ML-KEM-768",
		KEMct: b64(kemCT),
		XEph:  b64(xEph.PublicKey().Bytes()),
		Nonce: b64(nonce),
		CT:    b64(ct),
	}
	return json.Marshal(env)
}

func (w *hybridKeyWrapper) UnwrapDEK(wrapped []byte) ([]byte, error) {
	var env hybridEnvelope
	if err := json.Unmarshal(wrapped, &env); err != nil {
		return nil, err
	}
	kemCT, err := unb64(env.KEMct)
	if err != nil {
		return nil, err
	}
	kemSS, err := w.dk.Decapsulate(kemCT)
	if err != nil {
		return nil, fmt.Errorf("ml-kem decapsulate: %w", err)
	}
	xEphBytes, err := unb64(env.XEph)
	if err != nil {
		return nil, err
	}
	xEphPub, err := ecdh.X25519().NewPublicKey(xEphBytes)
	if err != nil {
		return nil, err
	}
	xSS, err := w.xPriv.ECDH(xEphPub)
	if err != nil {
		return nil, err
	}
	aesKey, err := deriveHybridKey(kemSS, xSS)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	nonce, err := unb64(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := unb64(env.CT)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

func (w *hybridKeyWrapper) Describe() []Component {
	return []Component{{
		Name:      "KEK key-wrap",
		Purpose:   "Wraps per-record AES data-encryption keys (envelope encryption)",
		Algorithm: "Hybrid X25519 + ML-KEM-768 (HKDF-SHA256, AES-256-GCM)",
		Family:    Asymmetric,
		Quantum:   RiskSafe,
		Notes:     "Post-quantum hybrid KEM. A DEK is protected by combining a classical X25519 secret and an ML-KEM-768 secret; an attacker must break both. ML-KEM resists Shor.",
	}}
}

// deriveHybridKey mixes the two shared secrets into one 256-bit AES key.
func deriveHybridKey(kemSS, xSS []byte) ([]byte, error) {
	combined := append(append([]byte{}, kemSS...), xSS...)
	if len(combined) == 0 {
		return nil, errors.New("empty shared secret")
	}
	return hkdf.Key(sha256.New, combined, nil, hkdfInfo, 32)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
