package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// localField does ENVELOPE ENCRYPTION in-process: a fresh AES-256 data key per
// value encrypts the data, and the KeyWrapper wraps that data key. The stored
// token carries the wrapped DEK alongside the ciphertext, so each field is
// self-describing. This is the textbook demonstration of symmetric-for-data +
// asymmetric-for-key-wrap, and it runs with zero external dependencies.
type localField struct {
	kw KeyWrapper
}

// NewLocalFieldProtector builds the in-process envelope protector.
func NewLocalFieldProtector(kw KeyWrapper) FieldProtector {
	return &localField{kw: kw}
}

const localPrefix = "ld1:"

// envelope is the on-disk shape of one protected field.
type envelope struct {
	V     int    `json:"v"`
	Alg   string `json:"alg"`
	WDEK  string `json:"wdek"`  // wrapped data-encryption key
	Nonce string `json:"nonce"` // AES-GCM nonce
	CT    string `json:"ct"`    // ciphertext + tag
}

func (p *localField) Protect(plaintext string) (string, error) {
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), nil)

	wdek, err := p.kw.WrapDEK(dek)
	if err != nil {
		return "", fmt.Errorf("wrap dek: %w", err)
	}

	env := envelope{V: 1, Alg: "AES-256-GCM", WDEK: b64(wdek), Nonce: b64(nonce), CT: b64(ct)}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return localPrefix + b64(raw), nil
}

func (p *localField) Reveal(token string) (string, error) {
	if !strings.HasPrefix(token, localPrefix) {
		return "", errors.New("field: unrecognised token (not a local envelope)")
	}
	raw, err := unb64(strings.TrimPrefix(token, localPrefix))
	if err != nil {
		return "", err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", err
	}
	wdek, err := unb64(env.WDEK)
	if err != nil {
		return "", err
	}
	dek, err := p.kw.UnwrapDEK(wdek)
	if err != nil {
		return "", fmt.Errorf("unwrap dek: %w", err)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce, err := unb64(env.Nonce)
	if err != nil {
		return "", err
	}
	ct, err := unb64(env.CT)
	if err != nil {
		return "", err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("field: decrypt failed: %w", err)
	}
	return string(pt), nil
}

func (p *localField) Describe() []Component {
	out := []Component{{
		Name:      "Field encryption",
		Purpose:   "Encrypts sensitive customer PII and payment fields at rest",
		Algorithm: "AES-256-GCM (per-record DEK, envelope)",
		Family:    Symmetric,
		Quantum:   RiskSafe,
		Notes:     "Symmetric. Quantum-safe at 256-bit: Grover only halves effective strength, leaving ~128-bit security. No migration needed.",
	}}
	// The asymmetric key-wrap underneath IS in the data path for the local
	// provider, so it belongs in the inventory.
	return append(out, p.kw.Describe()...)
}

func b64(b []byte) string            { return base64.StdEncoding.EncodeToString(b) }
func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
