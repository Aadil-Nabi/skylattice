// Package crypto is the teaching heart of LatticeDroid.
//
// Every cryptographic operation in the service goes through one of the small
// interfaces below. That gives us two things at once:
//
//   - ASSESS: because all crypto is funnelled through named providers, the
//     service can enumerate exactly what algorithms it uses and rate each for
//     quantum risk (see Suite.Inventory and the /assessment/crypto-bom route).
//   - MIGRATE: because each seam is an interface, swapping a classical provider
//     for a post-quantum one is a one-line change, not a rewrite. That swap is
//     the payoff of the PQC-migration lesson.
package crypto

// Family classifies an algorithm for quantum-risk assessment.
type Family string

const (
	Symmetric  Family = "symmetric"
	Asymmetric Family = "asymmetric"
	Hash       Family = "hash"
)

// QuantumRisk is the bottom line a learner cares about: does this need migrating?
type QuantumRisk string

const (
	// RiskSafe: symmetric/hash primitives that only lose a safety margin to
	// Grover (e.g. AES-256). No migration required.
	RiskSafe QuantumRisk = "safe"
	// RiskVulnerable: asymmetric primitives broken by Shor (RSA, ECDH, ECDSA,
	// Ed25519). These are the whole job of a PQC migration.
	RiskVulnerable QuantumRisk = "vulnerable"
)

// Component describes one cryptographic use for the assessment / crypto-BOM.
type Component struct {
	Name      string      `json:"name"`
	Purpose   string      `json:"purpose"`
	Algorithm string      `json:"algorithm"`
	Family    Family      `json:"family"`
	Quantum   QuantumRisk `json:"quantumRisk"`
	MigrateTo string      `json:"migrateTo,omitempty"`
	Notes     string      `json:"notes,omitempty"`

	// Real backend code showing the classical -> PQC migration for this seam.
	// Only set for the migratable seams (TLS key exchange, key-wrap, signatures).
	CodeLang   string `json:"codeLang,omitempty"`
	CodeBefore string `json:"codeBefore,omitempty"`
	CodeAfter  string `json:"codeAfter,omitempty"`
}

// Describer lets each provider report what it is, so the running service can
// assess itself honestly (the inventory reflects the ACTIVE configuration).
type Describer interface {
	Describe() []Component
}

// FieldProtector protects and reveals a single sensitive value. Implementations:
// local envelope encryption, or delegation to Thales CRDP.
type FieldProtector interface {
	Describer
	Protect(plaintext string) (token string, err error)
	Reveal(token string) (plaintext string, err error)
}

// KeyWrapper wraps a per-record data-encryption key (DEK) with a long-lived
// key-encrypting key (KEK). This is the asymmetric "key exchange" seam that a
// PQC migration replaces (RSA/ECDH today -> hybrid ML-KEM tomorrow).
type KeyWrapper interface {
	Describer
	WrapDEK(dek []byte) (wrapped []byte, err error)
	UnwrapDEK(wrapped []byte) (dek []byte, err error)
}

// Signer signs integrity receipts for audit records. The signatures seam that a
// PQC migration replaces (Ed25519/ECDSA today -> ML-DSA tomorrow).
type Signer interface {
	Describer
	Sign(msg []byte) (sig []byte, err error)
	Verify(msg, sig []byte) bool
	PublicKey() []byte
}
