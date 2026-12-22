package crypto

import (
	"net/http"
	"strings"
)

// crdpSigner delegates audit-record signing to a CipherTrust Manager signing
// policy via CRDP's /v1/sign and /v1/verify. The signing key never leaves CM.
//
// Teaching note: CRDP's signing algorithms are RSA, ECDSA, and HMAC. There is no
// ML-DSA / post-quantum option, so delegating signing to CRDP centralises key
// custody but does NOT make the signatures quantum-safe. For the PQC-migration
// lesson, the local Ed25519 -> ML-DSA swap is the one that moves the needle.
type crdpSigner struct {
	base   string
	policy string
	hc     *http.Client
}

// CRDPSignerConfig configures the CRDP-backed signer. It reuses the same mTLS
// transport settings as the field protector.
type CRDPSignerConfig struct {
	BaseURL            string
	SigningPolicy      string
	CAFile             string
	ClientCertFile     string
	ClientKeyFile      string
	InsecureSkipVerify bool
}

// NewCRDPSigner builds a Signer backed by a CRDP signing policy.
func NewCRDPSigner(cfg CRDPSignerConfig) (Signer, error) {
	hc, err := crdpHTTPClient(cfg.CAFile, cfg.ClientCertFile, cfg.ClientKeyFile, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}
	return &crdpSigner{
		base:   strings.TrimRight(cfg.BaseURL, "/"),
		policy: cfg.SigningPolicy,
		hc:     hc,
	}, nil
}

func (s *crdpSigner) Sign(msg []byte) ([]byte, error) {
	var resp struct {
		SignatureData string `json:"signature_data"`
	}
	body := map[string]any{"signing_policy_name": s.policy, "data": string(msg)}
	if err := crdpDo(s.hc, s.base+"/v1/sign", body, &resp); err != nil {
		return nil, err
	}
	// signature_data carries the version header embedded (internal versioning),
	// so storing it as-is round-trips to Verify.
	return []byte(resp.SignatureData), nil
}

func (s *crdpSigner) Verify(msg, sig []byte) bool {
	var resp struct {
		Verified bool `json:"verified"`
	}
	body := map[string]any{
		"signing_policy_name": s.policy,
		"data":                string(msg),
		"signature_data":      string(sig),
	}
	if err := crdpDo(s.hc, s.base+"/v1/verify", body, &resp); err != nil {
		return false
	}
	return resp.Verified
}

func (s *crdpSigner) PublicKey() []byte {
	// The signing key lives in CipherTrust Manager; CRDP does not expose it here.
	return nil
}

func (s *crdpSigner) Describe() []Component {
	return []Component{{
		Name:      "Integrity signatures (CRDP)",
		Purpose:   "Signs audit-log records via a CipherTrust Manager signing policy",
		Algorithm: "CRDP signing policy (RSA / ECDSA / HMAC, policy-defined)",
		Family:    Asymmetric,
		Quantum:   RiskVulnerable,
		MigrateTo: "ML-DSA-65 (FIPS 204)",
		Notes:     "CM-managed signing. CRDP offers RSA/ECDSA (quantum-vulnerable) and HMAC; it has no PQC signature option, so delegating here does not make signatures quantum-safe.",
	}}
}
