package crypto

import "fmt"

// Suite is the active set of crypto providers the service runs with. It is the
// one place the rest of the app reaches for cryptography, and the one place the
// assessment reads from.
type Suite struct {
	Field     FieldProtector
	Signer    Signer
	Provider  string // which field provider is active ("local" or "crdp")
	certs     *certInventory
	tlsHybrid bool // TLS key exchange is hybrid ML-KEM (v2)
}

// SuiteConfig selects which providers to build.
type SuiteConfig struct {
	FieldProvider string // "local" (default) or "crdp"
	KeystoreDir   string

	CRDPBaseURL            string
	CRDPPolicy             string
	CRDPUsername           string
	CRDPCAFile             string
	CRDPClientCertFile     string
	CRDPClientKeyFile      string
	CRDPInsecureSkipVerify bool

	SignerProvider    string // "local" (Ed25519), "crdp", or "mldsa"
	CRDPSigningPolicy string
	KeyWrapProvider   string // "classical" (RSA) or "hybrid" (X25519+ML-KEM)

	// Certificate files to inventory for the PKI assessment.
	TLSCertFile     string
	TLSClientCAFile string

	TLSPQCHybrid bool // v2: TLS key exchange is hybrid ML-KEM
}

// NewSuite wires the providers named in the config. The classical KEK and signer
// are always created (the KEK backs the local envelope provider); the field
// provider is chosen by config.
func NewSuite(cfg SuiteConfig) (*Suite, error) {
	var (
		kw  KeyWrapper
		err error
	)
	switch cfg.KeyWrapProvider {
	case "hybrid":
		kw, err = NewHybridKeyWrapper(cfg.KeystoreDir)
	case "classical", "":
		kw, err = NewRSAKeyWrapper(cfg.KeystoreDir)
	default:
		return nil, fmt.Errorf("unknown CRYPTO_KEYWRAP %q (want 'classical' or 'hybrid')", cfg.KeyWrapProvider)
	}
	if err != nil {
		return nil, fmt.Errorf("key wrapper: %w", err)
	}

	var field FieldProtector
	switch cfg.FieldProvider {
	case "crdp":
		field, err = NewCRDPFieldProtector(CRDPConfig{
			BaseURL:            cfg.CRDPBaseURL,
			Policy:             cfg.CRDPPolicy,
			Username:           cfg.CRDPUsername,
			CAFile:             cfg.CRDPCAFile,
			ClientCertFile:     cfg.CRDPClientCertFile,
			ClientKeyFile:      cfg.CRDPClientKeyFile,
			InsecureSkipVerify: cfg.CRDPInsecureSkipVerify,
		})
		if err != nil {
			return nil, fmt.Errorf("crdp provider: %w", err)
		}
	case "local", "":
		field = NewLocalFieldProtector(kw)
	default:
		return nil, fmt.Errorf("unknown CRYPTO_FIELD_PROVIDER %q (want 'local' or 'crdp')", cfg.FieldProvider)
	}

	var signer Signer
	switch cfg.SignerProvider {
	case "crdp":
		signer, err = NewCRDPSigner(CRDPSignerConfig{
			BaseURL:            cfg.CRDPBaseURL,
			SigningPolicy:      cfg.CRDPSigningPolicy,
			CAFile:             cfg.CRDPCAFile,
			ClientCertFile:     cfg.CRDPClientCertFile,
			ClientKeyFile:      cfg.CRDPClientKeyFile,
			InsecureSkipVerify: cfg.CRDPInsecureSkipVerify,
		})
		if err != nil {
			return nil, fmt.Errorf("crdp signer: %w", err)
		}
	case "mldsa":
		signer, err = NewMLDSASigner(cfg.KeystoreDir)
		if err != nil {
			return nil, fmt.Errorf("mldsa signer: %w", err)
		}
	case "local", "":
		signer, err = NewEd25519Signer(cfg.KeystoreDir)
		if err != nil {
			return nil, fmt.Errorf("signer: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown CRYPTO_SIGNER %q (want 'local', 'crdp', or 'mldsa')", cfg.SignerProvider)
	}

	provider := cfg.FieldProvider
	if provider == "" {
		provider = "local"
	}

	certs := &certInventory{refs: []certRef{
		{label: "backend TLS server cert", path: cfg.TLSCertFile},
		{label: "app client cert (to CRDP)", path: cfg.CRDPClientCertFile},
		{label: "CA chain", path: cfg.TLSClientCAFile},
	}}

	return &Suite{Field: field, Signer: signer, Provider: provider, certs: certs, tlsHybrid: cfg.TLSPQCHybrid}, nil
}

// Inventory enumerates every cryptographic use in the RUNNING service and rates
// each for quantum risk. This is what the /assessment/crypto-bom route serves,
// and it changes with the active configuration, so flipping providers on camera
// visibly changes the assessment.
func (s *Suite) Inventory() []Component {
	out := make([]Component, 0, 8)
	out = append(out, s.Field.Describe()...)
	out = append(out, s.Signer.Describe()...)
	// Transport is a crypto use too, even though the Go runtime owns it.
	tlsComp := Component{
		Name:    "TLS transport",
		Purpose: "Encrypts and mutually authenticates service traffic (web <-> backend, backend <-> CRDP)",
		Family:  Asymmetric,
	}
	if s.tlsHybrid {
		tlsComp.Algorithm = "TLS 1.3, mutual TLS, hybrid X25519 + ML-KEM-768 key exchange"
		tlsComp.Quantum = RiskSafe
		tlsComp.Notes = "Key exchange is hybrid: classical X25519 combined with post-quantum ML-KEM-768. Harvest-now-decrypt-later is defeated for data in transit."
	} else {
		tlsComp.Algorithm = "TLS 1.3, mutual TLS, X25519 key exchange (classical)"
		tlsComp.Quantum = RiskVulnerable
		tlsComp.MigrateTo = "Hybrid X25519 + ML-KEM-768 in TLS 1.3"
		tlsComp.Notes = "Transport is encrypted and mutually authenticated. The key exchange is still classical X25519; the PQC migration adds hybrid ML-KEM (Go 1.24+)."
	}
	out = append(out, tlsComp)

	// PKI: the actual certificates this service presents and trusts.
	if s.certs != nil {
		out = append(out, s.certs.Describe()...)
	}

	// Hashing: a quantum-safe primitive, shown so the inventory is complete and
	// teaches what you do NOT migrate.
	out = append(out, Component{
		Name:      "Hashing",
		Purpose:   "Message digests in envelope encryption, audit payloads, and TLS",
		Algorithm: "SHA-256",
		Family:    Hash,
		Quantum:   RiskSafe,
		Notes:     "Symmetric-strength primitive. Grover gives only a quadratic speedup, so SHA-256 keeps ~128-bit collision resistance. Safe; move to SHA-384 for extra margin on very long-lived data.",
	})

	return out
}

// Summary counts components by quantum risk, for the assessment headline.
func (s *Suite) Summary() (safe, vulnerable int) {
	for _, c := range s.Inventory() {
		switch c.Quantum {
		case RiskSafe:
			safe++
		case RiskVulnerable:
			vulnerable++
		}
	}
	return safe, vulnerable
}
