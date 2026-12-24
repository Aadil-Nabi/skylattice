package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// certRef is an X.509 certificate file the app relies on, labelled by its role.
type certRef struct {
	label string
	path  string
}

// certInventory inspects the certificates the app actually uses (TLS/mTLS
// identities and the CA chain) and reports their signature algorithms for the
// assessment. This surfaces the PKI as a real PQC migration surface: classical
// certificates have to be reissued with post-quantum signatures once CAs support
// ML-DSA. It parses what is on disk at request time, so the BOM reflects reality.
type certInventory struct {
	refs []certRef
}

func (c *certInventory) Describe() []Component {
	out := make([]Component, 0, len(c.refs))
	seen := map[string]bool{}
	for _, r := range c.refs {
		if r.path == "" || seen[r.path] {
			continue
		}
		seen[r.path] = true

		pemBytes, err := os.ReadFile(r.path)
		if err != nil {
			continue // not present in this configuration
		}
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}

		sigAlg := cert.SignatureAlgorithm.String()
		keyAlg := cert.PublicKeyAlgorithm.String()

		comp := Component{
			Name:    "PKI certificate: " + r.label,
			Purpose: "X.509 identity used for TLS / mutual TLS",
			Family:  Asymmetric,
		}
		if isPQCSignature(sigAlg) {
			comp.Algorithm = sigAlg
			comp.Quantum = RiskSafe
			comp.Notes = fmt.Sprintf("Subject %q, signed with a post-quantum algorithm (%s).", cert.Subject.CommonName, sigAlg)
		} else {
			comp.Algorithm = fmt.Sprintf("%s (%s key)", sigAlg, keyAlg)
			comp.Quantum = RiskVulnerable
			comp.MigrateTo = "ML-DSA certificate (e.g. ML-DSA-65)"
			comp.Notes = fmt.Sprintf("Subject %q, signed with %s over a %s key. Classical PKI: this certificate must be reissued with a post-quantum signature once your CA supports ML-DSA.", cert.Subject.CommonName, sigAlg, keyAlg)
		}
		out = append(out, comp)
	}
	return out
}

// isPQCSignature is future-proofing: Go's x509 does not yet parse PQC certs, so
// today everything on disk is classical, but once CAs issue ML-DSA certs this
// flags them as safe without any code change.
func isPQCSignature(s string) bool {
	u := strings.ToUpper(s)
	for _, k := range []string{"ML-DSA", "DILITHIUM", "SLH-DSA", "SPHINCS", "FALCON"} {
		if strings.Contains(u, k) {
			return true
		}
	}
	return false
}
