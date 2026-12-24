package httpapi

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// cryptoBOM serves a cryptography bill of materials for the RUNNING service: a
// list of every cryptographic use, rated for quantum risk, plus a verdict. This
// is the "assess" half of the lesson. Flip CRYPTO_FIELD_PROVIDER from local to
// crdp and re-fetch to watch the inventory change.
func (h *Handlers) cryptoBOM(c *gin.Context) {
	components := h.Suite.Inventory()
	safe, vulnerable := h.Suite.Summary()

	// Split vulnerabilities into those the app controls (and can migrate today)
	// versus PKI certificates, which are blocked on the ecosystem: CAs cannot yet
	// issue ML-DSA certificates. This is "the slow half" of a real migration.
	pkiPending := 0
	for _, comp := range components {
		if comp.Quantum == "vulnerable" && strings.HasPrefix(comp.Name, "PKI certificate") {
			pkiPending++
		}
	}
	appVulnerable := vulnerable - pkiPending

	var verdict string
	switch {
	case vulnerable == 0:
		verdict = "PQC-ready: no quantum-vulnerable cryptography remaining."
	case appVulnerable > 0:
		verdict = "Not PQC-ready: migrate the asymmetric application seams (key wrap, signatures, TLS key exchange)."
	default:
		verdict = "Application cryptography is PQC-ready. The only remaining items are PKI certificates (classically signed), pending CA support for ML-DSA signatures. This is the slow half of the migration, blocked on the ecosystem rather than on you."
	}

	c.JSON(http.StatusOK, gin.H{
		"service":       "latticedroid",
		"generatedAt":   time.Now().UTC().Format(time.RFC3339),
		"fieldProvider": h.Suite.Provider,
		"summary": gin.H{
			"total":         safe + vulnerable,
			"safe":          safe,
			"vulnerable":    vulnerable,
			"appVulnerable": appVulnerable,
			"pkiPending":    pkiPending,
		},
		"verdict":    verdict,
		"components": components,
		"legend": gin.H{
			"safe":       "Symmetric/hash primitives (e.g. AES-256). Grover only halves strength. No migration needed.",
			"vulnerable": "Asymmetric primitives (RSA, ECDH, ECDSA, Ed25519). Broken by Shor. These ARE the migration.",
		},
	})
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
