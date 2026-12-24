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
		"pqcMode":       h.Suite.PQCMode(),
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
			"safe":       "No migration needed. Either a symmetric/hash primitive (AES-256, SHA-2), which Grover only weakens, or a post-quantum algorithm (ML-KEM, ML-DSA), which resists Shor.",
			"vulnerable": "A classical asymmetric primitive (RSA, ECDH, ECDSA, Ed25519) that Shor breaks. Replace it with a post-quantum equivalent.",
		},
	})
}

// setMode switches the migratable seams between classical and post-quantum at
// runtime (what the console's Classical/PQC toggle calls).
func (h *Handlers) setMode(c *gin.Context) {
	// Accept either ?pqc=true|false (handy from a shell) or a JSON body {"pqc":...}
	// (used by the console). The query param wins when present.
	var pqc bool
	if q := c.Query("pqc"); q != "" {
		pqc = q == "true"
	} else {
		var body struct {
			PQC bool `json:"pqc"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		pqc = body.PQC
	}
	if err := h.Suite.SetMode(pqc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"pqcMode": h.Suite.PQCMode()})
}

// resetData clears demo data (customers, payments, audit), handy after a
// key-wrap change re-keys new records.
func (h *Handlers) resetData(c *gin.Context) {
	if err := h.Store.Reset(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "reset"})
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
