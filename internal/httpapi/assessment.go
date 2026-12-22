package httpapi

import (
	"encoding/base64"
	"net/http"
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

	verdict := "PQC-ready: no quantum-vulnerable cryptography remaining."
	if vulnerable > 0 {
		verdict = "Not PQC-ready: quantum-vulnerable cryptography in use. Migrate the asymmetric seams (key wrap, signatures, TLS key exchange)."
	}

	c.JSON(http.StatusOK, gin.H{
		"service":       "latticedroid",
		"generatedAt":   time.Now().UTC().Format(time.RFC3339),
		"fieldProvider": h.Suite.Provider,
		"summary": gin.H{
			"total":      safe + vulnerable,
			"safe":       safe,
			"vulnerable": vulnerable,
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
