// Package httpapi wires the Gin router and HTTP handlers. Handlers encrypt
// sensitive fields on the way in and decrypt on the way out, via the crypto
// Suite; the store only ever sees ciphertext.
package httpapi

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Aadil-Nabi/latticedroid/internal/crypto"
	"github.com/Aadil-Nabi/latticedroid/internal/store"
)

// Handlers holds the dependencies every route needs.
type Handlers struct {
	Store *store.Store
	Suite *crypto.Suite
}

// NewRouter builds the Gin engine with all routes registered.
func NewRouter(h *Handlers) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	r.GET("/healthz", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok"}) })
	r.GET("/readyz", h.ready)

	v1 := r.Group("/v1")
	{
		v1.POST("/customers", h.createCustomer)
		v1.GET("/customers", h.listCustomers)
		v1.GET("/customers/:id", h.getCustomer)
		v1.PUT("/customers/:id", h.updateCustomer)
		v1.DELETE("/customers/:id", h.deleteCustomer)

		v1.POST("/customers/:id/payment", h.upsertPayment)
		v1.GET("/customers/:id/payment", h.getPayment)

		// Teaching routes.
		v1.GET("/assessment/crypto-bom", h.cryptoBOM)
		v1.POST("/assessment/mode", h.setMode)
		v1.POST("/assessment/reset", h.resetData)
		v1.GET("/debug/raw/:id", h.rawCustomer)
	}
	return r
}

func (h *Handlers) ready(c *gin.Context) {
	if err := h.Store.Ping(c.Request.Context()); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not-ready", "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready"})
}
