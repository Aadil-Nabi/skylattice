package httpapi

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/Aadil-Nabi/latticedroid/internal/model"
	"github.com/Aadil-Nabi/latticedroid/internal/store"
)

func (h *Handlers) upsertPayment(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	// The customer must exist first.
	if _, err := h.Store.GetCustomer(c.Request.Context(), id); err != nil {
		h.storeError(c, err)
		return
	}

	var in model.PaymentInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	cardEnc, err := h.Suite.Field.Protect(in.CardNumber)
	if err != nil {
		h.cryptoError(c, err)
		return
	}
	expEnc, err := h.Suite.Field.Protect(in.Expiry)
	if err != nil {
		h.cryptoError(c, err)
		return
	}

	saved, err := h.Store.UpsertPayment(c.Request.Context(), store.StoredPayment{
		CustomerID:    id,
		Cardholder:    in.Cardholder,
		CardNumberEnc: cardEnc,
		CardLast4:     last4(in.CardNumber),
		ExpiryEnc:     expEnc,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	h.audit(c, "upsert", "payment", id)

	c.JSON(http.StatusOK, model.Payment{
		ID:         saved.ID,
		CustomerID: saved.CustomerID,
		Cardholder: saved.Cardholder,
		CardNumber: maskCard(saved.CardLast4),
		CardLast4:  saved.CardLast4,
		Expiry:     "••/••", // never echo the real expiry back
		CreatedAt:  saved.CreatedAt,
	})
}

func (h *Handlers) getPayment(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	p, err := h.Store.GetPayment(c.Request.Context(), id)
	if err != nil {
		h.storeError(c, err)
		return
	}
	// On read we return the card masked by default. Set ?reveal=true to decrypt
	// (a teaching switch, NOT something a real API should do casually).
	card := maskCard(p.CardLast4)
	expiry := "••/••"
	if c.Query("reveal") == "true" {
		if full, err := h.Suite.Field.Reveal(p.CardNumberEnc); err == nil {
			card = full
		}
		if exp, err := h.Suite.Field.Reveal(p.ExpiryEnc); err == nil {
			expiry = exp
		}
	}
	c.JSON(http.StatusOK, model.Payment{
		ID:         p.ID,
		CustomerID: p.CustomerID,
		Cardholder: p.Cardholder,
		CardNumber: card,
		CardLast4:  p.CardLast4,
		Expiry:     expiry,
		CreatedAt:  p.CreatedAt,
	})
}

func last4(card string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, card)
	if len(digits) < 4 {
		return digits
	}
	return digits[len(digits)-4:]
}

func maskCard(last4 string) string {
	return "•••• •••• •••• " + last4
}
