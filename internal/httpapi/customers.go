package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Aadil-Nabi/latticedroid/internal/model"
	"github.com/Aadil-Nabi/latticedroid/internal/store"
)

func (h *Handlers) createCustomer(c *gin.Context) {
	var in model.CustomerInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	sc := store.StoredCustomer{Name: in.Name, Email: in.Email}
	var err error
	if sc.DOBEnc, err = h.protect(in.DOB); err != nil {
		h.cryptoError(c, err)
		return
	}
	if sc.PhoneEnc, err = h.protect(in.Phone); err != nil {
		h.cryptoError(c, err)
		return
	}
	if sc.AddressEnc, err = h.protect(in.Address); err != nil {
		h.cryptoError(c, err)
		return
	}

	saved, err := h.Store.CreateCustomer(c.Request.Context(), sc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	h.audit(c, "create", "customer", saved.ID)

	out, err := h.decryptCustomer(saved)
	if err != nil {
		h.cryptoError(c, err)
		return
	}
	c.JSON(http.StatusCreated, out)
}

func (h *Handlers) listCustomers(c *gin.Context) {
	rows, err := h.Store.ListCustomers(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]model.Customer, 0, len(rows))
	for _, r := range rows {
		m, err := h.decryptCustomer(r)
		if err != nil {
			h.cryptoError(c, err)
			return
		}
		out = append(out, m)
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handlers) getCustomer(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	r, err := h.Store.GetCustomer(c.Request.Context(), id)
	if err != nil {
		h.storeError(c, err)
		return
	}
	out, err := h.decryptCustomer(r)
	if err != nil {
		h.cryptoError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handlers) updateCustomer(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	var in model.CustomerInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sc := store.StoredCustomer{ID: id, Name: in.Name, Email: in.Email}
	var err error
	if sc.DOBEnc, err = h.protect(in.DOB); err != nil {
		h.cryptoError(c, err)
		return
	}
	if sc.PhoneEnc, err = h.protect(in.Phone); err != nil {
		h.cryptoError(c, err)
		return
	}
	if sc.AddressEnc, err = h.protect(in.Address); err != nil {
		h.cryptoError(c, err)
		return
	}
	if err := h.Store.UpdateCustomer(c.Request.Context(), sc); err != nil {
		h.storeError(c, err)
		return
	}
	h.audit(c, "update", "customer", id)

	r, err := h.Store.GetCustomer(c.Request.Context(), id)
	if err != nil {
		h.storeError(c, err)
		return
	}
	out, err := h.decryptCustomer(r)
	if err != nil {
		h.cryptoError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handlers) deleteCustomer(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	if err := h.Store.DeleteCustomer(c.Request.Context(), id); err != nil {
		h.storeError(c, err)
		return
	}
	h.audit(c, "delete", "customer", id)
	c.Status(http.StatusNoContent)
}

// rawCustomer serves the ciphertext as stored, next to the decrypted values, so
// a lesson can SHOW that PII is encrypted at rest.
func (h *Handlers) rawCustomer(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	raw, err := h.Store.RawCustomer(c.Request.Context(), id)
	if err != nil {
		h.storeError(c, err)
		return
	}
	dec := gin.H{
		"dob":     mustReveal(h, raw.DOBEnc),
		"phone":   mustReveal(h, raw.PhoneEnc),
		"address": mustReveal(h, raw.AddressEnc),
	}
	c.JSON(http.StatusOK, gin.H{
		"note":            "The *_enc values are exactly what is stored in Postgres. The app decrypts them only in memory, on read.",
		"provider":        h.Suite.Provider,
		"stored_at_rest":  raw,
		"decrypted_in_app": dec,
	})
}

// --- helpers ---

// protect encrypts a field unless it is empty (empty stays empty, not an
// encryption of "").
func (h *Handlers) protect(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return h.Suite.Field.Protect(plain)
}

func (h *Handlers) reveal(token string) (string, error) {
	if token == "" {
		return "", nil
	}
	return h.Suite.Field.Reveal(token)
}

func (h *Handlers) decryptCustomer(r store.StoredCustomer) (model.Customer, error) {
	out := model.Customer{
		ID: r.ID, Name: r.Name, Email: r.Email,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	var err error
	if out.DOB, err = h.reveal(r.DOBEnc); err != nil {
		return model.Customer{}, err
	}
	if out.Phone, err = h.reveal(r.PhoneEnc); err != nil {
		return model.Customer{}, err
	}
	if out.Address, err = h.reveal(r.AddressEnc); err != nil {
		return model.Customer{}, err
	}
	return out, nil
}

func mustReveal(h *Handlers, token string) string {
	if token == "" {
		return ""
	}
	v, err := h.Suite.Field.Reveal(token)
	if err != nil {
		return fmt.Sprintf("<reveal failed: %v>", err)
	}
	return v
}

// audit signs and records a mutation. Failures are logged, not fatal: the
// mutation already succeeded, and the audit trail is best-effort in v1.
func (h *Handlers) audit(c *gin.Context, action, entity string, id uuid.UUID) {
	payload := fmt.Sprintf("%s|%s|%s|%s", action, entity, id, time.Now().UTC().Format(time.RFC3339Nano))
	sig, err := h.Suite.Signer.Sign([]byte(payload))
	if err != nil {
		fmt.Printf("audit sign error: %v\n", err)
		return
	}
	if err := h.Store.WriteAudit(c.Request.Context(), action, entity, id, payload, b64(sig)); err != nil {
		fmt.Printf("audit write error: %v\n", err)
	}
}

func parseID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id (want a uuid)"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *Handlers) storeError(c *gin.Context, err error) {
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
}

func (h *Handlers) cryptoError(c *gin.Context, err error) {
	c.JSON(http.StatusInternalServerError, gin.H{"error": "crypto: " + err.Error()})
}
