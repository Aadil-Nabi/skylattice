// Package model holds the domain types LatticeDroid stores and serves.
package model

import (
	"time"

	"github.com/google/uuid"
)

// Customer is a person whose personal data the service holds. The PII fields
// (DOB, phone, address) are encrypted at rest; name and email are kept in the
// clear so they remain searchable (a realistic, and teachable, trade-off).
type Customer struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	DOB       string    `json:"dob,omitempty"`
	Phone     string    `json:"phone,omitempty"`
	Address   string    `json:"address,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// CustomerInput is the write shape (no server-managed fields).
type CustomerInput struct {
	Name    string `json:"name" binding:"required"`
	Email   string `json:"email" binding:"required,email"`
	DOB     string `json:"dob"`
	Phone   string `json:"phone"`
	Address string `json:"address"`
}

// Payment holds a customer's card details. The card number and expiry are
// encrypted at rest; only the last four digits are kept in the clear for display.
type Payment struct {
	ID         uuid.UUID `json:"id"`
	CustomerID uuid.UUID `json:"customerId"`
	Cardholder string    `json:"cardholder"`
	CardNumber string    `json:"cardNumber,omitempty"` // masked on read
	CardLast4  string    `json:"cardLast4"`
	Expiry     string    `json:"expiry,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// PaymentInput is the write shape.
type PaymentInput struct {
	Cardholder string `json:"cardholder" binding:"required"`
	CardNumber string `json:"cardNumber" binding:"required"`
	Expiry     string `json:"expiry" binding:"required"`
}

// RawCustomer exposes the ciphertext actually stored in the database, for the
// teaching endpoint that proves the PII is encrypted at rest.
type RawCustomer struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	DOBEnc     string    `json:"dob_enc"`
	PhoneEnc   string    `json:"phone_enc"`
	AddressEnc string    `json:"address_enc"`
}
