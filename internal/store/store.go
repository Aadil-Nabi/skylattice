// Package store is the Postgres persistence layer. It stores only ciphertext in
// the *_enc columns; it never sees a key and never decrypts. Encryption and
// decryption happen in the handler layer via the crypto Suite.
package store

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Aadil-Nabi/latticedroid/internal/model"
)

//go:embed schema.sql
var schemaSQL string

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Store wraps a pgx connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to Postgres and applies the schema.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Ping checks database connectivity (used by /readyz).
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Reset clears all demo data. Used by the console's Reset button, mainly so a
// key-wrap change (which re-keys new records) starts from a clean slate.
func (s *Store) Reset(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `TRUNCATE customers, payments, audit_log RESTART IDENTITY CASCADE`)
	return err
}

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// --- Customers (encrypted fields passed in/out as ciphertext tokens) ---

// StoredCustomer carries already-encrypted field tokens to/from the database.
type StoredCustomer struct {
	ID                             uuid.UUID
	Name, Email                    string
	DOBEnc, PhoneEnc, AddressEnc   string
	CreatedAt, UpdatedAt           time.Time
}

func (s *Store) CreateCustomer(ctx context.Context, c StoredCustomer) (StoredCustomer, error) {
	c.ID = uuid.New()
	now := time.Now().UTC()
	c.CreatedAt, c.UpdatedAt = now, now
	_, err := s.pool.Exec(ctx,
		`INSERT INTO customers (id, name, email, dob_enc, phone_enc, address_enc, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		c.ID, c.Name, c.Email, c.DOBEnc, c.PhoneEnc, c.AddressEnc, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		return StoredCustomer{}, err
	}
	return c, nil
}

func (s *Store) GetCustomer(ctx context.Context, id uuid.UUID) (StoredCustomer, error) {
	var c StoredCustomer
	err := s.pool.QueryRow(ctx,
		`SELECT id, name, email, COALESCE(dob_enc,''), COALESCE(phone_enc,''), COALESCE(address_enc,''), created_at, updated_at
		 FROM customers WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.Email, &c.DOBEnc, &c.PhoneEnc, &c.AddressEnc, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredCustomer{}, ErrNotFound
	}
	return c, err
}

func (s *Store) ListCustomers(ctx context.Context) ([]StoredCustomer, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, email, COALESCE(dob_enc,''), COALESCE(phone_enc,''), COALESCE(address_enc,''), created_at, updated_at
		 FROM customers ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredCustomer
	for rows.Next() {
		var c StoredCustomer
		if err := rows.Scan(&c.ID, &c.Name, &c.Email, &c.DOBEnc, &c.PhoneEnc, &c.AddressEnc, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCustomer(ctx context.Context, c StoredCustomer) error {
	c.UpdatedAt = time.Now().UTC()
	tag, err := s.pool.Exec(ctx,
		`UPDATE customers SET name=$2, email=$3, dob_enc=$4, phone_enc=$5, address_enc=$6, updated_at=$7 WHERE id=$1`,
		c.ID, c.Name, c.Email, c.DOBEnc, c.PhoneEnc, c.AddressEnc, c.UpdatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCustomer(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM customers WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RawCustomer returns the ciphertext as stored, for the teaching endpoint.
func (s *Store) RawCustomer(ctx context.Context, id uuid.UUID) (model.RawCustomer, error) {
	var r model.RawCustomer
	err := s.pool.QueryRow(ctx,
		`SELECT id, name, email, COALESCE(dob_enc,''), COALESCE(phone_enc,''), COALESCE(address_enc,'')
		 FROM customers WHERE id=$1`, id).
		Scan(&r.ID, &r.Name, &r.Email, &r.DOBEnc, &r.PhoneEnc, &r.AddressEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.RawCustomer{}, ErrNotFound
	}
	return r, err
}

// --- Payments ---

// StoredPayment carries already-encrypted payment fields.
type StoredPayment struct {
	ID            uuid.UUID
	CustomerID    uuid.UUID
	Cardholder    string
	CardNumberEnc string
	CardLast4     string
	ExpiryEnc     string
	CreatedAt     time.Time
}

func (s *Store) UpsertPayment(ctx context.Context, p StoredPayment) (StoredPayment, error) {
	p.ID = uuid.New()
	p.CreatedAt = time.Now().UTC()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO payments (id, customer_id, cardholder, card_number_enc, card_last4, expiry_enc, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)
		 ON CONFLICT (customer_id) DO UPDATE SET
		   cardholder=EXCLUDED.cardholder,
		   card_number_enc=EXCLUDED.card_number_enc,
		   card_last4=EXCLUDED.card_last4,
		   expiry_enc=EXCLUDED.expiry_enc,
		   created_at=EXCLUDED.created_at`,
		p.ID, p.CustomerID, p.Cardholder, p.CardNumberEnc, p.CardLast4, p.ExpiryEnc, p.CreatedAt)
	if err != nil {
		return StoredPayment{}, err
	}
	return p, nil
}

func (s *Store) GetPayment(ctx context.Context, customerID uuid.UUID) (StoredPayment, error) {
	var p StoredPayment
	err := s.pool.QueryRow(ctx,
		`SELECT id, customer_id, cardholder, card_number_enc, card_last4, expiry_enc, created_at
		 FROM payments WHERE customer_id=$1`, customerID).
		Scan(&p.ID, &p.CustomerID, &p.Cardholder, &p.CardNumberEnc, &p.CardLast4, &p.ExpiryEnc, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredPayment{}, ErrNotFound
	}
	return p, err
}

// --- Audit ---

// WriteAudit records a signed audit entry.
func (s *Store) WriteAudit(ctx context.Context, action, entity string, entityID uuid.UUID, payload, signature string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO audit_log (id, action, entity, entity_id, payload, signature) VALUES ($1,$2,$3,$4,$5,$6)`,
		uuid.New(), action, entity, entityID, payload, signature)
	return err
}
