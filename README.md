# LatticeDroid

A deliberately realistic customer-data REST API, built to **teach post-quantum
(PQC) assessment and migration**. It holds customer PII and payment details,
encrypts the sensitive fields, and, crucially, lets you **inventory its own
cryptography and rate it for quantum risk**, then migrate the vulnerable parts
to PQC seam by seam.

The app is the lesson. The PII, payments, and CRDP encryption are the substrate;
PQC is the point.

> Part of a cryptography and data-security teaching series. Views and code are
> the author's own. No real customer data belongs in this service.

---

## The teaching arc

1. **A normal app.** Customers with PII and payments, CRUD, fields encrypted at rest.
2. **Assess it.** `GET /v1/assessment/crypto-bom` emits a cryptography bill of
   materials for the *running* service: every crypto use, rated safe or
   quantum-vulnerable, with a verdict. (Same spirit as the `kvcbom` tool next door.)
3. **Classify.** It shows the bounded truth: AES field encryption is already
   safe; the **asymmetric** seams (key wrap, signatures, TLS key exchange) are
   the casualties.
4. **Migrate (v2).** Flip each vulnerable seam from classical to PQC behind the
   same interface and re-run the assessment to watch it go green.

## Architecture

Every cryptographic operation goes through a small interface in
`internal/crypto`, so the app can both enumerate its crypto (assess) and swap a
provider in one line (migrate):

| Seam | Interface | v1 (classical) | Migrates to (v2) | Quantum risk |
| --- | --- | --- | --- | --- |
| Field encryption | `FieldProtector` | AES-256-GCM envelope (local) **or** Thales CRDP | unchanged | **safe** |
| Key wrap (envelope) | `KeyWrapper` | RSA-3072 OAEP | Hybrid X25519 + ML-KEM-768 | vulnerable |
| Signatures (audit) | `Signer` | Ed25519 | ML-DSA-65 | vulnerable |
| TLS transport | (Go runtime) | TLS 1.3 X25519 | Hybrid ML-KEM in TLS 1.3 | vulnerable |

The **local** field provider demonstrates envelope encryption in-process
(symmetric data key, asymmetric-wrapped). The **crdp** provider delegates field
protection to Thales CipherTrust RESTful Data Protection. Switch with one env var.

> Built on **Go 1.24+**, which ships `crypto/mlkem` in the standard library and
> negotiates hybrid `X25519MLKEM768` in TLS by default. That makes the v2 PQC
> migration real and runnable, not hand-waved.

Stack: Go + Gin + Postgres (pgx), Docker Compose. No frontend (a UI service can
be added later).

## Run it

```bash
# From this directory:
go mod tidy          # resolve and pin dependencies (first run)
docker compose up --build
```

The API is on `http://localhost:8080`. It runs with **no Thales dependency** by
default (`CRYPTO_FIELD_PROVIDER=local`), so you can test everything in Postman
immediately. Import `postman/latticedroid.postman_collection.json`.

To run just the DB in Docker and the API with `go run` (nice for live demos):

```bash
docker compose up -d db
cp .env.example .env     # DATABASE_URL already points at localhost
go run ./cmd/latticedroid
```

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz`, `/readyz` | Liveness / readiness |
| POST | `/v1/customers` | Create a customer (PII encrypted) |
| GET | `/v1/customers` | List customers |
| GET | `/v1/customers/:id` | Get one (decrypted) |
| PUT | `/v1/customers/:id` | Update |
| DELETE | `/v1/customers/:id` | Delete |
| POST | `/v1/customers/:id/payment` | Add/replace card (encrypted) |
| GET | `/v1/customers/:id/payment` | Get card (masked; `?reveal=true` to decrypt) |
| GET | `/v1/debug/raw/:id` | **Teaching:** the ciphertext as stored in Postgres |
| GET | `/v1/assessment/crypto-bom` | **Teaching:** PQC risk assessment of the running service |

## The two money shots for a video

**Encryption at rest is real:**

```bash
curl -s localhost:8080/v1/debug/raw/<id> | jq
# dob_enc / phone_enc / address_enc are opaque ciphertext tokens in the DB;
# the app only decrypts them in memory, on read.
```

**The app assesses itself for PQC:**

```bash
curl -s localhost:8080/v1/assessment/crypto-bom | jq
# -> summary { safe, vulnerable }, a verdict, and every crypto component rated.
# RSA key-wrap and Ed25519 signatures show as vulnerable; AES shows as safe.
```

Then (v2) swap the key-wrap and signer to ML-KEM / ML-DSA and watch the verdict
flip to "PQC-ready".

## Switching to Thales CRDP

1. Bring up your CRDP connector (see the commented `crdp` service in
   `docker-compose.yml`) and create the `latticedroid-pii` protection policy in
   CipherTrust Manager.
2. Set `CRYPTO_FIELD_PROVIDER=crdp` (and `CRDP_BASE_URL` / `CRDP_PROTECTION_POLICY`).
3. Re-fetch `/v1/assessment/crypto-bom`: field encryption now reports as CRDP,
   and the app holds no field key itself.

> The CRDP request shapes in `internal/crypto/field_crdp.go` follow the common
> protect/reveal contract. Confirm paths, field names, and auth against your CRDP
> version and adjust if needed.

## Frontend console (`web/`)

A Next.js 16 console that consumes this API (never CRDP directly). Two screens:
the **PQC assessment dashboard** (live `/assessment/crypto-bom`) and **Customers**
(CRUD + the encrypted-at-rest ciphertext/plaintext comparison). The browser talks
only to the `web` service, which proxies `/api` to `backend` at runtime.

```bash
# Build on the host (the corporate proxy blocks npm inside the container):
cd web && npm install && npm run build
# Then, from the project root, run the whole stack including the console:
docker compose up --build        # console on http://localhost:3000

# Or, for live-reload development against the running backend:
cd web && npm run dev            # http://localhost:3000, proxies to :8080
```

## Roadmap

- **v1 (this):** app + classical crypto + local/CRDP field encryption + self-assessment + Next.js console.
- **v2:** PQC providers (hybrid ML-KEM key wrap, ML-DSA signatures) + hybrid TLS demo.
