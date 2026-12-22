# certs/ — mTLS material for app ⇄ CRDP

Put the PEM files here. They are **gitignored** (`*.pem`); only this README is
committed. Generate A and B from your CipherTrust Manager local CA (sign with
your intermediate CA).

## What to generate

| Cert | Type / EKU | CN | SAN (critical) |
| --- | --- | --- | --- |
| **A — CRDP server** | Server (`serverAuth`) | `crdp` | **`DNS:crdp`** + `DNS:localhost`, `IP:127.0.0.1` |
| **B — LatticeDroid client** | Client (`clientAuth`) | `latticedroid` | `DNS:latticedroid` (optional) |

> A's SAN **must** contain `DNS:crdp` — the app connects to `https://crdp:8090`.
> A SAN mismatch is the most common mTLS failure.

## Files expected here

| File | What it is | Consumed by |
| --- | --- | --- |
| `crdp-server.chain.pem` | Cert **A** leaf **+ intermediate** | CRDP `CERT_VALUE` |
| `crdp-server.key.pem` | Cert **A** private key (SECRET) | CRDP `KEY_VALUE` |
| `ca-chain.pem` | Intermediate **+ root** CA | CRDP `TRUSTED_CA` *and* app `CRDP_CA_FILE` |
| `km-trusted-ca.pem` | CA that signed CipherTrust Manager's web cert | CRDP `KEY_MANAGER_TRUSTED_CA` |
| `latticedroid-client.crt.pem` | Cert **B** leaf | app `CRDP_CLIENT_CERT_FILE` |
| `latticedroid-client.key.pem` | Cert **B** private key (SECRET) | app `CRDP_CLIENT_KEY_FILE` |

`ca-chain.pem` is shared on purpose: the app uses it to trust CRDP's server cert
(A), and CRDP uses the same chain to verify the app's client cert (B), because
both A and B are signed by your intermediate.

## Wiring

- **App side** (reads files): paths are set in `docker-compose.yml` under
  `backend` (`CRDP_CA_FILE`, `CRDP_CLIENT_CERT_FILE`, `CRDP_CLIENT_KEY_FILE`),
  resolved via the `./certs:/certs:ro` mount.
- **CRDP side** (reads PEM *strings*, not paths): export the four values from
  these files in your shell before `docker compose up` (PowerShell):

  ```powershell
  $env:CRDP_KEY_MANAGER_TRUSTED_CA = Get-Content -Raw .\certs\km-trusted-ca.pem
  $env:CRDP_CERT_VALUE = Get-Content -Raw .\certs\crdp-server.chain.pem
  $env:CRDP_KEY_VALUE  = Get-Content -Raw .\certs\crdp-server.key.pem
  $env:CRDP_TRUSTED_CA = Get-Content -Raw .\certs\ca-chain.pem
  ```

## Checklist

- [ ] A = server cert, EKU serverAuth, **SAN `DNS:crdp`**.
- [ ] B = client cert, EKU clientAuth.
- [ ] `CERT_VALUE` = leaf **+ intermediate** (chain builds for the app).
- [ ] `TRUSTED_CA` = CA that signed **B** (the client), not A.
- [ ] Private keys (`*.key.pem`) never committed, never in YAML.
