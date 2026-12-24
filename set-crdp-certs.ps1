# Loads the multi-line CRDP PEM material from ./certs into this PowerShell
# session, so `docker compose up` can inject it into the crdp container.
# (.env cannot hold multi-line PEM, so these come from the shell.)
#
# Run it dot-sourced so the variables persist in your shell:
#     . .\set-crdp-certs.ps1
# then:
#     docker compose up -d
#
# No secrets are stored in this script; it only reads the gitignored PEM files.

$env:CRDP_KEY_MANAGER_TRUSTED_CA = Get-Content -Raw .\certs\root-ca.pem
$env:CRDP_CERT_VALUE             = Get-Content -Raw .\certs\crdp-server.chain.pem
$env:CRDP_KEY_VALUE              = Get-Content -Raw .\certs\crdp-server-cert-key.pem
$env:CRDP_TRUSTED_CA             = Get-Content -Raw .\certs\ca-chain.pem

Write-Host "CRDP cert env loaded (4 PEM values). Token comes from .env."
Write-Host "Now run:  docker compose up -d"
