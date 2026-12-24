package crypto

// Real backend code excerpts showing the classical -> post-quantum change for
// each migratable seam. These are trimmed copies of the actual source in this
// package / cmd (keep them in sync if you edit the originals). They are served
// in the crypto-BOM so the console can show "what the code was, and is now".

type codeDiff struct {
	Lang, Before, After string
}

var codeByComponent = map[string]codeDiff{
	"TLS key exchange": {
		Lang: "go",
		Before: `// cmd/latticedroid/main.go — classical
c.CurvePreferences = []tls.CurveID{tls.X25519}`,
		After: `// cmd/latticedroid/main.go — hybrid PQC
c.CurvePreferences = []tls.CurveID{
    tls.X25519MLKEM768, // ML-KEM-768 + X25519
    tls.X25519,         // classical fallback
}`,
	},
	"KEK key-wrap": {
		Lang: "go",
		Before: `// keywrap_classical.go — RSA-OAEP
func (w *rsaKeyWrapper) WrapDEK(dek []byte) ([]byte, error) {
    return rsa.EncryptOAEP(sha256.New(), rand.Reader,
        &w.priv.PublicKey, dek, oaepLabel)
}`,
		After: `// keywrap_hybrid.go — X25519 + ML-KEM-768
func (w *hybridKeyWrapper) WrapDEK(dek []byte) ([]byte, error) {
    kemSS, kemCT := w.dk.EncapsulationKey().Encapsulate() // ML-KEM-768
    xEph, _ := ecdh.X25519().GenerateKey(rand.Reader)     // X25519
    xSS, _  := xEph.ECDH(w.xPriv.PublicKey())
    aesKey, _ := deriveHybridKey(kemSS, xSS)              // HKDF(kem||x25519)
    // ...AES-256-GCM seals the DEK under aesKey...
}`,
	},
	"Integrity signatures": {
		Lang: "go",
		Before: `// signer_classical.go — Ed25519
func (s *ed25519Signer) Sign(msg []byte) ([]byte, error) {
    return ed25519.Sign(s.priv, msg), nil
}`,
		After: `// signer_mldsa.go — ML-DSA-65, FIPS 204 (crypto/mldsa)
func (s *mldsaSigner) Sign(msg []byte) ([]byte, error) {
    return s.priv.Sign(rand.Reader, msg, mldsaOpts)
}`,
	},
}

// attachCode enriches components that have a classical->PQC code diff.
func attachCode(components []Component) {
	for i := range components {
		if cd, ok := codeByComponent[components[i].Name]; ok {
			components[i].CodeLang = cd.Lang
			components[i].CodeBefore = cd.Before
			components[i].CodeAfter = cd.After
		}
	}
}
