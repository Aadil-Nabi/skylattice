package crypto

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// crdpField delegates field protection to Thales CipherTrust RESTful Data
// Protection (CRDP), a Docker-based connector that performs the encryption and
// talks to CipherTrust Manager. The app never holds the key; it asks CRDP to
// protect and reveal.
//
// NOTE: the request/response shapes below follow the common CRDP protect/reveal
// contract, but CRDP versions differ. Confirm the paths, field names, and auth
// against the CRDP build you deploy, and adjust here if needed. This is wired so
// the swap from "local" to "crdp" is a single env var once your connector is up.
type crdpField struct {
	base     string
	policy   string
	username string
	hc       *http.Client
}

// CRDPConfig configures the CRDP client, including transport security. When
// CRDP serves HTTPS, set CAFile so the app trusts CRDP's server cert; for mTLS
// (SERVER_MODE=tls-cert) also set the client cert/key the app presents to CRDP.
type CRDPConfig struct {
	BaseURL            string
	Policy             string
	Username           string // sent on reveal; access policy picks the reveal format for this user
	CAFile             string // PEM bundle that signed CRDP's server cert
	ClientCertFile     string // app client cert (mTLS)
	ClientKeyFile      string // app client key (mTLS)
	InsecureSkipVerify bool   // LOCAL DEBUG ONLY: skip server cert verification
}

// crdpHTTPClient builds an mTLS-capable HTTP client, shared by the CRDP field
// protector and the CRDP signer. Over plain http:// the TLS settings go unused.
func crdpHTTPClient(caFile, clientCertFile, clientKeyFile string, insecure bool) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	// Trust anchor for CRDP's server certificate.
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("crdp CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("crdp CA file %q: no certificates parsed", caFile)
		}
		tlsCfg.RootCAs = pool
	}

	// Client certificate the app presents to CRDP (mTLS).
	if clientCertFile != "" || clientKeyFile != "" {
		if clientCertFile == "" || clientKeyFile == "" {
			return nil, errors.New("crdp mTLS: both CRDP_CLIENT_CERT_FILE and CRDP_CLIENT_KEY_FILE are required")
		}
		cert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("crdp client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	if insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

// NewCRDPFieldProtector builds the CRDP-backed protector with a TLS-aware HTTP client.
func NewCRDPFieldProtector(cfg CRDPConfig) (FieldProtector, error) {
	hc, err := crdpHTTPClient(cfg.CAFile, cfg.ClientCertFile, cfg.ClientKeyFile, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}
	return &crdpField{
		base:     strings.TrimRight(cfg.BaseURL, "/"),
		policy:   cfg.Policy,
		username: cfg.Username,
		hc:       hc,
	}, nil
}

const crdpPrefix = "crdp:"

func (c *crdpField) Protect(plaintext string) (string, error) {
	var resp struct {
		ProtectedData string `json:"protected_data"`
	}
	body := map[string]string{"protection_policy_name": c.policy, "data": plaintext}
	if err := c.call("/v1/protect", body, &resp); err != nil {
		return "", err
	}
	return crdpPrefix + resp.ProtectedData, nil
}

func (c *crdpField) Reveal(token string) (string, error) {
	var resp struct {
		Data string `json:"data"`
	}
	body := map[string]string{
		"protection_policy_name": c.policy,
		"protected_data":         strings.TrimPrefix(token, crdpPrefix),
		"username":               c.username,
	}
	if err := c.call("/v1/reveal", body, &resp); err != nil {
		return "", err
	}
	return resp.Data, nil
}

func (c *crdpField) call(path string, in any, out any) error {
	return crdpDo(c.hc, c.base+path, in, out)
}

// crdpDo performs a JSON POST to CRDP and decodes the response. Shared by the
// field protector and the signer.
func crdpDo(hc *http.Client, url string, in any, out any) error {
	buf, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("crdp: request failed (is the connector reachable at %s?): %w", url, err)
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(res.Body)
		return fmt.Errorf("crdp: %s returned %d: %s", url, res.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func (c *crdpField) Describe() []Component {
	return []Component{{
		Name:      "Field encryption (CRDP)",
		Purpose:   "Delegates PII and payment field protection to Thales CipherTrust RESTful Data Protection",
		Algorithm: "CRDP protection policy (AES / FPE, policy-defined)",
		Family:    Symmetric,
		Quantum:   RiskSafe,
		Notes:     "Symmetric data protection via Thales CRDP backed by CipherTrust Manager. AES-class, quantum-safe. The app holds no key material.",
	}}
}
