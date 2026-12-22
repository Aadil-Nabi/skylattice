package crypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	base   string
	policy string
	hc     *http.Client
}

// NewCRDPFieldProtector builds the CRDP-backed protector.
func NewCRDPFieldProtector(baseURL, policy string) FieldProtector {
	return &crdpField{
		base:   strings.TrimRight(baseURL, "/"),
		policy: policy,
		hc:     &http.Client{Timeout: 10 * time.Second},
	}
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
	}
	if err := c.call("/v1/reveal", body, &resp); err != nil {
		return "", err
	}
	return resp.Data, nil
}

func (c *crdpField) call(path string, in any, out any) error {
	buf, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("crdp: request failed (is the connector running at %s?): %w", c.base, err)
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(res.Body)
		return fmt.Errorf("crdp: %s returned %d: %s", path, res.StatusCode, strings.TrimSpace(string(b)))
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
