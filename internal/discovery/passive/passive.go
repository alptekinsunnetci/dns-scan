// Package passive finds hostnames in third-party datasets. Using a provider
// discloses the domain name to that provider, so passive discovery is opt-in.
package passive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Provider returns hostnames known for a domain. Results are untrusted and may
// contain names outside the domain; the caller filters them.
type Provider interface {
	Name() string
	Subdomains(ctx context.Context, domain string) ([]string, error)
}

// Default returns the built-in providers.
func Default() []Provider {
	c := &http.Client{Timeout: 40 * time.Second}
	return []Provider{
		&CrtSh{Client: c, BaseURL: "https://crt.sh/"},
		&CertSpotter{Client: c, BaseURL: "https://api.certspotter.com/v1/issuances"},
	}
}

const maxBody = 64 << 20

func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "dns-scan/2")
	req.Header.Set("Accept", "application/json")
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(v)
}

// CrtSh searches certificate transparency logs through crt.sh.
type CrtSh struct {
	Client  *http.Client
	BaseURL string
}

// Name implements Provider.
func (*CrtSh) Name() string { return "crt.sh" }

// Subdomains implements Provider.
func (p *CrtSh) Subdomains(ctx context.Context, domain string) ([]string, error) {
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	if err := getJSON(ctx, p.Client, p.BaseURL+"?"+q.Encode(), &rows); err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, strings.Fields(r.NameValue)...)
	}
	return out, nil
}

// CertSpotter searches certificate transparency logs through SSLMate.
type CertSpotter struct {
	Client  *http.Client
	BaseURL string
}

// Name implements Provider.
func (*CertSpotter) Name() string { return "certspotter" }

// Subdomains implements Provider.
func (p *CertSpotter) Subdomains(ctx context.Context, domain string) ([]string, error) {
	var out []string
	after := ""
	for range 10 { // pages; keeps within the unauthenticated quota
		var rows []struct {
			ID    string   `json:"id"`
			Names []string `json:"dns_names"`
		}
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		if err := getJSON(ctx, p.Client, p.BaseURL+"?"+q.Encode(), &rows); err != nil {
			if len(out) > 0 {
				return out, nil // quota reached: keep what we have
			}
			return nil, fmt.Errorf("certspotter: %w", err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			out = append(out, r.Names...)
		}
		after = rows[len(rows)-1].ID
	}
	return out, nil
}
