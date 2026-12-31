package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// RDAP looks up domain registrations. BaseURL is a bootstrap service that
// redirects to the server of the responsible registry.
type RDAP struct {
	BaseURL string
	Client  *http.Client
}

// NewRDAP returns a client that uses rdap.org for bootstrapping.
func NewRDAP() *RDAP {
	return &RDAP{BaseURL: "https://rdap.org/", Client: &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("refusing a redirect to an unencrypted RDAP server")
			}
			return nil
		},
	}}
}

type rdapEntity struct {
	Roles  []string          `json:"roles"`
	VCard  []json.RawMessage `json:"vcardArray"`
	Handle string            `json:"handle"`
}

type rdapDomain struct {
	Handle string   `json:"handle"`
	Status []string `json:"status"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities    []rdapEntity `json:"entities"`
	Nameservers []struct {
		Name string `json:"ldhName"`
	} `json:"nameservers"`
}

// Domain returns the registration of a registrable domain.
func (r *RDAP) Domain(ctx context.Context, d string) (*models.Registration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.BaseURL+"domain/"+url.PathEscape(d), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "dns-scan/2")
	res, err := r.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RDAP: %w", err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("RDAP: no data; the registry may not offer RDAP")
	default:
		return nil, fmt.Errorf("RDAP: server returned HTTP %d", res.StatusCode)
	}
	var v rdapDomain
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&v); err != nil {
		return nil, fmt.Errorf("RDAP: %w", err)
	}
	reg := &models.Registration{Handle: v.Handle, Status: append([]string{}, v.Status...), Nameservers: []string{},
		Provenance: models.Provenance{Source: "RDAP " + res.Request.URL.Hostname(), RetrievedAt: time.Now().UTC()}}
	for _, e := range v.Events {
		switch e.Action {
		case "registration":
			reg.Created = e.Date
		case "expiration":
			reg.Expires = e.Date
		case "last changed":
			reg.Updated = e.Date
		case "last update of RDAP database":
			reg.Provenance.Note = "registry data as of " + e.Date
		}
	}
	for _, e := range v.Entities {
		if slices.Contains(e.Roles, "registrar") {
			reg.Registrar = vcardName(e.VCard)
		}
	}
	for _, n := range v.Nameservers {
		reg.Nameservers = append(reg.Nameservers, strings.ToLower(strings.TrimSuffix(n.Name, ".")))
	}
	slices.Sort(reg.Nameservers)
	return reg, nil
}

// vcardName extracts the full name from a jCard: ["vcard", [["fn",{},"text",…]]].
func vcardName(card []json.RawMessage) string {
	if len(card) < 2 {
		return ""
	}
	var props [][]any
	if json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) >= 4 && p[0] == "fn" {
			s, _ := p[3].(string)
			return s
		}
	}
	return ""
}
