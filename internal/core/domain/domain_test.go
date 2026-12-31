package domain

import (
	"errors"
	"strings"
	"testing"

	"github.com/alptekinsunnetci/dns-scan/internal/core/errs"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		" Example.COM. ":                "example.com",
		"https://www.example.com/a?b=c": "www.example.com",
		"https://example.com:8443":      "example.com",
		"türkiye.com.tr":                "xn--trkiye-3ya.com.tr",
		"_dmarc.example.com":            "_dmarc.example.com",
	} {
		if got, err := NormalizeTarget(in); err != nil || got != want {
			t.Errorf("NormalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", ".", "example", "1.2.3.4", "::1", "a..b", "-a.com", "a-.com", "exa mple.com", "a;b.com",
		strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "com", "http://"} {
		if got, err := NormalizeTarget(in); !errors.Is(err, errs.ErrInvalidDomain) {
			t.Errorf("NormalizeTarget(%q) = %q, %v", in, got, err)
		}
	}
}

func TestScopeAndOrganizational(t *testing.T) {
	if !InScope("a.b.com", "b.com") || !InScope("b.com", "b.com") || InScope("ab.com", "b.com") {
		t.Error("InScope")
	}
	for in, want := range map[string]string{"a.b.example.com.tr": "example.com.tr", "example.com": "example.com", "com": "com"} {
		if got := Organizational(in); got != want {
			t.Errorf("Organizational(%s) = %s", in, got)
		}
	}
}
