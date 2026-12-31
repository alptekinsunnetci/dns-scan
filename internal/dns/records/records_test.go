package records

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/dns/dnstest"
)

func TestValue(t *testing.T) {
	for in, want := range map[string]string{
		`a. 1 IN A 192.0.2.1`:                          "192.0.2.1",
		`a. 1 IN AAAA 2001:DB8:0::1`:                   "2001:db8::1",
		`a. 1 IN MX 10 Mail.Example.`:                  "10 mail.example",
		`a. 1 IN MX 0 .`:                               "0 .",
		`a. 1 IN TXT "v=spf1 " "-all"`:                 "v=spf1 -all",
		`a. 1 IN TXT "say \"hi\" \\ bye"`:              `say "hi" \ bye`,
		`a. 1 IN TXT "bell\007end"`:                    `bell\007end`,
		`a. 1 IN CAA 0 issue "ca.example"`:             `0 issue "ca.example"`,
		`a. 1 IN SRV 1 2 443 Host.Example.`:            "1 2 443 host.example",
		`a. 1 IN HTTPS 1 . alpn=h2`:                    `1 . alpn="h2"`,
		`a. 1 IN TLSA 3 1 1 ABCD`:                      "3 1 1 ABCD",
		`a. 1 IN SOA NS.example. h.example. 1 2 3 4 5`: "ns.example h.example 1 2 3 4 5",
	} {
		if got := Value(dnstest.RR(in)); got != want {
			t.Errorf("Value(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestParseType(t *testing.T) {
	if v, err := ParseType(" aaaa "); err != nil || v != dns.TypeAAAA {
		t.Error(v, err)
	}
	for _, s := range []string{"", "ANY", "AXFR", "NOPE"} {
		if _, err := ParseType(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range Supported {
		if _, err := ParseType(s); err != nil {
			t.Error(err)
		}
	}
}
