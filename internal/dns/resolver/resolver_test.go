package resolver

import (
	"testing"
	"time"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

func TestParse(t *testing.T) {
	for _, c := range []struct{ in, def, addr, transport, tls string }{
		{"1.1.1.1", "udp", "1.1.1.1:53", "udp", ""},
		{"1.1.1.1:5353", "tcp", "1.1.1.1:5353", "tcp", ""},
		{"2606:4700::1111", "udp", "[2606:4700::1111]:53", "udp", ""},
		{"[2606:4700::1111]:5353", "udp", "[2606:4700::1111]:5353", "udp", ""},
		{"dns.google", "dot", "dns.google:853", "dot", "dns.google"},
		{"tls://1.1.1.1#one.one.one.one", "udp", "1.1.1.1:853", "dot", "one.one.one.one"},
		{"tcp://8.8.8.8", "udp", "8.8.8.8:53", "tcp", ""},
		{"https://dns.google/dns-query", "udp", "https://dns.google/dns-query", "doh", ""},
		{"https://dns.google", "udp", "https://dns.google/dns-query", "doh", ""},
		{"1.1.1.1", "doh", "https://1.1.1.1/dns-query", "doh", ""},
		{"2606:4700::1111", "doh", "https://[2606:4700::1111]/dns-query", "doh", ""},
	} {
		r, err := Parse(c.in, c.def)
		if err != nil || r.Address != c.addr || r.Transport != c.transport || r.TLSName != c.tls {
			t.Errorf("Parse(%q, %q) = %+v, %v", c.in, c.def, r, err)
		}
	}
	for _, in := range []string{"", "1.1.1", "300.1.1.1", "1.1.1.1:0", "1.1.1.1:99999", "ftp://1.1.1.1", "bad host", "https://", "udp://1.1.1.1#name", "https://user@host/"} {
		if r, err := Parse(in, "udp"); err == nil {
			t.Errorf("Parse(%q) accepted: %+v", in, r)
		}
	}
}

func TestManagerRotatesAndPauses(t *testing.T) {
	a, b := models.Resolver{Name: "a", Address: "a", Transport: "udp"}, models.Resolver{Name: "b", Address: "b", Transport: "udp"}
	m := NewManager([]models.Resolver{a, b})
	now := time.Unix(0, 0)
	m.now = func() time.Time { return now }
	if x, y := m.Order()[0].Name, m.Order()[0].Name; x == y {
		t.Errorf("no rotation: %s, %s", x, y)
	}
	for range tripAfter {
		m.Report(a, false)
	}
	for range 4 {
		if o := m.Order(); o[0].Name != "b" || len(o) != 2 {
			t.Fatalf("paused resolver is preferred: %v", o)
		}
	}
	now = now.Add(basePause + time.Second)
	if x, y := m.Order()[0].Name, m.Order()[0].Name; x == y {
		t.Error("the resolver did not return after the pause")
	}
	m.Report(a, true)
	if m.state[a.ID()].failures != 0 {
		t.Error("success did not reset the failures")
	}
}

func TestFamilyAndDedup(t *testing.T) {
	for in, want := range map[string]int{"1.1.1.1": 4, "::1": 6, "dns.google": 0, "https://[::1]/dns-query": 6, "https://1.1.1.1/": 4} {
		r, err := Parse(in, "udp")
		if err != nil {
			t.Fatal(err)
		}
		if got := Family(r); got != want {
			t.Errorf("Family(%s) = %d, want %d", in, got, want)
		}
	}
	r, _ := Parse("1.1.1.1", "udp")
	if got := Dedup([]models.Resolver{r, r}); len(got) != 1 {
		t.Errorf("Dedup kept %d", len(got))
	}
}

func TestSystem(t *testing.T) {
	rs, err := System()
	if err != nil {
		t.Skip("no system resolver configuration:", err)
	}
	for _, r := range rs {
		if _, err := Parse(r.Address, "udp"); err != nil {
			t.Error(err)
		}
	}
}
