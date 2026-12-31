//go:build !windows

package resolver

import (
	"net"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// System returns the resolvers configured in the operating system.
func System() ([]models.Resolver, error) {
	cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	var out []models.Resolver
	for _, s := range cc.Servers {
		out = append(out, models.Resolver{Name: s, Address: net.JoinHostPort(s, cc.Port), Transport: UDP, Source: "system"})
	}
	return Dedup(out), nil
}
