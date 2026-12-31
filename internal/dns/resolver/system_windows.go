package resolver

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
)

// System returns the resolvers configured on active network adapters.
func System() ([]models.Resolver, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(16 << 10)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || size <= uint32(len(buf)) {
			return nil, err
		}
	}
	// Placeholder addresses Windows reports on adapters without IPv6 DNS.
	siteLocal := netip.MustParsePrefix("fec0::/10")
	var out []models.Resolver
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			ip, ok := netip.AddrFromSlice(d.Address.IP())
			if !ok || siteLocal.Contains(ip) {
				continue
			}
			ip = ip.Unmap()
			out = append(out, models.Resolver{
				Name: ip.String(), Address: net.JoinHostPort(ip.String(), "53"), Transport: UDP, Source: "system",
			})
		}
	}
	return Dedup(out), nil
}
