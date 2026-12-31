// Package dnssec validates the DNSSEC chain of trust from the root zone to a
// name. It fetches records with checking disabled and verifies every signature
// itself, so the result does not depend on the resolver's own validation.
package dnssec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
	"github.com/alptekinsunnetci/dns-scan/internal/core/interfaces"
	"github.com/alptekinsunnetci/dns-scan/internal/core/models"
	"github.com/alptekinsunnetci/dns-scan/internal/dns/records"
)

// RootAnchors are the root zone trust anchors published by IANA
// (https://data.iana.org/root-anchors/root-anchors.xml).
var RootAnchors = []*dns.DS{
	{Hdr: dsHeader("."), KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{Hdr: dsHeader("."), KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

func dsHeader(name string) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: dns.TypeDS, Class: dns.ClassINET}
}

// Validator validates names.
type Validator struct {
	Querier interfaces.Querier
	Anchors []*dns.DS // default: RootAnchors
	Now     func() time.Time
}

// errUnavailable marks failures to obtain data, as opposed to bad data.
var errUnavailable = errors.New("unavailable")

type state struct {
	*Validator
	ctx     context.Context
	now     time.Time
	res     *models.DNSSECResult
	expires time.Time
}

// Validate walks the chain of trust to name and then verifies the RRsets of
// the given types at name.
func (v *Validator) Validate(ctx context.Context, name string, types ...uint16) *models.DNSSECResult {
	s := &state{Validator: v, ctx: ctx, now: time.Now(), res: &models.DNSSECResult{Name: name, Chain: []models.DNSSECStep{}}}
	if v.Now != nil {
		s.now = v.Now()
	}
	s.res.Status, s.res.Reason = s.walk(dns.Fqdn(name), types)
	if !s.expires.IsZero() {
		t := s.expires.UTC()
		s.res.SignatureExpires = &t
	}
	return s.res
}

func (s *state) step(zone, status, detail string, keys []*dns.DNSKEY, ds []*dns.DS) {
	st := models.DNSSECStep{Zone: domain.Clean(zone), Status: status, Detail: detail,
		KeyTags: []uint16{}, Algorithms: []string{}, DSTags: []uint16{}}
	for _, k := range keys {
		st.KeyTags = append(st.KeyTags, k.KeyTag())
		if a := algorithm(k.Algorithm); !slices.Contains(st.Algorithms, a) {
			st.Algorithms = append(st.Algorithms, a)
		}
	}
	for _, d := range ds {
		if !slices.Contains(st.DSTags, d.KeyTag) {
			st.DSTags = append(st.DSTags, d.KeyTag)
		}
	}
	s.res.Chain = append(s.res.Chain, st)
}

func algorithm(a uint8) string {
	if n, ok := dns.AlgorithmToString[a]; ok {
		return n
	}
	return fmt.Sprintf("ALG%d", a)
}

// fail classifies an error and records it on the chain.
func (s *state) fail(zone string, err error, ds []*dns.DS) (string, string) {
	status := models.DNSSECBogus
	if errors.Is(err, errUnavailable) {
		status = models.DNSSECIndeterminate
	}
	s.step(zone, status, err.Error(), nil, ds)
	return status, fmt.Sprintf("%s: %v", displayZone(zone), err)
}

func displayZone(z string) string {
	if z == "." {
		return "root zone"
	}
	return "zone " + domain.Clean(z)
}

func (s *state) walk(name string, types []uint16) (string, string) {
	anchors := s.Anchors
	if anchors == nil {
		anchors = RootAnchors
	}
	zone := "."
	keys, err := s.zoneKeys(zone, anchors)
	if err != nil {
		return s.fail(zone, err, anchors)
	}
	s.step(zone, models.DNSSECSecure, "key matches the built-in trust anchor", keys, anchors)

	labels := dns.SplitDomainName(name)
	for i := len(labels) - 1; i >= 0; i-- {
		child := dns.Fqdn(strings.Join(labels[i:], "."))
		resp, err := s.query(child, dns.TypeDS)
		if err != nil {
			return s.fail(child, err, nil)
		}
		ds := ofType[*dns.DS](resp.Msg.Answer, child)
		if len(ds) == 0 {
			if resp.Msg.Rcode == dns.RcodeNameError {
				return models.DNSSECIndeterminate, domain.Clean(child) + " does not exist"
			}
			if len(ofType[*dns.CNAME](resp.Msg.Answer, child)) > 0 {
				break // an alias is never a zone cut
			}
			cut, err := s.denial(resp.Msg.Ns, child, zone, keys)
			if err != nil {
				return s.fail(child, err, nil)
			}
			if cut {
				reason := "the parent zone proves that there is no DS record"
				s.step(child, models.DNSSECInsecure, reason, nil, nil)
				return models.DNSSECInsecure, displayZone(child) + ": " + reason
			}
			continue // same zone
		}
		if err := s.verify(toRRs(ds), resp.Msg.Answer, zone, keys); err != nil {
			return s.fail(child, fmt.Errorf("DS record set: %w", err), ds)
		}
		if !slices.ContainsFunc(ds, supported) {
			reason := "only unsupported DS algorithms are published"
			s.step(child, models.DNSSECInsecure, reason, nil, ds)
			return models.DNSSECInsecure, displayZone(child) + ": " + reason
		}
		childKeys, err := s.zoneKeys(child, ds)
		if err != nil {
			return s.fail(child, err, ds)
		}
		zone, keys = child, childKeys
		s.step(zone, models.DNSSECSecure, "DS and DNSKEY match and are correctly signed", keys, ds)
	}

	for _, t := range types {
		resp, err := s.query(name, t)
		if err != nil {
			return s.fail(name, err, nil)
		}
		var set []dns.RR
		for _, rr := range resp.Msg.Answer {
			if rr.Header().Rrtype == t && strings.EqualFold(rr.Header().Name, name) {
				set = append(set, rr)
			}
		}
		if len(set) == 0 {
			continue
		}
		if err := s.verify(set, resp.Msg.Answer, zone, keys); err != nil {
			return s.fail(zone, fmt.Errorf("%s record set of %s: %w", dns.TypeToString[t], domain.Clean(name), err), nil)
		}
	}
	return models.DNSSECSecure, "the chain of trust is complete and all checked signatures are valid"
}

func (s *state) query(name string, t uint16) (*interfaces.Response, error) {
	resp, err := s.Querier.Exchange(s.ctx, interfaces.Query{Name: name, Type: t, DNSSEC: true, CheckingDisabled: true})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	if rc := resp.Msg.Rcode; rc != dns.RcodeSuccess && rc != dns.RcodeNameError {
		return nil, fmt.Errorf("%w: %s query returned %s", errUnavailable, dns.TypeToString[t], dns.RcodeToString[rc])
	}
	return resp, nil
}

// zoneKeys fetches the DNSKEY set of zone and checks that a key matching a
// trusted DS signs it.
func (s *state) zoneKeys(zone string, trusted []*dns.DS) ([]*dns.DNSKEY, error) {
	resp, err := s.query(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	all := ofType[*dns.DNSKEY](resp.Msg.Answer, zone)
	if len(all) == 0 {
		return nil, errors.New("the parent publishes a DS record but the zone has no DNSKEY")
	}
	if zone == "." && len(records.Signatures(resp.Msg.Answer, dns.TypeDNSKEY)) == 0 {
		return nil, fmt.Errorf("%w: the resolver does not return DNSSEC signatures", errUnavailable)
	}
	var entry []*dns.DNSKEY
	for _, k := range all {
		if k.Flags&dns.ZONE == 0 || k.Protocol != 3 || k.Flags&dns.REVOKE != 0 {
			continue
		}
		for _, d := range trusted {
			if d.KeyTag != k.KeyTag() || d.Algorithm != k.Algorithm {
				continue
			}
			if c := k.ToDS(d.DigestType); c != nil && strings.EqualFold(c.Digest, d.Digest) {
				entry = append(entry, k)
				break
			}
		}
	}
	if len(entry) == 0 {
		return nil, errors.New("no DNSKEY matches the DS record set of the parent")
	}
	if err := s.verify(toRRs(all), resp.Msg.Answer, zone, entry); err != nil {
		return nil, fmt.Errorf("DNSKEY record set: %w", err)
	}
	return all, nil
}

// verify checks that at least one valid signature by zone covers the set.
func (s *state) verify(set, section []dns.RR, zone string, keys []*dns.DNSKEY) error {
	h := set[0].Header()
	reason := errors.New("signature is missing")
	for _, sig := range records.Signatures(section, h.Rrtype) {
		if !strings.EqualFold(sig.Hdr.Name, h.Name) || !strings.EqualFold(sig.SignerName, zone) {
			continue
		}
		if !sig.ValidityPeriod(s.now) {
			reason = fmt.Errorf("signature by key %d is outside its validity period (%s to %s)", sig.KeyTag,
				dns.TimeToString(sig.Inception), dns.TimeToString(sig.Expiration))
			continue
		}
		matched := false
		for _, k := range keys {
			if k.KeyTag() != sig.KeyTag || k.Algorithm != sig.Algorithm || k.Flags&dns.ZONE == 0 {
				continue
			}
			matched = true
			if err := sig.Verify(k, set); err != nil {
				reason = fmt.Errorf("signature by key %d does not verify", sig.KeyTag)
				continue
			}
			exp := time.Unix(int64(sig.Expiration), 0)
			if strings.EqualFold(zone, dns.Fqdn(s.res.Name)) && (s.expires.IsZero() || exp.Before(s.expires)) {
				s.expires = exp
			}
			return nil
		}
		if !matched {
			reason = fmt.Errorf("signed by key %d, which is not a trusted key of the zone", sig.KeyTag)
		}
	}
	return reason
}

// denial interprets the authenticated proof that child has no DS record. It
// returns true if child is an unsigned delegation, and false if child is not a
// zone cut.
func (s *state) denial(auth []dns.RR, child, zone string, keys []*dns.DNSKEY) (cut bool, err error) {
	seen := false
	for _, rr := range auth {
		var bitmap []uint16
		var match, cover, optOut bool
		switch n := rr.(type) {
		case *dns.NSEC:
			bitmap = n.TypeBitMap
			match = strings.EqualFold(n.Hdr.Name, child)
			cover = !match && nsecCovers(n.Hdr.Name, n.NextDomain, child)
		case *dns.NSEC3:
			bitmap = n.TypeBitMap
			match = n.Match(child)
			cover = !match && n.Cover(child)
			optOut = n.Flags&1 == 1
		default:
			continue
		}
		seen = true
		if !match && !cover {
			continue
		}
		if err := s.verify([]dns.RR{rr}, auth, zone, keys); err != nil {
			return false, fmt.Errorf("proof of the missing DS record: %w", err)
		}
		if match {
			if slices.Contains(bitmap, dns.TypeDS) {
				return false, errors.New("the DS record was removed from the response although the zone says it exists")
			}
			return slices.Contains(bitmap, dns.TypeNS) && !slices.Contains(bitmap, dns.TypeSOA), nil
		}
		// Covered: with opt-out the name may be an unsigned delegation.
		// Otherwise it is an empty non-terminal, so not a zone cut.
		return optOut, nil
	}
	if !seen {
		return false, fmt.Errorf("%w: the resolver returned no proof for the missing DS record", errUnavailable)
	}
	return false, errors.New("the proof of the missing DS record does not match the name")
}

func supported(d *dns.DS) bool {
	switch d.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return d.DigestType == dns.SHA1 || d.DigestType == dns.SHA256 || d.DigestType == dns.SHA384
	}
	return false
}

func ofType[T dns.RR](rrs []dns.RR, name string) []T {
	var out []T
	for _, rr := range rrs {
		if t, ok := rr.(T); ok && strings.EqualFold(rr.Header().Name, name) {
			out = append(out, t)
		}
	}
	return out
}

func toRRs[T dns.RR](in []T) []dns.RR {
	out := make([]dns.RR, len(in))
	for i, r := range in {
		out[i] = r
	}
	return out
}

// nsecCovers reports whether name sorts strictly between owner and next. The
// last NSEC of a zone wraps around to the apex.
func nsecCovers(owner, next, name string) bool {
	afterOwner := canonicalCompare(owner, name) < 0
	beforeNext := canonicalCompare(name, next) < 0
	if canonicalCompare(owner, next) < 0 {
		return afterOwner && beforeNext
	}
	return afterOwner || beforeNext
}

// canonicalCompare orders names as defined in RFC 4034 section 6.1.
func canonicalCompare(a, b string) int {
	x, y := dns.SplitDomainName(strings.ToLower(a)), dns.SplitDomainName(strings.ToLower(b))
	slices.Reverse(x)
	slices.Reverse(y)
	return slices.Compare(x, y)
}
