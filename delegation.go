package ptraudit

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// Zone kinds reported by the delegation check.
const (
	ZoneKindInAddr  = "in-addr"
	ZoneKindRFC2317 = "rfc2317"
	ZoneKindIP6     = "ip6"
)

// Name server states in a delegation check.
const (
	NSOK           = "ok"
	NSLame         = "lame"
	NSUnresolvable = "unresolvable"
	NSUnchecked    = "unchecked"
)

// NSCheck is the result of checking one name server of a reverse zone.
type NSCheck struct {
	Name   string       `json:"name"`
	Addrs  []netip.Addr `json:"addrs,omitempty"`
	Status string       `json:"status"`
	Detail string       `json:"detail,omitempty"`
	Serial uint32       `json:"serial,omitempty"`
}

// ZoneReport describes the delegation of one reverse zone.
type ZoneReport struct {
	Zone string `json:"zone"`
	Kind string `json:"kind"`
	// Delegated is true when the zone name has its own NS set.
	Delegated bool `json:"delegated"`
	// EnclosingZone names the zone that answers instead, when the name is
	// not itself delegated (taken from the SOA in the authority section).
	EnclosingZone string    `json:"enclosing_zone,omitempty"`
	NS            []NSCheck `json:"ns,omitempty"`
	Hints         []string  `json:"hints,omitempty"`
	Error         string    `json:"error,omitempty"`
}

// ZonesFor returns the reverse zones to check for a set of results: the /24
// in-addr.arpa zone of every IPv4 address, the RFC 2317 zone implied by any
// CNAME at a reverse name, and the IPv6 nibble zone of length v6Bits (which
// must be a multiple of 4; zero means 48).
func ZonesFor(results []Result, v6Bits int) []ZoneSpec {
	if v6Bits <= 0 {
		v6Bits = 48
	}
	seen := map[string]bool{}
	var out []ZoneSpec
	add := func(z, kind string) {
		if z != "" && !seen[z] {
			seen[z] = true
			out = append(out, ZoneSpec{Name: z, Kind: kind})
		}
	}
	for i := range results {
		r := &results[i]
		if r.IP.Is4() {
			z, _ := ClassicZone(r.IP, 24)
			add(z, ZoneKindInAddr)
			if r.CNAME != "" && strings.HasSuffix(r.CNAME, "."+inAddrArpa) {
				add(parentName(r.CNAME), ZoneKindRFC2317)
			}
		} else {
			z, _ := ClassicZone(r.IP, v6Bits)
			add(z, ZoneKindIP6)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ZoneSpec names a reverse zone to check.
type ZoneSpec struct {
	Name string
	Kind string
}

// CheckDelegations checks every zone, in parallel, preserving order.
func (a *Auditor) CheckDelegations(ctx context.Context, zones []ZoneSpec) []ZoneReport {
	out := make([]ZoneReport, len(zones))
	parallel(ctx, a.workers(), len(zones), func(i int) {
		out[i] = a.CheckZone(ctx, zones[i])
	})
	return out
}

// CheckZone looks up the NS set of a reverse zone and, if LameCheck is set,
// asks every name server for the zone's SOA without recursion. A server
// that does not answer authoritatively is reported as lame.
func (a *Auditor) CheckZone(ctx context.Context, z ZoneSpec) ZoneReport {
	zone := strings.ToLower(dns.Fqdn(z.Name))
	rep := ZoneReport{Zone: zone, Kind: z.Kind}
	msg, err := a.Resolver.Lookup(ctx, zone, dns.TypeNS)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			rep.EnclosingZone = strings.ToLower(soa.Hdr.Name)
		}
	}
	var names []string
	for _, rr := range msg.Answer {
		if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(ns.Hdr.Name, zone) {
			names = append(names, strings.ToLower(ns.Ns))
		}
	}
	switch msg.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		rep.Hints = append(rep.Hints, "zone name does not exist (NXDOMAIN)"+enclosedBy(rep.EnclosingZone))
		return rep
	default:
		rep.Error = "NS lookup: " + dns.RcodeToString[msg.Rcode]
		return rep
	}
	if len(names) == 0 {
		if rep.EnclosingZone != "" && rep.EnclosingZone != zone {
			rep.Hints = append(rep.Hints, "not delegated"+enclosedBy(rep.EnclosingZone))
		} else {
			rep.Hints = append(rep.Hints, "no NS records returned for the zone")
		}
		return rep
	}
	rep.Delegated = true
	rep.EnclosingZone = ""
	sort.Strings(names)
	names = uniqueSorted(names)
	if len(names) == 1 {
		rep.Hints = append(rep.Hints, "only one name server (RFC 2182 recommends at least two)")
	}
	for _, n := range names {
		rep.NS = append(rep.NS, a.checkNS(ctx, zone, n))
	}
	serials := map[uint32][]string{}
	for _, ns := range rep.NS {
		switch ns.Status {
		case NSOK:
			serials[ns.Serial] = append(serials[ns.Serial], ns.Name)
		case NSLame:
			rep.Hints = append(rep.Hints, fmt.Sprintf("lame delegation: %s %s", ns.Name, ns.Detail))
		case NSUnresolvable:
			rep.Hints = append(rep.Hints, fmt.Sprintf("name server %s has no address: %s", ns.Name, ns.Detail))
		}
	}
	if len(serials) > 1 {
		keys := make([]uint32, 0, len(serials))
		for k := range serials {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%d (%s)", k, strings.Join(serials[k], ", ")))
		}
		rep.Hints = append(rep.Hints, "SOA serials differ: "+strings.Join(parts, "; "))
	}
	return rep
}

func enclosedBy(z string) string {
	if z == "" {
		return ""
	}
	return "; covered by " + z
}

func (a *Auditor) checkNS(ctx context.Context, zone, name string) NSCheck {
	nc := NSCheck{Name: name, Status: NSUnchecked}
	if !a.LameCheck {
		return nc
	}
	var problems []string
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		msg, err := a.Resolver.Lookup(ctx, name, qt)
		if err != nil {
			problems = append(problems, dns.TypeToString[qt]+" lookup: "+err.Error())
			continue
		}
		if msg.Rcode != dns.RcodeSuccess {
			problems = append(problems, dns.TypeToString[qt]+" lookup: "+dns.RcodeToString[msg.Rcode])
			continue
		}
		for _, rr := range msg.Answer {
			var addr netip.Addr
			switch v := rr.(type) {
			case *dns.A:
				addr, _ = netip.AddrFromSlice(v.A.To4())
			case *dns.AAAA:
				addr, _ = netip.AddrFromSlice(v.AAAA.To16())
			}
			if addr.IsValid() {
				nc.Addrs = append(nc.Addrs, addr.Unmap())
			}
		}
	}
	if len(nc.Addrs) == 0 {
		nc.Status = NSUnresolvable
		if len(problems) == 0 {
			problems = append(problems, "no A or AAAA records")
		}
		nc.Detail = strings.Join(uniqueSorted(problems), "; ")
		return nc
	}

	nc.Status = NSOK
	var lame []string
	for _, addr := range nc.Addrs {
		serial, problem := a.querySOA(ctx, zone, addr)
		if problem != "" {
			lame = append(lame, addr.String()+": "+problem)
			continue
		}
		if nc.Serial == 0 {
			nc.Serial = serial
		}
	}
	if len(lame) > 0 {
		nc.Status = NSLame
		nc.Detail = strings.Join(lame, "; ")
	}
	return nc
}

// querySOA asks one server for the zone SOA without recursion and returns
// the serial, or a description of why the answer is not authoritative.
func (a *Auditor) querySOA(ctx context.Context, zone string, addr netip.Addr) (uint32, string) {
	target := a.dialAddr(addr)
	msg, err := a.Resolver.LookupAt(ctx, target, zone, dns.TypeSOA)
	if err != nil {
		return 0, err.Error()
	}
	if msg.Rcode != dns.RcodeSuccess {
		return 0, "answered " + dns.RcodeToString[msg.Rcode]
	}
	if !msg.Authoritative {
		return 0, "answer is not authoritative (AA bit clear)"
	}
	for _, rr := range msg.Answer {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
			return soa.Serial, ""
		}
	}
	return 0, "authoritative answer without the zone SOA"
}

func (a *Auditor) dialAddr(addr netip.Addr) string {
	if a.nsAddr != nil {
		return a.nsAddr(addr)
	}
	port := a.NSPort
	if port == "" {
		port = "53"
	}
	return net.JoinHostPort(addr.String(), port)
}

func uniqueSorted(in []string) []string {
	sort.Strings(in)
	out := make([]string, 0, len(in))
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
