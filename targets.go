package ptraudit

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// DefaultMaxAddresses caps how many addresses ParseTargets will expand.
const DefaultMaxAddresses = 65536

// TargetOptions controls how target specifications are expanded.
type TargetOptions struct {
	// MaxAddresses is the maximum total number of addresses after
	// expansion. Zero means DefaultMaxAddresses.
	MaxAddresses int
	// SampleV6 is the number of /64 networks to sample from every IPv6
	// prefix. Zero means IPv6 prefixes are rejected: they are never
	// enumerated.
	SampleV6 int
	// V6Hosts lists the interface identifiers (the low 64 bits) probed in
	// each sampled /64. Empty means {1}, i.e. the "::1" address of the
	// subnet, which is where routers and many servers live.
	V6Hosts []uint64
}

// ErrIPv6Prefix is returned for an IPv6 prefix when sampling is disabled.
var ErrIPv6Prefix = errors.New("IPv6 prefixes are not enumerated; list addresses explicitly or enable /64 sampling")

// ParseTargets expands target specifications into a de-duplicated list of
// addresses, keeping the order in which they first appear. A specification
// is a single address ("203.0.113.5", "2001:db8::25") or a prefix
// ("203.0.113.0/24"). IPv4 prefixes are expanded completely, including the
// network and broadcast addresses. IPv6 prefixes are only accepted when
// opts.SampleV6 is positive.
func ParseTargets(specs []string, opts TargetOptions) ([]netip.Addr, error) {
	limit := opts.MaxAddresses
	if limit <= 0 {
		limit = DefaultMaxAddresses
	}
	hosts := opts.V6Hosts
	if len(hosts) == 0 {
		hosts = []uint64{1}
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(a netip.Addr) error {
		if _, ok := seen[a]; ok {
			return nil
		}
		if len(out) >= limit {
			return fmt.Errorf("more than %d addresses; narrow the ranges or raise the limit", limit)
		}
		seen[a] = struct{}{}
		out = append(out, a)
		return nil
	}

	for _, raw := range specs {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		if strings.Contains(spec, "%") {
			return nil, fmt.Errorf("%q: zoned addresses are not supported", spec)
		}
		if !strings.Contains(spec, "/") {
			a, err := netip.ParseAddr(spec)
			if err != nil {
				return nil, fmt.Errorf("%q: not an IP address or prefix", spec)
			}
			if err := add(a.Unmap()); err != nil {
				return nil, err
			}
			continue
		}
		p, err := netip.ParsePrefix(spec)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", spec, err)
		}
		p = p.Masked()
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Addr().Is4() {
			size := 1 << (32 - p.Bits())
			if len(out)+size > limit {
				return nil, fmt.Errorf("%s holds %d addresses, more than the limit of %d", p, size, limit)
			}
			a := p.Addr()
			for range size {
				if err := add(a); err != nil {
					return nil, err
				}
				a = a.Next()
			}
			continue
		}
		if opts.SampleV6 <= 0 {
			return nil, fmt.Errorf("%s: %w", p, ErrIPv6Prefix)
		}
		for _, a := range SampleV6(p, opts.SampleV6, hosts) {
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// SampleV6 picks up to n /64 networks spread evenly across prefix p and
// returns, for each, the addresses with the given interface identifiers.
// For a prefix longer than /64 the prefix itself is the only network and
// only identifiers that fall inside it are used.
func SampleV6(p netip.Prefix, n int, hosts []uint64) []netip.Addr {
	p = p.Masked()
	if !p.Addr().Is6() || p.Addr().Is4In6() || n <= 0 {
		return nil
	}
	base := p.Addr().As16()
	hi := binary.BigEndian.Uint64(base[:8])
	lo := binary.BigEndian.Uint64(base[8:])
	var out []netip.Addr
	mk := func(h, l uint64) netip.Addr {
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], h)
		binary.BigEndian.PutUint64(b[8:], l)
		return netip.AddrFrom16(b)
	}
	if p.Bits() > 64 {
		for _, h := range hosts {
			a := mk(hi, lo|h)
			if p.Contains(a) {
				out = append(out, a)
			}
		}
		return out
	}
	if p.Bits() == 0 {
		// 2^64 networks do not fit in a uint64 count, so sample each
		// /1 half separately.
		half := SampleV6(netip.PrefixFrom(p.Addr(), 1), (n+1)/2, hosts)
		other := SampleV6(netip.PrefixFrom(mk(1<<63, 0), 1), n/2, hosts)
		return append(half, other...)
	}
	total := uint64(1) << (64 - p.Bits())
	count := uint64(n)
	if count > total {
		count = total
	}
	step := total / count
	for i := uint64(0); i < count; i++ {
		sub := hi + i*step
		for _, h := range hosts {
			out = append(out, mk(sub, h))
		}
	}
	return out
}

// ReadTargets reads target specifications from r, one per line. Blank lines
// and anything after '#' are ignored. Several targets may share a line when
// separated by spaces or commas.
func ReadTargets(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';'
		})...)
	}
	return out, sc.Err()
}
