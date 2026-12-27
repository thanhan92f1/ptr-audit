package ptraudit

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	inAddrArpa = "in-addr.arpa."
	ip6Arpa    = "ip6.arpa."
	hexDigits  = "0123456789abcdef"
)

// ReverseName returns the fully qualified PTR owner name for ip, for example
// "5.113.0.203.in-addr.arpa." or the 32-nibble ip6.arpa name for IPv6.
// IPv4-mapped IPv6 addresses are treated as IPv4.
func ReverseName(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		a := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.%s", a[3], a[2], a[1], a[0], inAddrArpa)
	}
	a := ip.As16()
	var b strings.Builder
	b.Grow(64 + len(ip6Arpa))
	for i := 15; i >= 0; i-- {
		b.WriteByte(hexDigits[a[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hexDigits[a[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString(ip6Arpa)
	return b.String()
}

// ReverseZone returns the name of the reverse zone that covers prefix p.
//
// IPv4 prefixes on an octet boundary map to the classic in-addr.arpa zone
// ("113.0.203.in-addr.arpa." for 203.0.113.0/24). IPv4 prefixes longer than
// /24 map to the RFC 2317 classless zone name in its most common
// "<first>/<length>" form ("64/26.113.0.203.in-addr.arpa."). IPv6 prefixes
// must sit on a nibble boundary (a multiple of 4 bits).
func ReverseZone(p netip.Prefix) (string, error) {
	if !p.IsValid() {
		return "", errors.New("invalid prefix")
	}
	p = p.Masked()
	addr, bits := p.Addr(), p.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return "", fmt.Errorf("prefix %s is shorter than the IPv4-mapped range", p)
		}
		addr, bits = addr.Unmap(), bits-96
	}
	if addr.Is4() {
		a := addr.As4()
		switch {
		case bits == 0:
			return inAddrArpa, nil
		case bits%8 == 0:
			labels := make([]string, 0, bits/8)
			for i := bits/8 - 1; i >= 0; i-- {
				labels = append(labels, strconv.Itoa(int(a[i])))
			}
			return strings.Join(labels, ".") + "." + inAddrArpa, nil
		case bits > 24:
			return fmt.Sprintf("%d/%d.%d.%d.%d.%s", a[3], bits, a[2], a[1], a[0], inAddrArpa), nil
		default:
			return "", fmt.Errorf("IPv4 prefix %s is neither on an octet boundary nor longer than /24", p)
		}
	}
	if bits%4 != 0 {
		return "", fmt.Errorf("IPv6 prefix %s is not on a nibble boundary", p)
	}
	full := ReverseName(addr)
	// The full name has 32 nibble labels of two bytes each ("x.").
	return full[64-bits/2:], nil
}

// ClassicZone returns the octet-aligned reverse zone of the given length
// (8, 16 or 24 bits) containing an IPv4 address, or the nibble-aligned zone
// for an IPv6 address. It is a convenience wrapper around ReverseZone.
func ClassicZone(ip netip.Addr, bits int) (string, error) {
	ip = ip.Unmap()
	p, err := ip.Prefix(bits)
	if err != nil {
		return "", err
	}
	return ReverseZone(p)
}

// RFC2317Owner returns the owner name of ip inside the RFC 2317 classless
// zone for prefix p, for example "70.64/26.113.0.203.in-addr.arpa.". This is
// the target that the parent /24 zone usually points to with a CNAME.
func RFC2317Owner(ip netip.Addr, p netip.Prefix) (string, error) {
	ip = ip.Unmap()
	if !ip.Is4() || !p.Addr().Is4() {
		return "", errors.New("RFC 2317 delegation only applies to IPv4")
	}
	if p.Bits() <= 24 || p.Bits() > 32 {
		return "", fmt.Errorf("RFC 2317 prefix length must be between /25 and /32, got /%d", p.Bits())
	}
	if !p.Contains(ip) {
		return "", fmt.Errorf("%s is not inside %s", ip, p)
	}
	zone, err := ReverseZone(p)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(int(ip.As4()[3])) + "." + zone, nil
}

// ParseReverseName converts a full in-addr.arpa or ip6.arpa owner name back
// into an address. The trailing dot is optional and case is ignored.
func ParseReverseName(name string) (netip.Addr, error) {
	n := strings.ToLower(strings.TrimSuffix(name, ".")) + "."
	switch {
	case strings.HasSuffix(n, "."+inAddrArpa):
		labels := strings.Split(strings.TrimSuffix(n, "."+inAddrArpa), ".")
		if len(labels) != 4 {
			return netip.Addr{}, fmt.Errorf("%q does not have four octet labels", name)
		}
		var a [4]byte
		for i, l := range labels {
			v, err := strconv.ParseUint(l, 10, 8)
			if err != nil || (len(l) > 1 && l[0] == '0') {
				return netip.Addr{}, fmt.Errorf("%q has an invalid octet label %q", name, l)
			}
			a[3-i] = byte(v)
		}
		return netip.AddrFrom4(a), nil
	case strings.HasSuffix(n, "."+ip6Arpa):
		labels := strings.Split(strings.TrimSuffix(n, "."+ip6Arpa), ".")
		if len(labels) != 32 {
			return netip.Addr{}, fmt.Errorf("%q does not have 32 nibble labels", name)
		}
		var a [16]byte
		for i, l := range labels {
			if len(l) != 1 || !strings.Contains(hexDigits, l) {
				return netip.Addr{}, fmt.Errorf("%q has an invalid nibble label %q", name, l)
			}
			v := byte(strings.IndexByte(hexDigits, l[0]))
			pos := 31 - i // nibble position, most significant first
			if pos%2 == 0 {
				a[pos/2] |= v << 4
			} else {
				a[pos/2] |= v
			}
		}
		return netip.AddrFrom16(a), nil
	default:
		return netip.Addr{}, fmt.Errorf("%q is not under in-addr.arpa or ip6.arpa", name)
	}
}

// parentName strips the first label of a fully qualified name.
func parentName(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 && i < len(name)-1 {
		return name[i+1:]
	}
	return "."
}
