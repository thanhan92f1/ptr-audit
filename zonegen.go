package ptraudit

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Template expands a host name pattern for an address. Placeholders:
//
//	{ip-dashed}          203-0-113-5 / 2001-db8-0-0-0-0-0-25
//	{ip-reverse-dashed}  5-113-0-203 / 25-0-0-0-0-0-db8-2001
//	{ip-hex}             cb007105 / 20010db8000000000000000000000025
//	{o1} {o2} {o3} {o4}  the IPv4 octets (IPv4 only)
//	{ip}                 203.0.113.5 (IPv4 only; spans four labels)
type Template struct {
	raw string
}

var (
	placeholderRE = regexp.MustCompile(`\{[^{}]*\}`)
	ldhLabel      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
)

var knownPlaceholders = map[string]bool{
	"{ip-dashed}": true, "{ip-reverse-dashed}": true, "{ip-hex}": true,
	"{o1}": true, "{o2}": true, "{o3}": true, "{o4}": true, "{ip}": true,
}

// ParseTemplate validates a template. It must be an absolute name (ending
// with a dot) and use at least one address placeholder, otherwise every
// address would get the same name.
func ParseTemplate(s string) (*Template, error) {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, ".") {
		return nil, errors.New("template must be an absolute name ending with '.'")
	}
	found := placeholderRE.FindAllString(s, -1)
	if len(found) == 0 {
		return nil, errors.New("template has no placeholder such as {ip-dashed}")
	}
	for _, p := range found {
		if !knownPlaceholders[p] {
			return nil, fmt.Errorf("unknown placeholder %s", p)
		}
	}
	if strings.ContainsAny(placeholderRE.ReplaceAllString(s, ""), "{}") {
		return nil, errors.New("unbalanced braces in template")
	}
	return &Template{raw: s}, nil
}

// String returns the template text.
func (t *Template) String() string { return t.raw }

// Expand returns the host name for ip.
func (t *Template) Expand(ip netip.Addr) (string, error) {
	ip = ip.Unmap()
	var expandErr error
	out := placeholderRE.ReplaceAllStringFunc(t.raw, func(p string) string {
		v, err := placeholderValue(p, ip)
		if err != nil && expandErr == nil {
			expandErr = err
		}
		return v
	})
	if expandErr != nil {
		return "", expandErr
	}
	out = strings.ToLower(out)
	if _, ok := dns.IsDomainName(out); !ok {
		return "", fmt.Errorf("%q is not a valid domain name", out)
	}
	for _, l := range dns.SplitDomainName(out) {
		if len(l) > 63 {
			return "", fmt.Errorf("label %q is longer than 63 octets", l)
		}
		if !ldhLabel.MatchString(l) {
			return "", fmt.Errorf("label %q is not a valid host name label (letters, digits, hyphens)", l)
		}
	}
	return out, nil
}

func placeholderValue(p string, ip netip.Addr) (string, error) {
	if ip.Is4() {
		a := ip.As4()
		switch p {
		case "{ip-dashed}":
			return fmt.Sprintf("%d-%d-%d-%d", a[0], a[1], a[2], a[3]), nil
		case "{ip-reverse-dashed}":
			return fmt.Sprintf("%d-%d-%d-%d", a[3], a[2], a[1], a[0]), nil
		case "{ip-hex}":
			return hex.EncodeToString(a[:]), nil
		case "{ip}":
			return ip.String(), nil
		case "{o1}", "{o2}", "{o3}", "{o4}":
			n, _ := strconv.Atoi(p[2:3])
			return strconv.Itoa(int(a[n-1])), nil
		}
		return "", fmt.Errorf("unknown placeholder %s", p)
	}
	a := ip.As16()
	switch p {
	case "{ip-dashed}":
		return dashedV6(ip), nil
	case "{ip-reverse-dashed}":
		parts := strings.Split(dashedV6(ip), "-")
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		return strings.Join(parts, "-"), nil
	case "{ip-hex}":
		return hex.EncodeToString(a[:]), nil
	}
	return "", fmt.Errorf("placeholder %s only works for IPv4 addresses", p)
}

// ZoneOptions controls GenerateZone.
type ZoneOptions struct {
	TTL uint32
	// V6ZoneBits groups IPv6 records by nibble zone of this length.
	// Zero means 48.
	V6ZoneBits int
	// WithForward also prints the A/AAAA records the forward zone needs
	// for the new PTRs to be forward-confirmed.
	WithForward bool
}

// GenerateZone writes draft BIND-format PTR records for every result whose
// status is no-ptr. Owner names are absolute, so the lines can be pasted
// into any zone file; a CNAME found at the reverse name (RFC 2317) is
// honoured by placing the PTR at the CNAME target. It returns the number of
// records written.
func GenerateZone(w io.Writer, results []Result, t *Template, opts ZoneOptions) (int, error) {
	ttl := opts.TTL
	if ttl == 0 {
		ttl = 3600
	}
	v6Bits := opts.V6ZoneBits
	if v6Bits <= 0 {
		v6Bits = 48
	}
	type rec struct {
		zone, owner, target string
		ip                  netip.Addr
	}
	var recs []rec
	var skipped []string
	for i := range results {
		r := &results[i]
		if r.Status != StatusNoPTR {
			continue
		}
		target, err := t.Expand(r.IP)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", r.IP, err))
			continue
		}
		owner := r.ReverseName
		var zone string
		if r.CNAME != "" {
			owner, zone = r.CNAME, parentName(r.CNAME)
		} else {
			bits := 24
			if r.IP.Is6() {
				bits = v6Bits
			}
			zone, _ = ClassicZone(r.IP, bits)
		}
		recs = append(recs, rec{zone: zone, owner: owner, target: target, ip: r.IP})
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].zone != recs[j].zone {
			return recs[i].zone < recs[j].zone
		}
		return recs[i].ip.Less(recs[j].ip)
	})

	var b strings.Builder
	b.WriteString("; Draft PTR records generated by ptr-audit for addresses without a PTR.\n")
	b.WriteString("; Review every line before loading it, and bump the zone SOA serial.\n")
	fmt.Fprintf(&b, "; Template: %s\n", t)
	fmt.Fprintf(&b, "$TTL %d\n", ttl)
	zone := ""
	for _, r := range recs {
		if r.zone != zone {
			zone = r.zone
			fmt.Fprintf(&b, "\n; zone %s\n", zone)
		}
		fmt.Fprintf(&b, "%s\tIN\tPTR\t%s\n", r.owner, r.target)
	}
	if opts.WithForward && len(recs) > 0 {
		b.WriteString("\n; Forward records needed for forward-confirmed reverse DNS.\n")
		b.WriteString("; They belong in the forward zone(s), not in the reverse zone.\n")
		for _, r := range recs {
			typ := "A"
			if r.ip.Is6() {
				typ = "AAAA"
			}
			fmt.Fprintf(&b, "%s\tIN\t%s\t%s\n", r.target, typ, r.ip)
		}
	}
	if len(skipped) > 0 {
		b.WriteString("\n; Skipped:\n")
		for _, s := range skipped {
			fmt.Fprintf(&b, ";   %s\n", s)
		}
	}
	if len(recs) == 0 {
		b.WriteString("\n; No addresses without a PTR record were found.\n")
	}
	_, err := io.WriteString(w, b.String())
	return len(recs), err
}
