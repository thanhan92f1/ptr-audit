package ptraudit

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// DefaultGenericPatterns are case-insensitive regular expressions for host
// names that look automatically generated. Receivers that score mail by
// reverse DNS often treat such names as dynamic or residential space.
// They are matched against the PTR name with the expected suffix (or, when
// none matches, the last two labels) removed.
var DefaultGenericPatterns = []string{
	// Access-network keywords used as a whole label or a label prefix.
	`(^|[.-])(dhcp|dyn|dynamic|dynip|pool|dsl|adsl|vdsl|xdsl|cable|dial|dialup|ppp|pppoe|broadband|cust|customer|client|cpe|nat|unassigned|resnet)[0-9]*([.-]|$)`,
	// "ip-203-0-113-5", "ip203-0-113-5", "ip_10_1".
	`(^|[.-])ip[-_]?[0-9]+[-_.][0-9]+`,
	// Four dash- or underscore-separated numbers anywhere in the name.
	`[0-9]{1,3}[-_][0-9]{1,3}[-_][0-9]{1,3}[-_][0-9]{1,3}`,
}

// GenericMatcher decides whether a PTR name looks generic.
type GenericMatcher struct {
	patterns []*regexp.Regexp
	// EmbeddedIP also flags names that contain the address itself in a
	// common textual form (dashed, dotted, reversed, zero-padded or hex).
	EmbeddedIP bool
}

// NewGenericMatcher compiles the given patterns. Patterns are matched
// case-insensitively.
func NewGenericMatcher(patterns []string, embeddedIP bool) (*GenericMatcher, error) {
	g := &GenericMatcher{EmbeddedIP: embeddedIP}
	for _, p := range patterns {
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			return nil, fmt.Errorf("generic pattern %q: %w", p, err)
		}
		g.patterns = append(g.patterns, re)
	}
	return g, nil
}

// Match reports whether name looks generic for ip and, if so, why. host is
// the part of the name that is examined by the regular expressions (the
// caller strips the operator's own domain).
func (g *GenericMatcher) Match(name, host string, ip netip.Addr) (bool, string) {
	if g == nil {
		return false, ""
	}
	lname := strings.ToLower(strings.TrimSuffix(name, "."))
	if g.EmbeddedIP {
		for _, form := range embeddedForms(ip) {
			if containsForm(lname, form) {
				return true, "contains the address as " + form
			}
		}
	}
	lhost := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, re := range g.patterns {
		if m := re.FindString(lhost); m != "" {
			return true, fmt.Sprintf("matches %q", strings.Trim(m, ".-"))
		}
	}
	return false, ""
}

// containsForm reports whether form occurs in name on label or separator
// boundaries, so that "1-2-3-4" does not match inside "11-2-3-45".
func containsForm(name, form string) bool {
	for from := 0; ; {
		i := strings.Index(name[from:], form)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(form)
		if (start == 0 || !isAlnum(name[start-1])) && (end == len(name) || !isAlnum(name[end])) {
			return true
		}
		from = start + 1
	}
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
}

// embeddedForms lists textual encodings of ip commonly found in generated
// names.
func embeddedForms(ip netip.Addr) []string {
	ip = ip.Unmap()
	if ip.Is4() {
		a := ip.As4()
		return []string{
			fmt.Sprintf("%d-%d-%d-%d", a[0], a[1], a[2], a[3]),
			fmt.Sprintf("%d.%d.%d.%d", a[0], a[1], a[2], a[3]),
			fmt.Sprintf("%d_%d_%d_%d", a[0], a[1], a[2], a[3]),
			fmt.Sprintf("%d-%d-%d-%d", a[3], a[2], a[1], a[0]),
			fmt.Sprintf("%d.%d.%d.%d", a[3], a[2], a[1], a[0]),
			fmt.Sprintf("%03d%03d%03d%03d", a[0], a[1], a[2], a[3]),
			hex.EncodeToString(a[:]),
		}
	}
	a := ip.As16()
	return []string{
		strings.ReplaceAll(ip.String(), ":", "-"),
		dashedV6(ip),
		hex.EncodeToString(a[:]),
	}
}

// dashedV6 renders all eight groups without leading zeros joined by '-',
// e.g. "2001-db8-0-0-0-0-0-25".
func dashedV6(ip netip.Addr) string {
	a := ip.As16()
	parts := make([]string, 8)
	for i := range 8 {
		parts[i] = fmt.Sprintf("%x", uint16(a[2*i])<<8|uint16(a[2*i+1]))
	}
	return strings.Join(parts, "-")
}

// suffixMatch reports whether name equals or is below one of the suffixes
// and returns the matching suffix. Comparison ignores case and trailing dots.
func suffixMatch(name string, suffixes []string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range suffixes {
		s = strings.ToLower(strings.Trim(s, "."))
		if s == "" {
			continue
		}
		if n == s || strings.HasSuffix(n, "."+s) {
			return s, true
		}
	}
	return "", false
}

// hostPart strips the operator suffix (or the last two labels) from name.
func hostPart(name string, suffixes []string) string {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if s, ok := suffixMatch(n, suffixes); ok {
		return strings.TrimSuffix(strings.TrimSuffix(n, s), ".")
	}
	labels := strings.Split(n, ".")
	if len(labels) <= 2 {
		return ""
	}
	return strings.Join(labels[:len(labels)-2], ".")
}
