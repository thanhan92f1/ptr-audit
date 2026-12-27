package ptraudit

import (
	"net/netip"
	"strings"
	"testing"
)

func TestReverseName(t *testing.T) {
	cases := [][2]string{
		{"203.0.113.5", "5.113.0.203.in-addr.arpa."},
		{"192.0.2.0", "0.2.0.192.in-addr.arpa."},
		{"198.51.100.255", "255.100.51.198.in-addr.arpa."},
		{"::ffff:203.0.113.9", "9.113.0.203.in-addr.arpa."},
		{"2001:db8::567:89ab", "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."},
		{"2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."},
	}
	for _, c := range cases {
		in, want := c[0], c[1]
		if got := ReverseName(netip.MustParseAddr(in)); got != want {
			t.Errorf("ReverseName(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestReverseNameRoundTrip(t *testing.T) {
	for _, s := range []string{"203.0.113.5", "0.0.0.0", "255.255.255.255", "2001:db8::25", "2001:db8:abcd:12::ff00:42", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
		a := netip.MustParseAddr(s)
		name := ReverseName(a)
		back, err := ParseReverseName(name)
		if err != nil {
			t.Fatalf("ParseReverseName(%s): %v", name, err)
		}
		if back != a {
			t.Errorf("round trip %s -> %s -> %s", a, name, back)
		}
		// Case and the trailing dot do not matter.
		back, err = ParseReverseName(strings.ToUpper(strings.TrimSuffix(name, ".")))
		if err != nil || back != a {
			t.Errorf("upper-case form of %s: %v %v", name, back, err)
		}
	}
}

func TestParseReverseNameErrors(t *testing.T) {
	for _, s := range []string{
		"example.com.",
		"113.0.203.in-addr.arpa.",
		"256.113.0.203.in-addr.arpa.",
		"05.113.0.203.in-addr.arpa.",
		"x.113.0.203.in-addr.arpa.",
		"1.0.ip6.arpa.",
		"g.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
		"10.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
	} {
		if a, err := ParseReverseName(s); err == nil {
			t.Errorf("ParseReverseName(%q) = %s, want error", s, a)
		}
	}
}

func TestReverseZone(t *testing.T) {
	cases := [][2]string{
		{"203.0.113.0/24", "113.0.203.in-addr.arpa."},
		{"203.0.113.77/24", "113.0.203.in-addr.arpa."},
		{"198.51.0.0/16", "51.198.in-addr.arpa."},
		{"198.0.0.0/8", "198.in-addr.arpa."},
		{"0.0.0.0/0", "in-addr.arpa."},
		{"203.0.113.64/26", "64/26.113.0.203.in-addr.arpa."},
		{"203.0.113.128/25", "128/25.113.0.203.in-addr.arpa."},
		{"203.0.113.5/32", "5.113.0.203.in-addr.arpa."},
		{"203.0.113.8/29", "8/29.113.0.203.in-addr.arpa."},
		{"::ffff:203.0.113.0/120", "113.0.203.in-addr.arpa."},
		{"2001:db8::/32", "8.b.d.0.1.0.0.2.ip6.arpa."},
		{"2001:db8::/48", "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."},
		{"2001:db8:abc0::/44", "c.b.a.0.8.b.d.0.1.0.0.2.ip6.arpa."},
		{"2001:db8:1234:5600::/56", "6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa."},
		{"::/0", "ip6.arpa."},
		{"2001:db8::25/128", ReverseName(netip.MustParseAddr("2001:db8::25"))},
		{"2001:db8:1234:5678::/64", "8.7.6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa."},
		{"2001:db8:1234:5678:9::/80", "9.0.0.0.8.7.6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa."},
	}
	for _, c := range cases {
		in, want := c[0], c[1]
		got, err := ReverseZone(netip.MustParsePrefix(in))
		if err != nil {
			t.Errorf("ReverseZone(%s): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ReverseZone(%s) = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"203.0.112.0/23", "198.51.0.0/12", "2001:db8::/33", "2001:db8::/50", "::ffff:0:0/90"} {
		if z, err := ReverseZone(netip.MustParsePrefix(bad)); err == nil {
			t.Errorf("ReverseZone(%s) = %s, want error", bad, z)
		}
	}
	if _, err := ReverseZone(netip.Prefix{}); err == nil {
		t.Error("zero prefix accepted")
	}
}

func TestRFC2317Owner(t *testing.T) {
	got, err := RFC2317Owner(netip.MustParseAddr("203.0.113.70"), netip.MustParsePrefix("203.0.113.64/26"))
	if err != nil || got != "70.64/26.113.0.203.in-addr.arpa." {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := RFC2317Owner(netip.MustParseAddr("203.0.113.200"), netip.MustParsePrefix("203.0.113.192/27")); err != nil || got != "200.192/27.113.0.203.in-addr.arpa." {
		t.Errorf("got %q, %v", got, err)
	}
	bad := []struct{ ip, prefix string }{
		{"203.0.113.10", "203.0.113.64/26"},
		{"203.0.113.10", "203.0.113.0/24"},
		{"2001:db8::1", "203.0.113.0/26"},
		{"203.0.113.10", "2001:db8::/120"},
		{"203.0.113.10", "203.0.113.0/16"},
	}
	for _, b := range bad {
		if got, err := RFC2317Owner(netip.MustParseAddr(b.ip), netip.MustParsePrefix(b.prefix)); err == nil {
			t.Errorf("RFC2317Owner(%s, %s) = %s, want error", b.ip, b.prefix, got)
		}
	}
}

func TestClassicZone(t *testing.T) {
	z, err := ClassicZone(netip.MustParseAddr("::ffff:198.51.100.7"), 24)
	if err != nil || z != "100.51.198.in-addr.arpa." {
		t.Errorf("got %q %v", z, err)
	}
	z, err = ClassicZone(netip.MustParseAddr("2001:db8:5::1"), 48)
	if err != nil || z != "5.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." {
		t.Errorf("got %q %v", z, err)
	}
	if _, err := ClassicZone(netip.MustParseAddr("203.0.113.1"), 40); err == nil {
		t.Error("bits > 32 accepted for IPv4")
	}
}

func TestParentName(t *testing.T) {
	cases := [][2]string{
		{"70.64/26.113.0.203.in-addr.arpa.", "64/26.113.0.203.in-addr.arpa."},
		{"arpa.", "."},
		{".", "."},
	}
	for _, c := range cases {
		in, want := c[0], c[1]
		if got := parentName(in); got != want {
			t.Errorf("parentName(%q) = %q, want %q", in, got, want)
		}
	}
}
