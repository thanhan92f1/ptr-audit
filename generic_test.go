package ptraudit

import (
	"net/netip"
	"testing"
)

func TestGenericMatcher(t *testing.T) {
	g, err := NewGenericMatcher(DefaultGenericPatterns, true)
	if err != nil {
		t.Fatal(err)
	}
	v4 := netip.MustParseAddr("203.0.113.5")
	v6 := netip.MustParseAddr("2001:db8::25")
	cases := []struct {
		name     string
		ip       netip.Addr
		suffixes []string
		generic  bool
	}{
		{"mail.example.net.", v4, nil, false},
		{"mx1.example.net.", v4, []string{"example.net"}, false},
		{"203-0-113-5.example.net.", v4, nil, true},
		{"5-113-0-203.static.example.net.", v4, nil, true},
		{"host203.0.113.5.example.net.", v4, nil, false},
		{"203.0.113.5.example.net.", v4, nil, true},
		{"203000113005.example.net.", v4, nil, true},
		{"cb007105.example.net.", v4, nil, true},
		{"ip-198-51-100-7.example.net.", v4, nil, true},
		{"dhcp-42.example.net.", v4, nil, true},
		{"pool7.example.net.", v4, nil, true},
		{"x.dyn.example.net.", v4, nil, true},
		{"cust-abc.example.net.", v4, nil, true},
		{"customer.example.net.", v4, nil, true},
		{"dynamo.example.net.", v4, nil, false},
		{"poolside.example.net.", v4, nil, false},
		{"mail.dyn.example.", v4, nil, false},
		{"mail.pool.example.net.", v4, []string{"pool.example.net"}, false},
		{"113-50.example.net.", v4, nil, false},
		{"2001-db8--25.example.net.", v6, nil, true},
		{"2001-db8-0-0-0-0-0-25.example.net.", v6, nil, true},
		{"20010db8000000000000000000000025.example.net.", v6, nil, true},
		{"mx6.example.net.", v6, nil, false},
		{"MAIL.EXAMPLE.NET.", v4, nil, false},
		{"DHCP-1.EXAMPLE.NET.", v4, nil, true},
	}
	for _, c := range cases {
		got, reason := g.Match(c.name, hostPart(c.name, c.suffixes), c.ip)
		if got != c.generic {
			t.Errorf("%s: generic=%v (%s), want %v", c.name, got, reason, c.generic)
		}
		if got && reason == "" {
			t.Errorf("%s: no reason given", c.name)
		}
	}
}

func TestGenericMatcherOptions(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.5")
	g, err := NewGenericMatcher(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := g.Match("203-0-113-5.example.net.", "203-0-113-5", ip); ok {
		t.Error("embedded IP flagged with the check disabled")
	}
	g, err = NewGenericMatcher([]string{`^srv[0-9]+$`}, false)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := g.Match("SRV12.example.net.", "srv12", ip); !ok {
		t.Error("custom pattern did not match case-insensitively")
	}
	if _, err := NewGenericMatcher([]string{"("}, false); err == nil {
		t.Error("invalid regexp accepted")
	}
	var nilMatcher *GenericMatcher
	if ok, _ := nilMatcher.Match("dhcp.example.net.", "dhcp", ip); ok {
		t.Error("nil matcher matched")
	}
}

func TestSuffixMatch(t *testing.T) {
	cases := []struct {
		name     string
		suffixes []string
		ok       bool
	}{
		{"mail.example.net.", []string{"example.net"}, true},
		{"MAIL.Example.NET", []string{"example.net."}, true},
		{"example.net.", []string{".example.net"}, true},
		{"mail.badexample.net.", []string{"example.net"}, false},
		{"mail.example.org.", []string{"example.net", "example.org"}, true},
		{"mail.example.org.", []string{""}, false},
	}
	for _, c := range cases {
		if _, ok := suffixMatch(c.name, c.suffixes); ok != c.ok {
			t.Errorf("suffixMatch(%s, %v) = %v", c.name, c.suffixes, ok)
		}
	}
	if got := hostPart("a.b.mail.example.net.", []string{"example.net"}); got != "a.b.mail" {
		t.Errorf("hostPart = %q", got)
	}
	if got := hostPart("example.net.", nil); got != "" {
		t.Errorf("hostPart of a bare domain = %q", got)
	}
}
