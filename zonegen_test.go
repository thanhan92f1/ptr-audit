package ptraudit

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTemplateExpand(t *testing.T) {
	v4 := netip.MustParseAddr("203.0.113.5")
	v6 := netip.MustParseAddr("2001:db8::25")
	cases := []struct {
		tmpl string
		ip   netip.Addr
		want string
	}{
		{"{ip-dashed}.example.net.", v4, "203-0-113-5.example.net."},
		{"{ip-reverse-dashed}.pool.example.net.", v4, "5-113-0-203.pool.example.net."},
		{"h{ip-hex}.example.net.", v4, "hcb007105.example.net."},
		{"{o4}.{o3}.cust.example.net.", v4, "5.113.cust.example.net."},
		{"{ip}.example.net.", v4, "203.0.113.5.example.net."},
		{"{ip-dashed}.example.net.", v6, "2001-db8-0-0-0-0-0-25.example.net."},
		{"{ip-reverse-dashed}.example.net.", v6, "25-0-0-0-0-0-db8-2001.example.net."},
		{"v6-{ip-hex}.Example.NET.", v6, "v6-20010db8000000000000000000000025.example.net."},
		{"{ip-dashed}.example.net.", netip.MustParseAddr("::ffff:198.51.100.1"), "198-51-100-1.example.net."},
	}
	for _, c := range cases {
		tm, err := ParseTemplate(c.tmpl)
		if err != nil {
			t.Fatalf("ParseTemplate(%q): %v", c.tmpl, err)
		}
		got, err := tm.Expand(c.ip)
		if err != nil {
			t.Errorf("%q / %s: %v", c.tmpl, c.ip, err)
			continue
		}
		if got != c.want {
			t.Errorf("%q / %s = %q, want %q", c.tmpl, c.ip, got, c.want)
		}
	}
}

func TestTemplateErrors(t *testing.T) {
	for _, s := range []string{
		"{ip-dashed}.example.net",
		"static.example.net.",
		"{ip-dotted}.example.net.",
		"{ip-dashed.example.net.",
		"{ip-dashed}}.example.net.",
	} {
		if _, err := ParseTemplate(s); err == nil {
			t.Errorf("ParseTemplate(%q) accepted", s)
		}
	}
	tm, err := ParseTemplate("{o1}.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Expand(netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("IPv4-only placeholder expanded for IPv6")
	}
	tm, err = ParseTemplate("{ip-hex}{ip-hex}.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Expand(netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("label longer than 63 octets accepted")
	}
	tm, err = ParseTemplate("bad_{ip-hex} name.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Expand(netip.MustParseAddr("203.0.113.1")); err == nil {
		t.Error("name with a space accepted")
	}
}

func TestGenerateZone(t *testing.T) {
	results := []Result{
		{IP: netip.MustParseAddr("203.0.113.9"), ReverseName: "9.113.0.203.in-addr.arpa.", Status: StatusNoPTR},
		{IP: netip.MustParseAddr("203.0.113.1"), ReverseName: "1.113.0.203.in-addr.arpa.", Status: StatusOK},
		{IP: netip.MustParseAddr("203.0.113.2"), ReverseName: "2.113.0.203.in-addr.arpa.", Status: StatusNoPTR},
		{IP: netip.MustParseAddr("203.0.113.71"), ReverseName: "71.113.0.203.in-addr.arpa.", CNAME: "71.64/26.113.0.203.in-addr.arpa.", Status: StatusNoPTR},
		{IP: netip.MustParseAddr("2001:db8::26"), ReverseName: ReverseName(netip.MustParseAddr("2001:db8::26")), Status: StatusNoPTR},
		{IP: netip.MustParseAddr("198.51.100.3"), ReverseName: "3.100.51.198.in-addr.arpa.", Status: StatusTimeout},
	}
	tm, err := ParseTemplate("{ip-dashed}.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	n, err := GenerateZone(&b, results, tm, ZoneOptions{TTL: 600, WithForward: true})
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("wrote %d records, want 4", n)
	}
	out := b.String()
	v6owner := ReverseName(netip.MustParseAddr("2001:db8::26"))
	wantInOrder := []string{
		"$TTL 600",
		"; zone 0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
		v6owner + "\tIN\tPTR\t2001-db8-0-0-0-0-0-26.example.net.",
		"; zone 113.0.203.in-addr.arpa.",
		"2.113.0.203.in-addr.arpa.\tIN\tPTR\t203-0-113-2.example.net.",
		"9.113.0.203.in-addr.arpa.\tIN\tPTR\t203-0-113-9.example.net.",
		"; zone 64/26.113.0.203.in-addr.arpa.",
		"71.64/26.113.0.203.in-addr.arpa.\tIN\tPTR\t203-0-113-71.example.net.",
		"; Forward records",
		"2001-db8-0-0-0-0-0-26.example.net.\tIN\tAAAA\t2001:db8::26",
		"203-0-113-2.example.net.\tIN\tA\t203.0.113.2",
	}
	pos := 0
	for _, w := range wantInOrder {
		i := strings.Index(out[pos:], w)
		if i < 0 {
			t.Fatalf("missing (or out of order) %q in:\n%s", w, out)
		}
		pos += i + len(w)
	}
	for _, absent := range []string{"203.0.113.1\n", "198-51-100-3", "1.113.0.203.in-addr.arpa.\tIN"} {
		if strings.Contains(out, absent) {
			t.Errorf("output contains %q:\n%s", absent, out)
		}
	}
}

func TestGenerateZoneSkipsAndEmpty(t *testing.T) {
	tm, err := ParseTemplate("{o4}.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	n, err := GenerateZone(&b, []Result{
		{IP: netip.MustParseAddr("2001:db8::26"), ReverseName: "x", Status: StatusNoPTR},
	}, tm, ZoneOptions{})
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	out := b.String()
	for _, w := range []string{"$TTL 3600", "; Skipped:", "2001:db8::26: placeholder {o4} only works for IPv4", "No addresses without a PTR"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}
