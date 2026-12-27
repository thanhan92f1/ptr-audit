package ptraudit

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const soaNet = "ns1.example.net. hostmaster.example.net."

func fixtureZone() string {
	v6 := ReverseName(netip.MustParseAddr("2001:db8::25"))
	return fmt.Sprintf(`
113.0.203.in-addr.arpa. 3600 IN SOA %[1]s 2026010101 3600 600 86400 300
113.0.203.in-addr.arpa. 3600 IN NS ns1.example.net.
113.0.203.in-addr.arpa. 3600 IN NS ns2.example.net.
113.0.203.in-addr.arpa. 3600 IN NS ns3.example.net.
113.0.203.in-addr.arpa. 3600 IN NS ns4.example.net.
113.0.203.in-addr.arpa. 3600 IN NS ns5.example.net.
1.113.0.203.in-addr.arpa. 300 IN PTR mail.example.net.
3.113.0.203.in-addr.arpa. 300 IN PTR a.example.net.
3.113.0.203.in-addr.arpa. 300 IN PTR b.example.net.
4.113.0.203.in-addr.arpa. 300 IN PTR web.example.net.
5.113.0.203.in-addr.arpa. 300 IN PTR gone.example.net.
6.113.0.203.in-addr.arpa. 300 IN PTR 203-0-113-6.dyn.example.net.
7.113.0.203.in-addr.arpa. 300 IN PTR host.example.org.
10.113.0.203.in-addr.arpa. 300 IN PTR nodata.example.net.
70.113.0.203.in-addr.arpa. 300 IN CNAME 70.64/26.113.0.203.in-addr.arpa.
71.113.0.203.in-addr.arpa. 300 IN CNAME 71.64/26.113.0.203.in-addr.arpa.
64/26.113.0.203.in-addr.arpa. 3600 IN SOA %[1]s 7 3600 600 86400 300
64/26.113.0.203.in-addr.arpa. 3600 IN NS ns1.example.net.
70.64/26.113.0.203.in-addr.arpa. 300 IN PTR mx70.example.net.
0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 3600 IN SOA %[1]s 9 3600 600 86400 300
0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 3600 IN NS ns1.example.net.
%[2]s 300 IN PTR mx6.example.net.
51.198.in-addr.arpa. 3600 IN SOA %[1]s 11 3600 600 86400 300
51.198.in-addr.arpa. 3600 IN NS ns1.example.net.
10.100.51.198.in-addr.arpa. 300 IN PTR mail.example.net.
example.net. 3600 IN SOA %[1]s 1 3600 600 86400 300
example.org. 3600 IN SOA %[1]s 1 3600 600 86400 300
mail.example.net. 300 IN A 203.0.113.1
a.example.net. 300 IN A 203.0.113.3
b.example.net. 300 IN A 203.0.113.3
web.example.net. 300 IN A 203.0.113.99
203-0-113-6.dyn.example.net. 300 IN A 203.0.113.6
host.example.org. 300 IN A 203.0.113.7
mx70.example.net. 300 IN A 203.0.113.70
mx6.example.net. 300 IN AAAA 2001:db8::25
nodata.example.net. 300 IN TXT "no address here"
ns1.example.net. 300 IN A 192.0.2.53
ns2.example.net. 300 IN A 192.0.2.54
ns4.example.net. 300 IN A 192.0.2.55
ns5.example.net. 300 IN A 192.0.2.56
`, soaNet, v6)
}

type fixture struct {
	auditor *Auditor
	main    *fakeDNS
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	main := newFakeDNS(t, fixtureZone())
	main.servfail["8.113.0.203.in-addr.arpa."] = true
	main.drop["9.113.0.203.in-addr.arpa."] = true
	mainAddr := main.start(t)

	refusing := newFakeDNS(t, "")
	refusing.refuseAll = true
	nonAuth := newFakeDNS(t, fixtureZone())
	nonAuth.noAA = true
	stale := newFakeDNS(t, strings.Replace(fixtureZone(), " 2026010101 ", " 2025123101 ", 1))
	addrs := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.53"): mainAddr,
		netip.MustParseAddr("192.0.2.54"): refusing.start(t),
		netip.MustParseAddr("192.0.2.55"): nonAuth.start(t),
		netip.MustParseAddr("192.0.2.56"): stale.start(t),
	}

	gm, err := NewGenericMatcher(DefaultGenericPatterns, true)
	if err != nil {
		t.Fatal(err)
	}
	a := &Auditor{
		Resolver:       &Resolver{Servers: []string{mainAddr}, Timeout: 300 * time.Millisecond, Retries: 1},
		ExpectSuffixes: []string{"example.net"},
		Generic:        gm,
		Concurrency:    4,
		LameCheck:      true,
		nsAddr: func(ip netip.Addr) string {
			if s, ok := addrs[ip]; ok {
				return s
			}
			return "127.0.0.1:9" // nothing listens here
		},
	}
	return &fixture{auditor: a, main: main}
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestClassification(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		addr   string
		status Status
		flags  []Flag
		cname  string
	}{
		{"203.0.113.1", StatusOK, nil, ""},
		{"203.0.113.2", StatusNoPTR, nil, ""},
		{"203.0.113.3", StatusMultiplePTR, nil, ""},
		{"203.0.113.4", StatusMismatch, nil, ""},
		{"203.0.113.5", StatusNXForward, nil, ""},
		{"203.0.113.6", StatusOK, []Flag{FlagGeneric}, ""},
		{"203.0.113.7", StatusOK, []Flag{FlagOutsideSuffix}, ""},
		{"203.0.113.8", StatusServfail, nil, ""},
		{"203.0.113.9", StatusTimeout, nil, ""},
		{"203.0.113.10", StatusMismatch, nil, ""},
		{"203.0.113.70", StatusOK, nil, "70.64/26.113.0.203.in-addr.arpa."},
		{"203.0.113.71", StatusNoPTR, nil, "71.64/26.113.0.203.in-addr.arpa."},
		{"2001:db8::25", StatusOK, nil, ""},
		{"2001:db8::26", StatusNoPTR, nil, ""},
		{"198.51.100.10", StatusMismatch, nil, ""},
	}
	ips := make([]netip.Addr, len(cases))
	for i, c := range cases {
		ips[i] = ip(c.addr)
	}
	results := f.auditor.Run(context.Background(), ips)
	if len(results) != len(cases) {
		t.Fatalf("got %d results, want %d", len(results), len(cases))
	}
	for i, c := range cases {
		r := results[i]
		if r.IP != ips[i] {
			t.Errorf("result %d is for %s, want %s (order not kept)", i, r.IP, ips[i])
		}
		if r.Status != c.status {
			t.Errorf("%s: status %s, want %s (error %q, ptrs %+v)", c.addr, r.Status, c.status, r.Error, r.PTRs)
		}
		if fmt.Sprint(r.Flags) != fmt.Sprint(c.flags) {
			t.Errorf("%s: flags %v, want %v", c.addr, r.Flags, c.flags)
		}
		if r.CNAME != c.cname {
			t.Errorf("%s: cname %q, want %q", c.addr, r.CNAME, c.cname)
		}
		if r.ReverseName != ReverseName(ips[i]) {
			t.Errorf("%s: reverse name %q", c.addr, r.ReverseName)
		}
	}

	byIP := map[string]Result{}
	for _, r := range results {
		byIP[r.IP.String()] = r
	}
	if r := byIP["203.0.113.4"]; len(r.PTRs) != 1 || len(r.PTRs[0].Forward) != 1 || r.PTRs[0].Forward[0] != ip("203.0.113.99") {
		t.Errorf("mismatch details: %+v", r.PTRs)
	}
	if r := byIP["203.0.113.3"]; len(r.PTRs) != 2 || r.PTRs[0].Name != "a.example.net." || !r.PTRs[1].Confirmed {
		t.Errorf("multiple-ptr details: %+v", r.PTRs)
	}
	if r := byIP["203.0.113.5"]; r.PTRs[0].ForwardRcode != "NXDOMAIN" {
		t.Errorf("nx forward rcode: %+v", r.PTRs)
	}
	if r := byIP["203.0.113.6"]; !strings.Contains(r.PTRs[0].GenericReason, "203-0-113-6") {
		t.Errorf("generic reason: %q", r.PTRs[0].GenericReason)
	}
	if r := byIP["203.0.113.9"]; !strings.Contains(r.Error, "timeout") {
		t.Errorf("timeout error text: %q", r.Error)
	}
	if r := byIP["203.0.113.10"]; r.PTRs[0].ForwardRcode != "NOERROR" || len(r.PTRs[0].Forward) != 0 {
		t.Errorf("nodata details: %+v", r.PTRs)
	}

	s := Summarize(results)
	if s.Total != len(cases) || s.ByStatus[StatusOK] != 5 || s.ByStatus[StatusNoPTR] != 3 || s.ByFlag[FlagGeneric] != 1 {
		t.Errorf("summary: %+v", s)
	}
}

func TestRetriesAndRotation(t *testing.T) {
	f := newFixture(t)
	before := f.main.queries.Load()
	r := f.auditor.Check(context.Background(), ip("203.0.113.9"))
	if r.Status != StatusTimeout {
		t.Fatalf("status %s", r.Status)
	}
	if got := f.main.queries.Load() - before; got != 2 {
		t.Errorf("server saw %d queries, want 2 (1 try + 1 retry)", got)
	}

	// An unreachable first resolver is skipped on retry.
	f.auditor.Resolver.Servers = append([]string{"127.0.0.1:9"}, f.auditor.Resolver.Servers...)
	f.auditor.Resolver.Retries = 2
	for i := 0; i < 3; i++ {
		if r := f.auditor.Check(context.Background(), ip("203.0.113.1")); r.Status != StatusOK {
			t.Fatalf("with a dead resolver first: %s (%s)", r.Status, r.Error)
		}
	}
}

func TestContextCancel(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := f.auditor.Check(ctx, ip("203.0.113.1"))
	if r.Status == StatusOK {
		t.Fatalf("cancelled context still produced ok")
	}
}

func zoneByName(t *testing.T, zones []ZoneReport, name string) ZoneReport {
	t.Helper()
	for _, z := range zones {
		if z.Zone == name {
			return z
		}
	}
	t.Fatalf("zone %s not in report", name)
	return ZoneReport{}
}

func hasHint(z ZoneReport, sub string) bool {
	for _, h := range z.Hints {
		if strings.Contains(h, sub) {
			return true
		}
	}
	return false
}

func TestDelegation(t *testing.T) {
	f := newFixture(t)
	ips := []netip.Addr{ip("203.0.113.1"), ip("203.0.113.70"), ip("2001:db8::25"), ip("198.51.100.10")}
	results := f.auditor.Run(context.Background(), ips)
	specs := ZonesFor(results, 48)
	want := []string{
		"0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
		"100.51.198.in-addr.arpa.",
		"113.0.203.in-addr.arpa.",
		"64/26.113.0.203.in-addr.arpa.",
	}
	if len(specs) != len(want) {
		t.Fatalf("zones %+v, want %v", specs, want)
	}
	for i := range want {
		if specs[i].Name != want[i] {
			t.Errorf("zone %d = %s, want %s", i, specs[i].Name, want[i])
		}
	}
	zones := f.auditor.CheckDelegations(context.Background(), specs)

	z := zoneByName(t, zones, "113.0.203.in-addr.arpa.")
	if !z.Delegated || z.Kind != ZoneKindInAddr || len(z.NS) != 5 {
		t.Fatalf("/24 zone: %+v", z)
	}
	status := map[string]string{}
	for _, ns := range z.NS {
		status[ns.Name] = ns.Status
	}
	wantNS := map[string]string{
		"ns1.example.net.": NSOK, "ns2.example.net.": NSLame, "ns3.example.net.": NSUnresolvable,
		"ns4.example.net.": NSLame, "ns5.example.net.": NSOK,
	}
	for n, s := range wantNS {
		if status[n] != s {
			t.Errorf("%s: %s, want %s", n, status[n], s)
		}
	}
	for _, sub := range []string{"ns2.example.net. 192.0.2.54: answered REFUSED", "AA bit clear", "ns3.example.net. has no address", "SOA serials differ: 2025123101 (ns5.example.net.); 2026010101 (ns1.example.net.)"} {
		if !hasHint(z, sub) {
			t.Errorf("missing hint %q in %q", sub, z.Hints)
		}
	}

	z = zoneByName(t, zones, "64/26.113.0.203.in-addr.arpa.")
	if !z.Delegated || z.Kind != ZoneKindRFC2317 || len(z.NS) != 1 || z.NS[0].Status != NSOK || z.NS[0].Serial != 7 {
		t.Errorf("RFC 2317 zone: %+v", z)
	}
	if !hasHint(z, "only one name server") {
		t.Errorf("RFC 2317 zone hints: %q", z.Hints)
	}

	z = zoneByName(t, zones, "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.")
	if !z.Delegated || z.Kind != ZoneKindIP6 || z.NS[0].Serial != 9 {
		t.Errorf("ip6 zone: %+v", z)
	}

	z = zoneByName(t, zones, "100.51.198.in-addr.arpa.")
	if z.Delegated || z.EnclosingZone != "51.198.in-addr.arpa." || !hasHint(z, "not delegated; covered by 51.198.in-addr.arpa.") {
		t.Errorf("undelegated /24: %+v", z)
	}
}

func TestDelegationWithoutLameCheck(t *testing.T) {
	f := newFixture(t)
	f.auditor.LameCheck = false
	z := f.auditor.CheckZone(context.Background(), ZoneSpec{Name: "113.0.203.in-addr.arpa", Kind: ZoneKindInAddr})
	if !z.Delegated || len(z.NS) != 5 {
		t.Fatalf("%+v", z)
	}
	for _, ns := range z.NS {
		if ns.Status != NSUnchecked || len(ns.Addrs) != 0 {
			t.Errorf("%+v should be unchecked", ns)
		}
	}
	if len(z.Hints) != 0 {
		t.Errorf("unexpected hints %q", z.Hints)
	}
}

func TestDelegationNXDOMAIN(t *testing.T) {
	f := newFixture(t)
	z := f.auditor.CheckZone(context.Background(), ZoneSpec{Name: "99.51.198.in-addr.arpa.", Kind: ZoneKindInAddr})
	if z.Delegated || !hasHint(z, "NXDOMAIN") || z.EnclosingZone != "51.198.in-addr.arpa." {
		t.Errorf("%+v", z)
	}
}

func TestVerdict(t *testing.T) {
	nx := PTRCheck{ForwardRcode: "NXDOMAIN"}
	nodata := PTRCheck{ForwardRcode: "NOERROR"}
	ok := PTRCheck{ForwardRcode: "NOERROR", Confirmed: true}
	tmo := PTRCheck{Error: "timeout", errStatus: StatusTimeout}
	cases := []struct {
		in   []PTRCheck
		want Status
	}{
		{[]PTRCheck{ok}, StatusOK},
		{[]PTRCheck{ok, nx}, StatusMultiplePTR},
		{[]PTRCheck{nx, nx}, StatusNXForward},
		{[]PTRCheck{nx, nodata}, StatusMismatch},
		{[]PTRCheck{nodata, tmo}, StatusTimeout},
		{[]PTRCheck{tmo, ok}, StatusMultiplePTR},
	}
	for i, c := range cases {
		if got := verdict(c.in); got != c.want {
			t.Errorf("case %d: %s, want %s", i, got, c.want)
		}
	}
}
