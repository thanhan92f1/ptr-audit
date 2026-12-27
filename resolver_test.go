package ptraudit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestNormalizeServer(t *testing.T) {
	cases := [][2]string{
		{"192.0.2.53", "192.0.2.53:53"},
		{"192.0.2.53:5353", "192.0.2.53:5353"},
		{"2001:db8::53", "[2001:db8::53]:53"},
		{"[2001:db8::53]", "[2001:db8::53]:53"},
		{"[2001:db8::53]:5353", "[2001:db8::53]:5353"},
		{" resolver.example.net ", "resolver.example.net:53"},
	}
	for _, c := range cases {
		got, err := NormalizeServer(c[0])
		if err != nil || got != c[1] {
			t.Errorf("NormalizeServer(%q) = %q, %v; want %q", c[0], got, err, c[1])
		}
	}
	for _, bad := range []string{"", "  ", "[[2001:db8::53]"} {
		if got, err := NormalizeServer(bad); err == nil {
			t.Errorf("NormalizeServer(%q) = %q, want error", bad, got)
		}
	}
}

func TestLimiter(t *testing.T) {
	if NewLimiter(0) != nil || NewLimiter(-1) != nil {
		t.Fatal("non-positive rate should disable the limiter")
	}
	var nilLimiter *Limiter
	if err := nilLimiter.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	nilLimiter.Stop()

	l := NewLimiter(50) // one token every 20 ms
	defer l.Stop()
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 80*time.Millisecond {
		t.Errorf("5 waits at 50 qps took only %s", el)
	}

	slow := NewLimiter(0.1)
	defer slow.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := slow.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Wait on an expired context: %v", err)
	}
}

func TestResolverNoServers(t *testing.T) {
	r := &Resolver{}
	if _, err := r.Lookup(context.Background(), "example.net.", dns.TypeA); err == nil {
		t.Error("lookup without servers succeeded")
	}
}

func TestResolverServfailIsReturnedAfterRetries(t *testing.T) {
	f := newFakeDNS(t, "example.net. 300 IN SOA ns1.example.net. hostmaster.example.net. 1 3600 600 86400 300")
	f.servfail["broken.example.net."] = true
	addr := f.start(t)
	r := &Resolver{Servers: []string{addr}, Timeout: time.Second, Retries: 2}
	msg, err := r.Lookup(context.Background(), "broken.example.net", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode %s", dns.RcodeToString[msg.Rcode])
	}
	if got := f.queries.Load(); got != 3 {
		t.Errorf("%d queries, want 3", got)
	}
	msg, err = r.LookupAt(context.Background(), addr, "example.net", dns.TypeSOA)
	if err != nil || msg.Rcode != dns.RcodeSuccess || !msg.Authoritative || len(msg.Answer) != 1 {
		t.Errorf("direct SOA query: %v %v", msg, err)
	}
}

func TestResolverTimeout(t *testing.T) {
	f := newFakeDNS(t, "")
	f.drop["slow.example.net."] = true
	r := &Resolver{Servers: []string{f.start(t)}, Timeout: 100 * time.Millisecond}
	_, err := r.Lookup(context.Background(), "slow.example.net.", dns.TypeA)
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("got %v, want ErrTimeout", err)
	}
}
