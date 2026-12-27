package ptraudit

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeDNS is a tiny in-memory DNS server. It answers from a flat record
// set, follows CNAME chains like a recursive resolver would, puts the
// enclosing SOA in the authority section of negative answers, and can be
// told to SERVFAIL or drop queries for particular names.
type fakeDNS struct {
	records  map[string][]dns.RR
	servfail map[string]bool
	drop     map[string]bool
	// refuseAll makes the server answer REFUSED to everything (a lame
	// name server).
	refuseAll bool
	// noAA clears the authoritative bit on every answer.
	noAA    bool
	queries atomic.Int64
}

func newFakeDNS(t *testing.T, zone string) *fakeDNS {
	t.Helper()
	f := &fakeDNS{records: map[string][]dns.RR{}, servfail: map[string]bool{}, drop: map[string]bool{}}
	for _, line := range strings.Split(zone, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatalf("bad test record %q: %v", line, err)
		}
		name := strings.ToLower(rr.Header().Name)
		f.records[name] = append(f.records[name], rr)
	}
	return f
}

// exists reports whether name owns records or is an empty non-terminal.
func (f *fakeDNS) exists(name string) bool {
	if _, ok := f.records[name]; ok {
		return true
	}
	for k := range f.records {
		if strings.HasSuffix(k, "."+name) {
			return true
		}
	}
	return false
}

func (f *fakeDNS) soaFor(name string) dns.RR {
	for n := name; ; n = parentName(n) {
		for _, rr := range f.records[n] {
			if rr.Header().Rrtype == dns.TypeSOA {
				return rr
			}
		}
		if n == "." {
			return nil
		}
	}
}

func (f *fakeDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	f.queries.Add(1)
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	name := strings.ToLower(q.Name)
	if f.drop[name] {
		return
	}
	if f.refuseAll {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	m.Authoritative = !f.noAA
	m.RecursionAvailable = true
	if f.servfail[name] {
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}
	cur := name
	for hop := 0; hop < 8; hop++ {
		if !f.exists(cur) {
			m.Rcode = dns.RcodeNameError
			if soa := f.soaFor(cur); soa != nil {
				m.Ns = append(m.Ns, soa)
			}
			break
		}
		var cname *dns.CNAME
		matched := false
		for _, rr := range f.records[cur] {
			switch {
			case rr.Header().Rrtype == q.Qtype:
				m.Answer = append(m.Answer, rr)
				matched = true
			case rr.Header().Rrtype == dns.TypeCNAME:
				cname = rr.(*dns.CNAME)
			}
		}
		if matched || cname == nil || q.Qtype == dns.TypeCNAME {
			if !matched {
				if soa := f.soaFor(cur); soa != nil {
					m.Ns = append(m.Ns, soa)
				}
			}
			break
		}
		m.Answer = append(m.Answer, cname)
		cur = strings.ToLower(cname.Target)
	}
	_ = w.WriteMsg(m)
}

// start serves f on a random UDP port on 127.0.0.1 and returns the address.
func (f *fakeDNS) start(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: f, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("test DNS server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}
