package ptraudit

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// Status is the primary classification of one address.
type Status string

// Address classifications, from best to worst.
const (
	// StatusOK: exactly one PTR whose name forward-resolves to the address.
	StatusOK Status = "ok"
	// StatusMultiplePTR: more than one PTR record; at least one confirms.
	StatusMultiplePTR Status = "multiple-ptr"
	// StatusNoPTR: NXDOMAIN or no PTR record.
	StatusNoPTR Status = "no-ptr"
	// StatusMismatch: no PTR name resolves back to the address.
	StatusMismatch Status = "fcrdns-mismatch"
	// StatusNXForward: every PTR name is NXDOMAIN in the forward DNS.
	StatusNXForward Status = "ptr-nxdomain-forward"
	// StatusTimeout: a query needed for the verdict timed out.
	StatusTimeout Status = "timeout"
	// StatusServfail: a query needed for the verdict returned SERVFAIL.
	StatusServfail Status = "servfail"
	// StatusError: any other failure (REFUSED, malformed answer, ...).
	StatusError Status = "error"
)

// Statuses lists every Status in report order.
var Statuses = []Status{
	StatusOK, StatusMultiplePTR, StatusNoPTR, StatusMismatch,
	StatusNXForward, StatusTimeout, StatusServfail, StatusError,
}

// Flag marks a secondary finding that does not change the Status.
type Flag string

// Secondary findings.
const (
	// FlagGeneric: a PTR name looks auto-generated (dynamic-style).
	FlagGeneric Flag = "generic-name"
	// FlagOutsideSuffix: a PTR name is outside every --expect-suffix.
	FlagOutsideSuffix Flag = "outside-suffix"
)

// PTRCheck holds the forward confirmation of one PTR name.
type PTRCheck struct {
	Name          string       `json:"name"`
	Forward       []netip.Addr `json:"forward,omitempty"`
	ForwardRcode  string       `json:"forward_rcode,omitempty"`
	Confirmed     bool         `json:"confirmed"`
	Generic       bool         `json:"generic,omitempty"`
	GenericReason string       `json:"generic_reason,omitempty"`
	OutsideSuffix bool         `json:"outside_suffix,omitempty"`
	Error         string       `json:"error,omitempty"`

	errStatus Status
}

// Result is the audit outcome for one address.
type Result struct {
	IP          netip.Addr `json:"ip"`
	ReverseName string     `json:"reverse_name"`
	// CNAME is the target of a CNAME found at the reverse name, typically
	// an RFC 2317 classless delegation.
	CNAME  string     `json:"cname,omitempty"`
	Status Status     `json:"status"`
	Flags  []Flag     `json:"flags,omitempty"`
	PTRs   []PTRCheck `json:"ptrs,omitempty"`
	Error  string     `json:"error,omitempty"`
}

// HasFlag reports whether f is set on r.
func (r *Result) HasFlag(f Flag) bool {
	for _, x := range r.Flags {
		if x == f {
			return true
		}
	}
	return false
}

// Clean reports whether the result is ok and carries no flags.
func (r *Result) Clean() bool { return r.Status == StatusOK && len(r.Flags) == 0 }

// Auditor runs PTR and forward-confirmation checks.
type Auditor struct {
	Resolver *Resolver
	// ExpectSuffixes, when non-empty, lists the domains PTR names must
	// fall under; other names get FlagOutsideSuffix.
	ExpectSuffixes []string
	// Generic flags dynamic-looking names. Nil disables the heuristic.
	Generic *GenericMatcher
	// Concurrency is the number of addresses checked in parallel. Zero
	// means 8.
	Concurrency int
	// NSPort is the port used to query authoritative servers during the
	// delegation check. Empty means "53".
	NSPort string
	// LameCheck queries every name server directly during delegation
	// checks.
	LameCheck bool

	// nsAddr overrides how an authoritative server address is turned into
	// a dial address; tests use it to map documentation addresses onto
	// local test servers.
	nsAddr func(netip.Addr) string
}

func (a *Auditor) workers() int {
	if a.Concurrency <= 0 {
		return 8
	}
	return a.Concurrency
}

// Run checks every address and returns the results in input order.
func (a *Auditor) Run(ctx context.Context, ips []netip.Addr) []Result {
	out := make([]Result, len(ips))
	parallel(ctx, a.workers(), len(ips), func(i int) {
		out[i] = a.Check(ctx, ips[i])
	})
	return out
}

// parallel calls fn(i) for i in [0,n) using up to workers goroutines and
// stops handing out work once ctx is done.
func parallel(ctx context.Context, workers, n int, fn func(int)) {
	if workers > n {
		workers = n
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				fn(i)
			}
		}()
	}
feed:
	for i := range n {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
}

// Check audits a single address.
func (a *Auditor) Check(ctx context.Context, ip netip.Addr) Result {
	ip = ip.Unmap()
	res := Result{IP: ip, ReverseName: ReverseName(ip)}
	msg, err := a.Resolver.Lookup(ctx, res.ReverseName, dns.TypePTR)
	if err != nil {
		res.Status, res.Error = errStatus(err), err.Error()
		return res
	}
	var names []string
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			if res.CNAME == "" && strings.EqualFold(v.Hdr.Name, res.ReverseName) {
				res.CNAME = strings.ToLower(v.Target)
			}
		case *dns.PTR:
			names = append(names, v.Ptr)
		}
	}
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	case dns.RcodeServerFailure:
		res.Status, res.Error = StatusServfail, "PTR lookup: SERVFAIL"
		return res
	default:
		res.Status, res.Error = StatusError, "PTR lookup: "+dns.RcodeToString[msg.Rcode]
		return res
	}
	if len(names) == 0 {
		res.Status = StatusNoPTR
		return res
	}
	names = uniqueNames(names)

	qtype := dns.TypeA
	if ip.Is6() {
		qtype = dns.TypeAAAA
	}
	for _, name := range names {
		pc := a.forwardConfirm(ctx, name, qtype, ip)
		res.PTRs = append(res.PTRs, pc)
	}
	res.Status = verdict(res.PTRs)
	for _, pc := range res.PTRs {
		if pc.Error != "" && res.Error == "" && res.Status == pc.errStatus {
			res.Error = pc.Name + ": " + pc.Error
		}
	}
	var generic, outside bool
	for _, pc := range res.PTRs {
		generic = generic || pc.Generic
		outside = outside || pc.OutsideSuffix
	}
	if generic {
		res.Flags = append(res.Flags, FlagGeneric)
	}
	if outside {
		res.Flags = append(res.Flags, FlagOutsideSuffix)
	}
	return res
}

func (a *Auditor) forwardConfirm(ctx context.Context, name string, qtype uint16, ip netip.Addr) PTRCheck {
	pc := PTRCheck{Name: strings.ToLower(name)}
	if len(a.ExpectSuffixes) > 0 {
		if _, ok := suffixMatch(pc.Name, a.ExpectSuffixes); !ok {
			pc.OutsideSuffix = true
		}
	}
	pc.Generic, pc.GenericReason = a.Generic.Match(pc.Name, hostPart(pc.Name, a.ExpectSuffixes), ip)

	msg, err := a.Resolver.Lookup(ctx, pc.Name, qtype)
	if err != nil {
		pc.Error, pc.errStatus = err.Error(), errStatus(err)
		return pc
	}
	pc.ForwardRcode = dns.RcodeToString[msg.Rcode]
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	case dns.RcodeServerFailure:
		pc.Error, pc.errStatus = "forward lookup: SERVFAIL", StatusServfail
		return pc
	default:
		pc.Error, pc.errStatus = "forward lookup: "+pc.ForwardRcode, StatusError
		return pc
	}
	for _, rr := range msg.Answer {
		var addr netip.Addr
		switch v := rr.(type) {
		case *dns.A:
			addr, _ = netip.AddrFromSlice(v.A.To4())
		case *dns.AAAA:
			addr, _ = netip.AddrFromSlice(v.AAAA.To16())
		default:
			continue
		}
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		pc.Forward = append(pc.Forward, addr)
		if addr == ip {
			pc.Confirmed = true
		}
	}
	return pc
}

// verdict derives the address Status from its PTR checks.
func verdict(ptrs []PTRCheck) Status {
	confirmed, nx := 0, 0
	var failure Status
	for _, pc := range ptrs {
		switch {
		case pc.Confirmed:
			confirmed++
		case pc.errStatus != "":
			if failure == "" {
				failure = pc.errStatus
			}
		case pc.ForwardRcode == dns.RcodeToString[dns.RcodeNameError]:
			nx++
		}
	}
	switch {
	case confirmed > 0 && len(ptrs) > 1:
		return StatusMultiplePTR
	case confirmed > 0:
		return StatusOK
	case failure != "":
		return failure
	case nx == len(ptrs):
		return StatusNXForward
	default:
		return StatusMismatch
	}
}

func errStatus(err error) Status {
	if errors.Is(err, ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return StatusTimeout
	}
	return StatusError
}

func uniqueNames(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := names[:0]
	for _, n := range names {
		k := strings.ToLower(dns.Fqdn(n))
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Summary counts results per status and per flag.
type Summary struct {
	Total    int            `json:"total"`
	ByStatus map[Status]int `json:"by_status"`
	ByFlag   map[Flag]int   `json:"by_flag,omitempty"`
}

// Summarize counts results.
func Summarize(results []Result) Summary {
	s := Summary{Total: len(results), ByStatus: map[Status]int{}, ByFlag: map[Flag]int{}}
	for i := range results {
		s.ByStatus[results[i].Status]++
		for _, f := range results[i].Flags {
			s.ByFlag[f]++
		}
	}
	return s
}
