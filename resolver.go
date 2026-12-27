package ptraudit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Resolver sends DNS queries to one or more recursive resolvers and, for
// delegation checks, directly to authoritative servers. It retries timeouts,
// network errors and SERVFAIL answers, and falls back to TCP when a UDP
// answer is truncated. A Resolver is safe for concurrent use.
type Resolver struct {
	// Servers are recursive resolvers as "host:port". Queries rotate
	// between them on retries.
	Servers []string
	// Timeout is the per-attempt timeout. Zero means 3 seconds.
	Timeout time.Duration
	// Retries is the number of extra attempts after the first one.
	Retries int
	// TCP forces TCP for every query.
	TCP bool
	// Limiter, when set, is waited on before every attempt.
	Limiter *Limiter

	next atomic.Uint32
}

// ErrTimeout reports that a query got no answer within the timeout on any
// attempt.
var ErrTimeout = errors.New("timeout")

// Lookup sends a recursive query for name/qtype to the configured resolvers.
func (r *Resolver) Lookup(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	if len(r.Servers) == 0 {
		return nil, errors.New("no resolver configured")
	}
	start := int(r.next.Add(1))
	return r.exchange(ctx, name, qtype, true, func(attempt int) string {
		return r.Servers[(start+attempt)%len(r.Servers)]
	})
}

// LookupAt sends a non-recursive query for name/qtype directly to server,
// typically an authoritative name server.
func (r *Resolver) LookupAt(ctx context.Context, server, name string, qtype uint16) (*dns.Msg, error) {
	return r.exchange(ctx, name, qtype, false, func(int) string { return server })
}

func (r *Resolver) exchange(ctx context.Context, name string, qtype uint16, rd bool, server func(int) string) (*dns.Msg, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = rd
	q.SetEdns0(1232, false)

	var lastErr error
	var last *dns.Msg
	for attempt := 0; attempt <= r.Retries; attempt++ {
		if err := r.Limiter.Wait(ctx); err != nil {
			return nil, err
		}
		addr := server(attempt)
		proto := "udp"
		if r.TCP {
			proto = "tcp"
		}
		c := &dns.Client{Net: proto, Timeout: timeout}
		resp, _, err := c.ExchangeContext(ctx, q, addr)
		if err == nil && resp.Truncated && proto == "udp" {
			c.Net = "tcp"
			resp, _, err = c.ExchangeContext(ctx, q, addr)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			lastErr = classifyNetErr(err, addr)
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure {
			last, lastErr = resp, nil
			continue
		}
		return resp, nil
	}
	if last != nil {
		return last, nil
	}
	return nil, lastErr
}

func classifyNetErr(err error, addr string) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("%w (%s)", ErrTimeout, addr)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w (%s)", ErrTimeout, addr)
	}
	return fmt.Errorf("%s: %w", addr, err)
}

// NormalizeServer turns "192.0.2.53", "2001:db8::53" or "[2001:db8::53]:5353"
// into a host:port string, adding port 53 when none is given.
func NormalizeServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty resolver address")
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s, nil
	}
	h := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if strings.ContainsAny(h, "[]") {
		return "", fmt.Errorf("invalid resolver address %q", s)
	}
	return net.JoinHostPort(h, "53"), nil
}

// Limiter spaces queries evenly to stay under a queries-per-second budget.
// A nil *Limiter does not limit.
type Limiter struct {
	ticker *time.Ticker
}

// NewLimiter returns a limiter allowing qps queries per second, or nil when
// qps is not positive.
func NewLimiter(qps float64) *Limiter {
	if qps <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / qps)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	return &Limiter{ticker: time.NewTicker(interval)}
}

// Wait blocks until the next query may be sent or ctx is done.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	select {
	case <-l.ticker.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stop releases the limiter's timer.
func (l *Limiter) Stop() {
	if l != nil {
		l.ticker.Stop()
	}
}
