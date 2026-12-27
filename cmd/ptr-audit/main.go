// Command ptr-audit audits reverse DNS (PTR records, forward-confirmed
// reverse DNS and reverse-zone delegation) for IP ranges you operate.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	ptraudit "github.com/thanhan92f1/ptr-audit"
)

var version = "dev"

// Exit codes.
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// rawListFlag keeps each value as given (regular expressions may contain
// commas).
type rawListFlag []string

func (l *rawListFlag) String() string { return strings.Join(*l, " ") }

func (l *rawListFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

type options struct {
	resolvers     listFlag
	files         listFlag
	suffixes      listFlag
	genericRE     rawListFlag
	noDefaultGen  bool
	noEmbeddedIP  bool
	timeout       time.Duration
	retries       int
	tcp           bool
	concurrency   int
	rate          float64
	maxAddrs      int
	sampleV6      int
	v6Hosts       string
	v6ZoneBits    int
	noDelegation  bool
	noLameCheck   bool
	nsPort        string
	format        string
	output        string
	verbose       bool
	exitZero      bool
	generateZone  string
	ttl           uint
	withForward   bool
	showVersion   bool
	positionalArg []string
}

func newFlagSet(o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("ptr-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&o.resolvers, "resolver", "recursive resolver host[:port]; repeat or comma-separate (default: /etc/resolv.conf)")
	fs.Var(&o.files, "file", "read targets from `path`, one per line ('-' for stdin); repeatable")
	fs.Var(&o.suffixes, "expect-suffix", "domain PTR names must fall under, e.g. example.net; repeatable")
	fs.Var(&o.genericRE, "generic-regex", "extra regular expression for generic-looking names; repeatable")
	fs.BoolVar(&o.noDefaultGen, "no-default-generic", false, "disable the built-in generic-name patterns")
	fs.BoolVar(&o.noEmbeddedIP, "no-embedded-ip", false, "do not flag names that contain the address itself")
	fs.DurationVar(&o.timeout, "timeout", 2*time.Second, "per-query timeout")
	fs.IntVar(&o.retries, "retries", 2, "extra attempts after a timeout or SERVFAIL")
	fs.BoolVar(&o.tcp, "tcp", false, "use TCP for all queries")
	fs.IntVar(&o.concurrency, "concurrency", 16, "addresses checked in parallel")
	fs.Float64Var(&o.rate, "rate", 50, "maximum queries per second (0 = unlimited)")
	fs.IntVar(&o.maxAddrs, "max-addresses", ptraudit.DefaultMaxAddresses, "refuse to expand more addresses than this")
	fs.IntVar(&o.sampleV6, "sample-v6", 0, "sample `N` /64 networks from each IPv6 prefix (IPv6 prefixes are rejected otherwise)")
	fs.StringVar(&o.v6Hosts, "v6-hosts", "1", "interface identifiers probed in each sampled /64, hex, comma-separated")
	fs.IntVar(&o.v6ZoneBits, "v6-zone-len", 48, "IPv6 reverse zone length for delegation checks (multiple of 4)")
	fs.BoolVar(&o.noDelegation, "no-delegation", false, "skip the reverse-zone delegation check")
	fs.BoolVar(&o.noLameCheck, "no-lame-check", false, "list NS sets but do not query the name servers directly")
	fs.StringVar(&o.nsPort, "ns-port", "53", "port used to query authoritative name servers")
	fs.StringVar(&o.format, "format", "text", "output format: text, json or csv")
	fs.StringVar(&o.output, "o", "", "write output to `file` instead of stdout")
	fs.BoolVar(&o.verbose, "verbose", false, "text output: also list clean addresses")
	fs.BoolVar(&o.exitZero, "exit-zero", false, "exit 0 even when problems are found")
	fs.StringVar(&o.generateZone, "generate-zone", "", "print a draft PTR zone for addresses without PTR, using `template` like {ip-dashed}.example.net.")
	fs.UintVar(&o.ttl, "ttl", 3600, "TTL for --generate-zone records")
	fs.BoolVar(&o.withForward, "with-forward", false, "with --generate-zone, also print the matching A/AAAA records")
	fs.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: ptr-audit [flags] TARGET...\n\n")
		fmt.Fprintf(stderr, "TARGET is an IPv4 address or prefix (expanded fully) or an IPv6 address.\n")
		fmt.Fprintf(stderr, "IPv6 prefixes need --sample-v6. Exit status: 0 clean, 1 problems found, 2 error.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	return fs
}

// parseArgs parses flags and positional targets in any order.
func parseArgs(fs *flag.FlagSet, o *options, args []string) error {
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		rest = fs.Args()
		if len(rest) == 0 {
			return nil
		}
		o.positionalArg = append(o.positionalArg, rest[0])
		rest = rest[1:]
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	fs := newFlagSet(&o, stderr)
	if err := parseArgs(fs, &o, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}
	if o.showVersion {
		fmt.Fprintf(stdout, "ptr-audit %s\n", version)
		return exitClean
	}
	code, err := audit(ctx, &o, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ptr-audit: %v\n", err)
		return exitError
	}
	return code
}

func audit(ctx context.Context, o *options, stdout, stderr io.Writer) (int, error) {
	switch o.format {
	case "text", "json", "csv":
	default:
		return 0, fmt.Errorf("unknown --format %q (want text, json or csv)", o.format)
	}
	if o.v6ZoneBits <= 0 || o.v6ZoneBits > 124 || o.v6ZoneBits%4 != 0 {
		return 0, fmt.Errorf("--v6-zone-len must be a multiple of 4 between 4 and 124, got %d", o.v6ZoneBits)
	}
	if o.ttl > 1<<31-1 {
		return 0, errors.New("--ttl is too large")
	}
	var tmpl *ptraudit.Template
	if o.generateZone != "" {
		t, err := ptraudit.ParseTemplate(o.generateZone)
		if err != nil {
			return 0, fmt.Errorf("--generate-zone: %w", err)
		}
		tmpl = t
	}
	hosts, err := parseHosts(o.v6Hosts)
	if err != nil {
		return 0, err
	}

	specs := append([]string(nil), o.positionalArg...)
	for _, f := range o.files {
		more, err := readTargetFile(f)
		if err != nil {
			return 0, err
		}
		specs = append(specs, more...)
	}
	if len(specs) == 0 {
		return 0, errors.New("no targets given (see -h)")
	}
	ips, err := ptraudit.ParseTargets(specs, ptraudit.TargetOptions{
		MaxAddresses: o.maxAddrs, SampleV6: o.sampleV6, V6Hosts: hosts,
	})
	if err != nil {
		return 0, err
	}
	if len(ips) == 0 {
		return 0, errors.New("targets expanded to no addresses")
	}

	servers, err := resolvers(o.resolvers)
	if err != nil {
		return 0, err
	}
	var patterns []string
	if !o.noDefaultGen {
		patterns = append(patterns, ptraudit.DefaultGenericPatterns...)
	}
	patterns = append(patterns, o.genericRE...)
	matcher, err := ptraudit.NewGenericMatcher(patterns, !o.noEmbeddedIP)
	if err != nil {
		return 0, err
	}

	limiter := ptraudit.NewLimiter(o.rate)
	defer limiter.Stop()
	auditor := &ptraudit.Auditor{
		Resolver: &ptraudit.Resolver{
			Servers: servers, Timeout: o.timeout, Retries: o.retries, TCP: o.tcp, Limiter: limiter,
		},
		ExpectSuffixes: o.suffixes,
		Generic:        matcher,
		Concurrency:    o.concurrency,
		NSPort:         o.nsPort,
		LameCheck:      !o.noLameCheck,
	}

	results := auditor.Run(ctx, ips)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}

	out := stdout
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		out = f
	}

	if tmpl != nil {
		n, err := ptraudit.GenerateZone(out, results, tmpl, ptraudit.ZoneOptions{
			TTL: uint32(o.ttl), V6ZoneBits: o.v6ZoneBits, WithForward: o.withForward,
		})
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(stderr, "ptr-audit: %d draft PTR record(s) for %d address(es)\n", n, len(results))
		return exitClean, nil
	}

	var zones []ptraudit.ZoneReport
	if !o.noDelegation {
		zones = auditor.CheckDelegations(ctx, ptraudit.ZonesFor(results, o.v6ZoneBits))
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
	}
	rep := ptraudit.NewReport(results, zones)
	switch o.format {
	case "json":
		err = rep.WriteJSON(out)
	case "csv":
		err = rep.WriteCSV(out)
	default:
		err = rep.WriteText(out, o.verbose)
	}
	if err != nil {
		return 0, err
	}
	if rep.Clean() || o.exitZero {
		return exitClean, nil
	}
	return exitFindings, nil
}

func parseHosts(s string) ([]uint64, error) {
	var out []uint64
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p)), "::")
		if p == "" {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(p, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("--v6-hosts: %q is not a hexadecimal interface identifier", p)
		}
		out = append(out, v)
	}
	return out, nil
}

func readTargetFile(path string) ([]string, error) {
	if path == "-" {
		return ptraudit.ReadTargets(os.Stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	specs, err := ptraudit.ReadTargets(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return specs, nil
}

func resolvers(given []string) ([]string, error) {
	if len(given) == 0 {
		cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil || len(cfg.Servers) == 0 {
			return nil, errors.New("no system resolver found; pass --resolver host[:port]")
		}
		for _, s := range cfg.Servers {
			given = append(given, net.JoinHostPort(s, cfg.Port))
		}
	}
	out := make([]string, 0, len(given))
	for _, g := range given {
		s, err := ptraudit.NormalizeServer(g)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
