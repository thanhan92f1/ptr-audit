package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startServer runs a minimal DNS server: 192.0.2.1 has a forward-confirmed
// PTR, 192.0.2.2 has none.
func startServer(t *testing.T) string {
	t.Helper()
	records := map[string]string{
		"1.2.0.192.in-addr.arpa.|PTR": "1.2.0.192.in-addr.arpa. 300 IN PTR mail.example.com.",
		"mail.example.com.|A":         "mail.example.com. 300 IN A 192.0.2.1",
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if line, ok := records[strings.ToLower(q.Name)+"|"+dns.TypeToString[q.Qtype]]; ok {
			rr, err := dns.NewRR(line)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := runCLI("--version")
	if code != exitClean || !strings.HasPrefix(out, "ptr-audit ") {
		t.Errorf("--version: %d %q", code, out)
	}
	code, _, errOut := runCLI("-h")
	if code != exitClean || !strings.Contains(errOut, "Usage: ptr-audit") || !strings.Contains(errOut, "-generate-zone") {
		t.Errorf("-h: %d %q", code, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--resolver", "127.0.0.1:1"},
		{"--resolver", "127.0.0.1:1", "2001:db8::/48"},
		{"--resolver", "127.0.0.1:1", "--format", "xml", "192.0.2.1"},
		{"--resolver", "127.0.0.1:1", "--generate-zone", "static.example.com.", "192.0.2.1"},
		{"--resolver", "127.0.0.1:1", "--v6-zone-len", "50", "192.0.2.1"},
		{"--resolver", "127.0.0.1:1", "--v6-hosts", "zz", "192.0.2.1"},
		{"--resolver", "127.0.0.1:1", "--file", filepath.Join(t.TempDir(), "missing.txt")},
		{"--resolver", "127.0.0.1:1", "--generic-regex", "(", "192.0.2.1"},
		{"--no-such-flag"},
	}
	for _, args := range cases {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	addr := startServer(t)
	common := []string{"--resolver", addr, "--timeout", "500ms", "--retries", "0", "--rate", "0", "--no-delegation"}

	code, out, errOut := runCLI(append(common, "192.0.2.1", "--format", "json", "--expect-suffix", "example.com")...)
	if code != exitClean {
		t.Fatalf("clean address: exit %d, stderr %q, out %s", code, errOut, out)
	}
	var rep struct {
		Results []struct {
			IP     string `json:"ip"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	if len(rep.Results) != 1 || rep.Results[0].Status != "ok" {
		t.Errorf("results: %+v", rep.Results)
	}

	dir := t.TempDir()
	targets := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(targets, []byte("# test\n192.0.2.1\n192.0.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI(append(common, "--file", targets, "--format", "csv")...)
	if code != exitFindings {
		t.Errorf("missing PTR should exit %d, got %d", exitFindings, code)
	}
	if !strings.Contains(out, "192.0.2.2,no-ptr,") || !strings.HasPrefix(out, "ip,status,") {
		t.Errorf("csv: %s", out)
	}
	code, _, _ = runCLI(append(common, "--exit-zero", "192.0.2.2")...)
	if code != exitClean {
		t.Errorf("--exit-zero: exit %d", code)
	}

	zoneFile := filepath.Join(dir, "draft.zone")
	code, _, errOut = runCLI(append(common, "192.0.2.0/30", "--generate-zone", "{ip-dashed}.example.com.", "--with-forward", "-o", zoneFile)...)
	if code != exitClean {
		t.Fatalf("generate-zone: exit %d %q", code, errOut)
	}
	zone, err := os.ReadFile(zoneFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"2.2.0.192.in-addr.arpa.\tIN\tPTR\t192-0-2-2.example.com.",
		"0.2.0.192.in-addr.arpa.\tIN\tPTR\t192-0-2-0.example.com.",
		"192-0-2-3.example.com.\tIN\tA\t192.0.2.3",
	} {
		if !strings.Contains(string(zone), w) {
			t.Errorf("zone lacks %q:\n%s", w, zone)
		}
	}
	if strings.Contains(string(zone), "192-0-2-1.example.com.") {
		t.Errorf("address with a PTR got a draft record:\n%s", zone)
	}
	if !strings.Contains(errOut, "3 draft PTR record(s) for 4 address(es)") {
		t.Errorf("stderr: %q", errOut)
	}

	code, out, _ = runCLI(append(common, "192.0.2.2", "--verbose")...)
	if code != exitFindings || !strings.Contains(out, "no-ptr") {
		t.Errorf("text: %d %s", code, out)
	}
}

func TestParseHosts(t *testing.T) {
	got, err := parseHosts("1, ::25,0x100,")
	if err != nil || len(got) != 3 || got[0] != 1 || got[1] != 0x25 || got[2] != 0x100 {
		t.Errorf("got %v %v", got, err)
	}
}
