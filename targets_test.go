package ptraudit

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseTargetsIPv4(t *testing.T) {
	got, err := ParseTargets([]string{"203.0.113.0/30", " 203.0.113.2 ", "198.51.100.7", "::ffff:192.0.2.1", ""}, TargetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3", "198.51.100.7", "192.0.2.1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("[%d] = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestParseTargetsUnmasked(t *testing.T) {
	got, err := ParseTargets([]string{"203.0.113.77/31", "::ffff:198.51.100.9/127"}, TargetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[0].String() != "203.0.113.76" || got[3].String() != "198.51.100.9" {
		t.Errorf("got %v", got)
	}
}

func TestParseTargetsLimit(t *testing.T) {
	if _, err := ParseTargets([]string{"203.0.113.0/24"}, TargetOptions{MaxAddresses: 100}); err == nil {
		t.Error("expanding /24 with a limit of 100 should fail")
	}
	if _, err := ParseTargets([]string{"10.0.0.0/8"}, TargetOptions{}); err == nil {
		t.Error("expanding /8 should hit the default limit")
	}
	got, err := ParseTargets([]string{"203.0.113.0/24"}, TargetOptions{MaxAddresses: 256})
	if err != nil || len(got) != 256 {
		t.Errorf("exact limit: %d, %v", len(got), err)
	}
	if _, err := ParseTargets([]string{"203.0.113.0/24", "198.51.100.1"}, TargetOptions{MaxAddresses: 256}); err == nil {
		t.Error("one over the limit should fail")
	}
}

func TestParseTargetsIPv6(t *testing.T) {
	got, err := ParseTargets([]string{"2001:db8::25", "2001:DB8::25", "2001:db8::1"}, TargetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("duplicates not removed: %v", got)
	}
	_, err = ParseTargets([]string{"2001:db8::/64"}, TargetOptions{})
	if !errors.Is(err, ErrIPv6Prefix) {
		t.Errorf("IPv6 prefix without sampling: %v", err)
	}
}

func TestParseTargetsErrors(t *testing.T) {
	for _, s := range []string{"example.com", "203.0.113.0/33", "fe80::1%eth0", "203.0.113.300"} {
		if _, err := ParseTargets([]string{s}, TargetOptions{}); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestSampleV6(t *testing.T) {
	got := SampleV6(netip.MustParsePrefix("2001:db8::/48"), 4, []uint64{1})
	want := []string{"2001:db8::1", "2001:db8:0:4000::1", "2001:db8:0:8000::1", "2001:db8:0:c000::1"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	// Asking for more networks than exist returns each once.
	got = SampleV6(netip.MustParsePrefix("2001:db8:0:10::/62"), 100, []uint64{1, 0x25})
	if len(got) != 8 || got[1].String() != "2001:db8:0:10::25" || got[7].String() != "2001:db8:0:13::25" {
		t.Errorf("/62 sample: %v", got)
	}

	// A /64 is a single network.
	got = SampleV6(netip.MustParsePrefix("2001:db8:1:2::/64"), 5, []uint64{1})
	if len(got) != 1 || got[0].String() != "2001:db8:1:2::1" {
		t.Errorf("/64 sample: %v", got)
	}

	// Longer than /64: only identifiers inside the prefix.
	got = SampleV6(netip.MustParsePrefix("2001:db8:1:2::/120"), 5, []uint64{1, 0x100})
	if len(got) != 1 || got[0].String() != "2001:db8:1:2::1" {
		t.Errorf("/120 sample: %v", got)
	}

	got = SampleV6(netip.MustParsePrefix("::/0"), 2, []uint64{1})
	if len(got) != 2 || got[0].String() != "::1" || got[1].String() != "8000::1" {
		t.Errorf("/0 sample: %v", got)
	}

	if got := SampleV6(netip.MustParsePrefix("203.0.113.0/24"), 2, []uint64{1}); got != nil {
		t.Errorf("IPv4 prefix sampled: %v", got)
	}
}

func TestParseTargetsSampling(t *testing.T) {
	got, err := ParseTargets([]string{"2001:db8::/32"}, TargetOptions{SampleV6: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].String() != "2001:db8::1" {
		t.Errorf("got %v", got)
	}
	if _, err := ParseTargets([]string{"2001:db8::/32"}, TargetOptions{SampleV6: 3, MaxAddresses: 2}); err == nil {
		t.Error("sampling ignores the address limit")
	}
}

func TestReadTargets(t *testing.T) {
	in := "# ranges we operate\n203.0.113.0/28  # customer pool\n\n198.51.100.1, 198.51.100.2;2001:db8::25\n\t192.0.2.1\n"
	got, err := ReadTargets(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := "203.0.113.0/28 198.51.100.1 198.51.100.2 2001:db8::25 192.0.2.1"
	if strings.Join(got, " ") != want {
		t.Errorf("got %q, want %q", strings.Join(got, " "), want)
	}
}
