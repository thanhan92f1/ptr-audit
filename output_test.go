package ptraudit

import (
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func sampleReport() *Report {
	results := []Result{
		{IP: netip.MustParseAddr("203.0.113.1"), ReverseName: "1.113.0.203.in-addr.arpa.", Status: StatusOK,
			PTRs: []PTRCheck{{Name: "mail.example.net.", Forward: []netip.Addr{netip.MustParseAddr("203.0.113.1")}, ForwardRcode: "NOERROR", Confirmed: true}}},
		{IP: netip.MustParseAddr("203.0.113.4"), ReverseName: "4.113.0.203.in-addr.arpa.", Status: StatusMismatch,
			PTRs: []PTRCheck{{Name: "web.example.net.", Forward: []netip.Addr{netip.MustParseAddr("203.0.113.99")}, ForwardRcode: "NOERROR"}}},
		{IP: netip.MustParseAddr("203.0.113.6"), ReverseName: "6.113.0.203.in-addr.arpa.", Status: StatusOK, Flags: []Flag{FlagGeneric},
			PTRs: []PTRCheck{{Name: "203-0-113-6.dyn.example.net.", ForwardRcode: "NOERROR", Confirmed: true, Generic: true, GenericReason: "contains the address as 203-0-113-6",
				Forward: []netip.Addr{netip.MustParseAddr("203.0.113.6")}}}},
		{IP: netip.MustParseAddr("203.0.113.2"), ReverseName: "2.113.0.203.in-addr.arpa.", Status: StatusNoPTR},
		{IP: netip.MustParseAddr("203.0.113.9"), ReverseName: "9.113.0.203.in-addr.arpa.", Status: StatusTimeout, Error: "timeout (192.0.2.53:53)"},
		{IP: netip.MustParseAddr("203.0.113.5"), ReverseName: "5.113.0.203.in-addr.arpa.", Status: StatusNXForward,
			PTRs: []PTRCheck{{Name: "gone.example.net.", ForwardRcode: "NXDOMAIN"}}},
	}
	zones := []ZoneReport{
		{Zone: "113.0.203.in-addr.arpa.", Kind: ZoneKindInAddr, Delegated: true, NS: []NSCheck{{Name: "ns1.example.net.", Status: NSOK}, {Name: "ns2.example.net.", Status: NSLame, Detail: "192.0.2.54: answered REFUSED"}}, Hints: []string{"lame delegation: ns2.example.net. 192.0.2.54: answered REFUSED"}},
		{Zone: "100.51.198.in-addr.arpa.", Kind: ZoneKindInAddr, EnclosingZone: "51.198.in-addr.arpa.", Hints: []string{"not delegated; covered by 51.198.in-addr.arpa."}},
	}
	return NewReport(results, zones)
}

func TestWriteJSON(t *testing.T) {
	rep := sampleReport()
	var b strings.Builder
	if err := rep.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal([]byte(b.String()), &back); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b.String())
	}
	if back.Summary.Total != 6 || back.Summary.ByStatus[StatusOK] != 2 || back.Summary.ByFlag[FlagGeneric] != 1 {
		t.Errorf("summary: %+v", back.Summary)
	}
	if back.Results[1].PTRs[0].Forward[0] != netip.MustParseAddr("203.0.113.99") {
		t.Errorf("forward address lost: %+v", back.Results[1])
	}
	if back.Zones[1].EnclosingZone != "51.198.in-addr.arpa." {
		t.Errorf("zones: %+v", back.Zones)
	}
	for _, key := range []string{`"status": "fcrdns-mismatch"`, `"reverse_name": "4.113.0.203.in-addr.arpa."`, `"generic_reason"`, `"by_status"`} {
		if !strings.Contains(b.String(), key) {
			t.Errorf("JSON lacks %s", key)
		}
	}
}

func TestWriteCSV(t *testing.T) {
	var b strings.Builder
	if err := sampleReport().WriteCSV(&b); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 {
		t.Fatalf("%d rows", len(rows))
	}
	if strings.Join(rows[0], ",") != strings.Join(CSVHeader, ",") {
		t.Errorf("header %v", rows[0])
	}
	if got := strings.Join(rows[2], "|"); got != "203.0.113.4|fcrdns-mismatch||web.example.net.|203.0.113.99|false||4.113.0.203.in-addr.arpa.|" {
		t.Errorf("mismatch row %q", got)
	}
	if rows[3][2] != "generic-name" || rows[5][8] != "timeout (192.0.2.53:53)" {
		t.Errorf("rows %v", rows)
	}
}

func TestWriteText(t *testing.T) {
	rep := sampleReport()
	var b strings.Builder
	if err := rep.WriteText(&b, false); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, w := range []string{
		"Checked 6 address(es) in 2 reverse zone(s).",
		"ADDRESS",
		"web.example.net. -> 203.0.113.99",
		"gone.example.net. -> NXDOMAIN",
		"[generic: contains the address as 203-0-113-6]",
		"timeout (192.0.2.53:53)",
		"fcrdns-mismatch",
		"generic-name (flag)",
		"113.0.203.in-addr.arpa. [in-addr] NS ns1.example.net. (ok), ns2.example.net. (lame)",
		"! lame delegation: ns2.example.net.",
		"100.51.198.in-addr.arpa. [in-addr] not delegated",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("text output lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "mail.example.net.") {
		t.Errorf("clean address listed without verbose:\n%s", out)
	}
	b.Reset()
	if err := rep.WriteText(&b, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "mail.example.net.") {
		t.Errorf("verbose output lacks the clean address")
	}
	if rep.Clean() {
		t.Error("report with problems reported clean")
	}
}

func TestReportClean(t *testing.T) {
	rep := NewReport([]Result{{IP: netip.MustParseAddr("203.0.113.1"), Status: StatusOK}}, []ZoneReport{{Zone: "113.0.203.in-addr.arpa.", Delegated: true}})
	if !rep.Clean() {
		t.Error("clean report not clean")
	}
	var b strings.Builder
	if err := rep.WriteText(&b, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "All addresses have a single forward-confirmed PTR record.") {
		t.Errorf("text: %s", b.String())
	}
	rep.Zones[0].Hints = []string{"only one name server"}
	if rep.Clean() {
		t.Error("zone hints ignored by Clean")
	}
}
