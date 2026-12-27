package ptraudit

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Report is the complete outcome of an audit run.
type Report struct {
	Summary Summary      `json:"summary"`
	Results []Result     `json:"results"`
	Zones   []ZoneReport `json:"zones,omitempty"`
}

// NewReport builds a report and its summary.
func NewReport(results []Result, zones []ZoneReport) *Report {
	return &Report{Summary: Summarize(results), Results: results, Zones: zones}
}

// Clean reports whether every address is ok without flags and no zone has
// hints or errors.
func (r *Report) Clean() bool {
	for i := range r.Results {
		if !r.Results[i].Clean() {
			return false
		}
	}
	for _, z := range r.Zones {
		if len(z.Hints) > 0 || z.Error != "" {
			return false
		}
	}
	return true
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// CSVHeader is the header row written by WriteCSV.
var CSVHeader = []string{"ip", "status", "flags", "ptr", "forward", "confirmed", "cname", "reverse_name", "error"}

// WriteCSV writes one row per address. Multiple PTR names and forward
// addresses are separated by spaces within a field.
func (r *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return err
	}
	for i := range r.Results {
		res := &r.Results[i]
		var names, fwd, conf []string
		for _, p := range res.PTRs {
			names = append(names, p.Name)
			conf = append(conf, fmt.Sprintf("%t", p.Confirmed))
			for _, a := range p.Forward {
				fwd = append(fwd, a.String())
			}
		}
		flags := make([]string, len(res.Flags))
		for j, f := range res.Flags {
			flags[j] = string(f)
		}
		row := []string{
			res.IP.String(), string(res.Status), strings.Join(flags, " "),
			strings.Join(names, " "), strings.Join(fwd, " "), strings.Join(conf, " "),
			res.CNAME, res.ReverseName, res.Error,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteText writes a human-readable summary. Clean addresses are listed
// only when verbose is set.
func (r *Report) WriteText(w io.Writer, verbose bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Checked %d address(es)", r.Summary.Total)
	if len(r.Zones) > 0 {
		fmt.Fprintf(&b, " in %d reverse zone(s)", len(r.Zones))
	}
	b.WriteString(".\n\n")

	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	shown := 0
	for i := range r.Results {
		res := &r.Results[i]
		if !verbose && res.Clean() {
			continue
		}
		if shown == 0 {
			fmt.Fprintln(tw, "ADDRESS\tSTATUS\tFLAGS\tDETAIL")
		}
		shown++
		flags := "-"
		if len(res.Flags) > 0 {
			fs := make([]string, len(res.Flags))
			for j, f := range res.Flags {
				fs[j] = string(f)
			}
			flags = strings.Join(fs, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", res.IP, res.Status, flags, detail(res))
	}
	if shown > 0 {
		_ = tw.Flush()
		b.WriteString("\n")
	} else {
		b.WriteString("All addresses have a single forward-confirmed PTR record.\n\n")
	}

	b.WriteString("Summary:\n")
	tw = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	for _, s := range Statuses {
		if n := r.Summary.ByStatus[s]; n > 0 {
			fmt.Fprintf(tw, "  %s\t%d\n", s, n)
		}
	}
	for _, f := range []Flag{FlagGeneric, FlagOutsideSuffix} {
		if n := r.Summary.ByFlag[f]; n > 0 {
			fmt.Fprintf(tw, "  %s (flag)\t%d\n", f, n)
		}
	}
	_ = tw.Flush()

	if len(r.Zones) > 0 {
		b.WriteString("\nReverse zones:\n")
		for _, z := range r.Zones {
			fmt.Fprintf(&b, "  %s [%s]", z.Zone, z.Kind)
			switch {
			case z.Error != "":
				fmt.Fprintf(&b, " error: %s\n", z.Error)
			case z.Delegated:
				names := make([]string, len(z.NS))
				for i, ns := range z.NS {
					names[i] = ns.Name
					if ns.Status != NSUnchecked {
						names[i] += " (" + ns.Status + ")"
					}
				}
				fmt.Fprintf(&b, " NS %s\n", strings.Join(names, ", "))
			default:
				b.WriteString(" not delegated\n")
			}
			for _, h := range z.Hints {
				fmt.Fprintf(&b, "    ! %s\n", h)
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func detail(res *Result) string {
	var parts []string
	for _, p := range res.PTRs {
		s := p.Name
		switch {
		case p.Error != "":
			s += " (" + p.Error + ")"
		case len(p.Forward) == 0 && p.ForwardRcode == "NOERROR":
			s += " -> no address records"
		case len(p.Forward) == 0 && p.ForwardRcode != "":
			s += " -> " + p.ForwardRcode
		case len(p.Forward) > 0 && !p.Confirmed:
			addrs := make([]string, len(p.Forward))
			for i, a := range p.Forward {
				addrs[i] = a.String()
			}
			s += " -> " + strings.Join(addrs, " ")
		}
		if p.Generic {
			s += " [generic: " + p.GenericReason + "]"
		}
		if p.OutsideSuffix {
			s += " [outside expected suffix]"
		}
		parts = append(parts, s)
	}
	if res.CNAME != "" {
		parts = append(parts, "via CNAME "+res.CNAME)
	}
	if len(parts) == 0 && res.Error != "" {
		parts = append(parts, res.Error)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}
