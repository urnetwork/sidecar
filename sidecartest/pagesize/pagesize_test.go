package pagesize

import (
	"strings"
	"testing"
)

// A record without its reason, with a size nothing was measured beside, or with a gate of another size sets none.
func TestBaselineNeedsItsWholeMeasurement(t *testing.T) {
	rule := &Rule{MaxByteCount: 1102, MarginPercent: 10, StartRunCount: 5}
	measured := func() *Record {
		return &Record{
			Date: "2026-12-22", Go: "go1.27.5", Node: "v24.19.0", Reason: "a synthetic part was added", GateMarginPercent: 10, GateByteCount: 1102,
			Builds: []*Build{{Name: "full", UnstrippedByteCount: 1200, StrippedByteCount: 1001, GvisorPackageCount: 1,
				StartMilliseconds: []float64{1, 2, 3, 4, 5}, BootLinearMemoryByteCount: 1}},
			Turn: &Turn{Measured: true, What: "a synthetic turn", LinearMemoryByteCount: 1},
		}
	}
	if findings := measured().BaselineFindings(rule); len(findings) != 0 {
		t.Fatalf("a whole measurement: %q", findings)
	}
	for _, c := range []struct {
		change func(*Record)
		want   string
	}{
		{change: func(record *Record) { record.Reason = " " }, want: "gives no reason"},
		{change: func(record *Record) { record.Date = "" }, want: "does not say when"},
		{change: func(record *Record) { record.GateMarginPercent = 12 }, want: "margin is 12%"},
		{change: func(record *Record) { record.Builds = nil }, want: "no measured stripped size"},
		{change: func(record *Record) { record.Build("full").UnstrippedByteCount = 0 }, want: "is no measurement"},
		{change: func(record *Record) { record.Build("full").StartMilliseconds = nil }, want: "is no measurement"},
		{change: func(record *Record) { record.Turn = nil }, want: "is no measurement"},
		{change: func(record *Record) { record.GateByteCount = 1100 }, want: "is 1102 B"},
	} {
		record := measured()
		c.change(record)
		if findings := record.BaselineFindings(rule); len(findings) != 1 || !strings.Contains(findings[0], c.want) {
			t.Errorf("want one finding that says %q: %q", c.want, findings)
		}
	}
}

// Exactly the gate passes, and one byte past it fails.
func TestSizePassesUpToItsGate(t *testing.T) {
	rule := &Rule{MaxByteCount: GateByteCount(1001, 10), MarginPercent: 10}
	if findings := rule.SizeFindings(1102); len(findings) != 0 {
		t.Errorf("the gate itself: %q", findings)
	}
	if findings := rule.SizeFindings(1103); len(findings) != 1 || !strings.Contains(findings[0], "1103 B stripped, over its 1102 B gate") {
		t.Errorf("a byte past the gate: %q", findings)
	}
}
