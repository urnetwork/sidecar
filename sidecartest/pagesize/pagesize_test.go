package pagesize

import (
	"strings"
	"testing"
)

// A record without its reason, or with a size nothing was measured beside, is no baseline.
func TestBaselineNeedsItsWholeMeasurement(t *testing.T) {
	rule := &Rule{MaxByteCount: 1102, StartRunCount: 5}
	measured := func() *Record {
		return &Record{
			Date: "2026-12-22", Go: "go1.27.5", Node: "v24.19.0", Reason: "a synthetic part was added",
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
		{change: func(record *Record) { record.Builds = nil }, want: "no measured stripped size"},
		{change: func(record *Record) { record.Build("full").UnstrippedByteCount = 0 }, want: "is no measurement"},
		{change: func(record *Record) { record.Build("full").StartMilliseconds = nil }, want: "is no measurement"},
		{change: func(record *Record) { record.Turn = nil }, want: "is no measurement"},
	} {
		record := measured()
		c.change(record)
		if findings := record.BaselineFindings(rule); len(findings) != 1 || !strings.Contains(findings[0], c.want) {
			t.Errorf("want one finding that says %q: %q", c.want, findings)
		}
	}
}

// Exactly the limit passes, and one byte past it fails.
func TestSizePassesUpToItsLimit(t *testing.T) {
	rule := &Rule{MaxByteCount: 200_000_000}
	if findings := rule.SizeFindings(200_000_000); len(findings) != 0 {
		t.Errorf("the limit itself: %q", findings)
	}
	if findings := rule.SizeFindings(200_000_001); len(findings) != 1 || !strings.Contains(findings[0], "is 200.000001 MB stripped and packed, over its limit of 200 MB") {
		t.Errorf("a byte past the limit: %q", findings)
	}
	if gate := GateByteCount(1001, 10); gate != 1102 {
		t.Errorf("1001 B plus 10%%, rounded up, is %d B", gate)
	}
}
