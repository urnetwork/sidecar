// Unnecessary retries stay charged even when only the final answer survives.
package harnessbench

import (
	"math"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A retained write depends on a shared read, not the failed write, unused read, or checks.
// The mentor, cached tokens and a whole failed run still count toward cost.
func TestPickerGoodputAttribution(t *testing.T) {
	usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 80, Write: 10, Read: 20, Output: 10}, ActiveMs: 250}
	record := RecordedRun{ElapsedMs: 5000, Passed: true, Kept: []string{"answer", "write"}, Calls: []RecordedCall{
		{Id: "read", Usage: usage, ToolMs: 150},
		{Id: "unused", Usage: usage},
		{Id: "retry", Usage: usage, Discarded: true},
		{Id: "check", Usage: usage, Check: true},
		{Id: "ask", Usage: usage, Question: true},
		{Id: "mentor", Usage: usage, Mentor: true, Consult: true},
		{Id: "write", Usage: usage, Depends: []string{"read", "retry", "check", "ask", "mentor"}, Excess: sidecar.PickerClasses{Read: 10}},
		{Id: "answer", Usage: usage, Depends: []string{"read", "write"}},
	}}
	counts, err := record.Attribute()
	if err != nil {
		t.Fatal(err)
	}
	expected := sidecar.PickerUseful{Tokens: sidecar.PickerClasses{Fresh: 240, Write: 30, Read: 50, Output: 30}, ActiveMs: 750, Calls: 3, ToolMs: 150}
	if counts.Useful != expected || counts.Mentor != usage || counts.Worker.Tokens.Read != 140 {
		t.Fatalf("unexpected attribution %+v", counts)
	}
	failed := record
	failed.Passed = false
	rates := sidecar.PickerReferenceRates(sidecar.PickerClasses{Fresh: 10, Output: 10}, 100000000)
	worker := sidecar.PickerPrice{NanoUsd: sidecar.PickerClasses{Fresh: 10, Write: 20, Read: 1, Output: 30}}
	mentor := sidecar.PickerPrice{NanoUsd: sidecar.PickerClasses{Fresh: 100, Write: 200, Read: 10, Output: 300}}
	score, err := Goodput(rates, worker, mentor, []RecordedRun{record, failed})
	if err != nil {
		t.Fatal(err)
	}
	charge := float64(2 * (7*1320 + 13200))
	if score.NanoUsdPerPass != charge || score.Success != 0.5 || math.Abs(score.Goodput-(350*10/charge)*(6130.0/10000)) > 1e-10 || math.Abs(score.Behavioral-(350.0/1920)*(900.0/10000)) > 1e-10 {
		t.Fatalf("unexpected score %+v", score)
	}
	record.Calls[0].Depends = []string{"answer"}
	if _, err := record.Attribute(); err == nil {
		t.Fatal("accepted cyclic record")
	}
}
