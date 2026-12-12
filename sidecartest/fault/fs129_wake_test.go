//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-129's wakes clause (fs129_wake.go), fixed on a fresh Net, as fs129_hints_test.go runs the hints clause: its
// exhaustive rules, RunRegisteredClause's explorer, every write's lost response and the child processes, are the review
// phase's, with the row's own, and so is the case's own TestFs129Wakes, which calls RunRow.

package fault

import (
	"testing"
)

func TestFs129WakesSleepingPhone(t *testing.T) {
	registration := LookupClause("FS-129", "sleeping phone")
	if registration == nil {
		t.Fatal("FS-129 has no wakes clause registered")
	}
	if registration != Fs129WakesSleepingPhone || registration.Case != "wakes" || len(registration.Tiers) != 1 || registration.Tiers[0] != TierT2 {
		t.Fatalf("the wakes clause registered as %s", registration)
	}
	if name := GateClauseT2TestName(registration); name != t.Name() {
		t.Fatalf("the gate names the clause's test %s", name)
	}
	RunTest(t, registration.Build(nil), nil)
}
