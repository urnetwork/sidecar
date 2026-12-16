//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-129's hints clause (fs129_hints.go), fixed on a fresh Net, as fs129_test.go runs the row's socket clauses: its
// exhaustive rules, RunRegisteredClause's explorer, every write's lost response and the child processes, are the
// review phase's, with the row's own.

package fault

import (
	"testing"
)

func TestFs129HintsReachTheDevice(t *testing.T) {
	registration := LookupClause("FS-129", "hints reach the device")
	if registration == nil {
		t.Fatal("FS-129 has no hints clause registered")
	}
	if registration != Fs129HintsReachTheDevice || registration.Case != "" || len(registration.Tiers) != 1 || registration.Tiers[0] != TierT2 {
		t.Fatalf("the hints clause registered as %s", registration)
	}
	RunTest(t, registration.Build(nil), nil)
}
