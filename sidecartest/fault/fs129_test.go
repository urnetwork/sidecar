//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-129's socket clauses at T2 (fs129.go): each registered case's schedule and its twin, fixed, each on a fresh Net.
// The case's own TestFs129 and TestFs129Forged, which call RunRow, wait for the row's other clauses and the review
// phase's exhaustive schedules, so the gate reads the row missing until then.

package fault

import (
	"testing"
)

func TestFs129SocketClauses(t *testing.T) {
	registration := Lookup("FS-129", "", TierT2)
	if registration == nil {
		t.Fatal("FS-129 has no T2 builder registered")
	}
	schedule := registration.Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-129's refusal schedule names no twin")
	}
	RunTest(t, schedule, nil)
}

func TestFs129SocketClausesTwin(t *testing.T) {
	RunTest(t, twinBuilder(Lookup("FS-129", "", TierT2).Build(nil))(nil), nil)
}

func TestFs129SocketForgedHolder(t *testing.T) {
	registration := Lookup("FS-129", "forged", TierT2)
	if registration == nil {
		t.Fatal("FS-129's forged case has no T2 builder registered")
	}
	schedule := registration.Build(nil)
	if schedule.Twin == nil || !schedule.Forged {
		t.Fatal("FS-129's forged schedule is not forged or names no twin")
	}
	RunTest(t, schedule, nil)
}

func TestFs129SocketForgedHolderTwin(t *testing.T) {
	RunTest(t, twinBuilder(Lookup("FS-129", "forged", TierT2).Build(nil))(nil), nil)
}
