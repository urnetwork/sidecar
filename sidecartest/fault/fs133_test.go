//go:build sidecar_testhooks

// FS-133 on T2: the registered case and its twin (fs133.go), each on a fresh Net.

package fault

import (
	"testing"
)

func TestFs133Rules(t *testing.T) {
	checkMigrationOneOrder(t, "FS-133")
}

func TestFs133Clashes(t *testing.T) {
	registration := Lookup("FS-133", "", TierT2)
	if registration == nil {
		t.Fatal("FS-133 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs133Answered(t *testing.T) {
	RunTest(t, Fs133Answered(nil), nil)
}

func TestFs133TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-133", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-133's refusal schedule names no twin")
	}
}
