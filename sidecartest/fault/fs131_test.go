//go:build sidecar_testhooks

// FS-131 on T2: the registered case and its twin (fs131.go), each on a fresh Net.

package fault

import (
	"testing"
)

func TestFs131AtTheCap(t *testing.T) {
	registration := Lookup("FS-131", "", TierT2)
	if registration == nil {
		t.Fatal("FS-131 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs131UnderTheCap(t *testing.T) {
	RunTest(t, Fs131UnderTheCap(nil), nil)
}

func TestFs131TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-131", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-131's refusal schedule names no twin")
	}
}
