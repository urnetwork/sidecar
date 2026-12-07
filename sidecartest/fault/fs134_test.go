//go:build sidecar_testhooks

// FS-134 on T2: the registered case and its twin (fs134.go), each on a fresh Net.

package fault

import (
	"testing"
)

func TestFs134MergeLeavesBehind(t *testing.T) {
	registration := Lookup("FS-134", "", TierT2)
	if registration == nil {
		t.Fatal("FS-134 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs134NoneLeftBehind(t *testing.T) {
	RunTest(t, Fs134NoneLeftBehind(nil), nil)
}

func TestFs134TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-134", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-134's refusal schedule names no twin")
	}
}
