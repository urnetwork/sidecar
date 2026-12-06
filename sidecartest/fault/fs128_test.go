//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// FS-128 on T2: the registered desktop case and its Pro twin (fs128.go), each on a fresh Net.

package fault

import (
	"testing"
)

func TestFs128IslandsEachTheirOwn(t *testing.T) {
	registration := Lookup("FS-128", "", TierT2)
	if registration == nil {
		t.Fatal("FS-128 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs128ProSharesOneStore(t *testing.T) {
	RunTest(t, Fs128ProSharesOneStore(nil), nil)
}

func TestFs128TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-128", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-128's refusal schedule names no twin")
	}
}
