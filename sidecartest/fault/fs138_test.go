//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// FS-138 on T2: the row under §22.8's rules by the gate's convention, then the registered refusal schedule and its
// twin, the whole export restored (fs138.go), and the lost holder's recovery past the export (fs138_recover.go), each
// on a fresh Net.

package fault

import (
	"testing"
)

func TestFs138(t *testing.T) {
	RunRow(t, "FS-138", "", nil)
}

func TestFs138ImportRefusesDamage(t *testing.T) {
	registration := Lookup("FS-138", "", TierT2)
	if registration == nil {
		t.Fatal("FS-138 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs138ExportRestores(t *testing.T) {
	RunTest(t, Fs138ExportRestores(nil), nil)
}

func TestFs138HolderRecovers(t *testing.T) {
	RunTest(t, Fs138HolderRecovers(nil), nil)
}

func TestFs138TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-138", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-138's refusal schedule names no twin")
	}
}
