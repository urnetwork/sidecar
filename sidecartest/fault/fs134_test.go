//go:build sidecar_testhooks

// FS-134 on T2: the registered case and its twin (fs134.go), each on a fresh Net.

package fault

import (
	"slices"
	"strings"
	"testing"
)

// The registered migration case and its twin each run fixed and then in that same order under the first seed.
func checkMigrationOneOrder(t *testing.T, row string) {
	t.Helper()
	registration := Lookup(row, "", TierT2)
	if registration == nil {
		t.Fatalf("%s has no T2 builder registered", row)
	}
	report := CheckRow(t.Context(), registration, nil)
	t.Log(report.String())
	if report.Failed() || report.Fixed == nil || report.Twin == nil {
		t.Fatalf("%s and its twin did not both pass the rules", row)
	}
	for _, explore := range []*ExploreReport{report.Explore, report.ExploreTwin} {
		if explore == nil || !explore.OneOrder || !slices.Equal(explore.Seeds, []int64{1}) || !strings.Contains(explore.String(), ExploreOneOrderText) {
			t.Fatalf("%s and its twin should each report the first seed alone", row)
		}
	}
}

func TestFs134Rules(t *testing.T) {
	checkMigrationOneOrder(t, "FS-134")
}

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
