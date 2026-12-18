//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
)

func TestHarnessReadsSelectedApprovalsSkill(t *testing.T) {
	const request = `{"name":"sidecar-approvals"}`
	want := testSkillReadFixture(t, "testdata/skill/sidecar-approvals.md")
	selected := DefaultSkillSettings()
	selected.Installed = append(selected.Installed, SkillApprovalsName)
	withheld := DefaultSkillSettings()
	withheld.Installed = append(withheld.Installed, SkillApprovalsName)
	withheld.NetworkTiers = []string{"free"}
	withheld.Tiers[SkillApprovalsName] = []string{"team"}

	for _, test := range []struct {
		name      string
		settings  *SkillSettings
		available bool
	}{
		{name: "default selection", available: true},
		{name: "explicit selection", settings: selected, available: true},
		{name: "tier withholds", settings: withheld},
	} {
		t.Logf("checking %s", test.name)
		read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: test.settings}, HarnessProfileLocal)
		got, err := read(request)
		if !test.available {
			if got != nil || !errors.Is(err, ErrSkillReadUnknown) {
				t.Errorf("for %s, want an unknown skill error, got result %t and error %v", test.name, got != nil, err)
			}
			continue
		}
		if err != nil || got == nil || got.result == nil {
			t.Errorf("for %s, skill_read returned no release text or an error: %v", test.name, err)
			continue
		}
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Errorf("for %s, want the trusted release text kept in the journal", test.name)
		}
	}
}
