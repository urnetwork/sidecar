//go:build !ios_extension && !sidecar_http && !js

// Programs skill selection and delivery through the native reader.
package sidecar

import (
	"errors"
	"testing"
)

// The native reader returns the trusted Programs body wherever the release's set holds it, the default set included
// (QD-1869), and a tier allows it.
func TestHarnessReadsSelectedProgramsSkill(t *testing.T) {
	const request = `{"name":"sidecar-programs"}`
	want := testSkillReadFixture(t, "testdata/skill/sidecar-programs.md")
	legacy := DefaultSkillSettings()
	legacy.Installed, legacy.Tiers = nil, nil
	selected := DefaultSkillSettings()
	selected.Installed = append(selected.Installed, SkillProgramsName)
	withheld := DefaultSkillSettings()
	withheld.Installed = append(withheld.Installed, SkillProgramsName)
	withheld.NetworkTiers = []string{"free"}
	withheld.Tiers[SkillProgramsName] = []string{"team"}

	for _, test := range []struct {
		name      string
		settings  *SkillSettings
		available bool
	}{
		{name: "default selection", available: true},
		{name: "settings predating selection", settings: legacy, available: true},
		{name: "explicit selection", settings: selected, available: true},
		{name: "tier withholds", settings: withheld},
	} {
		read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: test.settings}, HarnessProfileLocal)
		got, err := read(request)
		if !test.available {
			if got != nil || !errors.Is(err, ErrSkillReadUnknown) {
				t.Errorf("%s returned result %t and error %v, want unknown skill", test.name, got != nil, err)
			}
			continue
		}
		if err != nil || got == nil || got.result == nil {
			t.Fatalf("%s did not return the Programs body, error %v", test.name, err)
		}
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Errorf("%s did not return the trusted Programs golden for the journal", test.name)
		}
	}
}
