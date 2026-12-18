//go:build !ios_extension && !sidecar_http && !js

// Enclaves skill selection and delivery through the native reader, whose test dispatcher the js leg does not build.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The native reader offers the embedded Enclaves skill to an eligible Harness whose set holds it, as the default set
// does (QD-1869).
func TestHarnessReadsSelectedEnclavesSkill(t *testing.T) {
	const request = `{"name":"sidecar-enclaves"}`
	want := testSkillReadFixture(t, "testdata/skill/sidecar-enclaves.md")
	legacy := DefaultSkillSettings()
	legacy.Installed, legacy.Tiers = nil, nil
	selected := DefaultSkillSettings()
	selected.Installed = append(selected.Installed, SkillEnclavesName)
	withheld := DefaultSkillSettings()
	withheld.Installed = append(withheld.Installed, SkillEnclavesName)
	withheld.NetworkTiers = []string{"free"}
	withheld.Tiers[SkillEnclavesName] = []string{"team"}

	for _, test := range []struct {
		name      string
		profile   HarnessProfile
		settings  *SkillSettings
		available bool
	}{
		{name: "default selection", profile: HarnessProfileLocal, available: true},
		{name: "settings predating selection", profile: HarnessProfileLocal, settings: legacy, available: true},
		{name: "explicit local selection", profile: HarnessProfileLocal, settings: selected, available: true},
		{name: "explicit enclave selection", profile: HarnessProfileEnclave, settings: selected, available: true},
		{name: "tier withholds", profile: HarnessProfileEnclave, settings: withheld},
	} {
		read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: test.settings}, test.profile)
		core, err := read(`{"name":"sidecar"}`)
		if err != nil || core == nil || core.result == nil {
			t.Fatalf("%s could not read the core, error %v", test.name, err)
		}
		if strings.Contains(core.result.Text, "- Read `sidecar-enclaves` ") != test.available {
			t.Errorf("%s Enclaves inventory visibility differs from the selected skills", test.name)
		}
		got, err := read(request)
		if !test.available {
			if got != nil || !errors.Is(err, ErrSkillReadUnknown) {
				t.Errorf("%s returned result %t and error %v, want unknown skill", test.name, got != nil, err)
			}
			continue
		}
		if err != nil || got == nil || got.result == nil {
			t.Fatalf("%s could not read the Enclaves body, error %v", test.name, err)
		}
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Errorf("%s did not return the trusted Enclaves golden for the journal", test.name)
		}
	}
}
