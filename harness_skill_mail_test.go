//go:build !ios_extension && !sidecar_http && !js

// The Mail, search and calendar areas through the native reader, whose test dispatcher the js leg does not build.
package sidecar

import (
	"errors"
	"testing"
)

// The native dispatcher serves the trusted Mail body wherever the release's set holds it, the default set included
// (QD-1869), and a tier allows it.
func TestHarnessReadsSelectedMailSkill(t *testing.T) {
	const request = `{"name":"sidecar-mail"}`
	want := testSkillReadFixture(t, "testdata/skill/sidecar-mail.md")
	legacy := DefaultSkillSettings()
	legacy.Installed, legacy.Tiers = nil, nil
	selected := DefaultSkillSettings()
	selected.Installed = append(selected.Installed, SkillMailName)
	withheld := DefaultSkillSettings()
	withheld.Installed = append(withheld.Installed, SkillMailName)
	withheld.NetworkTiers = []string{"free"}
	withheld.Tiers[SkillMailName] = []string{"team"}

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
				t.Errorf("for %s, want an unknown skill error, got result %t and error %v", test.name, got != nil, err)
			}
			continue
		}
		if err != nil || got == nil || got.result == nil {
			t.Errorf("for %s, skill_read did not return the release body, error %v", test.name, err)
			continue
		}
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Errorf("for %s, want the trusted Mail release body kept in the journal", test.name)
		}
	}
}

// The native dispatcher serves the search and calendar bodies, as it does Mail's, only where the release selects them
// and a tier allows them, each the trusted text of its golden, in the local and enclave profiles alike.
func TestHarnessReadsSelectedSearchAndCalendarSkills(t *testing.T) {
	for _, area := range []string{SkillSearchName, SkillCalendarName} {
		request := `{"name":"` + area + `"}`
		want := testSkillReadFixture(t, "testdata/skill/"+area+".md")
		selected := DefaultSkillSettings()
		selected.Installed = append(selected.Installed, area)
		withheld := DefaultSkillSettings()
		withheld.Installed = append(withheld.Installed, area)
		withheld.NetworkTiers = []string{"free"}
		withheld.Tiers[area] = []string{"team"}
		for _, profile := range []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave} {
			for _, test := range []struct {
				name      string
				settings  *SkillSettings
				available bool
			}{
				{name: "default selection", available: true},
				{name: "explicit selection", settings: selected, available: true},
				{name: "tier withholds", settings: withheld},
			} {
				read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: test.settings}, profile)
				got, err := read(request)
				if !test.available {
					if got != nil || !errors.Is(err, ErrSkillReadUnknown) {
						t.Errorf("%s in %s, %s: want an unknown skill error, got result %t and error %v", area, profile,
							test.name, got != nil, err)
					}
					continue
				}
				if err != nil || got == nil || got.result == nil {
					t.Errorf("%s in %s, %s: skill_read did not return the release body, error %v", area, profile, test.name, err)
					continue
				}
				if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
					t.Errorf("%s in %s, %s: want the trusted release body kept in the journal", area, profile, test.name)
				}
			}
		}
	}
}
