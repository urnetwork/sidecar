//go:build !ios_extension && !sidecar_http

// The Mail area's explicit release selection and native reader.
package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The native dispatcher serves the trusted Mail body only for an explicitly selected and eligible release.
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
		{name: "default selection"},
		{name: "settings predating selection", settings: legacy},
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

// Every profile renders the same bounded Mail text, which names the two tools built into the native local Harness.
func TestMailSkillTextMatchesItsGolden(t *testing.T) {
	const path = "testdata/skill/sidecar-mail.md"
	golden, err := testSkillGoldenFiles.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultSidecarSettings()
	settings.Skill.Installed = append(settings.Skill.Installed, SkillMailName)
	set := SkillSet(settings)
	index := slices.IndexFunc(set, func(skill *SidecarSkill) bool { return skill.Name == SkillMailName })
	if index < 0 {
		t.Fatal("the selected Mail area is missing")
	}
	for _, profile := range SkillProfiles() {
		text, err := set[index].Text(profile, set)
		if err != nil || text != string(golden) {
			t.Fatalf("%s did not render the Mail golden, error %v", profile, err)
		}
		checkSkillTextBounds(t, SkillMailName, text, settings.Skill, settings.Skill.WordCounts[SkillMailName])
	}
	for _, name := range []string{HarnessToolMailList, HarnessToolMailRead} {
		spec := harnessToolSpecs[name]
		if spec == nil || !slices.Contains(spec.Profiles, HarnessProfileLocal) ||
			!strings.Contains(string(golden), "`"+name+"`") {
			t.Errorf("the Mail text or native local registry lacks %s", name)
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
				{name: "default selection"},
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
