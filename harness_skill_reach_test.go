//go:build !ios_extension && !sidecar_http && !js

// The approvals, private network, sharing and publishing area skills through the native reader. It stays off the js
// leg, as the reader's own Harness tests do, since the dispatch helper it uses is not built there.

package sidecar

import (
	"errors"
	"testing"
)

// The native dispatcher serves each area's trusted body only where the release selects it and a tier allows it, in
// the local and enclave profiles alike.
func TestHarnessReadsSelectedReachSkills(t *testing.T) {
	for _, area := range testSkillReachAreas {
		request := `{"name":"` + area.name + `"}`
		want := testSkillReadFixture(t, "testdata/skill/"+area.name+".md")
		selected := DefaultSkillSettings()
		selected.Installed = append(selected.Installed, area.name)
		withheld := DefaultSkillSettings()
		withheld.Installed = append(withheld.Installed, area.name)
		withheld.NetworkTiers = []string{"free"}
		withheld.Tiers[area.name] = []string{"team"}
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
						t.Errorf("%s in %s, %s: want an unknown skill error, got result %t and error %v", area.name,
							profile, test.name, got != nil, err)
					}
					continue
				}
				if err != nil || got == nil || got.result == nil {
					t.Errorf("%s in %s, %s: skill_read did not return the release body, error %v", area.name, profile,
						test.name, err)
					continue
				}
				if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
					t.Errorf("%s in %s, %s: want the trusted release body kept in the journal", area.name, profile,
						test.name)
				}
			}
		}
	}
}
