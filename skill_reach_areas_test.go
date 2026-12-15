//go:build !ios_extension && !sidecar_http

// The approvals, private network, sharing and publishing area skills (DESIGN-COMPUTE §20.9's sidecar-approvals,
// sidecar-network, sidecar-sharing and sidecar-publish rows; DESIGN §16.6, §16.8, §17, §9, §13; DESIGN-COMPUTE §26):
// each in the set only where the settings carry it and a tier allows it, listed in the core's inventory only then, its
// text byte for byte its golden in every profile and within its bounds, and read by the native skill reader as the
// trusted release body. The tools each names are checked against the daemon's MCP catalog in the cli package
// (TestSkillReachToolsMatchTheMcpCatalog), which this package cannot import.

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The four areas and the line each adds to the core's inventory.
var testSkillReachAreas = []struct {
	name          string
	inventoryLine string
}{
	{name: SkillApprovalsName, inventoryLine: "- Read `sidecar-approvals` for outward actions and pending approvals.\n"},
	{
		name:          SkillNetworkName,
		inventoryLine: "- Read `sidecar-network` for private names and addresses, port forwards, subnet routes, and the listeners list.\n",
	},
	{
		name:          SkillSharingName,
		inventoryLine: "- Read `sidecar-sharing` for listening on a socket name and sharing files by link.\n",
	},
	{
		name:          SkillPublishName,
		inventoryLine: "- Read `sidecar-publish` for publishing a local web service on the TLS edge and its sign-in.\n",
	},
}

// Each area is in the set only where the settings name it, a network's tiers can withhold it, and the core lists it
// only when it is in the set.
func TestSkillReachAreasSelection(t *testing.T) {
	for _, area := range testSkillReachAreas {
		legacy := DefaultSidecarSettings()
		legacy.Skill.Installed, legacy.Skill.Tiers = nil, nil
		selected := DefaultSidecarSettings()
		selected.Skill.Installed = append(selected.Skill.Installed, area.name)
		selected.Skill.NetworkTiers = []string{"team"}
		selected.Skill.Tiers[area.name] = []string{"team"}
		withheld := DefaultSidecarSettings()
		withheld.Skill.Installed = append(withheld.Skill.Installed, area.name)
		withheld.Skill.NetworkTiers = []string{"free"}
		withheld.Skill.Tiers[area.name] = []string{"team"}
		unknownTiers := DefaultSidecarSettings()
		unknownTiers.Skill.Installed = append(unknownTiers.Skill.Installed, area.name)
		unknownTiers.Skill.Tiers[area.name] = []string{"team"}
		noTierRow := DefaultSidecarSettings()
		noTierRow.Skill.Installed = append(noTierRow.Skill.Installed, area.name)
		delete(noTierRow.Skill.Tiers, area.name)

		for _, test := range []struct {
			name     string
			settings *SidecarSettings
			selected bool
		}{
			{name: "no settings"},
			{name: "default settings", settings: DefaultSidecarSettings()},
			{name: "settings predating the set", settings: legacy},
			{name: "explicit selection", settings: selected, selected: true},
			{name: "a tier that withholds it", settings: withheld},
			{name: "no known tier and a tier rule", settings: unknownTiers},
			{name: "no tier row", settings: noTierRow},
		} {
			set := SkillSet(test.settings)
			if got := slices.Contains(testSkillNames(set), area.name); got != test.selected {
				t.Errorf("%s with %s: selected %t, want %t", area.name, test.name, got, test.selected)
			}
			for _, profile := range SkillProfiles() {
				core, err := SkillTextForSet(profile, set)
				if err != nil {
					t.Fatalf("%s with %s: rendering the core for %s returned %v", area.name, test.name, profile, err)
				}
				if listed := strings.Contains(core, area.inventoryLine); listed != test.selected {
					t.Errorf("%s with %s: the %s core lists it %t, want %t", area.name, test.name, profile, listed,
						test.selected)
				}
			}
		}
	}
}

// Each area renders the same text in every profile, its golden byte for byte, within its word, description and byte
// bounds, and the skill reader answers its body after the front matter.
func TestSkillReachAreaTextsMatchTheirGoldens(t *testing.T) {
	for _, area := range testSkillReachAreas {
		path := "testdata/skill/" + area.name + ".md"
		golden, err := testSkillGoldenFiles.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		settings := DefaultSidecarSettings()
		settings.Skill.Installed = append(settings.Skill.Installed, area.name)
		set := SkillSet(settings)
		index := slices.IndexFunc(set, func(skill *SidecarSkill) bool { return skill.Name == area.name })
		if index < 0 {
			t.Fatalf("the selected %s area is missing", area.name)
		}
		for _, profile := range SkillProfiles() {
			text, err := set[index].Text(profile, set)
			if err != nil || text != string(golden) {
				t.Fatalf("%s for %s did not render %s, error %v", area.name, profile, path, err)
			}
			checkSkillTextBounds(t, area.name, text, settings.Skill, settings.Skill.WordCounts[area.name])
			body, err := SkillRead(set, area.name, profile)
			if err != nil || body != testSkillReadFixture(t, path) {
				t.Errorf("reading %s for %s did not answer the body of %s, error %v", area.name, profile, path, err)
			}
		}
	}
}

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
				{name: "default selection"},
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

// The network skill tells a native Harness agent it has listeners_list and no bridge tools, and the sharing and
// publishing skills send it to the person or the terminal for socket and publish work: the Harness's registry must
// agree, so a later Harness bridge, socket or tls tool changes these texts with it.
func TestReachSkillsMatchTheHarnessRegistry(t *testing.T) {
	network := strings.Join(strings.Fields(testSkillReadFixture(t, "testdata/skill/"+SkillNetworkName+".md")), " ")
	if !strings.Contains(network, "a native Harness agent has `listeners_list` but no bridge tools") {
		t.Fatal("the network skill no longer says what a native Harness agent has")
	}
	spec := harnessToolSpecs[ListenersToolName]
	if spec == nil || !slices.Contains(spec.Profiles, HarnessProfileLocal) || !slices.Contains(spec.Profiles, HarnessProfileEnclave) {
		t.Errorf("the Harness does not register %s for both profiles", ListenersToolName)
	}
	for name := range harnessToolSpecs {
		for _, prefix := range []string{"bridge_", "socket_", "tls_"} {
			if strings.HasPrefix(name, prefix) {
				t.Errorf("the Harness registers %s, which the reach skills say a native agent lacks", name)
			}
		}
	}
}
