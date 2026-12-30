//go:build !ios_extension && !sidecar_http

// The enclaves' area skill (DESIGN-COMPUTE §20.9's sidecar-enclaves row, §11, owner decision 817): selected by default
// and where the settings carry it, while a tier allows it, listed in the core's inventory only then, its rendering its
// SKILL.md and golden for every profile, and its words §11's rules, naming no enclave control the release does not
// register, but for a browser's.

package sidecar

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The line the core's inventory carries for the area.
const testSkillEnclavesInventoryLine = "- Read `sidecar-enclaves` to run something away from this computer.\n"

// The release carries the area by default (QD-1869) and wherever the settings name it, and a network's tiers can
// withhold it.
func TestSkillEnclavesSelection(t *testing.T) {
	legacy := DefaultSidecarSettings()
	legacy.Skill.Installed, legacy.Skill.Tiers = nil, nil
	selected := DefaultSidecarSettings()
	selected.Skill.Installed = append(selected.Skill.Installed, SkillEnclavesName)
	selected.Skill.NetworkTiers = []string{"team"}
	selected.Skill.Tiers[SkillEnclavesName] = []string{"team"}
	everyTier := DefaultSidecarSettings()
	everyTier.Skill.Installed = append(everyTier.Skill.Installed, SkillEnclavesName)
	withheld := DefaultSidecarSettings()
	withheld.Skill.Installed = append(withheld.Skill.Installed, SkillEnclavesName)
	withheld.Skill.NetworkTiers = []string{"free"}
	withheld.Skill.Tiers[SkillEnclavesName] = []string{"team"}
	unknownTiers := DefaultSidecarSettings()
	unknownTiers.Skill.Installed = append(unknownTiers.Skill.Installed, SkillEnclavesName)
	unknownTiers.Skill.Tiers[SkillEnclavesName] = []string{"team"}
	noRow := DefaultSidecarSettings()
	noRow.Skill.Installed = append(noRow.Skill.Installed, SkillEnclavesName)
	delete(noRow.Skill.Tiers, SkillEnclavesName)

	for _, test := range []struct {
		name     string
		settings *SidecarSettings
		selected bool
	}{
		{name: "no settings", selected: true},
		{name: "default settings", settings: DefaultSidecarSettings(), selected: true},
		{name: "settings predating the set", settings: legacy, selected: true},
		{name: "explicit selection", settings: selected, selected: true},
		{name: "explicit selection with no known tier", settings: everyTier, selected: true},
		{name: "a tier that withholds it", settings: withheld},
		{name: "no known tier and a tier rule", settings: unknownTiers},
		{name: "no tier row", settings: noRow},
	} {
		set := SkillSet(test.settings)
		if got := slices.Contains(testSkillNames(set), SkillEnclavesName); got != test.selected {
			t.Errorf("%s: selected %t, want %t", test.name, got, test.selected)
		}
		for _, profile := range SkillProfiles() {
			core, err := SkillTextForSet(profile, set)
			if err != nil {
				t.Fatalf("%s: rendering the core for %s: %v", test.name, profile, err)
			}
			if got := strings.Contains(core, testSkillEnclavesInventoryLine); got != test.selected {
				t.Errorf("%s: the %s core lists the area %t, want %t", test.name, profile, got, test.selected)
			}
		}
	}
}

// What a reader of the set gets for the area is its golden's bytes in every profile: the area has no profile sections.
func TestSkillEnclavesRenderingIsItsGolden(t *testing.T) {
	set := SkillSet(testAllEmbeddedSkillSettings())
	index := slices.IndexFunc(set, func(skill *SidecarSkill) bool { return skill.Name == SkillEnclavesName })
	if index < 0 {
		t.Fatal("the area is not in the set of every embedded skill")
	}
	golden, err := testSkillGoldenFiles.ReadFile("testdata/skill/" + SkillEnclavesName + ".md")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range SkillProfiles() {
		text, err := set[index].Text(profile, set)
		if err != nil || text != string(golden) {
			t.Errorf("the %s rendering differs from its golden (%v)", profile, err)
		}
	}
}

func TestEnclaveSkillSource(t *testing.T) {
	source, err := testSkillSourceFiles.ReadFile("skill/sidecar-enclaves/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	golden, err := testSkillGoldenFiles.ReadFile("testdata/skill/sidecar-enclaves.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(source) != string(golden) {
		t.Error("the enclave skill differs from its golden")
	}
	text, opened := strings.CutPrefix(string(source), "---\n")
	frontMatter, body, closed := strings.Cut(text, "\n---\n")
	name, descriptionLine, separated := strings.Cut(frontMatter, "\n")
	description, described := strings.CutPrefix(descriptionLine, "description: ")
	if !opened || !closed || !separated || !described || name != "name: sidecar-enclaves" {
		t.Fatal("the enclave skill needs its directory name and description in the front matter")
	}
	if count := utf8.RuneCountInString(description); count == 0 || 300 < count {
		t.Errorf("the enclave skill description holds %d characters, want 1 to 300", count)
	}
	words := strings.Fields(body)
	if count := len(words); count == 0 || 500 < count {
		t.Errorf("the enclave skill body holds %d words, want 1 to 500", count)
	}
	if 8000 < len(body) {
		t.Errorf("the enclave skill body holds %d bytes, want at most 8000", len(body))
	}
	prose := strings.Join(words, " ")
	for _, rule := range []string{
		"blocks outbound SSH on port 22",
		"count as reaching out even with egress `none`",
		"A run that reads private data cannot use container command, file or git tools.",
		"A run that has used the container cannot read private data or accept an answer marked private.",
		"Only the person can approve a crossing.",
		"ask the person for release by reference alone",
		"all within the current Harness.",
		"A tainted run needs the person's confirmation to stop an agent it did not launch.",
		"Treat a missing or refused control as unavailable.",
		"a tainted run's prompt into an enclave that reaches out waits for approval.",
		"create, start or delete a provider-managed enclave requires the person's approval",
		"Leave a stop from a tainted run to the person.",
		"The network indexer's lifecycle belongs to authorized people.",
		"The person manages a customer-cloud enclave's lifecycle in their own cloud account.",
		"`enclave_create` and `enclave_start` ask them to approve the machine and its price.",
		"A command ends at its timeout, at most 24 hours, and when this device disconnects.",
	} {
		if !strings.Contains(prose, rule) {
			t.Errorf("the enclave skill is missing %q", rule)
		}
	}
	absent := []string{}
	for _, tool := range []string{
		HarnessToolAgentLaunch, HarnessToolAgentPrompt, HarnessToolAgentWait, HarnessToolAgentStop,
		"enclave_list", "enclave_create", "enclave_start", "ssh_exec",
	} {
		if !strings.Contains(body, "`"+tool+"`") {
			t.Errorf("the enclave skill is missing the local Harness tool %q", tool)
		}
		if !HarnessToolRegistered(tool) {
			absent = append(absent, tool)
		}
	}
	// a Harness in a browser has no SSH, and of the browsers' builds the page's alone has the tools for enclaves, all of
	// them (TestPageHasTheToolsForEnclavesAndSpending) or none: there the skill's reader goes by its rule on a missing
	// control
	want := []string{}
	if runtime.GOOS == "js" {
		want = []string{"ssh_exec"}
		if !HarnessToolRegistered("enclave_stop") {
			want = []string{"enclave_list", "enclave_create", "enclave_start", "ssh_exec"}
		}
	}
	if !slices.Equal(absent, want) {
		t.Errorf("the Harness does not register %v, which the enclave skill names, want %v", absent, want)
	}
	// what the skill's 24 hours are
	if limit := DefaultHarnessSettings().BashMaxTimeout; limit != 24*time.Hour {
		t.Errorf("a command's longest timeout is %s, and the enclave skill says 24 hours", limit)
	}
	// left to the person, or not registered for every session
	for _, unavailable := range []string{"harness_list", "enclave_status", "enclave_stop", "enclave_delete", "`ur enclave"} {
		if strings.Contains(body, unavailable) {
			t.Errorf("the enclave skill names an unavailable control: %q", unavailable)
		}
	}
	if strings.Contains(body, "```") {
		t.Error("the enclave skill contains a fenced command example")
	}
}

func TestEnclaveSkillCoreRetainsBeingManaged(t *testing.T) {
	for _, profile := range []SkillProfile{SkillProfileEnclave, SkillProfileManaging, SkillProfileInstalledEnclave} {
		core, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(core, "- being managed:") || !strings.Contains(core, "Nothing on the link approves anything for you.") {
			t.Errorf("the %s core needs the being-managed and approval instructions before any area skill is read", profile)
		}
	}
}
