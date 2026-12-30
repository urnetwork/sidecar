//go:build !ios_extension && !sidecar_http

// The sidecar skill's text (§20.9): each profile's rendering within its word bound, its front matter the Agent Skills
// format's, each profile holding exactly its lines, the tools named by their real names, nothing for the team
// directory, and each rendering byte for byte its golden under testdata/skill/; and each embedded skill in the
// directory its name gives.

package sidecar

import (
	"crypto/sha256"
	"embed"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

//go:embed testdata/skill
var testSkillGoldenFiles embed.FS

// The skills' sources as the tree holds them, each skill a directory.
//
//go:embed skill
var testSkillSourceFiles embed.FS

// Each skill the package embeds has one name in three places (§20.9's "a name equal to its directory", owner decision
// 818): its directory under skill/, its front matter's name and its constant, the embedded text being that directory's
// SKILL.md. skill/ holds no other directory, so no skill keeps a name the package does not answer to, and the old
// names have no alias.
func TestSkillDirectoryIsItsName(t *testing.T) {
	entries, err := testSkillSourceFiles.ReadDir("skill")
	if err != nil {
		t.Fatal(err)
	}
	directories := []string{}
	for _, entry := range entries {
		if !entry.IsDir() {
			t.Errorf("skill/%s is not a skill's directory", entry.Name())
			continue
		}
		directories = append(directories, entry.Name())
	}
	embedded := make([]string, 0, len(sidecarSkills()))
	for _, skill := range sidecarSkills() {
		embedded = append(embedded, skill.Name)
		source, err := testSkillSourceFiles.ReadFile(path.Join("skill", skill.Name, "SKILL.md"))
		if err != nil || string(source) != skill.source {
			t.Errorf("%s: the embedded text differs from its SKILL.md: %v", skill.Name, err)
		}
	}
	slices.Sort(embedded)
	if !slices.Equal(directories, embedded) {
		t.Fatalf("skill/ holds %q, the embedded skills %q", directories, embedded)
	}
}

func checkSkillTextBounds(t *testing.T, name, text string, settings *SkillSettings, wordsMax int) {
	t.Helper()
	text, hasFrontMatter := strings.CutPrefix(text, "---\n")
	frontMatter, body, closedFrontMatter := strings.Cut(text, "\n---\n")
	if !hasFrontMatter || !closedFrontMatter {
		t.Fatal("missing skill front matter")
	}
	var metadata struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(frontMatter), &metadata); err != nil || metadata.Name != name {
		t.Fatalf("%s: invalid front matter (%+v): %v", name, metadata, err)
	}
	if chars := utf8.RuneCountInString(metadata.Description); chars == 0 || chars > settings.DescriptionCharCount {
		t.Errorf("%s: description has %d characters, maximum %d", name, chars, settings.DescriptionCharCount)
	}
	if words := skillTextWordCount(body); words == 0 || words > wordsMax {
		t.Errorf("%s: body has %d words, maximum %d", name, words, wordsMax)
	}
	if len(body) > settings.TextBodyByteCount {
		t.Errorf("%s: body has %d bytes, maximum %d", name, len(body), settings.TextBodyByteCount)
	}
}

// Every skill of the whole set, the core in every profile with the whole inventory, holds its own word cap: the core's
// area lines are in their area skills (QD-1869), so no profile needs a bound of its own.
func TestSkillWordCountPerProfile(t *testing.T) {
	settings := testAllEmbeddedSkillSettings()
	set := SkillSet(settings)
	for _, skill := range set {
		wordsMax := settings.Skill.WordCounts[skill.Name]
		if wordsMax <= 0 {
			t.Fatalf("%s has no word cap", skill.Name)
		}
		for _, profile := range SkillProfiles() {
			text, err := skill.Text(profile, set)
			if err != nil {
				t.Fatalf("rendering %s for %s returned %v", skill.Name, profile, err)
			}
			t.Logf("checking the bounds of %s for %s", skill.Name, profile)
			checkSkillTextBounds(t, skill.Name, text, settings.Skill, wordsMax)
		}
	}
	if _, err := SkillTextForSet("everything", set); !errors.Is(err, ErrSkillProfileUnknown) {
		t.Fatalf("a profile that is none: %v", err)
	}
}

// Each skill's description, as the Harness's list section names it (SidecarSkill.Description), is the one YAML reads
// from its front matter.
func TestSkillDescriptionsReadAsYaml(t *testing.T) {
	for _, skill := range sidecarSkills() {
		text, _ := strings.CutPrefix(skill.source, "---\n")
		front, _, _ := strings.Cut(text, "\n---\n")
		var metadata struct {
			Description string `yaml:"description"`
		}
		if err := yaml.Unmarshal([]byte(front), &metadata); err != nil {
			t.Fatal(err)
		}
		description, err := skill.Description()
		if err != nil || description != metadata.Description {
			t.Errorf("%s: description %q (%v), YAML reads %q", skill.Name, description, err, metadata.Description)
		}
	}
	for _, front := range []string{
		"name: x\ndescription: |\n  literal block",
		"name: x\ndescription: 'quoted'",
		"name: x\ndescription: a: b",
		"name: x\ndescription:",
		"name: x",
	} {
		planted := &SidecarSkill{Name: "planted", source: "---\n" + front + "\n---\nbody\n"}
		if description, err := planted.Description(); !errors.Is(err, errSkillDescription) {
			t.Errorf("%q read as %q (%v)", front, description, err)
		}
	}
}

// §20.9's core holds at most 800 words in every profile, its inventory of the whole set included (HARNESS-818 T29).
func TestCoreSkillAtMost800(t *testing.T) {
	settings := testAllEmbeddedSkillSettings()
	if cap := settings.Skill.WordCounts[SkillName]; cap != 800 {
		t.Fatalf("the core's cap is %d words, §20.9's is 800", cap)
	}
	for _, set := range [][]*SidecarSkill{nil, SkillSet(nil), SkillSet(settings)} {
		for _, profile := range SkillProfiles() {
			text, err := SkillTextForSet(profile, set)
			if err != nil {
				t.Fatal(err)
			}
			_, body, _ := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n")
			if words := skillTextWordCount(body); 800 < words {
				t.Errorf("%s with %d skills: %d words", profile, len(set), words)
			}
		}
	}
}

func TestSkillFrontMatter(t *testing.T) {
	set := SkillSet(nil)
	for _, profile := range SkillProfiles() {
		text, err := SkillTextForSet(profile, set)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(text, "\n")
		if lines[0] != "---" || lines[1] != "name: "+SkillName || !strings.HasPrefix(lines[2], "description: ") {
			t.Fatalf("%s: front matter %q", profile, lines[:3])
		}
		if strings.Contains(text, skillProfileMarkerPrefix) {
			t.Fatalf("%s: a marker line rendered", profile)
		}
	}
}

// Each profile holds exactly the lines §20.9 gives it, every tool by its real name, and nothing that mirrors a
// summary into the team directory.
func TestSkillProfilesHoldTheirLines(t *testing.T) {
	set := SkillSet(nil)
	// the area lines HARNESS-818 T26, T28 and T29 moved into their area skills are in no profile
	lines := map[string][]SkillProfile{
		"- managing harnesses:": {SkillProfileLocal, SkillProfileManaging},
		"- being managed:":      {SkillProfileEnclave, SkillProfileManaging, SkillProfileInstalledEnclave},
		"- arithmetic,":         {SkillProfileInstalled, SkillProfileInstalledEnclave},
		"- who you are:":        SkillProfiles(),
		"- inbox:":              SkillProfiles(),
		"- disclosures:":        SkillProfiles(),
		"- For any task with three or more steps, call work_plan": {SkillProfileLocal, SkillProfileEnclave, SkillProfileManaging},
		"- outbound from an enclave:":                             nil,
		"- your member's data in an enclave":                      nil,
		"- web search":                                            nil,
		"- mail and calendar":                                     nil,
		"- connected services":                                    nil,
	}
	for line, profiles := range lines {
		for _, profile := range SkillProfiles() {
			text, err := SkillTextForSet(profile, set)
			if err != nil {
				t.Fatal(err)
			}
			want := false
			for _, holding := range profiles {
				want = want || holding == profile
			}
			if strings.Contains(text, "\n"+line) != want {
				t.Errorf("%s holds %q: %t", profile, line, !want)
			}
		}
	}
	local, err := SkillTextForSet(SkillProfileLocal, set)
	if err != nil {
		t.Fatal(err)
	}
	managing, err := SkillTextForSet(SkillProfileManaging, set)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"agent_register", "agent_list", "agent_find", "agent_send", "agent_broadcast", "agent_summary",
		"agent_close", "agent_launch", "agent_prompt", "agent_wait", "agent_stop", "record_query", "work_plan"} {
		if !strings.Contains(local+managing, tool) {
			t.Errorf("no rendering names %s", tool)
		}
	}
	// the area skills name these now, and the core names none (harness_list is no tool of this release)
	for _, tool := range []string{"web_search", "connections_list", "service_call", "connection_request", "mail_read", "harness_list"} {
		if strings.Contains(local+managing, tool) {
			t.Errorf("the core still names %s", tool)
		}
	}
	if !strings.Contains(local, "never copy them into the team directory") {
		t.Fatal("the text does not keep summaries out of the team directory (Q-SKILL-5)")
	}
}

// SkillText is the core with no inventory, the Harness's first section, whose area list is skill_read's own section
// (harness_tool_skill.go); SkillTextSha256 hashes those bytes.
func TestSkillTextIsTheCoreWithoutInventory(t *testing.T) {
	for _, profile := range SkillProfiles() {
		text, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		bare, err := SkillTextForSet(profile, nil)
		if err != nil || text != bare {
			t.Errorf("%s: SkillText differs from the core with no inventory (%v)", profile, err)
		}
		if strings.Contains(text, "- Read `sidecar-") {
			t.Errorf("%s: SkillText lists a skill", profile)
		}
		hash, err := SkillTextSha256(profile)
		if err != nil || hash != sha256.Sum256([]byte(text)) {
			t.Errorf("%s: the hash is not the rendering's (%v)", profile, err)
		}
	}
	if _, err := SkillText("everything"); !errors.Is(err, ErrSkillProfileUnknown) {
		t.Fatalf("a profile that is none: %v", err)
	}
}

// Each rendering is its golden's bytes; SIDECAR_REGENERATE_SKILL_GOLDENS=1 rewrites them in the worktree.
func TestSkillTextGoldens(t *testing.T) {
	checkGolden := func(name, text string) {
		t.Helper()
		path := "testdata/skill/" + name + ".md"
		if os.Getenv("SIDECAR_REGENERATE_SKILL_GOLDENS") == "1" {
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		golden, err := testSkillGoldenFiles.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(golden) != text {
			t.Errorf("rendered bytes differ from %s", path)
		}
	}
	set := SkillSet(nil)
	for _, skill := range set {
		profiles := []SkillProfile{SkillProfileInstalled}
		if skill.Name == SkillName {
			profiles = SkillProfiles()
		}
		for _, profile := range profiles {
			text, err := skill.Text(profile, set)
			if err != nil {
				t.Fatal(err)
			}
			name := skill.Name
			if skill.Name == SkillName {
				name += "." + string(profile)
			}
			checkGolden(name, text)
		}
	}
}
