//go:build !ios_extension && !sidecar_http

// The sidecar skill's text (§20.9): each profile's rendering within its word bound, its front matter the Agent Skills
// format's, each profile holding exactly its lines, the tools named by their real names, nothing for the team
// directory, and each rendering byte for byte its golden under testdata/skill/; and each embedded skill in the
// directory its name gives.

package sidecar

import (
	"embed"
	"errors"
	"fmt"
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
	embedded := make([]string, 0, len(sidecarSkills))
	for _, skill := range sidecarSkills {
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
	if harnessSupportSkill.Name != SupportSkillName || harnessSupportSkill.Text != SupportSkillText() {
		t.Errorf("the Harness lists the support skill as %q", harnessSupportSkill.Name)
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
			cap := wordsMax
			if skill.Name == SkillName && profile != SkillProfileInstalled {
				cap = settings.Skill.TextWordCount
			}
			t.Logf("checking the bounds of %s for %s", skill.Name, profile)
			checkSkillTextBounds(t, skill.Name, text, settings.Skill, cap)
		}
	}
	if _, err := SkillTextForSet("everything", set); !errors.Is(err, ErrSkillProfileUnknown) {
		t.Fatalf("a profile that is none: %v", err)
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
	lines := map[string][]SkillProfile{
		"- managing harnesses:":       {SkillProfileLocal, SkillProfileManaging},
		"- being managed:":            {SkillProfileEnclave, SkillProfileManaging, SkillProfileInstalledEnclave},
		"- outbound from an enclave:": {SkillProfileEnclave, SkillProfileManaging, SkillProfileInstalledEnclave},
		"- who you are:":              SkillProfiles(),
		"- inbox:":                    SkillProfiles(),
		"- For any task with three or more steps, call work_plan": {SkillProfileLocal, SkillProfileEnclave, SkillProfileManaging},
		"- web search, where your tools include web_search:":      SkillProfiles(),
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
		"agent_close", "agent_launch", "agent_prompt", "agent_wait", "agent_stop", "web_search",
		"connections_list", "service_call", "record_query", "mail_read", "work_plan"} {
		if !strings.Contains(local+managing, tool) {
			t.Errorf("no rendering names %s", tool)
		}
	}
	if !strings.Contains(local, "never copy them into the team directory") {
		t.Fatal("the text does not keep summaries out of the team directory (Q-SKILL-5)")
	}
}

// The prior renderings are still the inputs to existing Harness callers and installer seals.
func TestLegacySkillTextKeepsItsBytes(t *testing.T) {
	wantHashes := map[SkillProfile]string{
		SkillProfileLocal:            "5a05c97e5639b3f96474b5d26c5d5130c95fc37729d99a65359b586df4508fe4",
		SkillProfileEnclave:          "9f28a37960c1aa1e814c3e14473b776ce00a6f8fcb02ca555c6e0b61339fef7c",
		SkillProfileManaging:         "4d6b0918ca551752ca38dcffb91a97341995cfba8e9bef515b3d4a659fbf3840",
		SkillProfileInstalled:        "defc7cbe0959730aa8bfb717b1c49d3d3c52b65a457cdaac7ccfe8300250ca1e",
		SkillProfileInstalledEnclave: "f251b60cea6c7d52653a029426a838dfab5ee65bd6dbb3959cc90c872bf5bb54",
	}
	for _, profile := range SkillProfiles() {
		hash, err := SkillTextSha256(profile)
		if err != nil || fmt.Sprintf("%x", hash) != wantHashes[profile] {
			t.Errorf("%s legacy rendering hash: %x (%v)", profile, hash, err)
		}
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
