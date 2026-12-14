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
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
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
	embedded := map[string]string{SkillName: skillTextSource, SupportSkillName: SupportSkillText()}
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
	if want := slices.Sorted(maps.Keys(embedded)); !slices.Equal(directories, want) {
		t.Fatalf("skill/ holds %q, the embedded skills %q", directories, want)
	}
	for name, text := range embedded {
		source, err := testSkillSourceFiles.ReadFile(path.Join("skill", name, "SKILL.md"))
		if err != nil || string(source) != text {
			t.Errorf("%s: the embedded text is not skill/%s/SKILL.md: %v", name, name, err)
		}
		lines := strings.SplitN(text, "\n", 3)
		if len(lines) != 3 || lines[0] != "---" || lines[1] != "name: "+name {
			t.Errorf("%s: front matter %q", name, lines[:min(len(lines), 2)])
		}
	}
	if harnessSupportSkill.Name != SupportSkillName || harnessSupportSkill.Text != SupportSkillText() {
		t.Errorf("the Harness lists the support skill as %q", harnessSupportSkill.Name)
	}
}

func TestSkillWordCountPerProfile(t *testing.T) {
	settings := DefaultSkillSettings()
	for _, profile := range SkillProfiles() {
		text, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		if count := skillTextWordCount(text); settings.TextWordCount < count || count == 0 {
			t.Errorf("%s: %d words, the bound %d", profile, count, settings.TextWordCount)
		}
	}
	if _, err := SkillText("everything"); !errors.Is(err, ErrSkillProfileUnknown) {
		t.Fatalf("a profile that is none: %v", err)
	}
}

func TestSkillFrontMatter(t *testing.T) {
	for _, profile := range SkillProfiles() {
		text, err := SkillText(profile)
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
			text, err := SkillText(profile)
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
	local, err := SkillText(SkillProfileLocal)
	if err != nil {
		t.Fatal(err)
	}
	managing, err := SkillText(SkillProfileManaging)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"agent_register", "agent_list", "agent_find", "agent_send", "agent_broadcast", "agent_summary",
		"agent_close", "harness_list", "agent_launch", "agent_prompt", "agent_wait", "agent_stop", "web_search",
		"connections_list", "connection_request", "service_call", "record_query", "mail_read", "work_plan"} {
		if !strings.Contains(local+managing, tool) {
			t.Errorf("no rendering names %s", tool)
		}
	}
	if !strings.Contains(local, "never copy them into the team directory") {
		t.Fatal("the text does not keep summaries out of the team directory (Q-SKILL-5)")
	}
}

// SHA-256 of a golden's bytes.
func testSkillSha256(data []byte) [sha256.Size]byte {
	return sha256.Sum256(data)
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
	for _, profile := range SkillProfiles() {
		text, err := SkillText(profile)
		if err != nil {
			t.Fatal(err)
		}
		path := "testdata/skill/" + SkillName + "." + string(profile) + ".md"
		if os.Getenv("SIDECAR_REGENERATE_SKILL_GOLDENS") == "1" {
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		golden, err := testSkillGoldenFiles.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(golden) != text {
			t.Errorf("%s renders other bytes than %s", profile, path)
		}
		hash, err := SkillTextSha256(profile)
		if err != nil || hash != testSkillSha256(golden) {
			t.Errorf("%s's hash is not its rendering's", profile)
		}
	}
}
