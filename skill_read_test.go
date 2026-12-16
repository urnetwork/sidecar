//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// testSkillReadFixture reads the bytes after a published SKILL.md's front matter.
func testSkillReadFixture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(data), "---\n", 3)
	if len(parts) != 3 || parts[0] != "" {
		t.Fatalf("%s lacks front matter", path)
	}
	return parts[2]
}

func TestSkillReadReturnsReleaseBodies(t *testing.T) {
	defaultSet := SkillSet(nil)
	all := SkillSet(testAllEmbeddedSkillSettings())
	for _, profile := range SkillProfiles() {
		for _, skill := range []struct {
			name string
			set  []*SidecarSkill
			path string
		}{
			{name: SkillName, set: defaultSet, path: "testdata/skill/sidecar." + string(profile) + ".md"},
			{name: SkillGitName, set: all, path: "testdata/skill/sidecar-git.md"},
			{name: SkillConnectionsName, set: all, path: "testdata/skill/sidecar-connections.md"},
			{name: SupportSkillName, set: all, path: "skill/sidecar-support/SKILL.md"},
		} {
			body, err := SkillRead(skill.set, skill.name, profile)
			if err != nil {
				t.Fatalf("reading %s for %s returned %v", skill.name, profile, err)
			}
			if body != testSkillReadFixture(t, skill.path) {
				t.Errorf("%s for %s does not match the release body in %s", skill.name, profile, skill.path)
			}
		}
	}
}

func TestSkillReadRejectsUnavailableNames(t *testing.T) {
	settings := DefaultSidecarSettings()
	settings.Skill.Installed = []string{SkillGitName}
	set := SkillSet(settings)
	set = append(set, nil, &SidecarSkill{Name: SupportSkillName}, &SidecarSkill{Name: "sidecar-future"})
	for _, name := range []string{
		SkillName, SkillConnectionsName, SupportSkillName, "sidecar-future", "../sidecar-git/SKILL.md", "SIDECAR-GIT",
	} {
		body, err := SkillRead(set, name, SkillProfileLocal)
		if body != "" || !errors.Is(err, ErrSkillReadUnknown) || err.Error() != "unknown skill (available skills: sidecar-git)" {
			t.Errorf("reading %q returned %q with %v", name, body, err)
		}
	}
	if body, err := SkillRead(nil, SkillGitName, SkillProfileLocal); body != "" || !errors.Is(err, ErrSkillReadUnknown) {
		t.Errorf("reading from an empty set returned %q with %v", body, err)
	}
	if body, err := SkillRead(set, SkillGitName, "future"); body != "" || !errors.Is(err, ErrSkillProfileUnknown) {
		t.Errorf("reading with an unknown profile returned %q with %v", body, err)
	}
}
