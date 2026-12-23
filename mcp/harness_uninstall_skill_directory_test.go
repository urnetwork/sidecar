//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Each folder under root, relative to it, sorted.
func testDirectories(t *testing.T, root string) []string {
	t.Helper()
	directories := []string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() || path == root {
			return err
		}
		relative, err := filepath.Rel(root, path)
		directories = append(directories, relative)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(directories)
	return directories
}

// The skills' folders an install made go with the skills, those of Antigravity's second place and of a project's
// install among them, also after a second install and where the person has thrown a skill away already. A folder that
// was there before, one the person made anew and one with a file of theirs in it stay (38.14, INST-14).
func TestUninstallSealedSkillDirectories(t *testing.T) {
	for _, row := range []struct {
		harness string
		skills  []string
		project bool
	}{
		{harness: "claude", skills: []string{".claude/skills"}},
		{harness: "claude", skills: []string{".claude/skills"}, project: true},
		{harness: "agy", skills: []string{".agents/skills", ".gemini/config/skills"}},
	} {
		args := testHarnessArgs(row.harness, t.TempDir(), t.TempDir())
		args.Ingest.InstallHarnesses = []string{"claude", "agy"}
		args.SetSkills(nil)
		root := args.Home
		if row.project {
			args.ProjectDirectory = t.TempDir()
			root = args.ProjectDirectory
		}
		first := filepath.Join(root, row.skills[0])
		// the person's own, empty and of ur's name
		if err := os.MkdirAll(filepath.Join(first, "sidecar-git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if !testCodexCanWitnessDirectory(t, first) {
			t.Skip("this file system tells no folder's creation time, so nothing proves who made one")
		}
		before := testDirectories(t, root)
		testInstallHarness(t, args)
		testInstallHarness(t, args)
		made := testDirectories(t, root)
		for _, skills := range row.skills {
			if !slices.Contains(made, filepath.Join(skills, "sidecar-mail")) {
				t.Fatalf("%s: no folder for a skill in %s: %q", row.harness, skills, made)
			}
		}

		kept := filepath.Join(first, "sidecar-calendar", "mine.md")
		if err := os.WriteFile(kept, []byte("kept\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		anew := filepath.Join(first, "sidecar-models")
		if err := os.Rename(anew, filepath.Join(t.TempDir(), "earlier")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(anew, 0o700); err != nil {
			t.Fatal(err)
		}
		thrown := filepath.Join(first, "sidecar-search")
		if err := os.Remove(filepath.Join(thrown, "SKILL.md")); err != nil {
			t.Fatal(err)
		}

		plan := testSealRemoval(t, args)
		if lines := strings.Count(plan.Diff(), "remove empty skill directory "); lines != 1 ||
			!strings.Contains(plan.Diff(), "remove empty skill directory "+strconv.Quote(thrown)+"\n") {
			t.Fatalf("%s: the preview names %d empty folders, not %s alone", row.harness, lines, thrown)
		}
		if err := plan.Write(); err != nil {
			t.Fatalf("%s: %v", row.harness, err)
		}
		want := slices.Clone(before)
		for _, own := range []string{"sidecar-calendar", "sidecar-models"} {
			want = append(want, filepath.Join(row.skills[0], own))
		}
		left := slices.DeleteFunc(testDirectories(t, root), func(directory string) bool {
			// the harness's own folders, which hold its settings too
			return !strings.Contains(directory, "sidecar")
		})
		want = slices.DeleteFunc(want, func(directory string) bool {
			return !strings.Contains(directory, "sidecar")
		})
		slices.Sort(want)
		if !slices.Equal(left, want) {
			t.Errorf("%s: %q are left, want %q", row.harness, left, want)
		}
		if content, err := os.ReadFile(kept); err != nil || string(content) != "kept\n" {
			t.Errorf("%s: the person's file is %q: %v", row.harness, content, err)
		}
	}
}

// Something put in a folder after the skill went, and before the folder is looked at again, keeps the folder.
func TestUninstallSealedSkillDirectoryFilled(t *testing.T) {
	args := testHarnessArgs("claude", t.TempDir(), t.TempDir())
	args.SetSkills(nil)
	testInstallHarness(t, args)
	skill := filepath.Join(args.Home, ".claude", "skills", "sidecar-mail", "SKILL.md")
	if !testCodexCanWitnessDirectory(t, filepath.Dir(skill)) {
		t.Skip("this file system tells no folder's creation time, so nothing proves who made one")
	}
	if err := os.Remove(skill); err != nil {
		t.Fatal(err)
	}
	plan := testSealRemoval(t, args)
	mine := filepath.Join(filepath.Dir(skill), "mine.md")
	if err := os.WriteFile(mine, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := plan.removeSkillDirectories(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(mine); err != nil {
		t.Errorf("the person's file went with ur's folder: %v", err)
	}
	// the preview no longer describes the folder, so the removal asks for another look
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Errorf("a changed folder was accepted: %v", err)
	}
}
