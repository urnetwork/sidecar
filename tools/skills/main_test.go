package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishedSkills(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "skills")
	if err := run(folder, true); err == nil || strings.Count(err.Error(), "is missing") != 15 {
		t.Fatalf("a folder that isn't there: %v", err)
	}
	if err := run(folder, false); err != nil {
		t.Fatal(err)
	}
	if err := run(folder, true); err != nil {
		t.Fatalf("just written: %v", err)
	}
	names, err := filepath.Glob(filepath.Join("..", "..", "skill", "*"))
	if err != nil {
		t.Fatal(err)
	}
	core, err := os.ReadFile(filepath.Join(folder, "sidecar", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		name = filepath.Base(name)
		content, err := os.ReadFile(filepath.Join(folder, name, "SKILL.md"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(content)
		if !strings.HasPrefix(text, "---\nname: "+name+"\n") || strings.Contains(text, "<!--") || strings.Contains(text, "{{") {
			t.Errorf("%s isn't rendered:\n%.300s", name, text)
		}
		if name != "sidecar" && !strings.Contains(string(core), "\n- Read `"+name+"` ") {
			t.Errorf("the core skill doesn't name %s", name)
		}
	}
	// an external harness manages no other, so it isn't told how
	if strings.Contains(string(core), "agent_launch") {
		t.Error("the core skill is another profile's")
	}

	if err := os.WriteFile(filepath.Join(folder, "sidecar-git", "SKILL.md"), []byte("---\nname: sidecar-git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(folder, "sidecar-mail", "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(folder, "sidecar-old")
	if err := os.Mkdir(old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "SKILL.md"), []byte("---\nname: sidecar-old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join("sidecar-old", "SKILL.md") + " is no file of sidecar's skills"
	err = run(folder, true)
	for _, want := range []string{filepath.Join("sidecar-git", "SKILL.md") + " has another text", filepath.Join("sidecar-mail", "SKILL.md") + " is missing", stale} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
	// a write mends its own files and deletes nobody's
	if err := run(folder, false); err == nil || !strings.Contains(err.Error(), stale) || strings.Count(err.Error(), "SKILL.md") != 1 {
		t.Errorf("a write beside another file: %v", err)
	}
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if err := run(folder, true); err != nil {
		t.Error(err)
	}
}
