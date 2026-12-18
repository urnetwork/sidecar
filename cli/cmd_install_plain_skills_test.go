// Legacy Codex install consent for a config seal migration and for a plain skill edit.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Keep the CLI on a disposable home and a deliberately unavailable daemon, with one preview and terminal log.
func newTestPlainInstallCli(t *testing.T, home, state string, answers ...string) (*urCli, *testTty) {
	t.Helper()
	executable, homeDirectory := urHarnessExecutable, urHarnessHome
	t.Cleanup(func() { urHarnessExecutable, urHarnessHome = executable, homeDirectory })
	urHarnessExecutable = func() (string, error) { return "/opt/ur/bin/ur", nil }
	urHarnessHome = func() (string, error) { return home, nil }
	cli, _, _ := newTestUrCli("")
	cli.socketPath = func(string) (string, error) { return "", os.ErrNotExist }
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	tty := &testTty{lines: answers}
	cli.openTty = func() (urTty, error) { return tty, nil }
	cli.stdout = tty
	return cli, tty
}

// Stock Codex installs distinguish config metadata from shown file edits and only write on terminal confirmation.
func TestInstallHarnessPlainSkillConsent(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	configPath := filepath.Join(home, ".codex", "config.toml")
	hooksPath := filepath.Join(home, ".codex", "hooks.json")
	sealPath := filepath.Join(state, "harness", "codex.json")
	read := func(path string) []byte {
		t.Helper()
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	assertBytes := func(path string, expected []byte) {
		t.Helper()
		if !bytes.Equal(read(path), expected) {
			t.Errorf("unexpected bytes in %s", path)
		}
	}
	run := func(answer string) string {
		t.Helper()
		cli, tty := newTestPlainInstallCli(t, home, state, answer)
		if code := cli.main(t.Context(), []string{"ur", "install", "codex"}); code != urExitOk {
			t.Fatalf("install exited %d: %s", code, cli.stderr)
		}
		log := tty.written.String()
		if strings.Count(log, "[y/N]") != 1 || !strings.Contains(log, "The config seal covers the MCP entry, hooks and other harness configuration. Skill files are plain files.") {
			t.Fatalf("the terminal did not show the consent scope: %s", log)
		}
		return log
	}
	diffLine := func(path string) string { return "+++ b" + filepath.ToSlash(path) }
	if log := run("y"); !strings.Contains(log, diffLine(skillPath)) || !strings.Contains(log, diffLine(configPath)) {
		t.Fatalf("a mixed install did not preview the config and skill: %s", log)
	}
	skill, config, hooks := read(skillPath), read(configPath), read(hooksPath)
	canonical := read(sealPath)
	var legacy mcp.HarnessSeal
	if err := json.Unmarshal(canonical, &legacy); err != nil {
		t.Fatal(err)
	}
	if len(legacy.Files) != 2 || legacy.Files[0].Path != configPath || legacy.Files[1].Path != hooksPath {
		t.Fatalf("the installed seal does not cover exactly the Codex config and hooks: %+v", legacy.Files)
	}
	configHash := legacy.ConfigSha256

	// The former writer appended the skill's canonical JSON hash to the same two configuration entries.
	skillDigest := sha256.Sum256(skill)
	legacyEntry := `{"sha256":"` + hex.EncodeToString(skillDigest[:]) + `"}`
	legacySkill := sha256.Sum256([]byte(legacyEntry))
	legacy.Files = append(legacy.Files, &mcp.HarnessSealFile{Path: skillPath, Sha256: hex.EncodeToString(legacySkill[:])})
	ordered := sha256.New()
	for _, file := range legacy.Files {
		digest, err := hex.DecodeString(file.Sha256)
		if err != nil || len(digest) != sha256.Size {
			t.Fatalf("invalid historical fixture hash for %s: %v", file.Path, err)
		}
		ordered.Write(digest)
	}
	legacy.ConfigSha256 = hex.EncodeToString(ordered.Sum(nil))
	oldSeal, err := json.MarshalIndent(&legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	oldSeal = append(oldSeal, '\n')
	if err := os.WriteFile(sealPath, oldSeal, 0o600); err != nil {
		t.Fatal(err)
	}
	log := run("n")
	if !strings.Contains(log, "update the local install metadata for codex") || !strings.Contains(log, "config seal "+configHash) ||
		!strings.Contains(log, "nothing written") || strings.Contains(log, "+++ b") {
		t.Fatalf("the metadata-only preview did not match the operation: %s", log)
	}
	assertBytes(sealPath, oldSeal)
	assertBytes(skillPath, skill)
	if log := run("y"); !strings.Contains(log, "update the local install metadata for codex") || strings.Contains(log, "+++ b") {
		t.Fatalf("the confirmed migration did not show a metadata-only operation: %s", log)
	}
	assertBytes(sealPath, canonical)
	assertBytes(skillPath, skill)

	edited := []byte("a person edited this plain skill\n")
	if err := os.WriteFile(skillPath, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	log = run("n")
	if !strings.Contains(log, diffLine(skillPath)) || strings.Contains(log, diffLine(configPath)) || !strings.Contains(log, "nothing written") {
		t.Fatalf("the skill-only preview did not match the operation: %s", log)
	}
	assertBytes(skillPath, edited)
	assertBytes(sealPath, canonical)
	if log := run("y"); !strings.Contains(log, diffLine(skillPath)) || !strings.Contains(log, "write these changes to codex's files") {
		t.Fatalf("the confirmed skill write did not show the edit: %s", log)
	}
	assertBytes(skillPath, skill)
	assertBytes(sealPath, canonical)
	assertBytes(configPath, config)
	assertBytes(hooksPath, hooks)
}

// The real command shows every selected file before accepting any write. A feature going away is a separate preview.
func TestInstallHarnessReleaseInventoryConsent(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	defaults := urHarnessSkillSettings
	t.Cleanup(func() { urHarnessSkillSettings = defaults })
	urHarnessSkillSettings = func() *sidecar.SidecarSettings { return settings }
	for _, project := range []bool{false, true} {
		home, state := t.TempDir(), t.TempDir()
		base := home
		command := []string{"ur", "install", "codex"}
		if project {
			command = append(command, "--project")
			base = t.TempDir()
		}
		path := func(name string) string { return filepath.Join(base, ".agents", "skills", name, "SKILL.md") }
		run := func(answer string) string {
			t.Helper()
			cli, tty := newTestPlainInstallCli(t, home, state, answer)
			cli.cwd = func() (string, error) { return base, nil }
			if code := cli.main(t.Context(), command); code != urExitOk {
				t.Fatalf("install exit %d: %s", code, cli.stderr)
			}
			return tty.written.String()
		}
		settings.Skill = sidecar.DefaultSkillSettings()
		settings.Support.ServiceEnabled = false
		set := sidecar.SkillSet(settings)
		log := run("n")
		for _, skill := range set {
			at := strings.Index(log, "+++ b"+filepath.ToSlash(path(skill.Name)))
			if at < 0 || at > strings.Index(log, "[y/N]") {
				t.Fatalf("missing preview of %s before consent", skill.Name)
			}
		}
		for _, dir := range []string{home, state, base} {
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("refused install wrote to %s: %v %v", dir, entries, err)
			}
		}
		if log := run("y"); strings.Contains(log, filepath.ToSlash(path(sidecar.SupportSkillName))) || strings.Count(log, "[y/N]") != 1 {
			t.Fatal("disabled Support was offered or extra consent requested")
		}
		for _, skill := range set {
			want, err := skill.Text(sidecar.SkillProfileInstalled, set)
			if err != nil {
				t.Fatal(err)
			}
			if file, err := os.ReadFile(path(skill.Name)); err != nil || string(file) != want {
				t.Fatalf("wrong installed text for %s: %v", skill.Name, err)
			}
		}
		if _, err := os.Stat(path(sidecar.SupportSkillName)); !os.IsNotExist(err) {
			t.Fatal("disabled support written")
		}
		settings.Support.ServiceEnabled = true
		if log := run("y"); !strings.Contains(log, "+++ b"+filepath.ToSlash(path(sidecar.SupportSkillName))) {
			t.Fatal("Support missing from diff")
		}
		if core, err := os.ReadFile(path(sidecar.SkillName)); err != nil || !bytes.Contains(core, []byte(sidecar.SupportSkillName)) {
			t.Fatalf("no Support in Core: %v", err)
		}
		settings.Support.ServiceEnabled = false
		for _, answer := range []string{"n", "y"} {
			log := run(answer)
			if !strings.Contains(log, "--- a"+filepath.ToSlash(path(sidecar.SupportSkillName))+"\n+++ /dev/null") || strings.Count(log, "[y/N]") != 1 {
				t.Fatal("missing removal before confirmation")
			}
			if _, err := os.Stat(path(sidecar.SupportSkillName)); answer == "n" && err != nil || answer == "y" && !os.IsNotExist(err) {
				t.Fatalf("removal for answer %s: %v", answer, err)
			}
		}
		if log := run("n"); !strings.Contains(log, "nothing to change") || strings.Contains(log, "[y/N]") {
			t.Fatal("repeat install requested another write")
		}
		if project {
			if _, err := os.Stat(filepath.Join(home, ".agents")); !os.IsNotExist(err) {
				t.Fatal("project install changed the home")
			}
		}
	}
}
