// Where `ur install` looks on each system, over fixture homes laid out as that system's.
package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A Windows home's programs are found by the folders and the extensions Windows' installers use, a release's
// configuration-only rows are told apart by their own markers, and none is run (INST-1).
func TestInstallChecklistReadsAWindowsHome(t *testing.T) {
	home, err := computetest.NewFakeHome(&computetest.FakeHomeArgs{Layout: computetest.FakeHomeWindows, Root: t.TempDir(), Harnesses: computetest.FakeHomeHarnesses(), CodexHome: "work/codex-home"})
	if err != nil {
		t.Fatal(err)
	}
	cli, _, _, _, env := testInstallBatch(t)
	for _, variable := range home.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		env[name] = value
	}
	cli.installSettings.system = "windows"
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "agy", "gemini")
	want := []urHarnessChoice{
		{binary: "claude", label: "claude   Claude Code · ~/.local/bin/claude.cmd", checked: true},
		{binary: "codex", label: "codex    Codex · ~/AppData/Roaming/npm/codex.cmd", checked: true},
		{binary: "grok", label: "grok     Grok Build (formerly Cursor) · ~/.local/bin/grok.cmd, also at ~/.grok/bin/grok.cmd", checked: true},
		{binary: "agy", label: "agy      Antigravity · config only: no agy found"},
		{binary: "gemini", label: "gemini   Gemini CLI · config only: no gemini found"},
	}
	rows, notes := cli.findHarnesses(home.Home)
	for i := range rows {
		rows[i].label = filepath.ToSlash(rows[i].label)
	}
	if !slices.Equal(rows, want) || !strings.HasPrefix(notes, "Also found: opencode.") || strings.Contains(notes, "later") {
		t.Fatalf("a Windows home lists %+v, %q", rows, notes)
	}
	if ran, err := home.Ran(); err != nil || len(ran) != 0 {
		t.Fatalf("looking ran %d programs: %v", len(ran), err)
	}
}

// npm links its programs in its prefix's bin, and on Windows writes their shims in the prefix itself. Its config file
// may name the prefix by a variable of the environment.
func TestInstallReadsNpmsPrefix(t *testing.T) {
	for name, test := range map[string]struct {
		system, npmrc, program string
		found                  bool
	}{
		"a prefix in the home":            {system: "linux", npmrc: "prefix=${HOME}/npm\n", program: "npm/bin/codex", found: true},
		"a prefix a variable names":       {system: "darwin", npmrc: "audit=false\nprefix = \"${NPM_FOLDER}/global\"\n", program: "folder/global/bin/codex", found: true},
		"a variable that is not set":      {system: "linux", npmrc: "prefix=${NOT_SET}/npm\n", program: "npm/bin/codex"},
		"a Windows prefix":                {system: "windows", npmrc: "prefix=~/npm\n", program: "npm/codex.cmd", found: true},
		"a Windows prefix has no bin":     {system: "windows", npmrc: "prefix=~/npm\n", program: "npm/bin/codex.cmd"},
		"a prefix outside Windows' shims": {system: "linux", npmrc: "prefix=~/npm\n", program: "npm/codex"},
	} {
		cli, _, home, _, env := testInstallBatch(t)
		env["NPM_FOLDER"] = filepath.Join(home, "folder")
		cli.installSettings.system = test.system
		testInstallFile(t, filepath.Join(home, ".npmrc"), test.npmrc, 0o600)
		testInstallFile(t, filepath.Join(home, filepath.FromSlash(test.program)), "", 0o700)
		rows, _ := cli.findHarnesses(home)
		if found := len(rows) == 1 && rows[0].checked && filepath.ToSlash(rows[0].label) == "codex    Codex · ~/"+test.program; found != test.found || !found && len(rows) != 0 {
			t.Errorf("%s: %+v", name, rows)
		}
	}
}
