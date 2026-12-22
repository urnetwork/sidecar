// What ur install says of the harnesses it left out, planned again or was stopped before (DESIGN-COMPUTE §38.6, §38.11):
// the line a file doesn't parse at, a program's link to a file that is gone, a file that changed under the preview and
// the harnesses set up before an interrupt.
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/mcp"
)

// A terminal that calls act once, at the first thing written that holds text.
type testInstallWatchTty struct {
	*testTty
	text string
	act  func()
}

func (self *testInstallWatchTty) Write(p []byte) (int, error) {
	n, err := self.testTty.Write(p)
	if self.act != nil && bytes.Contains(p, []byte(self.text)) {
		act := self.act
		self.act = nil
		act()
	}
	return n, err
}

// Both the row left out and the result name the file and its line, and the other harnesses are set up.
func TestInstallNamesTheLineThatDoesNotParse(t *testing.T) {
	for name, test := range map[string]struct {
		file, content, harness string
		line                   string
	}{
		"json cut mid-object": {file: ".cursor/hooks.json", harness: "grok", line: "12",
			content: "{\n  \"version\": 1,\n  \"hooks\": {\n    \"stop\": [\n      {\n        \"command\": \"a\"\n      }\n    ],\n    \"beforeSubmitPrompt\": [\n      {\n\n        \"command\": \"b"},
		"json cut after a newline": {file: ".cursor/hooks.json", harness: "grok", line: "3", content: "{\n  \"version\": 1,\n  \"hooks\": {\n"},
		"toml header":              {file: ".codex/config.toml", harness: "codex", line: "2", content: "model = \"m\"\n[tui\nnotifications = true\n"},
	} {
		cli, tty, home, state, _ := testInstallBatch(t, "y")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		testInstallFile(t, filepath.Join(home, test.file), test.content, 0o600)
		if code := cli.main(t.Context(), []string{"ur", "install", "claude", "codex", "grok"}); code != urExitFailed {
			t.Fatalf("%s: exit %d: %s", name, code, stderr)
		}
		said := "~/" + test.file + " doesn't parse at line " + test.line
		text := tty.written.String()
		if !strings.Contains(text, test.harness+": "+said+"; left out\n") || !strings.Contains(text, "2 of 3 set up.\n") {
			t.Errorf("%s: the preview does not name the line: %.2000s", name, text)
		}
		if !strings.Contains(stderr.String(), test.harness+" failed: "+said+". Fix it, then ur install "+test.harness+", or run ur doctor.") {
			t.Errorf("%s: the result does not name the line: %s", name, stderr)
		}
		if data := readTestCodexInstallFile(t, filepath.Join(home, test.file)); string(data) != test.content {
			t.Errorf("%s: the file was written", name)
		}
		if seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount); err != nil || len(seals) != 2 {
			t.Errorf("%s: seals %v %v", name, seals, err)
		}
	}
}

// A link whose target is gone is no program: the row names it and is offered, unchecked, by its configuration alone.
func TestInstallChecklistNamesAProgramThatIsGone(t *testing.T) {
	cli, tty, home, _, _ := testInstallBatch(t, "")
	link := filepath.Join(home, ".local/bin/claude")
	testInstallFile(t, filepath.Join(home, ".claude/settings.json"), "{}", 0o600)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"claude", "codex"} {
		if err := os.Symlink(filepath.Join(home, ".local/share", name, "gone"), filepath.Join(filepath.Dir(link), name)); err != nil {
			t.Fatal(err)
		}
	}
	if code := cli.main(t.Context(), []string{"ur", "install"}); code != 0 {
		t.Fatalf("exit %d: %s", code, cli.stderr)
	}
	text := tty.written.String()
	if !strings.Contains(text, "1 [ ] claude   Claude Code · config only: ~/.local/bin/claude links to a file that is gone · not set up\n") ||
		strings.Contains(text, "codex") || !strings.Contains(text, "Nothing set up; nothing written.") {
		t.Fatalf("the row does not name the link: %s", text)
	}
}

// A file saved while the question waits keeps the person's new bytes beside ur's entries, and the result says so.
func TestInstallNamesAFilePlannedAgain(t *testing.T) {
	for _, test := range []struct {
		names         []string
		file, content string
	}{
		{names: []string{"claude"}, file: ".claude/settings.json", content: "{\n  \"theme\": \"%s\"\n}\n"},
		{names: []string{"codex"}, file: ".codex/config.toml", content: "# %s\nmodel = \"m\"\n"},
		{names: []string{"claude", "codex"}, file: ".codex/config.toml", content: "# %s\nmodel = \"m\"\n"},
		{names: []string{"grok", "claude"}, file: ".claude/settings.json", content: "{\n  \"theme\": \"%s\"\n}\n"},
	} {
		cli, tty, home, state, _ := testInstallBatch(t, "y")
		path := filepath.Join(home, test.file)
		testInstallFile(t, path, strings.ReplaceAll(test.content, "%s", "before"), 0o600)
		watched := &testInstallWatchTty{testTty: tty, text: "[y/N]", act: func() {
			testInstallFile(t, path, strings.ReplaceAll(test.content, "%s", "after"), 0o600)
		}}
		cli.openTty = func() (urTty, error) { return watched, nil }
		if code := cli.main(t.Context(), append([]string{"ur", "install"}, test.names...)); code != 0 {
			t.Fatalf("%v: exit %d: %s", test.names, code, cli.stderr)
		}
		harness := strings.TrimPrefix(strings.Split(test.file, "/")[0], ".")
		said := harness + ": ~/" + test.file + " changed after the preview: planned again from its new bytes\n"
		if text := tty.written.String(); strings.Count(text, said) != 1 || strings.Count(text, "changed after the preview") != 1 {
			t.Errorf("%v: the result does not name the file: %s", test.names, text[strings.LastIndex(text, "[y/N]"):])
		}
		if data := string(readTestCodexInstallFile(t, path)); !strings.Contains(data, "after") || strings.Contains(data, "before") || !strings.Contains(data, "ur") {
			t.Errorf("%v: the write lost the new bytes: %s", test.names, data)
		}
		hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{StateDirectory: state, Ingest: cli.ingest})
		if changed, err := hashes.Check(t.Context(), harness, ""); err != nil || changed {
			t.Errorf("%v: the seal does not match the file: %t %v", test.names, changed, err)
		}
	}
}

// An interrupt after the approval stops before the next harness and names the ones already set up.
func TestInstallInterruptNamesThoseSetUp(t *testing.T) {
	for _, test := range []struct {
		at, said string
		sealed   int
	}{
		{at: "[y/N]", said: "interrupted: 0 of 3 set up"},
		{at: "claude set up", said: "interrupted: 1 of 3 set up: claude", sealed: 1},
		{at: "codex set up", said: "interrupted: 2 of 3 set up: claude, codex", sealed: 2},
	} {
		cli, tty, _, state, _ := testInstallBatch(t, "y")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		watched := &testInstallWatchTty{testTty: tty, text: test.at, act: cancel}
		cli.openTty = func() (urTty, error) { return watched, nil }
		cli.stdout = watched
		if code := cli.main(ctx, []string{"ur", "install", "claude", "codex", "grok"}); code != 130 || !strings.Contains(stderr.String(), test.said+"\n") {
			t.Errorf("at %q: exit %d: %s", test.at, code, stderr)
		}
		if seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount); err != nil || len(seals) != test.sealed {
			t.Errorf("at %q: seals %v %v", test.at, seals, err)
		}
	}
}

// The one-name install says an unchanged harness by its name first, as every other line of the result does.
func TestInstallOneNameUnchanged(t *testing.T) {
	cli, tty, _, _, _ := testInstallBatch(t, "y")
	for range 2 {
		if code := cli.main(t.Context(), []string{"ur", "install", "codex"}); code != 0 {
			t.Fatalf("exit %d: %s", code, cli.stderr)
		}
	}
	if text := tty.written.String(); strings.Count(text, "[y/N]") != 1 || !strings.Contains(text, "codex: ur's entries are installed as they are: nothing to change\n") {
		t.Fatalf("the unchanged install said %s", text)
	}
}
