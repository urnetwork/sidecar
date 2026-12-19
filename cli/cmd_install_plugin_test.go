package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No network, account, real home or vendor process. The preview and
// approval share one transcript so their order is visible.
func TestUrInstallClaudePluginPreview(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	run := func(consent string, args ...string) string {
		t.Helper()
		cli, tty := newTestCodexInstallCli(t, home, state, consent)
		cli.ingest.ModelCalls = false
		cli.cwd = func() (string, error) { return home, nil }
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		if exit := cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)); exit != urExitOk {
			t.Fatal(args, exit, stderr)
		}
		return tty.written.String()
	}
	if out := run("n", "install", "claude"); !strings.Contains(out, "ur install claude --plugin") || strings.Contains(out, "mod.js") {
		t.Fatal(out)
	}
	for _, dry := range []bool{false, true} {
		args := []string{"install", "claude", "--plugin"}
		if dry {
			args = append(args, "--dry-run")
		}
		log := run("n", args...)
		diff, question := strings.Index(log, "mod.js"), strings.Index(log, "[y/N]")
		if diff < 0 || !strings.Contains(log, "inactive") || dry && question >= 0 || !dry && question <= diff {
			t.Fatal(log)
		}
		if _, err := os.Stat(filepath.Join(home, ".ur-claude-plugin")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("wrote before approval")
		}
	}
	run("y", "install", "claude", "--plugin")
	edited := filepath.Join(home, ".ur-claude-plugin", "mod.js")
	if _, err := os.Stat(edited); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edited, []byte("local edit"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run("y", "uninstall", "claude")
	if !strings.Contains(out, "keeping changed Claude plugin file") || !strings.Contains(out, edited) {
		t.Fatal(out)
	}
	if data, err := os.ReadFile(edited); err != nil || string(data) != "local edit" {
		t.Fatal("lost the edit")
	}
}

func TestUrInstallClaudePluginScope(t *testing.T) {
	for _, args := range [][]string{{"codex"}, {"claude", "codex"}, {"claude", "--project"}, {"--all"}, {"claude", "--gateway"}} {
		cli, tty := newTestCodexInstallCli(t, t.TempDir(), t.TempDir(), "y")
		cli.stateDirectory = func(string) (string, error) { t.Fatal("opened state before refusal"); return "", nil }
		if exit := cli.main(t.Context(), append([]string{"ur", "install", "--plugin"}, args...)); exit == urExitOk || strings.Contains(tty.written.String(), "[y/N]") {
			t.Fatal(args)
		}
	}
}
