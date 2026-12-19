//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Check the real writer and hash reader, including the transition from
// a plain install and the retained ownership on another plain install.
func TestClaudePluginPreview(t *testing.T) {
	home, state := testHarnessHome(t, "claude"), t.TempDir()
	args := testHarnessArgs("claude", home, state)
	args.Agent = "review"
	before := testInstallHarness(t, args)
	dir := filepath.Join(home, claudePluginPreview)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) || before.Seal.Plugin {
		t.Fatal("a plain install staged a plugin")
	}
	args.Plugin = true
	preview, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Seal.Plugin || preview.Seal.ConfigSha256 == before.Seal.ConfigSha256 {
		t.Fatal("the preview did not seal the staged plugin")
	}
	files := claudePluginFiles(home)
	if len(files) != 4 {
		t.Fatal(files)
	}
	for _, file := range files {
		if !strings.Contains(preview.Diff(), filepath.Base(file.path)) {
			t.Fatal(file.path, preview.Diff())
		}
		if _, err := os.Lstat(file.path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the preview wrote a file")
		}
	}
	if err := preview.Write(); err != nil {
		t.Fatal(err)
	}
	check := testHarnessCheck(state)
	if testHarnessChanged(t, check, "claude", "") {
		t.Fatal("the installed plugin reads changed")
	}
	args.Plugin = false
	again := testInstallHarness(t, args)
	if !again.Seal.equal(preview.Seal) || again.Diff() != "" {
		t.Fatal("the plain reinstall lost the staged preview")
	}
	var config struct {
		McpServers map[string]struct {
			Command string
			Args    []string
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if err != nil || json.Unmarshal(data, &config) != nil {
		t.Fatal("invalid plugin MCP file", err)
	}
	server := config.McpServers["ur"]
	if server.Command != args.UrPath || !slices.Equal(server.Args, preview.template.mcpArgs()) {
		t.Fatal(server)
	}
	for _, file := range files {
		original, err := os.ReadFile(file.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file.path, []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !testHarnessChanged(t, check, "claude", "") {
			t.Fatal(file.path, "is not sealed")
		}
		if _, err := PlanHarnessInstall(args); err == nil {
			t.Fatal("adopted a changed plugin")
		}
		if err := os.WriteFile(file.path, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	edited := filepath.Join(dir, "mod.js")
	if err := os.WriteFile(edited, []byte("local edit"), 0o600); err != nil {
		t.Fatal(err)
	}
	removal, err := PlanHarnessRemoval(&HarnessUninstallArgs{Home: home, Harness: "claude", StateDirectory: state, Instance: args.Instance, UrPath: args.UrPath, Ingest: args.Ingest}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if removal == nil || !slices.Equal(removal.RetainedPluginFiles, []string{edited}) {
		t.Fatal("missing changed plugin warning")
	}
	if err := removal.Write(); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		kept, err := os.ReadFile(file.path)
		if file.path == edited {
			if err != nil || !bytes.Equal(kept, []byte("local edit")) {
				t.Fatal("lost local changes")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("did not remove", file.path)
		}
	}
}

func TestClaudePluginRejectsForeignFiles(t *testing.T) {
	home, state := testHarnessHome(t, "claude"), t.TempDir()
	args := testHarnessArgs("claude", home, state)
	args.Plugin = true
	preview, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, claudePluginPreview, "mod.js")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preview.Write(); err == nil {
		t.Fatal("replaced a file after confirmation")
	}
	if _, err := PlanHarnessInstall(args); err == nil {
		t.Fatal("adopted an empty file")
	}
	if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
		t.Fatal("foreign file changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "private"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanHarnessInstall(args); err == nil {
		t.Fatal("followed an unowned link")
	}
	for _, harness := range []string{"codex", "claude"} {
		args := testHarnessArgs(harness, t.TempDir(), t.TempDir())
		args.Plugin = true
		if harness == "claude" {
			args.ProjectDirectory = t.TempDir()
		}
		if _, err := PlanHarnessInstall(args); err == nil {
			t.Fatal("unapproved scope", harness)
		}
	}
}
