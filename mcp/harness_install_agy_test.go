//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's gated install and its read-only projection against an isolated home.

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
	"time"

	"github.com/urnetwork/sidecar"
)

func TestAgyInstallIsUnreleased(t *testing.T) {
	if slices.Contains(HarnessNames(), "agy") {
		t.Fatal("Antigravity is in the released install list")
	}
	for _, project := range []string{"", "fixture-project"} {
		plan, err := PlanHarnessInstall(&HarnessInstallArgs{Harness: "agy", ProjectDirectory: project})
		if plan != nil || !errors.Is(err, ErrHarnessUnreleased) {
			t.Fatalf("project %q received a plan or unexpected error: %v", project, err)
		}
		if project != "" && (!strings.Contains(err.Error(), "--project") || !strings.Contains(err.Error(), "user")) {
			t.Fatalf("the project refusal omitted its scope: %v", err)
		}
	}
}

func TestAgyInstallProjectionKeepsOtherEntries(t *testing.T) {
	home := t.TempDir()
	gemini := filepath.Join(home, ".gemini")
	config := filepath.Join(gemini, "config")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(config, "mcp_config.json")
	hooksPath := filepath.Join(config, "hooks.json")
	geminiSettingsPath := filepath.Join(gemini, "settings.json")
	const prefix = "{\n  \"mcpServers\": {\n    \"ur\": "
	const suffix = ",\n    \"other_fixture\": { \"keep\": true }\n  },\n  \"keep\": \"verbatim\"\n}\n"
	const before = prefix + `{"command":"/fixture/old/ur","args":["mcp"]}` + suffix
	existing := map[string]string{
		mcpPath:            before,
		hooksPath:          "fixture hooks contents\n",
		geminiSettingsPath: "fixture Gemini settings contents\n",
	}
	for path, content := range existing {
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	mcpInfo, err := os.Stat(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	urPath := filepath.Join(home, "fixture bin", "ur")
	template := newHarnessTemplate("agy", urPath, "fixture-agent", "fixture-instance", nil, ingest)
	projection, err := projectAgyInstall(home, template, ingest)
	if err != nil {
		t.Fatal(err)
	}
	mcpEntry := projection.mcpEntry
	if mcpEntry.Path != mcpPath || !mcpEntry.Existed || mcpEntry.Mode != mcpInfo.Mode().Perm() ||
		string(mcpEntry.Before) != before || !mcpEntry.Changed() {
		t.Fatalf("the MCP file plan did not preserve the source and mode: %+v", mcpEntry)
	}
	after := string(mcpEntry.After)
	if !strings.HasPrefix(after, prefix) || !strings.HasSuffix(after, suffix) {
		t.Fatalf("entries outside mcpServers.ur changed:\n%s", after)
	}
	server := harnessMcpEntry{}
	entry := strings.TrimSuffix(strings.TrimPrefix(after, prefix), suffix)
	if err := json.Unmarshal([]byte(entry), &server); err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"mcp", "--harness", "agy", "--agent", "fixture-agent", "--instance", "fixture-instance"}
	if server.Command != urPath || !slices.Equal(server.Args, wantArgs) || server.Type != "" {
		t.Fatalf("unexpected stdio relay: %+v", server)
	}
	if projection.hooksPath != hooksPath ||
		!slices.Equal(projection.hookEvents, []string{"SessionStart", "PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"}) ||
		projection.hookDefaultTimeout != 30*time.Second {
		t.Fatalf("unexpected hook projection: %s, %q, %s", projection.hooksPath, projection.hookEvents, projection.hookDefaultTimeout)
	}
	if command := harnessShellWords(projection.hookCommand); !slices.Equal(command, []string{urPath, "hook", "agy", "--instance", "fixture-instance"}) {
		t.Fatalf("unexpected hook command: %q", command)
	}
	skillPaths := []string{
		filepath.Join(home, ".agents", "skills", "sidecar", "SKILL.md"),
		filepath.Join(config, "skills", "sidecar", "SKILL.md"),
	}
	if len(projection.skills) != len(skillPaths) {
		t.Fatalf("the release core skill had %d copies", len(projection.skills))
	}
	wantSkill, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil {
		t.Fatal(err)
	}
	for index, file := range projection.skills {
		if file.Path != skillPaths[index] || file.sealed || string(file.After) != wantSkill {
			t.Fatalf("incorrect plain skill projection: %q, sealed=%t", file.Path, file.sealed)
		}
		if _, err := os.Stat(file.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("skill was created during projection: %v", err)
		}
	}
	for path, want := range existing {
		content, err := os.ReadFile(path)
		if err != nil || string(content) != want {
			t.Errorf("the projection changed %s: %s, %v", path, content, err)
		}
	}
	// Round-trip the synthetic MCP proposal. Changing a sibling leaves the installed entry and its digest intact.
	unrelatedEdit := strings.Replace(after, "\"verbatim\"", "\"fixture-edit\"", 1)
	if err := os.WriteFile(mcpPath, []byte(unrelatedEdit), 0o640); err != nil {
		t.Fatal(err)
	}
	template.recordRequired = true
	required, err := projectAgyInstall(home, template, ingest)
	if err != nil {
		t.Fatal(err)
	}
	if required.mcpEntry.Changed() {
		t.Fatal("a matching MCP slot was edited")
	}
	if command := harnessShellWords(required.hookCommand); !slices.Equal(command, []string{urPath, "hook", "agy", "--instance", "fixture-instance", "--required"}) {
		t.Fatalf("unexpected required hook command: %q", command)
	}
	hashes, err := harnessTemplateHashes([]*harnessFile{mcpEntry.file}, template)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := mcpEntry.file.kind.extract(required.mcpEntry.After, template, ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := harnessEntriesSha256(actual)
	if err != nil || hash != hashes[0] {
		t.Fatalf("a sibling changed the protected entry digest: %v", err)
	}
}

func TestAgyInstallProjectionLeavesAmbiguousMcpConfig(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(config, "mcp_config.json")
	fixture := []byte(`{"mcpServers":{"ur":{},"ur":{}}}`)
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	template := newHarnessTemplate("agy", filepath.Join(home, "ur"), "", "", nil, ingest)
	projection, err := projectAgyInstall(home, template, ingest)
	if projection != nil || err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("ambiguous MCP entry received a projection: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(content, fixture) {
		t.Fatalf("the ambiguous file changed: %s, %v", content, err)
	}
}
