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

	"github.com/urnetwork/sidecar"
)

func TestCopilotDesignProjectionStaysUnreleased(t *testing.T) {
	if slices.Contains(HarnessNames(), "copilot") || slices.Contains(HookHarnesses(), "copilot") {
		t.Fatal("Copilot CLI entered a release list")
	}
	if _, ok := HookAdapterFor("copilot"); ok {
		t.Fatal("Copilot CLI entered the hook registry")
	}
	for _, project := range []string{"", filepath.Join(t.TempDir(), "fixture-project")} {
		plan, err := PlanHarnessInstall(&HarnessInstallArgs{Harness: "copilot", ProjectDirectory: project})
		if plan != nil || err == nil {
			t.Fatalf("public install accepted Copilot CLI for project %q", project)
		}
	}
	projection, err := projectCopilotInstall(&HarnessInstallArgs{Harness: "copilot", ProjectDirectory: "fixture-project"})
	if projection != nil || err == nil || !strings.Contains(err.Error(), "--project") || !strings.Contains(err.Error(), "user") {
		t.Fatalf("expected a project scope refusal before loading settings, got %+v, %v", projection, err)
	}
}

func TestCopilotProjectionMcpEntryAndPlainSkill(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".copilot")
	hooksPath := filepath.Join(config, "hooks", "ur.json")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const prefix = "{\n  \"mcpServers\": {\n    \"ur\": "
	const suffix = ",\n    \"fixture_other\": { \"keep\": true }\n  },\n  \"fixture_setting\": \"verbatim\"\n}\n"
	const before = prefix + `{"command":"/fixture/old/ur","args":["mcp"],"tools":["fixture_old"]}` + suffix
	const hooksBefore = "fixture contents whose structure is outside the local design\n"
	mcpPath := filepath.Join(config, "mcp-config.json")
	for path, content := range map[string]string{mcpPath: before, hooksPath: hooksBefore} {
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	args := &HarnessInstallArgs{
		Harness:  "copilot",
		Home:     home,
		UrPath:   filepath.Join(home, "fixture bin", "ur"),
		Agent:    "fixture-agent",
		Instance: "fixture-instance",
		Ingest:   sidecar.DefaultSidecarSettings().Ingest,
	}
	projection, err := projectCopilotInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	mcp := projection.mcpEntry
	if mcp.Path != mcpPath || !mcp.Existed || mcp.Mode != info.Mode().Perm() || string(mcp.Before) != before || !mcp.Changed() {
		t.Fatalf("the MCP entry projection has the wrong source, mode or path: %+v", mcp)
	}
	entryText, hasPrefix := strings.CutPrefix(string(mcp.After), prefix)
	entryText, hasSuffix := strings.CutSuffix(entryText, suffix)
	if !hasPrefix || !hasSuffix {
		t.Fatalf("the plan edited bytes outside mcpServers.ur: %s", mcp.After)
	}
	var entry copilotMcpEntry
	if err := json.Unmarshal([]byte(entryText), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Command != args.UrPath || !slices.Equal(entry.Args, []string{"mcp", "--harness", "copilot", "--agent", args.Agent, "--instance", args.Instance}) || !slices.Equal(entry.Tools, []string{"*"}) {
		t.Fatalf("unexpected Copilot CLI MCP entry: %+v", entry)
	}
	wantHookArgs := []string{args.UrPath, "hook", "copilot", "--instance", args.Instance}
	if projection.hooksPath != hooksPath || projection.hookConfigVersion != 1 || !slices.Equal(projection.hookArgs, wantHookArgs) {
		t.Fatalf("unexpected hook metadata: %q, v%d, %q", projection.hooksPath, projection.hookConfigVersion, projection.hookArgs)
	}
	if len(projection.skills) != 1 {
		t.Fatalf("expected one core skill, got %d", len(projection.skills))
	}
	skillPath := filepath.Join(home, ".agents", "skills", "sidecar", "SKILL.md")
	skill := projection.skills[0]
	wantSkill, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil || skill.Path != skillPath || skill.sealed || string(skill.After) != wantSkill {
		t.Fatalf("unexpected plain core skill projection at %q, sealed=%t: %v", skill.Path, skill.sealed, err)
	}
	if _, err := os.Stat(skill.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("projection wrote a skill: %v", err)
	}
	for path, want := range map[string]string{mcpPath: before, hooksPath: hooksBefore} {
		content, err := os.ReadFile(path)
		if err != nil || string(content) != want {
			t.Fatalf("projection changed %s: %v", path, err)
		}
	}

	// Round-trip only the fixture's MCP bytes and modify the unrelated setting.
	unrelatedEdit := strings.Replace(string(mcp.After), `"verbatim"`, `"fixture-edit"`, 1)
	if err := os.WriteFile(mcpPath, []byte(unrelatedEdit), info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	projection.hookEvents[0] = "fixture-edited"
	args.RecordRequired = true
	required, err := projectCopilotInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if required.mcpEntry.Changed() || required.hookEvents[0] != "sessionStart" || !slices.Equal(required.hookArgs, append(wantHookArgs, "--required")) {
		t.Fatal("round-tripping the MCP entry or choosing required recording changed the wrong projection")
	}
}

func TestCopilotProjectionPlansNewFilesAndPreservesPeers(t *testing.T) {
	for _, content := range []string{"", `{"unrelated":{"keep":true}}`, `{"mcpServers":{"fixture_other":{"keep":true}}}`} {
		home := t.TempDir()
		config := filepath.Join(home, ".copilot")
		path := filepath.Join(config, "mcp-config.json")
		if content != "" {
			if err := os.MkdirAll(config, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args := &HarnessInstallArgs{
			Harness:      "copilot",
			Home:         home,
			UrPath:       filepath.Join(home, "fixture", "ur"),
			SupportSkill: true,
			Ingest:       sidecar.DefaultSidecarSettings().Ingest,
		}
		projection, err := projectCopilotInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		mcp := projection.mcpEntry
		var configValue map[string]json.RawMessage
		if err := json.Unmarshal(mcp.After, &configValue); err != nil {
			t.Fatal(err)
		}
		var servers map[string]copilotMcpEntry
		if err := json.Unmarshal(configValue["mcpServers"], &servers); err != nil {
			t.Fatal(err)
		}
		if mcp.Existed != (content != "") || mcp.Mode != 0o600 || servers["ur"].Command != args.UrPath || len(projection.skills) != 2 {
			t.Fatalf("unexpected projection for fixture %q", content)
		}
		if content == "" {
			if _, err := os.Stat(config); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("projection created a directory: %v", err)
			}
		} else if !bytes.Contains(mcp.After, []byte(`{"keep":true}`)) {
			t.Fatalf("projection changed the unrelated setting in %q", content)
		}
	}
}

func TestCopilotProjectionRefusesAmbiguousMcpEntries(t *testing.T) {
	home := t.TempDir()
	config := filepath.Join(home, ".copilot")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(config, "mcp-config.json")
	args := &HarnessInstallArgs{Harness: "copilot", Home: home, UrPath: filepath.Join(home, "ur"), Ingest: sidecar.DefaultSidecarSettings().Ingest}
	for _, content := range []string{
		`{"mcpServers":{},"mcpServers":{}}`,
		`{"mcpServers":{"ur":{},"ur":{}}}`,
		`{"mcpServers":{"ur":{"tools":["fixture_other"],"tool\u0073":["*"]}}}`,
		`{"mcpServers":[]}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		projection, err := projectCopilotInstall(args)
		if projection != nil || err == nil {
			t.Fatalf("accepted an ambiguous MCP config: %s", content)
		}
		stored, err := os.ReadFile(path)
		if err != nil || string(stored) != content {
			t.Fatalf("projection changed the rejected config: %v", err)
		}
	}
}

func TestCopilotMcpEntryDigestFollowsOnlyItsEntry(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	template := newHarnessTemplate("copilot", filepath.Join(t.TempDir(), "ur"), "", "", nil, ingest)
	file := &harnessFile{kind: &copilotMcpEntryFile{}}
	content, err := harnessApplyTemplate(file, []byte(`{"keep":"original"}`), template, ingest)
	if err != nil {
		t.Fatal(err)
	}
	want, err := harnessTemplateEntries(file, template)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := harnessEntriesSha256(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		from string
		to   string
		same bool
	}{
		{from: `"original"`, to: `"fixture-edit"`, same: true},
		{from: `"*"`, to: `"fixture-tool"`, same: false},
	} {
		edited := bytes.Replace(content, []byte(test.from), []byte(test.to), 1)
		found, err := file.kind.extract(edited, template, ingest.HarnessConfigDepthCount)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := harnessEntriesSha256(found)
		if err != nil || (actual == digest) != test.same {
			t.Fatalf("digest comparison after changing %s to %s: %t, %v", test.from, test.to, actual == digest, err)
		}
	}
}
