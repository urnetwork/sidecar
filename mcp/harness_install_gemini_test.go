//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini's design preview exercises the exact JSON editor in an owned home and leaves publication disabled.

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

// The preview adds the known Gemini MCP entry and Agent Skills while keeping the person's settings bytes.
func TestGeminiDesignDraftPreservesUserSettings(t *testing.T) {
	home, state := testHarnessHome(t, geminiHookHarness), t.TempDir()
	args := testHarnessArgs(geminiHookHarness, home, state)
	args.Agent = "builder"
	args.Instance = "design"
	args.RecordRequired = true
	draft, err := planGeminiInstallDraft(args)
	if err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(home, ".gemini", "settings.json")
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	if len(draft.files) != 2 || draft.files[0].Path != settingsPath || draft.files[1].Path != skillPath {
		t.Fatalf("the design preview files: %+v", draft.files)
	}
	if draft.hookCommand != testHarnessUrPath+" hook gemini --instance design --required" ||
		!slices.Equal(draft.hookEvents, geminiDesignHookEvents) ||
		draft.trustNote != "Gemini CLI connects MCP servers only in folders you trust." {
		t.Fatalf("the draft hook plan and trust notice: %+v", draft)
	}
	settings, skill := draft.files[0], draft.files[1]
	if settings.sealed || skill.sealed {
		t.Fatal("a preview claimed configuration protection")
	}
	if !settings.Existed || skill.Existed || settings.Mode != 0o600 || skill.Mode != 0o600 {
		t.Fatalf("unexpected file ownership preview: settings %+v, skill %+v", settings, skill)
	}
	before, err := harnessParseJson(settings.Before, args.Ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	after, err := harnessParseJson(settings.After, args.Ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	beforeServers, afterServers := before.get("mcpServers"), after.get("mcpServers")
	if beforeServers == nil || afterServers == nil {
		t.Fatal("the MCP settings disappeared from the preview")
	}
	if !bytes.Equal(settings.Before[:beforeServers.start], settings.After[:afterServers.start]) ||
		!bytes.Equal(settings.Before[beforeServers.end:], settings.After[afterServers.end:]) {
		t.Fatal("the preview changed settings outside mcpServers, including the user's disabled hooks choice")
	}
	priorUserServer, userServer := beforeServers.get("user-server"), afterServers.get("user-server")
	if priorUserServer == nil || userServer == nil ||
		!bytes.Equal(settings.Before[priorUserServer.start:priorUserServer.end], settings.After[userServer.start:userServer.end]) {
		t.Fatal("the preview changed the person's existing MCP server")
	}
	newEntry := afterServers.get(urMcpServerName)
	if newEntry == nil {
		t.Fatal("the preview has no ur MCP entry")
	}
	var entry harnessMcpEntry
	if err := json.Unmarshal(settings.After[newEntry.start:newEntry.end], &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Command != testHarnessUrPath || entry.Type != "" ||
		!slices.Equal(entry.Args, []string{"mcp", "--harness", "gemini", "--agent", "builder", "--instance", "design"}) {
		t.Fatalf("the proposed stdio entry: %+v", entry)
	}
	wantSkill, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil || string(skill.After) != wantSkill {
		t.Fatalf("the proposed Agent Skills content: %v", err)
	}
	if actual, err := os.ReadFile(settingsPath); err != nil || !bytes.Equal(actual, settings.Before) {
		t.Fatalf("preview changed the settings file: %v", err)
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("preview wrote a skill: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Fatalf("preview created state: %v, %v", entries, err)
	}

	template := newHarnessTemplate(geminiHookHarness, args.UrPath, args.Agent, args.Instance, nil, args.Ingest)
	if repeated, err := harnessApplyTemplate(settings.file, settings.After, template, args.Ingest); err != nil || !bytes.Equal(repeated, settings.After) {
		t.Fatalf("the MCP entry preview is not idempotent: %v", err)
	}
	pristine, err := harnessApplyTemplate(settings.file, nil, template, args.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	var initial map[string]json.RawMessage
	if err := json.Unmarshal(pristine, &initial); err != nil || len(initial) != 1 || initial["mcpServers"] == nil {
		t.Fatalf("the first preview wrote undocumented settings: %q, %v", pristine, err)
	}
	if _, err := harnessTemplateHashes([]*harnessFile{settings.file}, template); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("an incomplete configuration contributed an install hash: %v", err)
	}
	if _, err := settings.file.kind.extract(settings.After, template, args.Ingest.HarnessConfigDepthCount); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("an incomplete configuration supplied protected entries: %v", err)
	}
	if _, err := settings.file.kind.competing(settings.After, template, args.Ingest.HarnessConfigDepthCount); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("unknown hook settings passed the competing-entries check: %v", err)
	}
}

// The draft refuses a project before reading the user settings and the public install registry stays closed.
func TestGeminiDesignDraftRefusesProjectAndReleaseInstall(t *testing.T) {
	home, state, project := t.TempDir(), t.TempDir(), t.TempDir()
	args := testHarnessArgs(geminiHookHarness, home, state)
	settingsDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(settingsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(settingsDir, "settings.json")
	const malformed = "{"
	if err := os.WriteFile(settings, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	args.ProjectDirectory = project
	if draft, err := planGeminiInstallDraft(args); draft != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), "without --project") {
		t.Fatalf("the project draft: %v, %v", draft, err)
	}
	args.ProjectDirectory = ""
	if plan, err := PlanHarnessInstall(args); plan != nil || !errors.Is(err, ErrHarnessUnknown) {
		t.Fatalf("the ordinary install planned an unreleased harness: %v, %v", plan, err)
	}
	if slices.Contains(HarnessNames(), geminiHookHarness) {
		t.Fatal("Gemini appears in the released installer list")
	}
	if raw, err := os.ReadFile(settings); err != nil || string(raw) != malformed {
		t.Fatalf("a rejected install touched user settings: %v", err)
	}
	for _, path := range []string{state, project} {
		if files, err := os.ReadDir(path); err != nil || len(files) != 0 {
			t.Fatalf("a rejected install touched %s: %v, %v", path, files, err)
		}
	}
}

// Ambiguous protected entries are refused before a draft can supply replacement settings.
func TestGeminiDesignDraftRefusesAmbiguousMcpSettings(t *testing.T) {
	for _, raw := range []string{
		`{"mcpServers":[]} `,
		`{"mcpServers":{},"mcpServers":{}}`,
		`{"mcpServers":{"ur":{},"ur":{}}}`,
	} {
		home := t.TempDir()
		path := filepath.Join(home, ".gemini", "settings.json")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if draft, err := planGeminiInstallDraft(testHarnessArgs(geminiHookHarness, home, t.TempDir())); draft != nil || !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("the draft accepted %s: %v, %v", raw, draft, err)
		}
		if actual, err := os.ReadFile(path); err != nil || string(actual) != raw {
			t.Fatalf("the refusal changed user settings: %v", err)
		}
	}
}
