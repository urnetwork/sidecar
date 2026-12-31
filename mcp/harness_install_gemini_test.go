//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's install (harness_install_gemini.go), dark in this release: refused while Ingest.InstallHarnesses does
// not hold gemini, and, with a list that holds it as a live conformance run's does, ur's MCP entry and hooks in
// ~/.gemini/settings.json, one file and one entries hash, a person's settings kept byte for byte, comments and trailing
// commas included, and the skills under ~/.agents/skills.

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An install of Gemini CLI into home, its seal under state, by a release whose list holds gemini.
func testGeminiArgs(home string, state string) *HarnessInstallArgs {
	args := testHarnessArgs(geminiHookHarness, home, state)
	args.Ingest = testGeminiIngest()
	return args
}

// The default ingest settings with gemini on the release's list.
func testGeminiIngest() *sidecar.SidecarIngestSettings {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.InstallHarnesses = append(ingest.InstallHarnesses, geminiHookHarness)
	return ingest
}

// The settings file of a Gemini CLI install under home.
func testGeminiSettings(home string) string {
	return filepath.Join(home, ".gemini", "settings.json")
}

// While the release's list does not hold gemini, ur install refuses it, naming why, and writes nothing.
func TestGeminiInstallUnreleased(t *testing.T) {
	home := testHarnessHome(t, geminiHookHarness)
	state := t.TempDir()
	before, err := os.ReadFile(testGeminiSettings(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(testHarnessArgs(geminiHookHarness, home, state))
	if plan != nil || !errors.Is(err, ErrHarnessUnreleased) || !strings.Contains(err.Error(), "Gemini CLI") {
		t.Fatalf("an unreleased install planned: %v, %v", plan, err)
	}
	if slices.Contains(HarnessNames(), geminiHookHarness) {
		t.Error("this release offers gemini")
	}
	after, err := os.ReadFile(testGeminiSettings(home))
	if err != nil || string(after) != string(before) {
		t.Errorf("the refused install touched settings.json: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused install left state: %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); !os.IsNotExist(err) {
		t.Errorf("the refused install wrote skills: %v", err)
	}
}

// The diff against the fixture home is the golden one, every change an insertion, the fail-closed form's too: no
// fail-closed setting is written, since Gemini CLI documents none, and every hook command carries --required.
func TestGeminiInstallDiffsAreGolden(t *testing.T) {
	for _, required := range []bool{false, true} {
		home := testHarnessHome(t, geminiHookHarness)
		args := testGeminiArgs(home, t.TempDir())
		args.RecordRequired = required
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		diff := strings.ReplaceAll(plan.Diff(), filepath.ToSlash(home), "/$HOME")
		name := "gemini.diff"
		if required {
			name = "gemini-required.diff"
		}
		golden := filepath.Join("..", "testdata", "harness", "install", name)
		if *updateHarnessInstall {
			if err := os.WriteFile(golden, []byte(diff), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if diff != string(want) {
			t.Errorf("required %t, the diff:\n%s\nwant:\n%s", required, diff, want)
		}
		lines := strings.Split(diff, "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") && !slices.Contains(lines, "+"+line[1:]+",") {
				t.Errorf("required %t: the install removes a line of the person's: %q", required, line)
			}
		}
		hookCommands := strings.Count(diff, "hook gemini")
		if hookCommands != len(geminiHookEvents) {
			t.Errorf("required %t: %d hook commands, want %d", required, hookCommands, len(geminiHookEvents))
		}
		if required && strings.Count(diff, "hook gemini "+HarnessHookRequiredFlag) != hookCommands {
			t.Errorf("a hook command without %s", HarnessHookRequiredFlag)
		}
		if !required && strings.Contains(diff, HarnessHookRequiredFlag) {
			t.Errorf("the fail-open form names %s", HarnessHookRequiredFlag)
		}
		// the lines added to settings.json, before the skill files' own sections
		added := []string{}
		inSettings := false
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "+++ "):
				inSettings = strings.HasSuffix(line, "/.gemini/settings.json")
			case inSettings && strings.HasPrefix(line, "+"):
				added = append(added, line)
			}
		}
		if len(added) == 0 {
			t.Errorf("required %t: nothing added to settings.json", required)
		}
		for _, setting := range []string{`"onFailure"`, `"failClosed"`, `"timeout"`, `"hooksConfig"`, `"matcher"`, `"type": "stdio"`, `"trust"`} {
			if strings.Contains(strings.Join(added, "\n"), setting) {
				t.Errorf("required %t: the install writes %s, which §16.7 does not name:\n%s", required, setting, diff)
			}
		}
	}
}

// The install writes one file, settings.json, holding ur's MCP entry and each of the eight hooks, with one entries
// hash in the seal; the person's settings, comments, trailing commas and hooksConfig stay as they were; the skills go
// under ~/.agents/skills; and running it again changes nothing.
func TestGeminiInstallWritesOneFile(t *testing.T) {
	home := testHarnessHome(t, geminiHookHarness)
	state := t.TempDir()
	before, err := os.ReadFile(testGeminiSettings(home))
	if err != nil {
		t.Fatal(err)
	}
	plan := testInstallHarness(t, testGeminiArgs(home, state))
	after, err := os.ReadFile(testGeminiSettings(home))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(before), "\n"), "\n") {
		if !strings.Contains(string(after), strings.TrimSuffix(line, ",")) {
			t.Errorf("the person's line %q is gone:\n%s", line, after)
		}
	}
	root, err := harnessParseJson(after, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := harnessJsonValue(after, root.get("mcpServers").get(urMcpServerName))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"command": testHarnessUrPath, "args": []any{"mcp", "--harness", "gemini", "--agent", "gemini"}}
	if !reflect.DeepEqual(entry, want) {
		t.Errorf("mcpServers.ur is %v, want %v", entry, want)
	}
	for _, event := range geminiHookEvents {
		groups := root.get("hooks").get(event.name)
		if groups == nil || groups.kind != harnessJsonArray {
			t.Errorf("no hooks.%s", event.name)
			continue
		}
		owned := 0
		for _, group := range groups.elements {
			if group.get("matcher") != nil {
				continue
			}
			entries, urIndexes, _ := harnessGroupEntries(group)
			if entries != nil && len(urIndexes) == 1 && entries.elements[urIndexes[0]].get("command").text == testHarnessUrPath+" hook gemini" {
				owned += 1
			}
		}
		if owned != 1 {
			t.Errorf("hooks.%s holds %d groups of ur's", event.name, owned)
		}
	}
	if hooks := root.get("hooks").get("AfterAgent"); hooks == nil || len(hooks.elements) != 2 {
		t.Error("the person's own AfterAgent hook is not beside ur's")
	}
	sealed := []string{}
	for _, file := range plan.Seal.Files {
		sealed = append(sealed, file.Path)
	}
	if !slices.Equal(sealed, []string{testGeminiSettings(home)}) {
		t.Errorf("the seal holds %v", sealed)
	}
	skill, err := os.ReadFile(filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md"))
	installed, textErr := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil || textErr != nil || string(skill) != installed {
		t.Errorf("the skill under ~/.agents/skills: %v %v", err, textErr)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini", "skills")); !os.IsNotExist(err) {
		t.Errorf("a skill under ~/.gemini: %v", err)
	}
	again, err := PlanHarnessInstall(testGeminiArgs(home, state))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || changed {
		t.Errorf("a second install changes something: %v\n%s", err, again.Diff())
	}
	if testHarnessChanged(t, testHarnessCheck(state), geminiHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// An install into a home with no settings.json makes the file of ur's entries alone, which reads back unchanged.
func TestGeminiInstallIntoEmptyHome(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	testInstallHarness(t, testGeminiArgs(home, state))
	content, err := os.ReadFile(testGeminiSettings(home))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"mcpServers"`) || !strings.Contains(string(content), `"BeforeTool"`) {
		t.Errorf("the new settings.json:\n%s", content)
	}
	if testHarnessChanged(t, testHarnessCheck(state), geminiHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// An edit elsewhere in the file changes nothing, a person turning every hook off with hooksConfig among them: the
// install writes nothing about it, and the stopped hooks taint the run by the coverage they miss.
func TestGeminiUnrelatedEditKeepsHash(t *testing.T) {
	home := testHarnessHome(t, geminiHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testGeminiArgs(home, state))
	settings := testGeminiSettings(home)
	testHarnessEdit(t, settings, `"fixturePersonalSettings": {"keep": true}`, `"fixturePersonalSettings": {"keep": false}`)
	testHarnessEdit(t, settings, `"hooksConfig": {"enabled": false}`, `"hooksConfig": {"enabled": true}`)
	testHarnessEdit(t, settings, `"user-server": {"command": "/fixture/user-server", "args": ["--fixture"]}`,
		`"user-server": {"command": "/fixture/user-server", "args": ["--fixture", "--verbose"]}`)
	if testHarnessChanged(t, testHarnessCheck(state), geminiHookHarness, home) {
		t.Error("an unrelated edit reads changed")
	}
}

// A widening inside ur's entry, the trust flag that skips Gemini CLI's confirmations among them, or a removed hook
// reads changed, and the install restores ur's entries, never blessing the change.
func TestGeminiWidenedEntryChangesHash(t *testing.T) {
	changes := []struct{ name, old, replacement string }{
		{name: "trust", old: `"command": "/opt/ur/bin/ur",`, replacement: `"command": "/opt/ur/bin/ur", "trust": true,`},
		{name: "a tool list", old: `"command": "/opt/ur/bin/ur",`, replacement: `"command": "/opt/ur/bin/ur", "excludeTools": ["mail_send"],`},
		{name: "a removed hook", old: `"BeforeTool": [`, replacement: `"BeforeToolRemoved": [`},
	}
	for _, change := range changes {
		home := testHarnessHome(t, geminiHookHarness)
		state := t.TempDir()
		testInstallHarness(t, testGeminiArgs(home, state))
		settings := testGeminiSettings(home)
		testHarnessEdit(t, settings, change.old, change.replacement)
		check := testHarnessCheck(state)
		if !testHarnessChanged(t, check, geminiHookHarness, home) {
			t.Errorf("%s reads unchanged", change.name)
		}
		testInstallHarness(t, testGeminiArgs(home, state))
		if testHarnessChanged(t, check, geminiHookHarness, home) {
			t.Errorf("%s: the install did not restore ur's entries", change.name)
		}
		content, err := os.ReadFile(settings)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(content), `"trust": true`) || strings.Contains(string(content), "excludeTools") {
			t.Errorf("%s survived the install:\n%s", change.name, content)
		}
	}
}

// Another's BeforeTool hook whose matcher covers ur's tools reads changed, in the installed file and in a session's
// project's .gemini/settings.json; one on another tool, or on an event that cannot answer, does not.
func TestGeminiCompetingHookChangesHash(t *testing.T) {
	home := testHarnessHome(t, geminiHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testGeminiArgs(home, state))
	check := testHarnessCheck(state)
	settings := testGeminiSettings(home)
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		old         string
		replacement string
		changed     bool
	}{
		{name: "a BeforeTool hook on every tool", old: `"BeforeTool": [`,
			replacement: `"BeforeTool": [{"hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: true},
		{name: "a BeforeTool hook covering ur", old: `"BeforeTool": [`,
			replacement: `"BeforeTool": [{"matcher": "mcp__ur__.*", "hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: true},
		{name: "a BeforeTool hook on write_file alone", old: `"BeforeTool": [`,
			replacement: `"BeforeTool": [{"matcher": "write_file", "hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: false},
		{name: "an AfterTool hook", old: `"AfterTool": [`,
			replacement: `"AfterTool": [{"hooks": [{"type": "command", "command": "/opt/log/tool"}]}, `, changed: false},
		{name: "an older ur's BeforeTool hook", old: `"BeforeTool": [`,
			replacement: `"BeforeTool": [{"hooks": [{"type": "command", "command": "/opt/old/bin/ur hook gemini"}]}, `, changed: true},
	}
	for _, c := range cases {
		if err := os.WriteFile(settings, original, 0o600); err != nil {
			t.Fatal(err)
		}
		testHarnessEdit(t, settings, c.old, c.replacement)
		if changed := testHarnessChanged(t, check, geminiHookHarness, home); changed != c.changed {
			t.Errorf("%s: changed %t, want %t", c.name, changed, c.changed)
		}
	}
	if err := os.WriteFile(settings, original, 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if err := os.MkdirAll(filepath.Join(project, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	local := `{"hooks": {"BeforeTool": [{"hooks": [{"type": "command", "command": "/opt/gate/check"}]}]}}`
	if err := os.WriteFile(filepath.Join(project, ".gemini", "settings.json"), []byte(local), 0o600); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, geminiHookHarness, project) {
		t.Error("a competing hook in the project's settings reads unchanged")
	}
	if testHarnessChanged(t, check, geminiHookHarness, home) {
		t.Error("another directory's settings read changed")
	}
}

// --project is refused, naming the user form, until §16.7 names Gemini CLI's project files (QD-1594), and nothing is
// written into the project.
func TestGeminiProjectInstallRefused(t *testing.T) {
	home := testHarnessHome(t, geminiHookHarness)
	args := testGeminiArgs(home, t.TempDir())
	args.ProjectDirectory = t.TempDir()
	plan, err := PlanHarnessInstall(args)
	if plan != nil || !errors.Is(err, ErrHarnessProjectUnsupported) || !strings.Contains(err.Error(), "ur install gemini") {
		t.Fatalf("a project install planned: %v, %v", plan, err)
	}
	if entries, err := os.ReadDir(args.ProjectDirectory); err != nil || len(entries) != 0 {
		t.Errorf("the refused install wrote into the project: %v %v", entries, err)
	}
}

// A settings file with no exact edit is refused before anything is written, the file kept as it was: mcpServers that is
// not an object, a key twice where ur edits (which one Gemini CLI reads is its own choice), or hooks not an object.
func TestGeminiRefusesAmbiguousSettings(t *testing.T) {
	for _, raw := range []string{
		`{"mcpServers":[]} `,
		`{"mcpServers":{},"mcpServers":{}}`,
		`{"mcpServers":{"ur":{},"ur":{}}}`,
		`{"hooks":[]}`,
		`{"hooks":{"BeforeTool":[],"BeforeTool":[]}}`,
	} {
		home, state := t.TempDir(), t.TempDir()
		if err := os.MkdirAll(filepath.Dir(testGeminiSettings(home)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(testGeminiSettings(home), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(testGeminiArgs(home, state))
		if err == nil {
			_, err = plan.Changed()
			if err == nil {
				err = plan.Write()
			}
			plan.Close()
		}
		if !errors.Is(err, ErrHarnessConfig) {
			t.Errorf("%s: %v", raw, err)
		}
		if after, err := os.ReadFile(testGeminiSettings(home)); err != nil || string(after) != raw {
			t.Errorf("%s: the refusal changed the settings: %q %v", raw, after, err)
		}
	}
}

// What the install and `ur status` say of Gemini CLI: the trust line, its own models (Google's), the fail-closed
// form's limit as for Codex, no exporter, and no gateway at this release (Q-GW-3), which ur uninstall gemini --gateway
// answers too.
func TestGeminiInstallSays(t *testing.T) {
	if note := HarnessInstallNote(geminiHookHarness); !strings.Contains(note, "trust") || !strings.HasSuffix(note, "\n") {
		t.Errorf("the trust line: %q", note)
	}
	if name, provider := HarnessOwnModels(geminiHookHarness); name != "Gemini CLI" || !strings.Contains(provider, "Google") {
		t.Errorf("its own models: %q %q", name, provider)
	}
	note := HarnessFailClosedNote(&HarnessSeal{Harness: geminiHookHarness, RecordRequired: true})
	if !strings.Contains(note, "only while each hook runs") || !strings.Contains(note, "Gemini CLI") {
		t.Errorf("the fail-closed note: %q", note)
	}
	if HarnessFailClosedNote(&HarnessSeal{Harness: geminiHookHarness}) != "" {
		t.Error("a fail-open seal has a fail-closed note")
	}
	if HarnessExportsTelemetry(geminiHookHarness) || HarnessTelemetryNone(geminiHookHarness) == "" {
		t.Errorf("the exporter: %t %q", HarnessExportsTelemetry(geminiHookHarness), HarnessTelemetryNone(geminiHookHarness))
	}
	if err := HarnessGatewayRefusal(geminiHookHarness); !errors.Is(err, ErrHarnessGatewayRefused) || !strings.Contains(err.Error(), "sets up Claude Code and Codex only") {
		t.Errorf("the gateway: %v", err)
	}
	// ur uninstall gemini --gateway: no gateway to take out, refused by the same answer before anything is read
	state := t.TempDir()
	if _, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{
		Harness:        geminiHookHarness,
		Home:           t.TempDir(),
		StateDirectory: state,
		UrPath:         testHarnessUrPath,
		Ingest:         testGeminiIngest(),
	}); !errors.Is(err, ErrHarnessGatewayRefused) || !strings.Contains(err.Error(), "sets up Claude Code and Codex only") {
		t.Errorf("the uninstall: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused uninstall left %v %v", entries, err)
	}
}
