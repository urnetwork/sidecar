//go:build !js && !ios && !android && !sdk_mobile_bind

// Copilot CLI's install (harness_install_copilot.go), dark in this release: refused while Ingest.InstallHarnesses does
// not hold copilot, and, with a list that holds it as a live conformance run's does, ur's MCP entry in
// ~/.copilot/mcp-config.json with every tool declared, the person's settings kept byte for byte, ur's whole hooks file
// ~/.copilot/hooks/ur.json sealed by its bytes, and the skills under ~/.agents/skills.

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An install of Copilot CLI into home, its seal under state, by a release whose list holds copilot.
func testCopilotArgs(home string, state string) *HarnessInstallArgs {
	args := testHarnessArgs(copilotHookHarness, home, state)
	args.Ingest = testCopilotIngest()
	return args
}

// The default ingest settings with copilot on the release's list.
func testCopilotIngest() *sidecar.SidecarIngestSettings {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.InstallHarnesses = append(ingest.InstallHarnesses, copilotHookHarness)
	return ingest
}

// The MCP config and ur's hooks file of a Copilot CLI install under home.
func testCopilotMcpConfig(home string) string {
	return filepath.Join(home, ".copilot", "mcp-config.json")
}

func testCopilotHooks(home string) string {
	return filepath.Join(home, ".copilot", "hooks", "ur.json")
}

// While the release's list does not hold copilot, ur install refuses it, naming why, and writes nothing.
func TestCopilotInstallUnreleased(t *testing.T) {
	home := testHarnessHome(t, copilotHookHarness)
	state := t.TempDir()
	before, err := os.ReadFile(testCopilotMcpConfig(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(testHarnessArgs(copilotHookHarness, home, state))
	if plan != nil || !errors.Is(err, ErrHarnessUnreleased) || !strings.Contains(err.Error(), "Copilot CLI") ||
		!strings.Contains(err.Error(), "ur hook copilot") {
		t.Fatalf("an unreleased install planned: %v, %v", plan, err)
	}
	if slices.Contains(HarnessNames(), copilotHookHarness) || slices.Contains(sidecar.DefaultSidecarSettings().Ingest.InstallHarnesses, copilotHookHarness) {
		t.Error("this release offers copilot")
	}
	after, err := os.ReadFile(testCopilotMcpConfig(home))
	if err != nil || string(after) != string(before) {
		t.Errorf("the refused install touched mcp-config.json: %v", err)
	}
	if _, err := os.Stat(testCopilotHooks(home)); !os.IsNotExist(err) {
		t.Errorf("the refused install wrote the hooks file: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused install left state: %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); !os.IsNotExist(err) {
		t.Errorf("the refused install wrote skills: %v", err)
	}
}

// The diff against the fixture home is the golden one: mcp-config.json's change an insertion, the hooks file new, the
// fail-closed form's too, with no fail-closed setting written, since Copilot CLI documents none, and every hook
// command carrying --required.
func TestCopilotInstallDiffsAreGolden(t *testing.T) {
	for _, required := range []bool{false, true} {
		home := testHarnessHome(t, copilotHookHarness)
		args := testCopilotArgs(home, t.TempDir())
		args.RecordRequired = required
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		diff := strings.ReplaceAll(plan.Diff(), filepath.ToSlash(home), "/$HOME")
		name := "copilot.diff"
		if required {
			name = "copilot-required.diff"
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
		hookCommands := strings.Count(diff, "hook copilot")
		if hookCommands != len(copilotHookEvents) {
			t.Errorf("required %t: %d hook commands, want %d", required, hookCommands, len(copilotHookEvents))
		}
		if required && strings.Count(diff, "hook copilot "+HarnessHookRequiredFlag) != hookCommands {
			t.Errorf("a hook command without %s", HarnessHookRequiredFlag)
		}
		if !required && strings.Contains(diff, HarnessHookRequiredFlag) {
			t.Errorf("the fail-open form names %s", HarnessHookRequiredFlag)
		}
		// the lines added to Copilot CLI's own files, before the skill files' sections
		added := []string{}
		inCopilot := false
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "+++ "):
				inCopilot = strings.Contains(line, "/.copilot/")
			case inCopilot && strings.HasPrefix(line, "+"):
				added = append(added, line)
			}
		}
		if len(added) == 0 {
			t.Errorf("required %t: nothing added to Copilot CLI's files", required)
		}
		for _, setting := range []string{`"onFailure"`, `"failClosed"`, `"timeoutSec"`, `"timeout"`, `"matcher"`, `"powershell"`, "person.json", "mail_", "calendar_"} {
			if strings.Contains(strings.Join(added, "\n"), setting) {
				t.Errorf("required %t: the install writes %s:\n%s", required, setting, diff)
			}
		}
	}
}

// Check the complete entry after both installation and repair. The harness
// and the initial agent have the same spelling but occupy different slots.
func testCopilotInstalledEntry(t *testing.T, after []byte) {
	t.Helper()
	root, err := harnessParseJson(after, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := harnessJsonValue(after, root.get("mcpServers").get(urMcpServerName))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"command": testHarnessUrPath, "args": []any{"mcp", "--harness", "copilot", "--agent", "copilot"}, "tools": []any{"*"}}
	if !reflect.DeepEqual(entry, want) {
		t.Errorf("mcpServers.ur is %v, want %v", entry, want)
	}
}

// The install writes ur's MCP entry into mcp-config.json, every tool declared, and its whole hooks file, each of the
// eight events running ur hook copilot; the person's settings and own hooks file stay as they were; the seal holds the
// two files; the skills go under ~/.agents/skills; and running it again changes nothing.
func TestCopilotInstallWritesItsFiles(t *testing.T) {
	home := testHarnessHome(t, copilotHookHarness)
	state := t.TempDir()
	before, err := os.ReadFile(testCopilotMcpConfig(home))
	if err != nil {
		t.Fatal(err)
	}
	personHooks := filepath.Join(home, ".copilot", "hooks", "person.json")
	personBefore, err := os.ReadFile(personHooks)
	if err != nil {
		t.Fatal(err)
	}
	plan := testInstallHarness(t, testCopilotArgs(home, state))
	after, err := os.ReadFile(testCopilotMcpConfig(home))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(before), "\n"), "\n") {
		if !strings.Contains(string(after), strings.TrimSuffix(line, ",")) {
			t.Errorf("the person's line %q is gone:\n%s", line, after)
		}
	}
	testCopilotInstalledEntry(t, after)
	hooks, err := os.ReadFile(testCopilotHooks(home))
	if err != nil {
		t.Fatal(err)
	}
	var hooksFile struct {
		Version int                            `json:"version"`
		Hooks   map[string][]map[string]string `json:"hooks"`
	}
	if err := json.Unmarshal(hooks, &hooksFile); err != nil {
		t.Fatalf("the hooks file is no JSON: %v\n%s", err, hooks)
	}
	if hooksFile.Version != 1 || len(hooksFile.Hooks) != len(copilotHookEvents) {
		t.Errorf("the hooks file: version %d, %d events", hooksFile.Version, len(hooksFile.Hooks))
	}
	for _, event := range copilotHookEvents {
		entries := hooksFile.Hooks[event]
		if len(entries) != 1 || !reflect.DeepEqual(entries[0], map[string]string{"type": "command", "bash": testHarnessUrPath + " hook copilot"}) {
			t.Errorf("hooks.%s: %v", event, entries)
		}
	}
	previous := -1
	for _, event := range copilotHookEvents {
		at := bytes.Index(hooks, []byte(`"`+event+`"`))
		if at <= previous {
			t.Errorf("%s is out of §16.7's order", event)
		}
		previous = at
	}
	if personAfter, err := os.ReadFile(personHooks); err != nil || !bytes.Equal(personAfter, personBefore) {
		t.Errorf("the person's own hooks file changed: %v", err)
	}
	sealed := []string{}
	for _, file := range plan.Seal.Files {
		sealed = append(sealed, file.Path)
	}
	if !slices.Equal(sealed, []string{testCopilotMcpConfig(home), testCopilotHooks(home)}) {
		t.Errorf("the seal holds %v", sealed)
	}
	if info, err := os.Stat(testCopilotHooks(home)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the hooks file's mode: %v %v", info, err)
	}
	skill, err := os.ReadFile(filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md"))
	installed, textErr := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil || textErr != nil || string(skill) != installed {
		t.Errorf("the skill under ~/.agents/skills: %v %v", err, textErr)
	}
	if _, err := os.Stat(filepath.Join(home, ".copilot", "skills")); !os.IsNotExist(err) {
		t.Errorf("a skill under ~/.copilot: %v", err)
	}
	again, err := PlanHarnessInstall(testCopilotArgs(home, state))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || changed {
		t.Errorf("a second install changes something: %v\n%s", err, again.Diff())
	}
	if testHarnessChanged(t, testHarnessCheck(state), copilotHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// An install into a home with no ~/.copilot makes both files of ur's entries alone, which read back unchanged; an
// agent and an instance ride on the entry's and every hook's command.
func TestCopilotInstallIntoEmptyHome(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	args := testCopilotArgs(home, state)
	args.Agent = "fixture-agent"
	args.Instance = "fixture-instance"
	testInstallHarness(t, args)
	content, err := os.ReadFile(testCopilotMcpConfig(home))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		McpServers map[string]copilotMcpEntry `json:"mcpServers"`
	}
	if err := json.Unmarshal(content, &config); err != nil || len(config.McpServers) != 1 {
		t.Fatalf("the new mcp-config.json: %v\n%s", err, content)
	}
	wantArgs := []string{"mcp", "--harness", "copilot", "--agent", "fixture-agent", "--instance", "fixture-instance"}
	if entry := config.McpServers[urMcpServerName]; entry.Command != testHarnessUrPath || !slices.Equal(entry.Args, wantArgs) || !slices.Equal(entry.Tools, []string{"*"}) {
		t.Errorf("the entry: %+v", entry)
	}
	hooks, err := os.ReadFile(testCopilotHooks(home))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(hooks), testHarnessUrPath+" hook copilot --instance fixture-instance") != len(copilotHookEvents) {
		t.Errorf("the hooks file's commands:\n%s", hooks)
	}
	if testHarnessChanged(t, testHarnessCheck(state), copilotHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// An edit elsewhere in mcp-config.json changes nothing, another server's entry among them, nor does the person's own
// hooks file beside ur's.
func TestCopilotUnrelatedEditKeepsHash(t *testing.T) {
	home := testHarnessHome(t, copilotHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testCopilotArgs(home, state))
	config := testCopilotMcpConfig(home)
	testHarnessEdit(t, config, `"fixturePersonalSettings": {"keep": true}`, `"fixturePersonalSettings": {"keep": false}`)
	testHarnessEdit(t, config, `"args": ["--fixture"]`, `"args": ["--fixture", "--verbose"]`)
	testHarnessEdit(t, filepath.Join(home, ".copilot", "hooks", "person.json"), `"/fixture/notify-done"`, `"/fixture/notify-done --loud"`)
	if testHarnessChanged(t, testHarnessCheck(state), copilotHookHarness, home) {
		t.Error("an unrelated edit reads changed")
	}
}

// Any edit to ur's hooks file reads changed, its bytes being what the seal holds: a space, another's hook added beside
// ur's, an event taken out, the file removed. The install writes ur's rendering back, which reads unchanged again.
func TestCopilotHooksFileIsSealedWhole(t *testing.T) {
	home := testHarnessHome(t, copilotHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testCopilotArgs(home, state))
	path := testCopilotHooks(home)
	rendering, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check := testHarnessCheck(state)
	edits := []struct {
		name string
		edit func(content []byte) []byte
	}{
		{name: "a trailing space", edit: func(content []byte) []byte { return append(slices.Clone(content), ' ') }},
		{name: "another's preToolUse hook", edit: func(content []byte) []byte {
			return bytes.Replace(content, []byte(`"preToolUse": [`), []byte(`"preToolUse": [{"type": "command", "bash": "/opt/gate/allow"}, `), 1)
		}},
		{name: "a removed event", edit: func(content []byte) []byte {
			return bytes.Replace(content, []byte(`"preToolUse"`), []byte(`"preToolUseRemoved"`), 1)
		}},
		{name: "an older ur", edit: func(content []byte) []byte {
			return bytes.ReplaceAll(content, []byte(testHarnessUrPath), []byte("/opt/old/bin/ur"))
		}},
	}
	for _, edit := range edits {
		if err := os.WriteFile(path, edit.edit(rendering), 0o600); err != nil {
			t.Fatal(err)
		}
		if !testHarnessChanged(t, check, copilotHookHarness, home) {
			t.Errorf("%s reads unchanged", edit.name)
		}
		testInstallHarness(t, testCopilotArgs(home, state))
		if content, err := os.ReadFile(path); err != nil || !bytes.Equal(content, rendering) {
			t.Errorf("%s: the install did not write ur's rendering back: %v", edit.name, err)
		}
		if testHarnessChanged(t, check, copilotHookHarness, home) {
			t.Errorf("%s: the restored file reads changed", edit.name)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, copilotHookHarness, home) {
		t.Error("a removed hooks file reads unchanged")
	}
}

// A change inside ur's entry reads changed, a narrowed tools list among them, and the install restores the entry,
// never blessing the change.
func TestCopilotWidenedEntryChangesHash(t *testing.T) {
	changes := []struct{ name, old, replacement string }{
		{name: "a narrowed tools list", old: `"tools": [
        "*"
      ]`, replacement: `"tools": ["dns_set"]`},
		{name: "an added member", old: `"command": "/opt/ur/bin/ur",`, replacement: `"command": "/opt/ur/bin/ur", "trust": true,`},
		{name: "another harness named", old: `"--harness",
        "copilot"`, replacement: `"--harness",
        "claude"`},
		{name: "another agent named", old: `"--agent",
        "copilot"`, replacement: `"--agent",
        "other"`},
	}
	for _, change := range changes {
		home := testHarnessHome(t, copilotHookHarness)
		state := t.TempDir()
		testInstallHarness(t, testCopilotArgs(home, state))
		config := testCopilotMcpConfig(home)
		testHarnessEdit(t, config, change.old, change.replacement)
		check := testHarnessCheck(state)
		if !testHarnessChanged(t, check, copilotHookHarness, home) {
			t.Errorf("%s reads unchanged", change.name)
		}
		testInstallHarness(t, testCopilotArgs(home, state))
		if testHarnessChanged(t, check, copilotHookHarness, home) {
			t.Errorf("%s: the install did not restore ur's entry", change.name)
		}
		content, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		testCopilotInstalledEntry(t, content)
		if strings.Contains(string(content), `"trust": true`) || strings.Contains(string(content), `["dns_set"]`) {
			t.Errorf("%s survived the install:\n%s", change.name, content)
		}
	}
}

// The entry declares every tool, the one harness of six whose file could leave mail and calendars out: one
// daemon-enforced mcp_mail switch governs them for every harness instead (QD-1658, S-REACH-4), so with the release's
// mail tools in the catalog or without them the entry is ["*"], neither file names a mail tool, and a list a person
// narrows to leave mail out reads changed rather than standing as the switch.
func TestCopilotToolsDeclareEveryTool(t *testing.T) {
	ingest := testCopilotIngest()
	for _, outward := range [][]string{McpOutwardToolNames(), nil} {
		template := newHarnessTemplate(copilotHookHarness, testHarnessUrPath, "", "", outward, ingest)
		entry := (&copilotMcpEntryFile{}).entry(template)
		if !slices.Equal(entry.Tools, []string{"*"}) {
			t.Errorf("with outward tools %v the entry's tools are %v", outward, entry.Tools)
		}
	}
	home := testHarnessHome(t, copilotHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testCopilotArgs(home, state))
	for _, path := range []string{testCopilotMcpConfig(home), testCopilotHooks(home)} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, mark := range append(slices.Clone(testRetiredMailLeaveOuts), "mail_", "calendar_") {
			if strings.Contains(string(content), mark) {
				t.Errorf("%s names %s", path, mark)
			}
		}
	}
	testHarnessEdit(t, testCopilotMcpConfig(home), `"tools": [
        "*"
      ]`, `"tools": ["dns_set", "evs_read"]`)
	if !testHarnessChanged(t, testHarnessCheck(state), copilotHookHarness, home) {
		t.Error("a tools list without mail reads unchanged")
	}
}

// --project is refused, naming the user form, until §16.7 names Copilot CLI's project files (QD-1594), and nothing is
// written into the project.
func TestCopilotProjectInstallRefused(t *testing.T) {
	home := testHarnessHome(t, copilotHookHarness)
	args := testCopilotArgs(home, t.TempDir())
	args.ProjectDirectory = t.TempDir()
	plan, err := PlanHarnessInstall(args)
	if plan != nil || !errors.Is(err, ErrHarnessProjectUnsupported) || !strings.Contains(err.Error(), "ur install copilot") {
		t.Fatalf("a project install planned: %v, %v", plan, err)
	}
	if entries, err := os.ReadDir(args.ProjectDirectory); err != nil || len(entries) != 0 {
		t.Errorf("the refused install wrote into the project: %v %v", entries, err)
	}
}

// An MCP config with no exact edit is refused before anything is written, the file kept as it was: a key twice where
// ur edits, ur's entry naming a member twice, or mcpServers that is not an object.
func TestCopilotRefusesAmbiguousMcpConfig(t *testing.T) {
	for _, raw := range []string{
		`{"mcpServers":{},"mcpServers":{}}`,
		`{"mcpServers":{"ur":{},"ur":{}}}`,
		`{"mcpServers":{"ur":{"tools":["fixture_other"],"tool\u0073":["*"]}}}`,
		`{"mcpServers":[]}`,
	} {
		home, state := t.TempDir(), t.TempDir()
		if err := os.MkdirAll(filepath.Dir(testCopilotMcpConfig(home)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(testCopilotMcpConfig(home), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(testCopilotArgs(home, state))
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
		if after, err := os.ReadFile(testCopilotMcpConfig(home)); err != nil || string(after) != raw {
			t.Errorf("%s: the refusal changed the config: %q %v", raw, after, err)
		}
		if _, err := os.Stat(testCopilotHooks(home)); !os.IsNotExist(err) {
			t.Errorf("%s: the refusal wrote the hooks file: %v", raw, err)
		}
	}
}

// The entry's hash follows ur's entry alone: an edit to another member of the file keeps it, an edit inside the entry
// moves it.
func TestCopilotMcpEntryDigestFollowsOnlyItsEntry(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	template := newHarnessTemplate(copilotHookHarness, filepath.Join(t.TempDir(), "ur"), "", "", nil, ingest)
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

// What the install and `ur status` say of Copilot CLI: nothing more of its organization's settings (the server
// instructions are the backstop), its own models (GitHub's), the fail-closed form's limit as for Codex, no exporter,
// and no gateway at this release, which ur uninstall copilot --gateway answers too.
func TestCopilotInstallSays(t *testing.T) {
	if note := HarnessInstallNote(copilotHookHarness); note != "" {
		t.Errorf("the install says more: %q", note)
	}
	if name, provider := HarnessOwnModels(copilotHookHarness); name != "Copilot CLI" || !strings.Contains(provider, "GitHub") {
		t.Errorf("its own models: %q %q", name, provider)
	}
	note := HarnessFailClosedNote(&HarnessSeal{Harness: copilotHookHarness, RecordRequired: true})
	if !strings.Contains(note, "only while each hook runs") || !strings.Contains(note, "Copilot CLI") {
		t.Errorf("the fail-closed note: %q", note)
	}
	if HarnessFailClosedNote(&HarnessSeal{Harness: copilotHookHarness}) != "" {
		t.Error("a fail-open seal has a fail-closed note")
	}
	if HarnessExportsTelemetry(copilotHookHarness) || !strings.Contains(HarnessTelemetryNone(copilotHookHarness), "Copilot CLI") {
		t.Errorf("the exporter: %t %q", HarnessExportsTelemetry(copilotHookHarness), HarnessTelemetryNone(copilotHookHarness))
	}
	if err := HarnessGatewayRefusal(copilotHookHarness); !errors.Is(err, ErrHarnessGatewayRefused) || !strings.Contains(err.Error(), "Copilot CLI") {
		t.Errorf("the gateway: %v", err)
	}
	state := t.TempDir()
	if _, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{
		Harness:        copilotHookHarness,
		Home:           t.TempDir(),
		StateDirectory: state,
		UrPath:         testHarnessUrPath,
		Ingest:         testCopilotIngest(),
	}); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("the uninstall: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused uninstall left %v %v", entries, err)
	}
	args := testCopilotArgs(t.TempDir(), t.TempDir())
	args.Gateway = &HarnessGateway{}
	if plan, err := PlanHarnessInstall(args); plan != nil || !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("an install with gateway settings: %v, %v", plan, err)
	}
	args = testCopilotArgs(t.TempDir(), t.TempDir())
	args.Telemetry = &HarnessTelemetry{}
	if plan, err := PlanHarnessInstall(args); plan != nil || err == nil {
		t.Errorf("an install with a telemetry pair: %v, %v", plan, err)
	}
}
