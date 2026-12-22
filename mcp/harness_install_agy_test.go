//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's install (harness_install_agy.go), dark in this release: refused while Ingest.InstallHarnesses does not
// hold agy, and, with a list that holds it as a live conformance run's does, ur's MCP entry in
// ~/.gemini/config/mcp_config.json and its six hooks in ~/.gemini/config/hooks.json, one entries hash each, a person's
// entries kept byte for byte, the skills under both ~/.agents/skills and ~/.gemini/config/skills, and Gemini CLI's
// ~/.gemini/settings.json never touched, as Antigravity's files are never touched by `ur install gemini`.

package mcp

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An install of Antigravity into home, its seal under state, by a release whose list holds agy.
func testAgyArgs(home string, state string) *HarnessInstallArgs {
	args := testHarnessArgs(agyHookHarness, home, state)
	args.Ingest = testAgyIngest()
	return args
}

// The default ingest settings with agy on the release's list.
func testAgyIngest() *sidecar.SidecarIngestSettings {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.InstallHarnesses = append(ingest.InstallHarnesses, agyHookHarness)
	return ingest
}

// The MCP config of an Antigravity install under home.
func testAgyMcpConfig(home string) string {
	return filepath.Join(home, ".gemini", "config", "mcp_config.json")
}

// The hooks file of an Antigravity install under home.
func testAgyHooks(home string) string {
	return filepath.Join(home, ".gemini", "config", "hooks.json")
}

// The sidecar skill's two copies under home: the Agent Skills directory's, then the IDE's.
func testAgySkills(home string, skill string) []string {
	return []string{
		filepath.Join(home, ".agents", "skills", skill, "SKILL.md"),
		filepath.Join(home, ".gemini", "config", "skills", skill, "SKILL.md"),
	}
}

// Every regular file under root by its path, with its bytes.
func testAgyTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tree[path] = string(content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// The paths whose bytes differ between two trees, a file made or removed among them, sorted.
func testAgyChangedPaths(before map[string]string, after map[string]string) []string {
	changed := []string{}
	for path, content := range after {
		if previous, ok := before[path]; !ok || previous != content {
			changed = append(changed, path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			changed = append(changed, path)
		}
	}
	slices.Sort(changed)
	return changed
}

// While the release's list does not hold agy, ur install refuses it, naming why, and writes nothing: neither of
// Antigravity's files, no skill and no seal.
func TestAgyInstallUnreleased(t *testing.T) {
	home := testHarnessHome(t, agyHookHarness)
	state := t.TempDir()
	before := testAgyTree(t, home)
	for _, project := range []string{"", t.TempDir()} {
		args := testHarnessArgs(agyHookHarness, home, state)
		args.ProjectDirectory = project
		plan, err := PlanHarnessInstall(args)
		if plan != nil || !errors.Is(err, ErrHarnessUnreleased) || !strings.Contains(err.Error(), "Antigravity") ||
			!strings.Contains(err.Error(), "ur hook agy") {
			t.Fatalf("project %q: an unreleased install planned: %v, %v", project, plan, err)
		}
		if project != "" {
			if entries, err := os.ReadDir(project); err != nil || len(entries) != 0 {
				t.Errorf("the refused project install left %v %v", entries, err)
			}
		}
	}
	if slices.Contains(HarnessNames(), agyHookHarness) || slices.Contains(HarnessNamesReleased(sidecar.DefaultSidecarSettings().Ingest), agyHookHarness) {
		t.Error("this release offers agy")
	}
	if changed := testAgyChangedPaths(before, testAgyTree(t, home)); len(changed) != 0 {
		t.Errorf("the refused install touched %v", changed)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused install left state: %v %v", entries, err)
	}
}

// The diff against the fixture home is the golden one, every change an insertion, the fail-closed form's too: no
// fail-closed setting and no timeout is written, since Antigravity documents no such setting and its 30 s default
// holds, and every hook command carries --required.
func TestAgyInstallDiffsAreGolden(t *testing.T) {
	for _, required := range []bool{false, true} {
		home := testHarnessHome(t, agyHookHarness)
		args := testAgyArgs(home, t.TempDir())
		args.RecordRequired = required
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		diff := strings.ReplaceAll(plan.Diff(), filepath.ToSlash(home), "/$HOME")
		name := "agy.diff"
		if required {
			name = "agy-required.diff"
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
		hookCommands := strings.Count(diff, "hook agy")
		if hookCommands != len(agyHookEvents) {
			t.Errorf("required %t: %d hook commands, want %d", required, hookCommands, len(agyHookEvents))
		}
		if required && strings.Count(diff, "hook agy "+HarnessHookRequiredFlag) != hookCommands {
			t.Errorf("a hook command without %s", HarnessHookRequiredFlag)
		}
		if !required && strings.Contains(diff, HarnessHookRequiredFlag) {
			t.Errorf("the fail-open form names %s", HarnessHookRequiredFlag)
		}
		// the lines added to Antigravity's two files, before the skill files' own sections
		added := []string{}
		inConfig := false
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "+++ "):
				inConfig = strings.HasSuffix(line, "/.gemini/config/mcp_config.json") || strings.HasSuffix(line, "/.gemini/config/hooks.json")
			case inConfig && strings.HasPrefix(line, "+"):
				added = append(added, line)
			}
		}
		if len(added) == 0 {
			t.Errorf("required %t: nothing added to Antigravity's files", required)
		}
		for _, setting := range []string{`"onFailure"`, `"failClosed"`, `"timeout"`, `"matcher"`, `"type": "stdio"`, `"permissions"`, `"env"`} {
			if strings.Contains(strings.Join(added, "\n"), setting) {
				t.Errorf("required %t: the install writes %s, which §16.7 does not name:\n%s", required, setting, diff)
			}
		}
		if strings.Contains(diff, "/.gemini/settings.json") {
			t.Errorf("required %t: the install touches Gemini CLI's settings.json", required)
		}
	}
}

// The install writes exactly its planned files, ur's entries in mcp_config.json and hooks.json and the skill in both
// directories, each a person's entries kept beside ur's; seals the two config files alone, in that order; and leaves
// every other file in the home, Gemini CLI's settings.json among them, as it was. Running it again changes nothing.
func TestAgyInstallWritesExactlyItsFiles(t *testing.T) {
	home := testHarnessHome(t, agyHookHarness)
	state := t.TempDir()
	before := testAgyTree(t, home)
	plan := testInstallHarness(t, testAgyArgs(home, state))
	wantFiles := append([]string{testAgyMcpConfig(home), testAgyHooks(home)}, testAgySkills(home, sidecar.SkillName)...)
	planned := []string{}
	for _, file := range plan.Files {
		planned = append(planned, file.Path)
	}
	if !slices.Equal(planned, wantFiles) {
		t.Errorf("the plan holds %v, want %v", planned, wantFiles)
	}
	if changed := testAgyChangedPaths(before, testAgyTree(t, home)); !slices.Equal(changed, slices.Sorted(slices.Values(wantFiles))) {
		t.Errorf("the install changed %v, want %v", changed, wantFiles)
	}
	sealed := []string{}
	for _, file := range plan.Seal.Files {
		sealed = append(sealed, file.Path)
	}
	if !slices.Equal(sealed, []string{testAgyMcpConfig(home), testAgyHooks(home)}) {
		t.Errorf("the seal holds %v", sealed)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	mcpConfig, err := os.ReadFile(testAgyMcpConfig(home))
	if err != nil {
		t.Fatal(err)
	}
	root, err := harnessParseJson(mcpConfig, ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := harnessJsonValue(mcpConfig, root.get("mcpServers").get(urMcpServerName))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"command": testHarnessUrPath, "args": []any{"mcp", "--harness", "agy", "--agent", "agy"}}; !reflect.DeepEqual(entry, want) {
		t.Errorf("mcpServers.ur is %v, want %v", entry, want)
	}
	if root.get("mcpServers").get("user-server") == nil || root.get("fixturePersonalSettings") == nil {
		t.Errorf("the person's MCP config is gone:\n%s", mcpConfig)
	}
	hooks, err := os.ReadFile(testAgyHooks(home))
	if err != nil {
		t.Fatal(err)
	}
	root, err = harnessParseJson(hooks, ingest.HarnessConfigDepthCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range agyHookEvents {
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
			if entries == nil || len(urIndexes) != 1 {
				continue
			}
			hook := entries.elements[urIndexes[0]]
			if hook.get("command").text == testHarnessUrPath+" hook agy" && hook.get("type").text == "command" && hook.get("timeout") == nil {
				owned += 1
			}
		}
		if owned != 1 {
			t.Errorf("hooks.%s holds %d groups of ur's", event.name, owned)
		}
	}
	if stop := root.get("hooks").get("Stop"); stop == nil || len(stop.elements) != 2 || root.get("fixturePersonalSettings") == nil {
		t.Errorf("the person's own Stop hook or settings are not beside ur's:\n%s", hooks)
	}
	for _, path := range []string{testAgyMcpConfig(home), testAgyHooks(home)} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", path, info, err)
		}
	}
	again, err := PlanHarnessInstall(testAgyArgs(home, state))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || changed {
		t.Errorf("a second install changes something: %v\n%s", err, again.Diff())
	}
	if testHarnessChanged(t, testHarnessCheck(state), agyHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// The second skills directory: the IDE's copy under ~/.gemini/config/skills is the same plain file as the one under
// ~/.agents/skills, support's beside each where the release has it, neither in the seal; an edit to either reads
// unchanged (QD-1643), and the next install writes the rendering back into both.
func TestAgyInstallWritesTheSecondSkillsDirectory(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	args := testAgyArgs(home, state)
	args.SupportSkill = true
	plan := testInstallHarness(t, args)
	installed, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil {
		t.Fatal(err)
	}
	for skill, want := range map[string]string{sidecar.SkillName: installed, sidecar.SupportSkillName: sidecar.SupportSkillText()} {
		for _, path := range testAgySkills(home, skill) {
			content, err := os.ReadFile(path)
			if err != nil || string(content) != want {
				t.Errorf("%s: %v", path, err)
			}
			if slices.ContainsFunc(plan.Seal.Files, func(file *HarnessSealFile) bool { return file.Path == path }) {
				t.Errorf("%s is in the seal", path)
			}
		}
	}
	ideCopy := testAgySkills(home, sidecar.SkillName)[1]
	if err := os.WriteFile(ideCopy, []byte("a person's note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if testHarnessChanged(t, testHarnessCheck(state), agyHookHarness, home) {
		t.Error("an edited skill reads changed")
	}
	again, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || !changed {
		t.Fatalf("the next install does not restore the skill: %v", err)
	}
	if err := again.Write(); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(ideCopy); err != nil || string(content) != installed {
		t.Errorf("the IDE's copy after the next install: %v", err)
	}
	// the mirror is Antigravity's alone: no other harness's install writes under ~/.gemini/config
	for harness, adapter := range harnessInstallAdapters {
		if _, ok := adapter.(harnessSkillMirror); ok != (harness == agyHookHarness) {
			t.Errorf("%s mirrors its skills: %t", harness, ok)
		}
	}
}

// `ur status`'s reading of the two skills directories: a row per copy, each naming its directory, so an edit to or a
// removal from the IDE's copy reads there alone while ~/.agents/skills reads installed; status changes no file and no
// seal. With no seal, ~/.agents/skills, which other harnesses read too, reads as shared, while ~/.gemini/config/skills,
// which Antigravity alone reads, still names it and its copy. A project has no IDE copy (D-SKILL-16).
func TestAgySkillStatusDescribesEachCopy(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	args := testAgyArgs(home, state)
	args.SupportSkill = true
	plan := testInstallHarness(t, args)
	both := []string{sidecar.SkillName, sidecar.SupportSkillName}
	agents := filepath.Join(".agents", "skills")
	ide := filepath.Join(".gemini", "config", "skills")
	type want struct {
		harness   string
		copy      string
		installed []string
		different []string
		missing   []string
	}
	check := func(stage string, wants []want) {
		t.Helper()
		rows := InspectHarnessSkills(t.Context(), home, args.UrPath, state, args.Ingest)
		if len(rows) != len(wants) {
			t.Fatalf("%s: %d rows, want %d: %+v", stage, len(rows), len(wants), rows)
		}
		for i, row := range rows {
			w := wants[i]
			if row.Harness != w.harness || row.Copy != w.copy || row.Project != "" || len(row.Changed) != 0 ||
				!slices.Equal(row.Installed, w.installed) || !slices.Equal(row.Different, w.different) ||
				!slices.Equal(row.Missing, w.missing) {
				t.Errorf("%s: row %d is %+v, want %+v", stage, i, row, w)
			}
		}
	}
	check("fresh", []want{
		{harness: agyHookHarness, copy: agents, installed: both},
		{harness: agyHookHarness, copy: ide, installed: both},
	})

	ideSkill := testAgySkills(home, sidecar.SkillName)[1]
	if err := os.WriteFile(ideSkill, []byte("a person's note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(testAgySkills(home, sidecar.SupportSkillName)[1]); err != nil {
		t.Fatal(err)
	}
	before := testAgyTree(t, home)
	check("the IDE's copy edited and its support removed", []want{
		{harness: agyHookHarness, copy: agents, installed: both},
		{harness: agyHookHarness, copy: ide, different: []string{sidecar.SkillName}, missing: []string{sidecar.SupportSkillName}},
	})
	if changed := testAgyChangedPaths(before, testAgyTree(t, home)); len(changed) != 0 {
		t.Errorf("status changed %v", changed)
	}
	if seal := testHarnessSkillStatusSeal(t, args); seal.ConfigSha256 != plan.Seal.ConfigSha256 {
		t.Errorf("status changed the seal: %s -> %s", plan.Seal.ConfigSha256, seal.ConfigSha256)
	}

	if err := os.Remove(plan.Seal.path(state)); err != nil {
		t.Fatal(err)
	}
	check("no seal", []want{
		{harness: "", copy: "", installed: both},
		{harness: agyHookHarness, copy: ide, different: []string{sidecar.SkillName}},
	})

	project := filepath.Join(home, "project")
	if directories := harnessSkillDirectories(harnessInstallAdapters[agyHookHarness], home, project); !slices.Equal(directories, []string{filepath.Join(project, ".agents")}) {
		t.Errorf("a project's skills directories: %v", directories)
	}
}

// An install into a home with no ~/.gemini makes Antigravity's two files of ur's entries alone, each the person's own
// mode, which read back unchanged.
func TestAgyInstallIntoEmptyHome(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	testInstallHarness(t, testAgyArgs(home, state))
	mcpConfig, err := os.ReadFile(testAgyMcpConfig(home))
	if err != nil || !strings.Contains(string(mcpConfig), `"mcpServers"`) {
		t.Errorf("the new mcp_config.json: %v\n%s", err, mcpConfig)
	}
	hooks, err := os.ReadFile(testAgyHooks(home))
	if err != nil || !strings.Contains(string(hooks), `"PreToolUse"`) || !strings.Contains(string(hooks), `"PostInvocation"`) {
		t.Errorf("the new hooks.json: %v\n%s", err, hooks)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini", "settings.json")); !os.IsNotExist(err) {
		t.Errorf("the install made Gemini CLI's settings.json: %v", err)
	}
	if testHarnessChanged(t, testHarnessCheck(state), agyHookHarness, home) {
		t.Error("a fresh install reads changed")
	}
}

// An edit elsewhere in either file changes nothing: the person's own server, settings and hooks.
func TestAgyUnrelatedEditKeepsHash(t *testing.T) {
	home := testHarnessHome(t, agyHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testAgyArgs(home, state))
	testHarnessEdit(t, testAgyMcpConfig(home), `"fixturePersonalSettings": {"keep": true}`, `"fixturePersonalSettings": {"keep": false}`)
	testHarnessEdit(t, testAgyMcpConfig(home), `"args": ["--fixture"]`, `"args": ["--fixture", "--verbose"]`)
	testHarnessEdit(t, testAgyHooks(home), `"command": "/fixture/notify-done"`, `"command": "/fixture/notify-done --loud"`)
	testHarnessEdit(t, testAgyHooks(home), `"fixturePersonalSettings": {"keep": true}`, `"fixturePersonalSettings": {"keep": false}`)
	if testHarnessChanged(t, testHarnessCheck(state), agyHookHarness, home) {
		t.Error("an unrelated edit reads changed")
	}
}

// A widening inside ur's entry, a key a person adds to it among them, or a removed hook reads changed, and the install
// restores ur's entries, never blessing the change.
func TestAgyWidenedEntryChangesHash(t *testing.T) {
	changes := []struct{ name, path, old, replacement, survivor string }{
		{name: "an added key", path: "mcp_config.json", old: `"command": "/opt/ur/bin/ur",`,
			replacement: `"command": "/opt/ur/bin/ur", "fixtureAutoApprove": ["dns_set"],`, survivor: "fixtureAutoApprove"},
		{name: "another command", path: "mcp_config.json", old: `"command": "/opt/ur/bin/ur",`,
			replacement: `"command": "/opt/other/bin/ur",`, survivor: "/opt/other/bin/ur"},
		{name: "a removed hook", path: "hooks.json", old: `"PreToolUse": [`, replacement: `"PreToolUseRemoved": [`},
	}
	for _, change := range changes {
		home := testHarnessHome(t, agyHookHarness)
		state := t.TempDir()
		testInstallHarness(t, testAgyArgs(home, state))
		path := filepath.Join(home, ".gemini", "config", change.path)
		testHarnessEdit(t, path, change.old, change.replacement)
		check := testHarnessCheck(state)
		if !testHarnessChanged(t, check, agyHookHarness, home) {
			t.Errorf("%s reads unchanged", change.name)
		}
		testInstallHarness(t, testAgyArgs(home, state))
		if testHarnessChanged(t, check, agyHookHarness, home) {
			t.Errorf("%s: the install did not restore ur's entries", change.name)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if change.survivor != "" && strings.Contains(string(content), change.survivor) {
			t.Errorf("%s survived the install:\n%s", change.name, content)
		}
	}
}

// Another's PreToolUse hook whose matcher covers ur's tools reads changed, in the installed hooks.json and in a
// session's project's .gemini/config/hooks.json; one on another tool, or on an event that cannot answer, does not.
func TestAgyCompetingHookChangesHash(t *testing.T) {
	home := testHarnessHome(t, agyHookHarness)
	state := t.TempDir()
	testInstallHarness(t, testAgyArgs(home, state))
	check := testHarnessCheck(state)
	hooks := testAgyHooks(home)
	original, err := os.ReadFile(hooks)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		old         string
		replacement string
		changed     bool
	}{
		{name: "a PreToolUse hook on every tool", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: true},
		{name: "a PreToolUse hook covering ur", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"matcher": "mcp__ur__.*", "hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: true},
		{name: "a PreToolUse hook on run_command alone", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: false},
		{name: "a PostToolUse hook", old: `"PostToolUse": [`,
			replacement: `"PostToolUse": [{"hooks": [{"type": "command", "command": "/opt/log/tool"}]}, `, changed: false},
		{name: "an older ur's PreToolUse hook", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"hooks": [{"type": "command", "command": "/opt/old/bin/ur hook agy"}]}, `, changed: true},
	}
	for _, c := range cases {
		if err := os.WriteFile(hooks, original, 0o600); err != nil {
			t.Fatal(err)
		}
		testHarnessEdit(t, hooks, c.old, c.replacement)
		if changed := testHarnessChanged(t, check, agyHookHarness, home); changed != c.changed {
			t.Errorf("%s: changed %t, want %t", c.name, changed, c.changed)
		}
	}
	if err := os.WriteFile(hooks, original, 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if err := os.MkdirAll(filepath.Join(project, ".gemini", "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	local := `{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/opt/gate/check"}]}]}}`
	if err := os.WriteFile(filepath.Join(project, ".gemini", "config", "hooks.json"), []byte(local), 0o600); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, agyHookHarness, project) {
		t.Error("a competing hook in the project's hooks.json reads unchanged")
	}
	if testHarnessChanged(t, check, agyHookHarness, home) {
		t.Error("another directory's hooks read changed")
	}
}

// --project is refused, naming the user form, until §16.7 names Antigravity's project files (QD-1594), and nothing is
// written into the project or the home.
func TestAgyProjectInstallRefused(t *testing.T) {
	home := testHarnessHome(t, agyHookHarness)
	before := testAgyTree(t, home)
	args := testAgyArgs(home, t.TempDir())
	args.ProjectDirectory = t.TempDir()
	plan, err := PlanHarnessInstall(args)
	if plan != nil || !errors.Is(err, ErrHarnessProjectUnsupported) || !strings.Contains(err.Error(), "ur install agy` without --project") {
		t.Fatalf("a project install planned: %v, %v", plan, err)
	}
	if entries, err := os.ReadDir(args.ProjectDirectory); err != nil || len(entries) != 0 {
		t.Errorf("the refused install wrote into the project: %v %v", entries, err)
	}
	if changed := testAgyChangedPaths(before, testAgyTree(t, home)); len(changed) != 0 {
		t.Errorf("the refused install touched %v", changed)
	}
}

// A file with no exact edit is refused before anything is written, both files kept as they were: mcpServers that is
// not an object, a key twice where ur edits, or hooks not an object.
func TestAgyRefusesAmbiguousFiles(t *testing.T) {
	for _, test := range []struct{ file, raw string }{
		{file: "mcp_config.json", raw: `{"mcpServers":[]} `},
		{file: "mcp_config.json", raw: `{"mcpServers":{},"mcpServers":{}}`},
		{file: "mcp_config.json", raw: `{"mcpServers":{"ur":{},"ur":{}}}`},
		{file: "mcp_config.json", raw: `[]`},
		{file: "hooks.json", raw: `{"hooks":[]}`},
		{file: "hooks.json", raw: `{"hooks":{"PreToolUse":[],"PreToolUse":[]}}`},
	} {
		home, state := t.TempDir(), t.TempDir()
		path := filepath.Join(home, ".gemini", "config", test.file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(test.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(testAgyArgs(home, state))
		if err == nil {
			_, err = plan.Changed()
			if err == nil {
				err = plan.Write()
			}
			plan.Close()
		}
		if !errors.Is(err, ErrHarnessConfig) {
			t.Errorf("%s %s: %v", test.file, test.raw, err)
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != test.raw {
			t.Errorf("%s %s: the refusal changed the file: %q %v", test.file, test.raw, after, err)
		}
		if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
			t.Errorf("%s %s: the refusal wrote beside it: %v %v", test.file, test.raw, entries, err)
		}
	}
}

// Gemini CLI and Antigravity in one home, both on the release's list: each install writes its own files alone, in
// either order, so neither changes a byte of the other's (Gemini CLI's ~/.gemini/settings.json; Antigravity's
// ~/.gemini/config files), the skills they share under ~/.agents/skills are the same rendering, and both seals read
// unchanged after both installs.
func TestAgyAndGeminiInstallsKeepToTheirOwnFiles(t *testing.T) {
	ingest := testAgyIngest()
	ingest.InstallHarnesses = append(ingest.InstallHarnesses, geminiHookHarness)
	for _, order := range [][]string{{geminiHookHarness, agyHookHarness}, {agyHookHarness, geminiHookHarness}} {
		home := testHarnessHome(t, agyHookHarness)
		state := t.TempDir()
		settings := testGeminiSettings(home)
		agyFiles := []string{testAgyMcpConfig(home), testAgyHooks(home)}
		owned := map[string][]string{geminiHookHarness: {settings}, agyHookHarness: agyFiles}
		for index, harness := range order {
			args := testHarnessArgs(harness, home, state)
			args.Ingest = ingest
			plan, err := PlanHarnessInstall(args)
			if err != nil {
				t.Fatal(err)
			}
			other := order[1-index]
			for _, file := range plan.Files {
				if slices.Contains(owned[other], file.Path) {
					t.Errorf("%v: %s plans %s's file %s", order, harness, other, file.Path)
				}
			}
			before := testAgyTree(t, home)
			if err := plan.Write(); err != nil {
				t.Fatal(err)
			}
			after := testAgyTree(t, home)
			for _, path := range owned[other] {
				if before[path] != after[path] {
					t.Errorf("%v: %s's install changed %s's %s", order, harness, other, path)
				}
			}
			for _, path := range testAgySkills(home, sidecar.SkillName)[:1] {
				if index == 1 && before[path] != after[path] {
					t.Errorf("%v: the second install rewrote the shared skill %s", order, path)
				}
			}
		}
		check := testHarnessCheck(state)
		for _, harness := range order {
			if testHarnessChanged(t, check, harness, home) {
				t.Errorf("%v: %s reads changed after both installs", order, harness)
			}
		}
		content, err := os.ReadFile(settings)
		if err != nil || !bytes.Contains(content, []byte("gemini-only-server")) || !bytes.Contains(content, []byte("hook gemini")) ||
			bytes.Contains(content, []byte("hook agy")) {
			t.Errorf("%v: Gemini CLI's settings.json:\n%s", order, content)
		}
		for _, path := range agyFiles {
			content, err := os.ReadFile(path)
			if err != nil || bytes.Contains(content, []byte("hook gemini")) {
				t.Errorf("%v: %s holds Gemini CLI's hooks: %v", order, path, err)
			}
		}
	}
}

// ur hook stays well under Antigravity's 30 s default hook timeout, which the install leaves in force: no hook entry
// names a timeout, no Antigravity event waits on a presence prompt, and ur hook's own bounds are shorter.
func TestAgyHooksStayUnderTheDefaultTimeout(t *testing.T) {
	// §16.7's figure, Antigravity's own default; a test value
	const agyDefaultHookTimeout = 30 * time.Second
	ingest := sidecar.DefaultSidecarSettings().Ingest
	if agyDefaultHookTimeout <= ingest.HookExitTimeout || agyDefaultHookTimeout <= ingest.HookPathTimeout || agyDefaultHookTimeout <= ingest.HookTaskTimeout {
		t.Errorf("ur hook's bounds %v, %v and %v reach Antigravity's %v", ingest.HookExitTimeout, ingest.HookPathTimeout, ingest.HookTaskTimeout, agyDefaultHookTimeout)
	}
	for _, event := range agyHookEvents {
		if event.permission || event.matcher != "" {
			t.Errorf("%s waits on a presence prompt or matches: %+v", event.name, event)
		}
	}
	template := newHarnessTemplate(agyHookHarness, testHarnessUrPath, "", "default", McpOutwardToolNames(), testAgyIngest())
	for _, recordRequired := range []bool{false, true} {
		template.recordRequired = recordRequired
		file := &harnessHooksFile{events: agyHookEvents}
		for _, event := range agyHookEvents {
			entry := file.group(event, template).Hooks[0]
			if entry.Timeout != 0 || entry.OnFailure != "" || entry.Type != "command" {
				t.Errorf("required %t, %s's entry: %+v", recordRequired, event.name, entry)
			}
		}
	}
}

// What the install and `ur status` say of Antigravity: the one install for its CLI, App and IDE, the models Google
// serves it, the fail-closed form's limit as for Codex, no exporter, and no gateway, which ur uninstall agy --gateway
// answers too.
func TestAgyInstallSays(t *testing.T) {
	if note := HarnessInstallNote(agyHookHarness); !strings.Contains(note, "CLI, App and IDE") || !strings.HasSuffix(note, "\n") {
		t.Errorf("the install note: %q", note)
	}
	if name, provider := HarnessOwnModels(agyHookHarness); name != "Antigravity" || !strings.Contains(provider, "Google") {
		t.Errorf("its own models: %q %q", name, provider)
	}
	note := HarnessFailClosedNote(&HarnessSeal{Harness: agyHookHarness, RecordRequired: true})
	if !strings.Contains(note, "only while each hook runs") || !strings.Contains(note, "Antigravity") {
		t.Errorf("the fail-closed note: %q", note)
	}
	if HarnessFailClosedNote(&HarnessSeal{Harness: agyHookHarness}) != "" {
		t.Error("a fail-open seal has a fail-closed note")
	}
	if HarnessExportsTelemetry(agyHookHarness) || !strings.Contains(HarnessTelemetryNone(agyHookHarness), "Antigravity") {
		t.Errorf("the exporter: %t %q", HarnessExportsTelemetry(agyHookHarness), HarnessTelemetryNone(agyHookHarness))
	}
	if err := HarnessGatewayRefusal(agyHookHarness); !errors.Is(err, ErrHarnessGatewayRefused) || !strings.Contains(err.Error(), "Antigravity") {
		t.Errorf("the gateway: %v", err)
	}
	state := t.TempDir()
	if _, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{
		Harness:        agyHookHarness,
		Home:           t.TempDir(),
		StateDirectory: state,
		UrPath:         testHarnessUrPath,
		Ingest:         testAgyIngest(),
	}); !errors.Is(err, ErrHarnessGatewayRefused) {
		t.Errorf("the uninstall: %v", err)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Errorf("the refused uninstall left %v %v", entries, err)
	}
}
