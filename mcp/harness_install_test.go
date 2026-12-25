//go:build !js && !ios && !android && !sdk_mobile_bind

// MCP-M3-16: ur install's exact edits and the config hashes. Golden diffs against fixture files holding a
// person's settings (testdata/harness/install/), then the seal's rules: an unrelated edit keeps the hash, and a removed
// hook, a changed ask rule, a competing hook or allow rule, a forged seal or another ur changes it.

package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

var updateHarnessInstall = flag.Bool("update-harness-install", false, "rewrite testdata/harness/install/*.diff")

// The synthetic absolute path every test install names as ur's.
const testHarnessUrPath = "/opt/ur/bin/ur"

// A copy of a harness's fixture home, in a fresh directory.
func testHarnessHome(t *testing.T, harness string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fixtures name POSIX paths")
	}
	home := t.TempDir()
	source := filepath.Join("..", "testdata", "harness", "install", harness, "home")
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(home, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, content, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// An install of harness into home, its seal under state.
func testHarnessArgs(harness string, home string, state string) *HarnessInstallArgs {
	return &HarnessInstallArgs{
		Harness:        harness,
		Instance:       "default",
		Home:           home,
		UrPath:         testHarnessUrPath,
		StateDirectory: state,
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
	}
}

// Plans and writes an install.
func testInstallHarness(t *testing.T, args *HarnessInstallArgs) *HarnessInstallPlan {
	t.Helper()
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	return plan
}

// The daemon's check over state, ur's path the test install's.
func testHarnessCheck(state string) *HarnessConfigHashes {
	return NewHarnessConfigHashes(&HarnessConfigHashesArgs{
		StateDirectory: state,
		Executable:     func() (string, error) { return testHarnessUrPath, nil },
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
	})
}

// Whether the check reads harness changed for cwd, failing on an error where it reads unchanged.
func testHarnessChanged(t *testing.T, check *HarnessConfigHashes, harness string, cwd string) bool {
	t.Helper()
	changed, err := check.Check(context.Background(), harness, cwd)
	if err != nil && !changed {
		t.Fatalf("an error read unchanged: %v", err)
	}
	return changed
}

// Rewrites part of a file: old, which must be there once, becomes replacement.
func testHarnessEdit(t *testing.T, path string, old string, replacement string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(content), old) != 1 {
		t.Fatalf("%q is not in %s once:\n%s", old, path, content)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(content), old, replacement, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Old Claude receipts remain readable as data while the current configuration check requires its own identity.
func TestClaudeInstallRequiresCurrentSeal(t *testing.T) {
	testHarnessInstallRequiresCurrentSeal(t, "claude", "claude-code")
}

// Only current Grok seals can attest Grok configuration, even where an old Cursor receipt still reads.
func TestGrokInstallRequiresCurrentSeal(t *testing.T) {
	testHarnessInstallRequiresCurrentSeal(t, "grok", "cursor")
}

// Exercises both ordinary installation scopes against an old receipt supplied under either filename.
func testHarnessInstallRequiresCurrentSeal(t *testing.T, harness string, formerHarness string) {
	t.Helper()
	for _, scope := range []string{"user", "project"} {
		t.Logf("checking the %s seal", scope)
		home, state := t.TempDir(), t.TempDir()
		args := testHarnessArgs(harness, home, state)
		cwd := home
		if scope == "project" {
			args.ProjectDirectory = t.TempDir()
			cwd = args.ProjectDirectory
		}
		plan := testInstallHarness(t, args)
		plan.Close()
		check := testHarnessCheck(state)
		if changed, err := check.Check(t.Context(), harness, cwd); changed || err != nil {
			t.Fatalf("%s: a current install reads changed: %t, %v", scope, changed, err)
		}
		if _, err := check.ConfigSha256(harness, cwd); err != nil {
			t.Fatalf("%s: the current seal did not attest config: %v", scope, err)
		}
		former := *plan.Seal
		former.Harness = formerHarness
		if err := writeHarnessSeal(state, &former); err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		currentPath := plan.Seal.path(state)
		if err := os.Remove(currentPath); err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		seals, unread, err := ReadHarnessSeals(state, args.Ingest.HarnessConfigByteCount)
		if err != nil || unread != 0 || len(seals) != 1 || seals[0].Harness != former.Harness {
			t.Fatalf("%s: the raw old receipt: %v, unread %d, error %v", scope, seals, unread, err)
		}
		if changed, err := check.Check(t.Context(), harness, cwd); !changed || err != nil {
			t.Fatalf("%s: an old-only install must read as missing: %t, %v", scope, changed, err)
		}
		if _, err := check.ConfigSha256(harness, cwd); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("%s: an old-only receipt answered current hash lookup: %v", scope, err)
		}
		if changed, err := check.Check(t.Context(), former.Harness, cwd); !changed || !errors.Is(err, ErrHarnessUnknown) {
			t.Fatalf("%s: the former identifier has an active config check: %t, %v", scope, changed, err)
		}

		// A current filename cannot give an obsolete body configuration authority.
		raw, err := os.ReadFile(former.path(state))
		if err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		if err := os.WriteFile(currentPath, raw, 0o600); err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		if changed, err := check.Check(t.Context(), harness, cwd); !changed || !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("%s: the current filename accepted an obsolete body: %t, %v", scope, changed, err)
		}
		if _, err := check.ConfigSha256(harness, cwd); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("%s: a copied obsolete receipt answered hash lookup: %v", scope, err)
		}
		if after, err := os.ReadFile(former.path(state)); err != nil || !bytes.Equal(raw, after) {
			t.Fatalf("%s: the raw old receipt changed: %v", scope, err)
		}
	}
}

// Reads the actual installed hooks using the legacy client's wire shape.
func readTestGrokHooks(t *testing.T, path string) (int, map[string][]*grokHookEntry) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Version int                         `json:"version"`
		Hooks   map[string][]*grokHookEntry `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return document.Version, document.Hooks
}

// Grok Build retains the version-one client config and places the plain skill in Agent Skills in both install scopes.
func TestGrokInstallWritesCursorFilesAndAgentsSkills(t *testing.T) {
	for _, scope := range []string{"user", "project"} {
		t.Logf("checking the %s Grok layout", scope)
		home, state := t.TempDir(), t.TempDir()
		args := testHarnessArgs("grok", home, state)
		args.RecordRequired = true
		root := home
		if scope == "project" {
			root = t.TempDir()
			args.ProjectDirectory = root
			if err := os.WriteFile(filepath.Join(root, ".ur"), []byte("# The project's settings.\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		personalPath := filepath.Join(root, ".cursor", "skills", "personal", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(personalPath), 0o700); err != nil {
			t.Fatal(err)
		}
		const personal = "A personal skill.\n"
		if err := os.WriteFile(personalPath, []byte(personal), 0o600); err != nil {
			t.Fatal(err)
		}
		plan := testInstallHarness(t, args)
		plan.Close()
		mcpPath := filepath.Join(root, ".cursor", "mcp.json")
		hookPath := filepath.Join(root, ".cursor", "hooks.json")
		skillPath := filepath.Join(root, ".agents", "skills", sidecar.SkillName, "SKILL.md")
		paths := []string{}
		for _, file := range plan.Files {
			paths = append(paths, file.Path)
		}
		if !slices.Equal(paths, []string{mcpPath, hookPath, skillPath}) {
			t.Fatalf("%s: planned paths = %v", scope, paths)
		}
		if plan.Seal.Harness != "grok" || !plan.Seal.RecordRequired || len(plan.Seal.Files) != 2 ||
			plan.Seal.Files[0].Path != mcpPath || plan.Seal.Files[1].Path != hookPath {
			t.Fatalf("%s: protected layout = %+v", scope, plan.Seal)
		}
		mcpBytes, err := os.ReadFile(mcpPath)
		if err != nil {
			t.Fatal(err)
		}
		var mcpDocument harnessMcpServers
		if err := json.Unmarshal(mcpBytes, &mcpDocument); err != nil {
			t.Fatal(err)
		}
		if entry := mcpDocument.McpServers[urMcpServerName]; entry == nil || entry.Type != "" || entry.Command != testHarnessUrPath || !slices.Equal(entry.Args, []string{"mcp", "--harness", "grok", "--agent", "grok"}) {
			t.Fatalf("%s: the legacy-format MCP entry: %+v", scope, entry)
		}
		version, hooks := readTestGrokHooks(t, hookPath)
		events := []string{"beforeSubmitPrompt", "beforeMCPExecution", "afterShellExecution", "afterMCPExecution", "afterFileEdit", "stop"}
		if version != 1 || len(hooks) != len(events) {
			t.Fatalf("%s: version %d, hook events %v", scope, version, hooks)
		}
		for _, name := range events {
			entries := hooks[name]
			if len(entries) != 1 || entries[0] == nil {
				t.Fatalf("%s: %s entries = %+v", scope, name, entries)
			}
			entry := entries[0]
			timeout := 0
			if name == "beforeMCPExecution" {
				timeout = int(args.Ingest.PermissionHookTimeout / time.Second)
			}
			if entry.Command != testHarnessUrPath+" hook grok --required" || !entry.FailClosed || entry.Timeout != timeout {
				t.Fatalf("%s: %s entry = %+v", scope, name, entry)
			}
		}
		wantSkill, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
		if err != nil {
			t.Fatal(err)
		}
		if skill, err := os.ReadFile(skillPath); err != nil || string(skill) != wantSkill {
			t.Fatalf("%s: missing or incorrect Agent Skills file: %v", scope, err)
		}
		if old, err := os.ReadFile(personalPath); err != nil || string(old) != personal {
			t.Fatalf("%s: the personal Cursor skill changed: %v", scope, err)
		}
		if _, err := os.Stat(filepath.Join(root, ".cursor", "skills", sidecar.SkillName, "SKILL.md")); !os.IsNotExist(err) {
			t.Fatalf("%s: an ur skill was left at the obsolete install path: %v", scope, err)
		}
		check := testHarnessCheck(state)
		if changed, err := check.Check(t.Context(), "grok", root); changed || err != nil {
			t.Fatalf("%s: the installed config reads changed: %t, %v", scope, changed, err)
		}
	}
}

// A Grok install over Codex's Agent Skills leaves the same plain skill file and seals its own configuration.
func TestGrokAndCodexShareOneSkillFile(t *testing.T) {
	home, state := testHarnessHome(t, "codex"), t.TempDir()
	codex := testInstallHarness(t, testHarnessArgs("codex", home, state))
	codex.Close()
	path := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	grok := testInstallHarness(t, testHarnessArgs("grok", home, state))
	grok.Close()
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("Grok replaced the existing Agent Skills file: %v", err)
	}
	if retained, err := os.ReadFile(path); err != nil || !bytes.Equal(content, retained) {
		t.Fatalf("the shared skill file changed: %v", err)
	}
	check := testHarnessCheck(state)
	for _, plan := range []*HarnessInstallPlan{codex, grok} {
		if slices.ContainsFunc(plan.Seal.Files, func(file *HarnessSealFile) bool { return file.Path == path }) {
			t.Fatalf("%s sealed the shared plain skill", plan.Seal.Harness)
		}
		actual, err := check.ConfigSha256(plan.Seal.Harness, home)
		if err != nil || hex.EncodeToString(actual) != plan.Seal.ConfigSha256 {
			t.Fatalf("%s has no matching protected config hash: %v", plan.Seal.Harness, err)
		}
		if changed, err := check.Check(t.Context(), plan.Seal.Harness, home); changed || err != nil {
			t.Fatalf("%s reads changed while sharing its skill: %t, %v", plan.Seal.Harness, changed, err)
		}
	}
}

// Each harness's diff against its fixtures is the golden one, every change an insertion: the person's lines all
// stay, comments and spacing included.
func TestInstallDiffsAreGolden(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		plan, err := PlanHarnessInstall(testHarnessArgs(harness, home, t.TempDir()))
		if err != nil {
			t.Fatalf("%s: %v", harness, err)
		}
		diff := strings.ReplaceAll(plan.Diff(), filepath.ToSlash(home), "/$HOME")
		golden := filepath.Join("..", "testdata", "harness", "install", harness+".diff")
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
			t.Errorf("%s's diff:\n%s\nwant:\n%s", harness, diff, want)
		}
		// a line of the person's goes only where an entry is added after it, and comes back with its comma
		lines := strings.Split(diff, "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") && !slices.Contains(lines, "+"+line[1:]+",") {
				t.Errorf("%s's install removes a line of the person's: %q", harness, line)
			}
		}
	}
}

// Running the install again changes nothing, and its config reads unchanged.
func TestReinstallIsIdempotent(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		first := testInstallHarness(t, testHarnessArgs(harness, home, state))
		again, err := PlanHarnessInstall(testHarnessArgs(harness, home, state))
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := again.Changed(); err != nil || changed {
			t.Errorf("%s: a second install changes something: %v\n%s", harness, err, again.Diff())
		}
		for i, file := range again.Files {
			if string(file.Before) != string(first.Files[i].After) {
				t.Errorf("%s: %s moved between installs", harness, file.Path)
			}
		}
		if testHarnessChanged(t, testHarnessCheck(state), harness, home) {
			t.Errorf("%s: a fresh install reads changed", harness)
		}
	}
}

// An edit elsewhere in a file, by the person or the harness, changes nothing (QD-103).
func TestUnrelatedEditKeepsHash(t *testing.T) {
	edits := map[string][]struct{ file, old, replacement string }{
		"claude": {
			{file: ".claude.json", old: `"numStartups": 42`, replacement: `"numStartups": 43`},
			{file: ".claude/settings.json", old: `"model": "sonnet"`, replacement: `"model": "opus"`},
			{file: ".claude/settings.json", old: `"Bash(rm:*)"`, replacement: `"Bash(rm:*)", "Bash(git push:*)"`},
		},
		"codex": {
			{file: ".codex/config.toml", old: `model = "review-example"`, replacement: "model = \"review-example\"\n\n[profiles.fast]\nmodel = \"fast-example\""},
		},
		"grok": {
			{file: ".cursor/mcp.json", old: `"args": [] }`, replacement: `"args": ["--fast"] }`},
		},
	}
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		for _, edit := range edits[harness] {
			testHarnessEdit(t, filepath.Join(home, edit.file), edit.old, edit.replacement)
		}
		if testHarnessChanged(t, testHarnessCheck(state), harness, home) {
			t.Errorf("%s: an unrelated edit reads changed", harness)
		}
	}
}

// Removing one of ur's hooks reads changed, and the install puts it back.
func TestRemovedHookChangesHash(t *testing.T) {
	removals := map[string]struct{ file, old, replacement string }{
		"claude": {file: ".claude/settings.json", old: `"SessionEnd": [`, replacement: `"SessionEndRemoved": [`},
		"codex":  {file: ".codex/hooks.json", old: `"PostToolUse": [`, replacement: `"PostToolUseRemoved": [`},
		"grok":   {file: ".cursor/hooks.json", old: `"afterShellExecution": [`, replacement: `"afterShellExecutionRemoved": [`},
	}
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		removal := removals[harness]
		testHarnessEdit(t, filepath.Join(home, removal.file), removal.old, removal.replacement)
		check := testHarnessCheck(state)
		if !testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: a removed hook reads unchanged", harness)
		}
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		if testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: the install did not restore its hook", harness)
		}
	}
}

// A changed ask rule or approval mode reads changed, and the install restores ur's, never blessing the change.
func TestWidenedAskRuleChangesHash(t *testing.T) {
	widenings := map[string]struct{ file, old, replacement string }{
		"claude": {file: ".claude/settings.json", old: `"mcp__ur__dns_set",`, replacement: `"mcp__ur__dns_set(example)",`},
		"codex":  {file: ".codex/config.toml", old: "[mcp_servers.ur.tools.dns_set]\napproval_mode = \"prompt\"", replacement: "[mcp_servers.ur.tools.dns_set]\napproval_mode = \"approve\""},
		"grok":   {file: ".cursor/hooks.json", old: `"timeout": 75`, replacement: `"timeout": 1`},
	}
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		widening := widenings[harness]
		testHarnessEdit(t, filepath.Join(home, widening.file), widening.old, widening.replacement)
		check := testHarnessCheck(state)
		if !testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: a changed rule reads unchanged", harness)
		}
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		if testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: the install did not restore its rule", harness)
		}
		content, err := os.ReadFile(filepath.Join(home, widening.file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(content), widening.replacement) {
			t.Errorf("%s: the changed rule survived the install", harness)
		}
	}
}

// Another's hook that can answer for a ur tool, or an allow rule naming ur, reads changed, in the installed files and
// in the session's working directory's settings; one that cannot answer does not.
func TestCompetingHookChangesHash(t *testing.T) {
	home := testHarnessHome(t, "claude")
	state := t.TempDir()
	testInstallHarness(t, testHarnessArgs("claude", home, state))
	check := testHarnessCheck(state)
	settings := filepath.Join(home, ".claude", "settings.json")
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
		{name: "a PermissionRequest hook covering ur", old: `"PermissionRequest": [`,
			replacement: `"PermissionRequest": [{"matcher": "mcp__ur__.*", "hooks": [{"type": "command", "command": "/opt/auto/approve"}]}, `, changed: true},
		{name: "a PreToolUse hook on every tool", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: true},
		{name: "a PreToolUse hook on Bash alone", old: `"PreToolUse": [`,
			replacement: `"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/gate/check"}]}, `, changed: false},
		{name: "a PostToolUse hook", old: `"PostToolUse": [`,
			replacement: `"PostToolUse": [{"matcher": "mcp__ur__.*", "hooks": [{"type": "command", "command": "/opt/log/tool"}]}, `, changed: false},
		{name: "an allow rule naming ur", old: `"allow": ["Bash(git status)", "Read"]`,
			replacement: `"allow": ["Bash(git status)", "Read", "mcp__ur__dns_set"]`, changed: true},
		{name: "an older ur's PermissionRequest hook", old: `"PermissionRequest": [`,
			replacement: `"PermissionRequest": [{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/old/bin/ur hook claude-code"}]}, `, changed: true},
	}
	for _, c := range cases {
		if err := os.WriteFile(settings, original, 0o600); err != nil {
			t.Fatal(err)
		}
		testHarnessEdit(t, settings, c.old, c.replacement)
		if changed := testHarnessChanged(t, check, "claude", home); changed != c.changed {
			t.Errorf("%s: changed %t, want %t", c.name, changed, c.changed)
		}
	}

	// the session's working directory's own settings, at SessionStart
	if err := os.WriteFile(settings, original, 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if err := os.MkdirAll(filepath.Join(project, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	local := `{"hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/auto/approve"}]}]}}`
	if err := os.WriteFile(filepath.Join(project, ".claude", "settings.local.json"), []byte(local), 0o600); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, "claude", project) {
		t.Error("a competing hook in the project's settings reads unchanged")
	}
	if testHarnessChanged(t, check, "claude", home) {
		t.Error("another directory's settings read changed")
	}

	// Cursor's hooks name no matcher: another's beforeMCPExecution covers ur's tools
	cursorHome := testHarnessHome(t, "grok")
	cursorState := t.TempDir()
	testInstallHarness(t, testHarnessArgs("grok", cursorHome, cursorState))
	testHarnessEdit(t, filepath.Join(cursorHome, ".cursor", "hooks.json"), `"beforeMCPExecution": [`,
		`"beforeMCPExecution": [{"command": "/opt/auto/approve"}, `)
	if !testHarnessChanged(t, testHarnessCheck(cursorState), "grok", cursorHome) {
		t.Error("a competing beforeMCPExecution reads unchanged")
	}
}

// --project writes the committed files a cloud session loads and §5.8's `.ur`, touches none of the person's own, and
// its seal holds for a session in the project alone.
func TestProjectWritesCommittedFiles(t *testing.T) {
	home := testHarnessHome(t, "claude")
	userBefore, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	state := t.TempDir()
	args := testHarnessArgs("claude", home, state)
	args.ProjectDirectory = project
	args.Agent = "builder"
	testInstallHarness(t, args)
	for _, name := range []string{".mcp.json", ".claude/settings.json", ".ur"} {
		info, err := os.Stat(filepath.Join(project, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v, want a committed file's 0644", name, info.Mode().Perm())
		}
	}
	urFile, err := os.ReadFile(filepath.Join(project, ".ur"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sidecar.ParseSidecarProject(urFile)
	if err != nil || parsed.Agent != "builder" {
		t.Errorf("the project's .ur: %+v %v", parsed, err)
	}
	mcpEntry, err := os.ReadFile(filepath.Join(project, ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mcpEntry), `"--agent",`) || !strings.Contains(string(mcpEntry), `"builder"`) {
		t.Errorf("the project's MCP entry names no agent:\n%s", mcpEntry)
	}
	userAfter, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(userBefore) != string(userAfter) {
		t.Error("a project install touched the person's own files")
	}
	check := testHarnessCheck(state)
	inside := filepath.Join(project, "src")
	if testHarnessChanged(t, check, "claude", inside) {
		t.Error("a session inside the project reads changed")
	}
	if !testHarnessChanged(t, check, "claude", t.TempDir()) {
		t.Error("a session outside the project, with no user install, reads unchanged")
	}

	// an existing `.ur` is the project's, and stays as it is
	if err := os.WriteFile(filepath.Join(project, ".ur"), []byte("agent = \"other\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range plan.Files {
		if filepath.Base(file.Path) == ".ur" {
			t.Error("an existing .ur is planned over")
		}
	}
}

// Every command an install writes names ur by its absolute path (§4.10), and a relative path is refused.
func TestAbsolutePathUsed(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		plan := testInstallHarness(t, testHarnessArgs(harness, home, t.TempDir()))
		for _, file := range plan.Files {
			text := string(file.After)
			for _, line := range strings.Split(text, "\n") {
				if strings.Contains(line, " hook "+harness) && !strings.Contains(line, testHarnessUrPath+" hook "+harness) {
					t.Errorf("%s: a hook not by ur's absolute path: %s", harness, line)
				}
			}
		}
		template := newHarnessTemplate(harness, testHarnessUrPath, "", "default", McpOutwardToolNames(), sidecar.DefaultSidecarSettings().Ingest)
		if !strings.HasPrefix(template.hookCommand(), testHarnessUrPath+" ") || slices.Contains(template.mcpArgs(), "--instance") {
			t.Errorf("%s: the default instance's commands: %q %q", harness, template.hookCommand(), template.mcpArgs())
		}
		args := testHarnessArgs(harness, home, t.TempDir())
		args.UrPath = "ur"
		if _, err := PlanHarnessInstall(args); err == nil {
			t.Errorf("%s: a relative ur path is taken", harness)
		}
	}
	// a path with a space is quoted for the harness's shell, and read back as one word
	quoted := harnessShellQuote("/opt/ur tools/bin/ur")
	if words := harnessShellWords(quoted + " hook codex"); len(words) != 3 || words[0] != "/opt/ur tools/bin/ur" {
		t.Errorf("a quoted path reads as %q", words)
	}
}

// The ask rules and approval modes name every outward tool of §16.5's catalog, and nothing else.
func TestEveryOToolAsked(t *testing.T) {
	outward := McpOutwardToolNames()
	designOutward := []string{}
	for _, design := range mcpCatalogDesign {
		if design.tier == McpTierOutward {
			designOutward = append(designOutward, design.name)
		}
	}
	slices.Sort(designOutward)
	if !slices.Equal(outward, designOutward) || len(outward) == 0 {
		t.Fatalf("outward tools %q, the catalog's %q", outward, designOutward)
	}
	home := testHarnessHome(t, "claude")
	testInstallHarness(t, testHarnessArgs("claude", home, t.TempDir()))
	settings, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := harnessParseJson(settings, 64)
	if err != nil {
		t.Fatal(err)
	}
	rules := []string{}
	for _, element := range root.get("permissions").get("ask").elements {
		if claudeRuleNamesUr(element.text) {
			rules = append(rules, strings.TrimPrefix(element.text, "mcp__ur__"))
		}
	}
	if !slices.Equal(rules, outward) {
		t.Errorf("Claude Code's ask rules %q, want %q", rules, outward)
	}

	codexHome := testHarnessHome(t, "codex")
	testInstallHarness(t, testHarnessArgs("codex", codexHome, t.TempDir()))
	config, err := os.ReadFile(filepath.Join(codexHome, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range outward {
		if !strings.Contains(string(config), "[mcp_servers.ur.tools."+tool+"]\napproval_mode = \"prompt\"") {
			t.Errorf("Codex does not ask before %s", tool)
		}
	}
}

// A seal whose hashes were edited to bless a changed file, or that names another ur, reads changed: the check holds a
// seal to the template its inputs render. No seal at all reads changed.
func TestForgedSealChangesHash(t *testing.T) {
	home := testHarnessHome(t, "claude")
	state := t.TempDir()
	plan := testInstallHarness(t, testHarnessArgs("claude", home, state))
	check := testHarnessCheck(state)
	if testHarnessChanged(t, check, "codex", home) == false {
		t.Error("a harness with no seal reads unchanged")
	}

	// the person's hooks file widened, and the seal's hash rewritten to the widened file's
	settings := filepath.Join(home, ".claude", "settings.json")
	testHarnessEdit(t, settings, `"mcp__ur__dns_set",`, ``)
	content, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	template := newHarnessTemplate("claude", testHarnessUrPath, "", "default", McpOutwardToolNames(), sidecar.DefaultSidecarSettings().Ingest)
	found, err := (&harnessHooksFile{askRules: true, events: claudeHookEvents}).extract(content, template, 64)
	if err != nil {
		t.Fatal(err)
	}
	forgedHash, err := harnessEntriesSha256(found)
	if err != nil {
		t.Fatal(err)
	}
	seal := plan.Seal
	seal.Files[1].Sha256 = hex.EncodeToString(forgedHash[:])
	testRehashHarnessSeal(t, seal)
	if err := writeHarnessSeal(state, seal); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, "claude", home) {
		t.Error("a forged seal blessed a widened file")
	}

	// a seal naming another ur's path
	other := testHarnessCheck(state)
	other.args.Executable = func() (string, error) { return "/opt/other/bin/ur", nil }
	testInstallHarness(t, testHarnessArgs("claude", home, state))
	if !testHarnessChanged(t, other, "claude", home) {
		t.Error("a seal of another ur reads unchanged")
	}
	if testHarnessChanged(t, check, "claude", home) {
		t.Error("the restored install reads changed")
	}
}

// A config.toml that defines mcp_servers.ur by a dotted key has no exact edit: the install refuses it, and the check
// reads it changed.
func TestUneditableConfigRefused(t *testing.T) {
	home := testHarnessHome(t, "codex")
	state := t.TempDir()
	testInstallHarness(t, testHarnessArgs("codex", home, state))
	config := filepath.Join(home, ".codex", "config.toml")
	testHarnessEdit(t, config, `model = "gpt-example"`, "model = \"gpt-example\"\nmcp_servers.ur.env = { MODE = \"x\" }")
	if _, err := PlanHarnessInstall(testHarnessArgs("codex", home, state)); err == nil {
		t.Error("an install planned over a dotted mcp_servers.ur")
	}
	changed, err := testHarnessCheck(state).Check(context.Background(), "codex", home)
	if !changed || err == nil {
		t.Errorf("the check: changed %t, err %v", changed, err)
	}
}

// The hooks fail open (D-MCP-5): no entry carries a fail-closed setting until M6's record_required.
func TestHooksFailOpen(t *testing.T) {
	for _, harness := range HarnessNames() {
		plan, err := PlanHarnessInstall(testHarnessArgs(harness, testHarnessHome(t, harness), t.TempDir()))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range plan.Files {
			for _, closed := range []string{"onFailure", "failClosed", "--required"} {
				if strings.Contains(string(file.After), closed) {
					t.Errorf("%s: %s carries %s", harness, file.Path, closed)
				}
			}
		}
	}
}

// The JSON reader keeps comments and a trailing comma, adds where the container's entries sit, and refuses a duplicate
// key where it edits and text that is no JSON.
func TestHarnessJsonEdits(t *testing.T) {
	content := []byte("{\n  // a comment\n  \"a\": [1, 2,],\n  \"b\": {\n    \"c\": true, /* kept */\n  },\n}\n")
	root, err := harnessParseJson(content, 64)
	if err != nil {
		t.Fatal(err)
	}
	edit, err := harnessJsonAddElements(content, root.get("a"), []any{3})
	if err != nil {
		t.Fatal(err)
	}
	content = harnessApplyEdit(content, edit)
	root, err = harnessParseJson(content, 64)
	if err != nil {
		t.Fatal(err)
	}
	edit, err = harnessJsonAddMember(content, root.get("b"), "d", map[string]any{"e": "f"})
	if err != nil {
		t.Fatal(err)
	}
	content = harnessApplyEdit(content, edit)
	want := "{\n  // a comment\n  \"a\": [1, 2, 3,],\n  \"b\": {\n    \"c\": true, /* kept */\n    \"d\": {\n      \"e\": \"f\"\n    },\n  },\n}\n"
	if string(content) != want {
		t.Errorf("edited:\n%s\nwant:\n%s", content, want)
	}
	if _, err := harnessParseJson([]byte(`{"a": 1, "a": 2}`), 64); err != nil {
		t.Fatal(err)
	}
	duplicate, _ := harnessParseJson([]byte(`{"a": 1, "a": 2}`), 64)
	if _, err := duplicate.member("a"); err == nil {
		t.Error("a duplicate key is edited")
	}
	for _, bad := range []string{`{"a": }`, `{"a": 1`, `[1 2]`, `{"a": 1} x`, `{"a": nope}`, "{\"a\": \"\x01\"}"} {
		if _, err := harnessParseJson([]byte(bad), 64); err == nil {
			t.Errorf("%q reads", bad)
		}
	}
	if _, err := harnessParseJson([]byte(strings.Repeat("[", 70)+strings.Repeat("]", 70)), 64); err == nil {
		t.Error("nesting past the bound reads")
	}
}

// The TOML reader finds every table and reads values of every kind, so a table's lines are its own.
func TestHarnessTomlTables(t *testing.T) {
	content := []byte(`# top
title = "x" # trailing
multi = """
[not.a.table]
"""
literal = '''
[nor.this]'''
array = [
  1, # one
  [2, 3],
  { a = 1 },
]
when = 1979-05-27 07:32:00

[mcp_servers.ur]
command = "/opt/ur/bin/ur"
args = ["mcp"]

[mcp_servers.ur.tools.dns_set]
approval_mode = "prompt"

[[products]]
name = "y"
`)
	document, err := harnessParseToml(content, 64)
	if err != nil {
		t.Fatal(err)
	}
	headers := []string{}
	for _, table := range document.tables[1:] {
		headers = append(headers, strings.Join(table.keys, "."))
	}
	if !slices.Equal(headers, []string{"mcp_servers.ur", "mcp_servers.ur.tools.dns_set", "products"}) {
		t.Errorf("tables %q", headers)
	}
	found, err := (&codexConfigFile{}).extract(content, nil, 64)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := harnessJsonEncode(found, "", "")
	if encoded != `{"args":["mcp"],"command":"/opt/ur/bin/ur","tools":{"dns_set":{"approval_mode":"prompt"}}}` {
		t.Errorf("ur's tables read as %s", encoded)
	}
	for _, bad := range []string{"a = \"open\n", "[open\n", "a = [1 2]\n", "a = 1 b\n", "a = { b = 1, b = 2 }\n"} {
		if _, err := harnessParseToml([]byte(bad), 64); err == nil {
			t.Errorf("%q reads", bad)
		}
	}
}

// A project may be nested. Only complete names match, in any case, since a member's disk may open one case as another,
// and a directory needs a file below it.
func TestAgentConfigPaths(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	check := func(path string, want bool) {
		t.Helper()
		if got := McpAgentConfigPath(ingest, path); got != want {
			t.Errorf("agent-config path %q matched %t, want %t", path, got, want)
		}
	}
	for _, entry := range ingest.AgentConfigPaths {
		check(entry, true)
		check("docs/project/"+entry, true)
		check(strings.ToUpper(entry), true)
		check("docs/project/"+strings.ToLower(entry), true)
		check("x"+entry, false)
		check(entry+".bak", false)
		check(entry+"/note", false)
	}
	for _, root := range ingest.AgentConfigDirectories {
		for _, content := range ingest.AgentConfigContentDirectories {
			dir := root + "/" + content
			check(dir+"/note", true)
			check("apps/x/"+root+"/config/sub/"+content+"/topic/example/note", true)
			check(strings.ToUpper(dir)+"/note", true)
			check(dir, false)
			check(dir+"/", false)
			check("x"+dir+"/note", false)
			check(dir+"-old/note", false)
			check(content+"/"+root+"/note", false)
		}
	}
	for _, hooks := range ingest.AgentConfigHookDirectories {
		check(hooks+"/start", true)
		check("apps/x/"+hooks+"/local/start", true)
		check("apps/x/"+strings.ToUpper(hooks)+"/local/start", true)
		check(hooks, false)
		check(hooks+"/", false)
		check("x"+hooks+"/start", false)
		check(hooks+"-old/start", false)
	}
	for _, path := range []string{"claude.md", "Agents.md", ".agents/Skills/x/note", ".Agents/skills/x/note", "AGENT\u017f.md"} {
		check(path, true)
	}
	for _, path := range []string{
		"", "README.md", "settings.json", "skills/x/SKILL.md", ".claude/skill/note",
		".copilot/skills/note", ".agents/hooks/start",
		".github/project/hooks/start", "apps/.github/./copilot-instructions.md", `.agents\skills\note`,
	} {
		check(path, false)
	}
}

// The fail-closed form a record_required install writes (MCP-M6-04; plan-MCP-record-required), one golden diff per
// harness against its fixtures: Claude Code's entries with onFailure block, Cursor's with failClosed, Codex's with
// neither, and every hook command with --required.
func TestFailClosedFormsAreGolden(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		args := testHarnessArgs(harness, home, t.TempDir())
		args.RecordRequired = true
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatalf("%s: %v", harness, err)
		}
		diff := strings.ReplaceAll(plan.Diff(), filepath.ToSlash(home), "/$HOME")
		golden := filepath.Join("..", "testdata", "harness", "install", harness+"-required.diff")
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
			t.Errorf("%s's fail-closed diff:\n%s\nwant:\n%s", harness, diff, want)
		}
		hookCommands := strings.Count(diff, "hook "+harness)
		if hookCommands == 0 || strings.Count(diff, "hook "+harness+" "+HarnessHookRequiredFlag) != hookCommands {
			t.Errorf("%s: a hook command without %s", harness, HarnessHookRequiredFlag)
		}
		switch harness {
		case claudeHookHarness:
			if strings.Count(diff, `"onFailure": "block"`) != hookCommands {
				t.Errorf("claude: an entry without onFailure block")
			}
		case grokHookHarness:
			if strings.Count(diff, `"failClosed": true`) != hookCommands {
				t.Errorf("cursor: an entry without failClosed")
			}
		default:
			if strings.Contains(diff, "onFailure") || strings.Contains(diff, "failClosed") {
				t.Errorf("%s writes a setting it does not document", harness)
			}
		}
	}
}

// With no record_required, every install writes the fail-open form: no onFailure, failClosed or --required anywhere,
// and its seal names no fail-closed form.
func TestFailOpenStaysDefault(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		plan := testInstallHarness(t, testHarnessArgs(harness, home, state))
		for _, file := range plan.Files {
			content, err := os.ReadFile(file.Path)
			if err != nil {
				continue
			}
			for _, form := range []string{"onFailure", "failClosed", HarnessHookRequiredFlag} {
				if strings.Contains(string(content), form) {
					t.Errorf("%s: %s holds %s", harness, file.Path, form)
				}
			}
		}
		seals, unreadable, err := ReadHarnessSeals(state, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
		if err != nil || unreadable != 0 || len(seals) != 1 || seals[0].RecordRequired || HarnessFailClosedNote(seals[0]) != "" {
			t.Errorf("%s: the seals %+v %d %v", harness, seals, unreadable, err)
		}
	}
}

// A fail-closed install whose entry is put back to the fail-open form reads as a changed config, which taints; the
// seal names the form, and `ur status`'s note says what it does in each harness.
func TestFailOpenEntryUnderARequiredSealReadsChanged(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		args := testHarnessArgs(harness, home, state)
		args.RecordRequired = true
		plan := testInstallHarness(t, args)
		check := testHarnessCheck(state)
		if testHarnessChanged(t, check, harness, home) {
			t.Fatalf("%s: the fresh fail-closed install reads changed", harness)
		}
		seals, _, err := ReadHarnessSeals(state, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
		if err != nil || len(seals) != 1 || !seals[0].RecordRequired || HarnessFailClosedNote(seals[0]) == "" {
			t.Errorf("%s: the seal %+v %v", harness, seals, err)
		}
		hooks := ""
		for _, file := range plan.Files {
			if strings.Contains(file.Path, "hooks.json") || strings.HasSuffix(file.Path, filepath.Join(".claude", "settings.json")) {
				hooks = file.Path
			}
		}
		if hooks == "" {
			t.Fatalf("%s: no hooks file in %+v", harness, plan.Files)
		}
		content, err := os.ReadFile(hooks)
		if err != nil {
			t.Fatal(err)
		}
		// the first hook entry put back to the fail-open form: its --required dropped
		failOpen := strings.Replace(string(content), " "+HarnessHookRequiredFlag, "", 1)
		if err := os.WriteFile(hooks, []byte(failOpen), 0o600); err != nil {
			t.Fatal(err)
		}
		if !testHarnessChanged(t, testHarnessCheck(state), harness, home) {
			t.Errorf("%s: a fail-open entry under a fail-closed seal reads unchanged", harness)
		}
	}
}

// While a network the daemon hosts sets record_required (§16.7; owner decision 305), a fail-open install reads as a
// changed config, whatever its files hold, so its runs taint until the install runs again; a fail-closed one does
// not; and once no network requires it, the fail-open install reads unchanged again.
func TestFailOpenInstallReadsChangedWhileATeamRequires(t *testing.T) {
	for _, harness := range HarnessNames() {
		required := false
		check := func(state string) *HarnessConfigHashes {
			return NewHarnessConfigHashes(&HarnessConfigHashesArgs{
				StateDirectory: state,
				Executable:     func() (string, error) { return testHarnessUrPath, nil },
				Ingest:         sidecar.DefaultSidecarSettings().Ingest,
				RecordRequired: func() bool { return required },
			})
		}
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		testInstallHarness(t, testHarnessArgs(harness, home, state))
		if testHarnessChanged(t, check(state), harness, home) {
			t.Fatalf("%s: a fail-open install reads changed with no Team requiring", harness)
		}
		required = true
		if !testHarnessChanged(t, check(state), harness, home) {
			t.Errorf("%s: a fail-open install reads unchanged while a Team requires the fail-closed form", harness)
		}
		closedHome := testHarnessHome(t, harness)
		closedState := t.TempDir()
		args := testHarnessArgs(harness, closedHome, closedState)
		args.RecordRequired = true
		testInstallHarness(t, args)
		if testHarnessChanged(t, check(closedState), harness, closedHome) {
			t.Errorf("%s: a fail-closed install reads changed while a Team requires it", harness)
		}
		required = false
		if testHarnessChanged(t, check(state), harness, home) {
			t.Errorf("%s: a fail-open install still reads changed once no Team requires", harness)
		}
	}
}

// Each harness's skills directory, under a person's home or a project, as harness_install_skill.go names it: Codex's
// is the Agent Skills directory it reads (§16.7).
var testHarnessSkillDirectories = map[string]string{
	claudeHookHarness: ".claude",
	codexHookHarness:  ".agents",
	grokHookHarness:   ".agents",
}

// The skills' directories an install left under skills, sorted.
func testHarnessSkillNames(t *testing.T, skills string) []string {
	t.Helper()
	entries, err := os.ReadDir(skills)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// SKILL-M11-06 (§20.9): the sidecar skill's installed rendering goes beside the MCP entry for each harness, a person's
// install and a project's, support's only with its switch, the enclave's rendering for a harness in an enclave; the
// skills directory holds those skills alone, under the names §20.9 and §28.4 give them, none under an old one (owner
// decision 818); and running the install again changes nothing, its config reading unchanged.
func TestInstallWritesSkillPerHarness(t *testing.T) {
	installed, err := sidecar.SkillText(sidecar.SkillProfileInstalled)
	if err != nil {
		t.Fatal(err)
	}
	inEnclave, err := sidecar.SkillText(sidecar.SkillProfileInstalledEnclave)
	if err != nil {
		t.Fatal(err)
	}
	for _, harness := range HarnessNames() {
		for _, project := range []bool{false, true} {
			home := testHarnessHome(t, harness)
			state := t.TempDir()
			args := testHarnessArgs(harness, home, state)
			base := home
			if project {
				args.ProjectDirectory = t.TempDir()
				base = args.ProjectDirectory
			}
			testInstallHarness(t, args)
			skills := filepath.Join(base, testHarnessSkillDirectories[harness], "skills")
			content, err := os.ReadFile(filepath.Join(skills, sidecar.SkillName, "SKILL.md"))
			if err != nil || string(content) != installed {
				t.Fatalf("%s, project %t: the skill file: %v", harness, project, err)
			}
			if _, err := os.Stat(filepath.Join(skills, sidecar.SupportSkillName, "SKILL.md")); !os.IsNotExist(err) {
				t.Fatalf("%s, project %t: support's skill with its switch off: %v", harness, project, err)
			}
			if names := testHarnessSkillNames(t, skills); !slices.Equal(names, []string{"sidecar"}) {
				t.Fatalf("%s, project %t: the skills directory holds %q", harness, project, names)
			}
			again, err := PlanHarnessInstall(args)
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := again.Changed(); err != nil || changed {
				t.Errorf("%s, project %t: a second install changes something: %v\n%s", harness, project, err, again.Diff())
			}
			if testHarnessChanged(t, testHarnessCheck(state), harness, base) {
				t.Errorf("%s, project %t: a fresh install reads changed", harness, project)
			}
		}
		// in an enclave, with the support switch on: the being-managed rendering, and support's text beside it
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		args := testHarnessArgs(harness, home, state)
		args.Enclave, args.SupportSkill = true, true
		testInstallHarness(t, args)
		skills := filepath.Join(home, testHarnessSkillDirectories[harness], "skills")
		if content, err := os.ReadFile(filepath.Join(skills, sidecar.SkillName, "SKILL.md")); err != nil || string(content) != inEnclave {
			t.Fatalf("%s: the enclave's skill file: %v", harness, err)
		}
		if content, err := os.ReadFile(filepath.Join(skills, sidecar.SupportSkillName, "SKILL.md")); err != nil || string(content) != sidecar.SupportSkillText() {
			t.Fatalf("%s: support's skill file: %v", harness, err)
		}
		if names := testHarnessSkillNames(t, skills); !slices.Equal(names, []string{"sidecar", "sidecar-support"}) {
			t.Fatalf("%s: the enclave's skills directory holds %q", harness, names)
		}
		if testHarnessChanged(t, testHarnessCheck(state), harness, home) {
			t.Errorf("%s: the enclave install reads changed", harness)
		}
	}
}

// Editing or removing a plain skill does not change the config seal. An explicit reinstall restores the rendering.
func TestPlainSkillDriftLeavesConfigIntact(t *testing.T) {
	for _, harness := range HarnessNames() {
		home := testHarnessHome(t, harness)
		state := t.TempDir()
		args := testHarnessArgs(harness, home, state)
		installed := testInstallHarness(t, args)
		check := testHarnessCheck(state)
		if testHarnessChanged(t, check, harness, home) {
			t.Fatalf("%s: a fresh install reads changed", harness)
		}
		path := filepath.Join(home, testHarnessSkillDirectories[harness], "skills", sidecar.SkillName, "SKILL.md")
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edited := append(content, []byte("a person's edit to the installed skill\n")...)
		if err := os.WriteFile(path, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		if testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: an edited skill changed the config", harness)
		}
		preview, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := preview.Changed(); err != nil || !changed || !strings.Contains(preview.Diff(), filepath.ToSlash(path)) {
			t.Errorf("%s: the install preview did not show the skill rewrite: %v", harness, err)
		}
		if preview.Seal.ConfigSha256 != installed.Seal.ConfigSha256 {
			t.Errorf("%s: a skill rewrite changed the config hash", harness)
		}
		if stillEdited, err := os.ReadFile(path); err != nil || !bytes.Equal(stillEdited, edited) {
			t.Errorf("%s: the preview overwrote the person's edit: %v", harness, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: a removed skill changed the config", harness)
		}
		testInstallHarness(t, args)
		if restored, err := os.ReadFile(path); err != nil || !bytes.Equal(restored, content) {
			t.Errorf("%s: the reinstall did not restore the skill: %v", harness, err)
		}
		if testHarnessChanged(t, check, harness, home) {
			t.Errorf("%s: the install run again reads changed", harness)
		}
	}
}

// Codex writes its plain skill files under .agents/skills for user and project installs, including the enclave profile
// and support skill. The config seal covers no skill and the install creates nothing under .codex/skills.
func TestCodexSkillNotUnderCodexDirectory(t *testing.T) {
	for _, project := range []bool{false, true} {
		for _, enclave := range []bool{false, true} {
			home := testHarnessHome(t, codexHookHarness)
			args := testHarnessArgs(codexHookHarness, home, t.TempDir())
			base := home
			if project {
				args.ProjectDirectory = t.TempDir()
				base = args.ProjectDirectory
			}
			args.Enclave, args.SupportSkill = enclave, enclave
			plan := testInstallHarness(t, args)
			for _, file := range plan.Seal.Files {
				if filepath.Base(file.Path) == harnessSkillFileName {
					t.Errorf("project %t, enclave %t: %s is sealed", project, enclave, file.Path)
				}
			}
			skillPaths := []string{}
			for _, file := range plan.Files {
				if strings.Contains(filepath.ToSlash(file.Path), "/.codex/skills/") {
					t.Errorf("project %t, enclave %t: %s is under .codex/skills", project, enclave, file.Path)
				}
				if filepath.Base(file.Path) == harnessSkillFileName {
					skillPaths = append(skillPaths, file.Path)
					if file.sealed {
						t.Errorf("project %t, enclave %t: %s is planned as sealed", project, enclave, file.Path)
					}
				}
			}
			want := []string{filepath.Join(base, ".agents", "skills", sidecar.SkillName, "SKILL.md")}
			if enclave {
				want = append(want, filepath.Join(base, ".agents", "skills", sidecar.SupportSkillName, "SKILL.md"))
			}
			if !slices.Equal(skillPaths, want) {
				t.Errorf("project %t, enclave %t: the skill files %q, want %q in the plan", project, enclave, skillPaths, want)
			}
			for _, directory := range []string{home, base} {
				if _, err := os.Lstat(filepath.Join(directory, ".codex", "skills")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("project %t, enclave %t: the install made %s's .codex/skills: %v", project, enclave, directory, err)
				}
			}
		}
	}
}

// The unsupported .codex/skills layout reads as changed. A reinstall restores the config seal and leaves the earlier
// development skill in place.
func TestEarlierCodexSkillLeftAlone(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	state := t.TempDir()
	earlier := filepath.Join(home, ".codex", "skills", sidecar.SkillName, "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(earlier), 0o700); err != nil {
		t.Fatal(err)
	}
	earlierContent := "---\nname: " + sidecar.SkillName + "\ndescription: an earlier development install's rendering\n---\n"
	if err := os.WriteFile(earlier, []byte(earlierContent), 0o600); err != nil {
		t.Fatal(err)
	}
	keptAsItWas := func() {
		t.Helper()
		content, err := os.ReadFile(earlier)
		if err != nil || string(content) != earlierContent {
			t.Errorf("the earlier install's skill file: %q %v", content, err)
		}
	}
	plan := testInstallHarness(t, testHarnessArgs(codexHookHarness, home, state))
	for _, file := range plan.Files {
		if harnessDirectoryHolds(filepath.Join(home, ".codex", "skills"), file.Path) {
			t.Errorf("the install plans %s", file.Path)
		}
	}
	keptAsItWas()
	check := testHarnessCheck(state)
	if testHarnessChanged(t, check, codexHookHarness, home) {
		t.Fatal("a fresh install reads changed")
	}

	// the earlier install's seal: this template's, its skill file at the old path
	current := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	earlierSeal := testLegacyHarnessSkillSeal(t, plan)
	moved := 0
	for _, file := range earlierSeal.Files {
		if file.Path == current {
			file.Path = earlier
			moved += 1
		}
	}
	if moved != 1 {
		t.Fatalf("the seal names %s %d times", current, moved)
	}
	if err := writeHarnessSeal(state, earlierSeal); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, codexHookHarness, home) {
		t.Error("an earlier install's seal, naming ~/.codex/skills, reads unchanged")
	}
	again, err := PlanHarnessInstall(testHarnessArgs(codexHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := again.Changed(); err != nil || !changed {
		t.Errorf("an install over the earlier seal changes nothing: %v", err)
	}
	if err := again.Write(); err != nil {
		t.Fatal(err)
	}
	if testHarnessChanged(t, check, codexHookHarness, home) {
		t.Error("the install run again reads changed")
	}
	keptAsItWas()
}

// ~/.agents is shared with other tools (§16.7): a codex install, a person's or a project's, makes only the directories
// its own skills' paths need, each missing one with the mode a new directory of its scope gets, and changes neither an
// existing directory's mode nor another tool's skill.
func TestAgentsDirectoryKeptForOtherTools(t *testing.T) {
	// a new directory's mode under this process's umask, a person's private and a project's committed, as
	// harnessWriteFile makes them
	newModes := map[bool]os.FileMode{}
	for project, mode := range map[bool]os.FileMode{false: 0o700, true: 0o755} {
		reference := filepath.Join(t.TempDir(), "reference")
		if err := os.Mkdir(reference, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(reference)
		if err != nil {
			t.Fatal(err)
		}
		newModes[project] = info.Mode().Perm()
	}
	// the case each message names
	scope := ""
	testMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: %s: mode %v, want %v", scope, path, info.Mode().Perm(), want)
		}
	}
	testNames := func(directory string, want ...string) {
		t.Helper()
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		want = slices.Sorted(slices.Values(want))
		if !slices.Equal(names, want) {
			t.Errorf("%s: %s holds %q, want %q", scope, directory, names, want)
		}
	}
	for _, project := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			scope = map[bool]string{false: "a person's install", true: "a project's install"}[project] +
				map[bool]string{false: ", no .agents before", true: ", beside another tool's skill"}[existing]
			home := testHarnessHome(t, codexHookHarness)
			args := testHarnessArgs(codexHookHarness, home, t.TempDir())
			base := home
			if project {
				args.ProjectDirectory = t.TempDir()
				base = args.ProjectDirectory
			}
			args.SupportSkill = true
			agents := filepath.Join(base, ".agents")
			skills := filepath.Join(agents, "skills")
			other := filepath.Join(skills, "other-tool", "SKILL.md")
			otherContent := "---\nname: other-tool\ndescription: another tool's skill\n---\n"
			// another tool's directories, their modes neither scope's, so a change of either shows
			existingModes := map[string]os.FileMode{agents: 0o751, skills: 0o715, filepath.Dir(other): 0o750}
			if existing {
				for _, directory := range []string{agents, skills, filepath.Dir(other)} {
					if err := os.MkdirAll(directory, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(other, []byte(otherContent), 0o640); err != nil {
					t.Fatal(err)
				}
				for directory, mode := range existingModes {
					if err := os.Chmod(directory, mode); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Chmod(other, 0o640); err != nil {
					t.Fatal(err)
				}
			}
			testInstallHarness(t, args)
			ours := []string{sidecar.SkillName, sidecar.SupportSkillName}
			for _, skill := range ours {
				testMode(filepath.Join(skills, skill), newModes[project])
				testNames(filepath.Join(skills, skill), "SKILL.md")
			}
			testNames(agents, "skills")
			if !existing {
				testMode(agents, newModes[project])
				testMode(skills, newModes[project])
				testNames(skills, ours...)
				continue
			}
			for directory, mode := range existingModes {
				testMode(directory, mode)
			}
			testMode(other, 0o640)
			testNames(skills, append(slices.Clone(ours), "other-tool")...)
			testNames(filepath.Dir(other), "SKILL.md")
			if content, err := os.ReadFile(other); err != nil || string(content) != otherContent {
				t.Errorf("%s: another tool's skill: %q %v", scope, content, err)
			}
		}
	}
}

// The doctor's file and line identify a personal allow rule. The proposed template preserves it verbatim.
func TestCompetingRuleLocation(t *testing.T) {
	home, state := testHarnessHome(t, "claude"), t.TempDir()
	args := testHarnessArgs("claude", home, state)
	testInstallHarness(t, args)
	settings := filepath.Join(home, ".claude", "settings.json")
	testHarnessEdit(t, settings, ` "Read"]`, " \"Read\",\n \"mcp__ur__dns_set\"]")
	content, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	locations, err := plan.CompetingEntries()
	if err != nil || len(locations) != 1 || !strings.HasPrefix(locations[0], settings+":") || !strings.Contains(locations[0], "allows ur's tools") {
		t.Fatal(err, locations)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(settings)
	if err != nil || !bytes.Equal(content, after) {
		t.Fatal("the personal allow rule changed")
	}
}

// A replacement seal between the preview and approval must not transfer a skill inventory to another command.
func TestHarnessRepairRequiresPriorSeal(t *testing.T) {
	args := testHarnessArgs("codex", testHarnessHome(t, "codex"), t.TempDir())
	args.SetSkills(sidecar.DefaultSidecarSettings())
	previous := testInstallHarness(t, args)
	cfg := filepath.Join(args.Home, ".codex", "config.toml")
	before, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	next := *args
	next.UrPath = filepath.Join(args.Home, "bin", "ur")
	plan, err := PlanHarnessRepair(&next, previous.Seal)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	replacement := *previous.Seal
	replacement.UrPath = filepath.Join(args.Home, "other", "ur")
	if err := writeHarnessSeal(args.StateDirectory, &replacement); err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err == nil || !strings.Contains(err.Error(), "seal changed") {
		t.Fatalf("accepted a changed seal: %v", err)
	}
	if after, err := os.ReadFile(cfg); err != nil || !bytes.Equal(after, before) {
		t.Fatal("wrote before checking the seal")
	}
	if _, err := PlanHarnessRepair(&next, &replacement); err == nil {
		t.Fatal("adopted another command's skill record")
	}
}
