//go:build sidecar_testhooks && !windows

// An install killed at each of its writes in turn, by a real SIGKILL in a child process: what its record puts back, what
// a second install makes of it, and what the undoing makes of its own kill.

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testInstallStopEnv = "UR_TEST_INSTALL_STOP"
	// what the person's own settings hold, and nothing of ur's may keep
	testInstallStopSecret = "fixture-key-0123456789"
)

// One child's work: an install, or its undoing, killed at a step, 0 for none.
type testInstallStop struct {
	Case  string
	Home  string
	State string
	Step  int
	Undo  bool
}

// One shape of install.
type testInstallStopCase struct {
	name    string
	harness string
	// Files beside the harness's fixtures, or in their place.
	files map[string]string
	// Links, each to a file of files.
	links map[string]string
	// Whether the fixtures are there at all.
	bare bool
	args func(args *HarnessInstallArgs)
	// Whether a second install follows each kill too.
	redo bool
	// The fewest steps it may have, so that a lost step is seen.
	least int
}

func testInstallStopCases() []*testInstallStopCase {
	settings := "{\n  \"env\": {\"SOME_KEY\": \"" + testInstallStopSecret + "\"}\n}\n"
	return []*testInstallStopCase{
		{name: "claude, settings in a dotfiles repository", harness: claudeHookHarness, redo: true, least: 20,
			files: map[string]string{"dotfiles/claude.json": settings},
			links: map[string]string{".claude/settings.json": "dotfiles/claude.json"},
			args: func(args *HarnessInstallArgs) {
				args.Telemetry = NewHarnessTelemetry(43117, []byte("synthetic-telemetry-token-32byte"))
			}},
		{name: "claude, never run", harness: claudeHookHarness, bare: true, least: 20},
		{name: "claude, a project", harness: claudeHookHarness, least: 20,
			files: map[string]string{"project/.mcp.json": "{\"mcpServers\": {\"other\": {\"command\": \"keep\"}}}\n"},
			args:  func(args *HarnessInstallArgs) { args.ProjectDirectory = filepath.Join(args.Home, "project") }},
		{name: "codex", harness: codexHookHarness, least: 20},
		{name: "codex, its config a link", harness: codexHookHarness, least: 20,
			files: map[string]string{"dotfiles/codex.toml": "# " + testInstallStopSecret + "\nmodel = \"personal\"\n"},
			links: map[string]string{".codex/config.toml": "dotfiles/codex.toml"}},
		{name: "codex, the gateway by default", harness: codexHookHarness, redo: true, least: 20,
			args: func(args *HarnessInstallArgs) {
				args.Gateway = testHarnessGateway()
				args.Gateway.Default = true
			}},
		{name: "grok", harness: "grok", least: 20},
	}
}

// The case of that name. Each has a test of its own, so that they go side by side: one more needs one here.
func testInstallStopCaseOf(t *testing.T, name string) *testInstallStopCase {
	t.Helper()
	if cases := testInstallStopCases(); len(cases) != 7 {
		t.Fatalf("%d cases, and tests for 7", len(cases))
	} else if at := slices.IndexFunc(cases, func(one *testInstallStopCase) bool { return one.name == name }); 0 <= at {
		return cases[at]
	}
	t.Fatalf("no case is %q", name)
	return nil
}

// The case's home, before any install.
func (self *testInstallStopCase) home(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if !self.bare {
		home = testHarnessHome(t, self.harness)
	}
	for path, content := range self.files {
		target := filepath.Join(home, path)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		// a mode of the person's own, which the install must keep
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	for path, to := range self.links {
		link := filepath.Join(home, path)
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, to), link); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func (self *testInstallStopCase) plan(home string, state string) (*HarnessInstallPlan, error) {
	args := testHarnessArgs(self.harness, home, state)
	args.SetSkills(sidecar.DefaultSidecarSettings())
	if self.args != nil {
		self.args(args)
	}
	return PlanHarnessInstall(args)
}

// The child: does one testInstallStop, and dies at its step. It prints how many steps there were.
func TestHarnessInstallStopChild(t *testing.T) {
	text := os.Getenv(testInstallStopEnv)
	if text == "" {
		t.Skip("run by the tests that kill it")
	}
	stop := &testInstallStop{}
	if err := json.Unmarshal([]byte(text), stop); err != nil {
		t.Fatal(err)
	}
	cases := testInstallStopCases()
	at := slices.IndexFunc(cases, func(one *testInstallStopCase) bool { return one.name == stop.Case })
	steps := 0
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != "harness.install.step" {
			return
		}
		steps += 1
		if steps == stop.Step {
			process, err := os.FindProcess(os.Getpid())
			if err == nil {
				process.Kill()
			}
			select {}
		}
	}})
	if stop.Undo {
		testInstallUndo(t, stop.State)
	} else {
		plan, err := cases[at].plan(stop.Home, stop.State)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("steps=%d\n", steps)
}

// Runs the child, answering its steps, and whether it was killed.
func testInstallStopped(t *testing.T, stop *testInstallStop) (int, bool) {
	t.Helper()
	encoded, err := json.Marshal(stop)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestHarnessInstallStopChild$", "-test.count=1")
	command.Env = append(os.Environ(), testInstallStopEnv+"="+string(encoded))
	output, err := command.CombinedOutput()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGKILL {
			return 0, true
		}
	}
	if err != nil {
		t.Fatalf("%+v: %v\n%s", stop, err, output)
	}
	steps := 0
	if _, after, ok := strings.Cut(string(output), "steps="); ok {
		fmt.Sscanf(after, "%d", &steps)
	}
	return steps, false
}

// Every unfinished install put back.
func testInstallUndo(t *testing.T, state string) {
	t.Helper()
	installs, err := UnfinishedHarnessInstalls(state, sidecar.DefaultSidecarSettings().Ingest)
	if err != nil {
		t.Fatal(err)
	}
	for _, install := range installs {
		if err := install.Undo(true); err != nil {
			t.Fatal(err)
		}
	}
}

// Every name under root with its kind, mode, link and bytes.
func testInstallTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			tree[relative] = "link to " + strings.ReplaceAll(target, root, "<home>")
		case info.IsDir():
			tree[relative] = "directory " + info.Mode().String()
		default:
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			tree[relative] = info.Mode().String() + "\n" + strings.ReplaceAll(string(content), root, "<home>")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// Reports how got differs from want, by name.
func testInstallSameTree(t *testing.T, what string, want map[string]string, got map[string]string) {
	t.Helper()
	for path, was := range want {
		is, ok := got[path]
		switch {
		case !ok:
			t.Errorf("%s: %s is gone", what, path)
		case is != was:
			t.Errorf("%s: %s was\n%s\nand is\n%s", what, path, was, is)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("%s: %s is new", what, path)
		}
	}
}

// Nothing under state holds the person's settings or a half-written file, and no record is left. A kill beside a record's
// own first or last step may leave their folder, empty.
func testInstallStateClean(t *testing.T, what string, state string) {
	t.Helper()
	for path, entry := range testInstallTree(t, state) {
		if strings.Contains(entry, testInstallStopSecret) {
			t.Errorf("%s: the person's settings are still in %s", what, path)
		}
		if strings.Contains(path, harnessInstallStageInfix) || strings.HasPrefix(path, filepath.Join(harnessSealDirectoryName, harnessInstallRecordDirectoryName)+string(filepath.Separator)) {
			t.Errorf("%s: %s is left", what, path)
		}
	}
}

// Killed at every write in turn, then put back: the home folder is as before, byte for byte, with its modes and links.
// Once the seal is on disk the install stands whole. A second install after the kill makes what an undisturbed one does.
func testInstallStoppedAtEveryWrite(t *testing.T, name string) {
	t.Parallel()
	one := testInstallStopCaseOf(t, name)
	home, state := one.home(t), t.TempDir()
	before := testInstallTree(t, home)
	steps, killed := testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state})
	if killed || steps < one.least {
		t.Fatalf("%d steps, killed %v", steps, killed)
	}
	installed := testInstallTree(t, home)
	testInstallStateClean(t, "undisturbed", state)
	for path := range one.links {
		if installed[path] != before[path] {
			t.Errorf("the link %s became %s", path, installed[path])
		}
	}
	stood := 0
	for step := 1; step <= steps && !t.Failed(); step += 1 {
		what := fmt.Sprintf("killed at %d of %d", step, steps)
		home, state := one.home(t), t.TempDir()
		before := testInstallTree(t, home)
		if _, killed := testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: step}); !killed {
			t.Fatalf("%s: it was not", what)
		}
		installs, err := UnfinishedHarnessInstalls(state, sidecar.DefaultSidecarSettings().Ingest)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		now := testInstallTree(t, home)
		if len(installs) == 0 {
			// before its record nothing is written, and after its seal everything is
			if stood += 1; !maps.Equal(now, before) {
				testInstallSameTree(t, what+", standing", installed, now)
			}
		} else {
			testInstallUndo(t, state)
			testInstallSameTree(t, what+", put back", before, testInstallTree(t, home))
		}
		testInstallStateClean(t, what, state)
		if len(installs) == 0 || !one.redo {
			continue
		}
		home, state = one.home(t), t.TempDir()
		testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: step})
		plan, err := one.plan(home, state)
		if err != nil {
			t.Fatalf("%s, planned again: %v", what, err)
		}
		if changed, err := plan.Changed(); err != nil || !changed {
			t.Errorf("%s: a second install sees nothing to write: %v", what, err)
		}
		if err := plan.Write(); err != nil {
			t.Fatalf("%s, installed again: %v", what, err)
		}
		testInstallSameTree(t, what+", installed again", installed, testInstallTree(t, home))
		testInstallStateClean(t, what+", installed again", state)
	}
	if stood == steps {
		t.Error("no kill left an unfinished install")
	}
}

func TestHarnessInstallStoppedAtEveryWriteOfClaudeInADotfilesRepository(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "claude, settings in a dotfiles repository")
}

func TestHarnessInstallStoppedAtEveryWriteOfClaudeNeverRun(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "claude, never run")
}

func TestHarnessInstallStoppedAtEveryWriteOfClaudeInAProject(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "claude, a project")
}

func TestHarnessInstallStoppedAtEveryWriteOfCodex(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "codex")
}

func TestHarnessInstallStoppedAtEveryWriteOfCodexWithItsConfigALink(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "codex, its config a link")
}

func TestHarnessInstallStoppedAtEveryWriteOfCodexThroughTheGateway(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "codex, the gateway by default")
}

func TestHarnessInstallStoppedAtEveryWriteOfGrok(t *testing.T) {
	testInstallStoppedAtEveryWrite(t, "grok")
}

// The last step at which a killed install is unfinished: every file is written, and no seal.
func testInstallLastStop(t *testing.T, one *testInstallStopCase) int {
	t.Helper()
	steps, _ := testInstallStopped(t, &testInstallStop{Case: one.name, Home: one.home(t), State: t.TempDir()})
	for step := steps; 0 < step; step -= 1 {
		state := t.TempDir()
		testInstallStopped(t, &testInstallStop{Case: one.name, Home: one.home(t), State: state, Step: step})
		installs, err := UnfinishedHarnessInstalls(state, sidecar.DefaultSidecarSettings().Ingest)
		if err != nil {
			t.Fatal(err)
		}
		if 0 < len(installs) {
			return step
		}
	}
	t.Fatal("no kill left an unfinished install")
	return 0
}

// Putting back, killed at each of its own writes, ends the same when it is done again.
func testInstallUndoStoppedAtEveryWrite(t *testing.T, name string) {
	t.Parallel()
	one := testInstallStopCaseOf(t, name)
	last := testInstallLastStop(t, one)
	for step := 1; !t.Failed(); step += 1 {
		home, state := one.home(t), t.TempDir()
		before := testInstallTree(t, home)
		testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: last})
		_, killed := testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: step, Undo: true})
		testInstallUndo(t, state)
		what := fmt.Sprintf("the undoing killed at %d", step)
		testInstallSameTree(t, what, before, testInstallTree(t, home))
		testInstallStateClean(t, what, state)
		if !killed {
			if step < 10 {
				t.Errorf("only %d steps", step)
			}
			return
		}
	}
}

func TestHarnessInstallUndoStoppedAtEveryWriteOfClaudeInADotfilesRepository(t *testing.T) {
	testInstallUndoStoppedAtEveryWrite(t, "claude, settings in a dotfiles repository")
}

func TestHarnessInstallUndoStoppedAtEveryWriteOfCodex(t *testing.T) {
	testInstallUndoStoppedAtEveryWrite(t, "codex")
}

// A file the person changed after the kill stays as they left it, and is named. The rest goes back. The record is
// private, and it is the only thing of ur's that holds what the settings held.
func TestHarnessInstallUndoLeavesWhatChangedSince(t *testing.T) {
	one := testInstallStopCases()[0]
	home, state := one.home(t), t.TempDir()
	before := testInstallTree(t, home)
	testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: testInstallLastStop(t, one)})

	directory := filepath.Join(state, harnessSealDirectoryName, harnessInstallRecordDirectoryName)
	if info, err := os.Stat(directory); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the record's directory: %v %v", info, err)
	}
	if info, err := os.Stat(filepath.Join(directory, claudeHookHarness+".json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the record: %v %v", info, err)
	}

	settings := filepath.Join(home, "dotfiles", "claude.json")
	edited := "{\"mine\": true}\n"
	if err := os.WriteFile(settings, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	installs, err := UnfinishedHarnessInstalls(state, sidecar.DefaultSidecarSettings().Ingest)
	if err != nil || len(installs) != 1 {
		t.Fatalf("%d unfinished: %v", len(installs), err)
	}
	install := installs[0]
	if !slices.Equal(install.Changed, []string{filepath.Join(home, ".claude", "settings.json")}) || install.Harness != claudeHookHarness ||
		len(install.Restored) == 0 || len(install.Removed) == 0 || install.Running {
		t.Errorf("the unfinished install: %+v", install)
	}
	if text := fmt.Sprintf("%+v", *install); strings.Contains(text, testInstallStopSecret) {
		t.Error("it says what the settings held")
	}
	if err := install.Undo(true); err != nil {
		t.Fatal(err)
	}
	want := before
	want[filepath.Join("dotfiles", "claude.json")] = "-rw-r-----\n" + edited
	testInstallSameTree(t, "put back around the person's edit", want, testInstallTree(t, home))
	testInstallStateClean(t, "put back around the person's edit", state)
}

// The daemon's refresh of the skills keeps away from an install that stopped, and an install that still runs is not
// taken for a stopped one.
func TestHarnessInstallStoppedIsLeftAlone(t *testing.T) {
	one := testInstallStopCases()[1]
	home, state := one.home(t), t.TempDir()
	testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state})
	// a skill the person removed, which a second install writes again: the seal stands from the first
	if err := os.Remove(filepath.Join(home, ".claude", "skills", sidecar.SkillName, "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	testInstallStopped(t, &testInstallStop{Case: one.name, Home: home, State: state, Step: 6})
	tree := testInstallTree(t, home)
	settings := sidecar.DefaultSidecarSettings()
	args := testHarnessArgs(one.harness, home, state)
	args.SetSkills(settings)
	refreshed := RefreshHarnessSkills(t.Context(), &HarnessSkillRefreshArgs{Home: home, UrPath: args.UrPath, StateDirectory: state,
		Skills: args.selectedSkills, Ingest: args.Ingest})
	if len(refreshed) != 1 || refreshed[0].Refused == nil || !strings.Contains(refreshed[0].Refused.Error(), "ur uninstall claude") {
		t.Errorf("the refresh over a stopped install: %+v", refreshed)
	}
	testInstallSameTree(t, "refreshed", tree, testInstallTree(t, home))

	lock, err := lockHarnessInstalls(state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	installs, err := UnfinishedHarnessInstalls(state, args.Ingest)
	if err != nil || len(installs) != 1 || !installs[0].Running {
		t.Fatalf("while another ur writes: %+v %v", installs, err)
	}
	if err := installs[0].Undo(true); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Errorf("put back under a running install: %v", err)
	}
}
