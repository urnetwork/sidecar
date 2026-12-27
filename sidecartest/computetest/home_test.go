//go:build !js

package computetest_test

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

func newHome(t *testing.T, args *computetest.FakeHomeArgs) *computetest.FakeHome {
	t.Helper()
	args.Root = t.TempDir()
	home, err := computetest.NewFakeHome(args)
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// INST-1's computer on each layout: each harness is where its installer puts it there, PATH holds none that an
// installer placed off it, and every program is a file that runs, or none at all for a harness known by its
// configuration.
func TestFakeHomesAreLaidOutAsEachSystems(t *testing.T) {
	places := map[computetest.FakeHomeLayout]map[string]string{
		computetest.FakeHomeMacos: {"claude": "Users/dana/.local/bin/claude", "codex": "Users/dana/npm-prefix/bin/codex", "grok": "Users/dana/.local/bin/grok", "opencode": "tools/bin/opencode"},
		computetest.FakeHomeLinux: {"claude": "home/dana/.local/bin/claude", "codex": "home/dana/npm-prefix/bin/codex", "grok": "home/dana/.local/bin/grok", "opencode": "tools/bin/opencode"},
		computetest.FakeHomeWindows: {"claude": "Users/dana/.local/bin/claude.cmd", "codex": "Users/dana/AppData/Roaming/npm/codex.cmd", "grok": "Users/dana/.local/bin/grok.cmd",
			"opencode": "tools/bin/opencode.cmd"},
	}
	for layout, expected := range places {
		home := newHome(t, &computetest.FakeHomeArgs{Layout: layout, Harnesses: computetest.FakeHomeHarnesses(), CodexHome: "work/codex"})
		for harness, place := range expected {
			want := filepath.Join(home.Root, filepath.FromSlash(place))
			if !slices.Equal(home.Programs[harness], []string{want}) {
				t.Fatalf("%s: %s is at %v", layout, harness, home.Programs[harness])
			}
			if info, err := os.Stat(want); err != nil || info.Mode()&0o111 == 0 {
				t.Fatalf("%s: %s does not run: %v", layout, harness, err)
			}
		}
		if len(home.Programs["agy"])+len(home.Programs["gemini"]) != 0 {
			t.Fatalf("%s: %v", layout, home.Programs)
		}
		files, err := home.Files()
		if err != nil {
			t.Fatal(err)
		}
		relative, err := filepath.Rel(home.Root, home.Home)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{".gemini/antigravity-cli/settings.json", ".gemini/settings.json", ".claude/settings.json", "work/codex/config.toml"} {
			if files[filepath.ToSlash(relative)+"/"+name] == "" {
				t.Fatalf("%s holds no %s", layout, name)
			}
		}
		path := home.Environ()[0]
		if strings.Contains(path, ".local") || strings.Contains(path, "npm") || !strings.Contains(path, home.Bin) {
			t.Fatalf("%s: %s", layout, path)
		}
	}
	macos := newHome(t, &computetest.FakeHomeArgs{Layout: computetest.FakeHomeMacos, Harnesses: []*computetest.FakeHomeHarness{
		{Name: "claude", Form: computetest.FakeHomeNative, Version: "2.1.40"}}})
	target, err := os.Readlink(macos.Programs["claude"][0])
	if err != nil || !strings.HasSuffix(target, "/.local/share/claude/versions/2.1.40") {
		t.Fatalf("claude's link names %s: %v", target, err)
	}
}

// A Windows account on a computer of the package computer has the environment that its programs see there, whose folders
// are the computer's, and npm's programs in its own AppData.
func TestFakeHomeOfAWindowsAccountInsideAComputer(t *testing.T) {
	home := newHome(t, &computetest.FakeHomeArgs{Layout: computetest.FakeHomeWindows, Inside: true, Harnesses: computetest.FakeHomeHarnesses()})
	environ := home.Environ()
	for _, want := range []string{"USERPROFILE=/Users/dana", "USERNAME=dana", "APPDATA=/Users/dana/AppData/Roaming", "LOCALAPPDATA=/Users/dana/AppData/Local", "PATH=/tools/bin"} {
		if !slices.Contains(environ, want) {
			t.Errorf("the environment %q lacks %s", environ, want)
		}
	}
	if want := []string{"/Users/dana/AppData/Roaming/npm/codex.cmd"}; !slices.Equal(home.Programs["codex"], want) {
		t.Errorf("codex is at %q, want %q", home.Programs["codex"], want)
	}
	if _, err := os.Stat(filepath.Join(home.Root, "Users/dana/AppData/Roaming/npm/codex.cmd")); err != nil {
		t.Error(err)
	}
}

// A stand-in that runs leaves its marker and fails; looking at a home changes nothing in it; and a change to any file
// of it shows.
func TestFakeHomeShowsWhatRanAndWhatChanged(t *testing.T) {
	home := newHome(t, &computetest.FakeHomeArgs{Layout: computetest.FakeHomeLinux, Harnesses: append(computetest.FakeHomeHarnesses(),
		&computetest.FakeHomeHarness{Name: "codex", Form: computetest.FakeHomeHomebrew, Version: "0.149.0"},
		&computetest.FakeHomeHarness{Name: "copilot", Form: computetest.FakeHomeDangling, Version: "1.0.0"})})
	before, err := home.Files()
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := home.Ran(); err != nil || len(ran) != 0 {
		t.Fatalf("%v ran before any did: %v", ran, err)
	}
	if len(home.Programs["codex"]) != 2 {
		t.Fatalf("codex is at %v", home.Programs["codex"])
	}
	if _, err := os.Stat(home.Programs["copilot"][0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a link to a file that is gone: %v", err)
	}
	command := exec.Command(home.Programs["claude"][0], "--version")
	command.Env = home.Environ()
	command.Env[0] += string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
	var exited *exec.ExitError
	if output, err := command.CombinedOutput(); !errors.As(err, &exited) || exited.ExitCode() != 97 {
		t.Fatalf("the stand-in: %v %s", err, output)
	}
	ran, err := home.Ran()
	if err != nil || len(ran) != 1 || ran[0].Pack != "claude" || !slices.Equal(ran[0].Runs, []string{"--version"}) {
		t.Fatalf("the markers read %v: %v", ran, err)
	}
	after, err := home.Files()
	if err != nil || !maps.Equal(before, after) {
		t.Fatalf("running a stand-in changed the home: %v", err)
	}
	if err := os.Chmod(filepath.Join(home.Home, ".claude/settings.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if after, err = home.Files(); err != nil || maps.Equal(before, after) {
		t.Fatalf("a changed mode does not show: %v", err)
	}
	for _, args := range []*computetest.FakeHomeArgs{nil, {Layout: computetest.FakeHomeLinux}, {Layout: "beos", Root: t.TempDir()},
		{Layout: computetest.FakeHomeLinux, Root: t.TempDir(), Harnesses: []*computetest.FakeHomeHarness{{Name: "grok", Form: computetest.FakeHomeNpm}}}} {
		if _, err := computetest.NewFakeHome(args); !errors.Is(err, computetest.ErrFakeHomeArgs) {
			t.Fatalf("%+v: %v", args, err)
		}
	}
}
