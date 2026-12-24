// The copy of the app's ur a daemon runs from on Windows (app_daemon_copy.go), over files of the test's own.

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func writeTestAppPrograms(t *testing.T, directory string, contents map[string]string) {
	t.Helper()
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range contents {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func testFolderNames(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// The app's installed ur starts its daemon from a copy that it names, and another update of the app never meets the
// running file. The engine is copied beside it, a copy is made once, and the next release's replaces it.
func TestAppDaemonRunsFromACopyOnWindows(t *testing.T) {
	world := newTestAppDaemonWorld(t)
	root := t.TempDir()
	installed, cache := filepath.Join(root, "URnetwork"), filepath.Join(root, "cache")
	writeTestAppPrograms(t, installed, map[string]string{
		"URnetwork.exe": "app", "ur.exe": "ur one", "ur-engine.exe": "engine one", "ur-go-tool.exe": "tool one", "ur-go-library.zip": "library one",
	})
	program := filepath.Join(installed, "ur.exe")
	world.cli.updateHost = newUrUpdateHost()
	world.cli.updateHost.goos = "windows"
	world.cli.updateHost.executable = func() (string, error) { return program, nil }
	world.cli.updateHost.cacheDirectory = func(cli *urCli) (string, error) { return filepath.Join(cache, "update"), nil }
	spawned := []*exec.Cmd{}
	world.cli.spawnCopy = func(command *exec.Cmd) error {
		spawned = append(spawned, command)
		world.dialErr = nil
		return nil
	}
	start := func() string {
		t.Helper()
		world.dialErr = os.ErrNotExist
		if answer, err := world.appDaemon().start(t.Context()); err != nil || answer.Result != urAppDaemonRunning || world.spawns != 0 {
			t.Fatalf("%+v, %v, and %d daemons of the installed ur itself", answer, err, world.spawns)
		}
		command := spawned[len(spawned)-1]
		if want := []string{command.Path, "daemon", "--instance", "default", "--auto-spawned", "--app-ur=" + program}; !slices.Equal(command.Args, want) {
			t.Fatalf("started %q, want %q", command.Args, want)
		}
		return command.Path
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	first := start()
	if filepath.Dir(filepath.Dir(first)) != filepath.Join(cache, "app") || read(first) != "ur one" ||
		read(filepath.Join(filepath.Dir(first), "ur-engine.exe")) != "engine one" || read(filepath.Join(filepath.Dir(first), "ur-go-tool.exe")) != "tool one" ||
		read(filepath.Join(filepath.Dir(first), "ur-go-library.zip")) != "library one" {
		t.Fatalf("the copy is %s", first)
	}
	if start() != first || len(testFolderNames(t, filepath.Join(cache, "app"))) != 1 {
		t.Fatal("the same release was copied again")
	}

	// a copy something broke is made again
	writeTestAppPrograms(t, filepath.Dir(first), map[string]string{"ur.exe": "u"})
	if start() != first || read(first) != "ur one" {
		t.Fatalf("a broken copy was run: %q", read(first))
	}

	// the app's update, with nothing beside ur
	writeTestAppPrograms(t, installed, map[string]string{"ur.exe": "ur two"})
	for _, name := range []string{"ur-engine.exe", "ur-go-tool.exe", "ur-go-library.zip"} {
		if err := os.Remove(filepath.Join(installed, name)); err != nil {
			t.Fatal(err)
		}
	}
	second := start()
	if second == first || read(second) != "ur two" || !slices.Equal(testFolderNames(t, filepath.Dir(second)), []string{"ur.exe"}) {
		t.Fatalf("the next release's copy is %s", second)
	}
	if names := testFolderNames(t, filepath.Join(cache, "app")); len(names) != 1 {
		t.Fatalf("copies kept: %v", names)
	}
}

// A ur that is not the app's, and any ur of another system, runs its daemon itself.
func TestAppDaemonRunsAnotherUrItself(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		world := newTestAppDaemonWorld(t)
		directory := t.TempDir()
		writeTestAppPrograms(t, directory, map[string]string{"ur.exe": "ur"})
		if goos != "windows" {
			writeTestAppPrograms(t, directory, map[string]string{"URnetwork.exe": "app"})
		}
		world.cli.updateHost = newUrUpdateHost()
		world.cli.updateHost.goos = goos
		world.cli.updateHost.executable = func() (string, error) { return filepath.Join(directory, "ur.exe"), nil }
		world.cli.spawnCopy = func(*exec.Cmd) error { return errors.New("a copy was started") }
		if answer, err := world.appDaemon().start(t.Context()); err != nil || answer.Result != urAppDaemonRunning || world.spawns != 1 {
			t.Fatalf("%s: %+v, %v", goos, answer, err)
		}
	}
}
