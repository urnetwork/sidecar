// The release layout and both Linux command paths under one fixture root.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A different version, a dangling link and a missing link never redirect settings. When
// both commands select this release, every persistent reference must use the script path.
func TestStableExecutableWriters(t *testing.T) {
	root := t.TempDir()
	settings := defaultUrUpdateSettings()
	settings.ScriptBinDirectory = filepath.Join(root, "usr/local/bin")
	settings.PackageBinPath = filepath.Join(root, "usr/bin/ur")
	settings.ScriptLibDirectory = filepath.Join(root, "usr/local/lib/ur")
	script := filepath.Join(settings.ScriptBinDirectory, "ur")
	pack := settings.PackageBinPath
	binary := filepath.Join(settings.ScriptLibDirectory, "2026.12.9", "ur")
	other := filepath.Join(settings.ScriptLibDirectory, "2026.12.8", "ur")
	for _, path := range []string{script, pack, binary, other} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{binary, other} {
		if err := os.WriteFile(path, []byte("fixture only"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check := func(goos, want string) {
		t.Helper()
		got, err := urStableExecutable(goos, binary, settings)
		if err != nil || got != want {
			t.Fatalf("%s: got %q, %v, want %q", goos, got, err, want)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	check("linux", binary)
	link(filepath.Join(root, "gone"), script)
	check("linux", binary)
	link(binary, pack)
	check("linux", pack)
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	link(other, script)
	check("linux", pack)
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(settings.ScriptBinDirectory, binary)
	if err != nil {
		t.Fatal(err)
	}
	link(relative, script)
	check("linux", script)
	check("darwin", binary)
	check("windows", binary)
	old := urHarnessExecutable
	t.Cleanup(func() { urHarnessExecutable = old })
	urHarnessExecutable = func() (string, error) { return urStableExecutable("linux", binary, settings) }
	executable, err := urHarnessExecutable()
	if err != nil {
		t.Fatal(err)
	}
	env := &unitEnv{goos: "linux", home: t.TempDir()}
	state := t.TempDir()
	unit, err := unitPlanFor(env, "default", executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	host, err := nativeHostPlanFor(env, state, "default", executable, testNativeHostIds())
	if err != nil {
		t.Fatal(err)
	}
	hook, _ := urDaemonGitHookCommand(executable, "default")
	plan, err := mcp.PlanHarnessInstall(&mcp.HarnessInstallArgs{Home: env.home, StateDirectory: state, Instance: "default", Harness: "claude", Ingest: sidecar.DefaultSidecarSettings().Ingest, UrPath: executable})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	for name, content := range map[string][]byte{"unit": unit.content, "launcher": host.files[0].content, "hook": []byte(hook[0]), "entry": []byte(plan.Diff()), "seal": []byte(plan.Seal.UrPath)} {
		if !bytes.Contains(content, []byte(script)) || bytes.Contains(content, []byte(binary)) {
			t.Errorf("%s did not retain the stable executable", name)
		}
	}

	cli, _, stderr := newTestUrCli("")
	cli.unitEnv = func() (*unitEnv, error) { return env, nil }
	runner := &testUnitRunner{}
	cli.unitRunner = func(*urCli) unitRunner { return runner.run }
	cli.nativeHostIds = func() (*nativeHostIds, error) { return testNativeHostIds(), nil }
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	if code := cli.main(t.Context(), []string{"ur", "install-daemon"}); code != urExitOk {
		t.Fatalf("install-daemon %d: %s", code, stderr)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	// Switch to another release without rewriting any command, seal or service file.
	link(other, script+".next")
	if err := os.Rename(script+".next", script); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{unit.path, host.files[0].path, plan.Seal.Files[0].Path, filepath.Join(state, "harness", "claude.json")} {
		content, err := os.ReadFile(name)
		if err != nil || !bytes.Contains(content, []byte(script)) || bytes.Contains(content, []byte(binary)) {
			t.Fatalf("%s lost the selected link: %v", name, err)
		}
	}
	hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{StateDirectory: state, Ingest: cli.ingest, Executable: func() (string, error) { return urStableExecutable("linux", other, settings) }})
	if changed, err := hashes.Check(t.Context(), "claude", ""); err != nil || changed {
		t.Fatalf("switch invalidated harness settings: %v, %v", changed, err)
	}
}
