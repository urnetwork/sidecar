//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A project install plans edits from the existing regular config file.
func TestProjectInstallReadsRegularConfig(t *testing.T) {
	args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
	args.ProjectDirectory = t.TempDir()
	args.UrPath = filepath.Join(args.Home, urBinaryName)
	config := filepath.Join(args.ProjectDirectory, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := []byte("model = \"fixture-model\"\n")
	if err := os.WriteFile(config, existing, 0o600); err != nil {
		t.Fatal(err)
	}

	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	for _, file := range plan.Files {
		if file.Path != config {
			continue
		}
		if !file.Existed || !bytes.Equal(file.Before, existing) || !bytes.Contains(file.After, existing) {
			t.Errorf("planned config did not preserve the existing model setting: %+v", file)
		}
		if !bytes.Contains(file.After, []byte("[mcp_servers.ur]")) {
			t.Errorf("planned config is missing the MCP entry: %s", file.After)
		}
		return
	}
	t.Errorf("plan did not include the existing config file %s", config)
}

// A directory at the config path cannot supply a project install plan.
func TestProjectInstallRejectsConfigDirectory(t *testing.T) {
	args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
	args.ProjectDirectory = t.TempDir()
	args.UrPath = filepath.Join(args.Home, urBinaryName)
	config := filepath.Join(args.ProjectDirectory, ".codex", "config.toml")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}

	plan, err := PlanHarnessInstall(args)
	if plan != nil {
		plan.Close()
		t.Error("a directory yielded an install plan")
	}
	if !errors.Is(err, ErrHarnessConfig) {
		t.Errorf("plan returned %v for a config directory, want a config error", err)
	}
}

// A stable project directory alias receives a normal install through its target directory.
func TestProjectInstallKeepsDirectoryAlias(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture uses a directory symlink")
	}
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink("project", alias); err != nil {
		t.Fatal(err)
	}
	args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
	args.ProjectDirectory = alias
	args.UrPath = filepath.Join(args.Home, urBinaryName)
	plan := testInstallHarness(t, args)
	if plan.Seal.ProjectDirectory != alias {
		t.Errorf("seal names project %q, want alias %q", plan.Seal.ProjectDirectory, alias)
	}
	content, err := os.ReadFile(filepath.Join(project, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(content, []byte("[mcp_servers.ur]")) {
		t.Errorf("project config is missing the MCP entry: %s", content)
	}
}

// A regular file cannot stand in for the project or an ancestor of a config file.
func TestProjectInstallRefusesNondirectoryScope(t *testing.T) {
	for _, test := range []struct {
		name    string
		project string
		file    string
	}{
		{name: "project directory", project: "project", file: "project"},
		{name: "config directory", project: ".", file: ".codex"},
	} {
		parent := t.TempDir()
		if err := os.WriteFile(filepath.Join(parent, test.file), []byte("ordinary file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
		args.ProjectDirectory = filepath.Join(parent, test.project)
		args.UrPath = filepath.Join(args.Home, urBinaryName)
		plan, err := PlanHarnessInstall(args)
		if plan != nil {
			plan.Close()
			t.Errorf("%s: unexpected install plan", test.name)
		}
		var pathError *os.PathError
		if !errors.As(err, &pathError) {
			t.Errorf("%s: wanted a path error, got %v", test.name, err)
		}
	}
}

// A project replaced after its new seal is staged cannot publish that seal.
func TestProjectSealRechecksScopeBeforePublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a project directory held open on Windows cannot be renamed")
	}
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	original := filepath.Join(parent, "original")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
	args.ProjectDirectory = project
	args.UrPath = filepath.Join(parent, urBinaryName)
	installed := testInstallHarness(t, args)
	sealPath := installed.Seal.path(args.StateDirectory)
	prior, err := os.ReadFile(sealPath)
	if err != nil {
		t.Fatal(err)
	}
	next := *args
	// Move the executable while retaining the installed name that the hooks planner recognizes.
	next.UrPath = filepath.Join(parent, "updated", urBinaryName)
	plan, err := PlanHarnessInstall(&next)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err := plan.project.check(); err != nil {
		t.Fatalf("scope changed before staging: %v", err)
	}

	var temporary string
	err = writeHarnessSealChecked(next.StateDirectory, plan.Seal, func() error {
		pattern := filepath.Join(filepath.Dir(sealPath), "."+filepath.Base(sealPath)+".ur-install-*")
		staged, err := filepath.Glob(pattern)
		if err != nil || len(staged) != 1 {
			t.Fatalf("expected one staged seal, got %v: %v", staged, err)
		}
		temporary = staged[0]
		pending, err := readHarnessSeal(temporary, next.Ingest.HarnessConfigByteCount)
		if err != nil {
			t.Fatalf("new seal did not reach staging: %v", err)
		}
		if pending.UrPath != next.UrPath {
			t.Fatalf("staged seal names %q, want %q", pending.UrPath, next.UrPath)
		}
		if live, err := os.ReadFile(sealPath); err != nil || !bytes.Equal(live, prior) {
			t.Fatalf("previous seal changed before publication: %v", err)
		}
		if err := os.Rename(project, original); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(project, 0o700); err != nil {
			t.Fatal(err)
		}
		return plan.project.check()
	})
	if !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("publishing the seal after scope changed returned %v", err)
	}
	if live, err := os.ReadFile(sealPath); err != nil || !bytes.Equal(live, prior) {
		t.Fatalf("previous seal changed after publication failed: %v", err)
	}
	if _, err := os.Lstat(temporary); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged seal remained after publication failed: %v", err)
	}
	plan.Close()

	// A reinstall in the original project seals the relocated executable and settles on those edits.
	if err := os.Remove(project); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, project); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, &next)
	check := testHarnessCheck(next.StateDirectory)
	check.args.Executable = func() (string, error) { return next.UrPath, nil }
	if testHarnessChanged(t, check, "codex", project) {
		t.Fatal("reinstalled hooks and config did not match the seal for the relocated ur")
	}
	repeat, err := PlanHarnessInstall(&next)
	if err != nil {
		t.Fatal(err)
	}
	defer repeat.Close()
	if changed, err := repeat.Changed(); err != nil || changed {
		t.Fatalf("repeating the relocated install would change the project: %t, %v", changed, err)
	}
}
