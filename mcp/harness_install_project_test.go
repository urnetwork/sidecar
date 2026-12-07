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
