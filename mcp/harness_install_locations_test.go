//go:build !js && !ios && !android && !sdk_mobile_bind

// A confirmed user edit must neither replace a link nor silently follow its replacement.
package mcp

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The normal Codex first-write journal only knows regular files. A dotfile link keeps its own target and mode.
func TestInstallCodexLinkedConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need separate privileges")
	}
	for _, retarget := range []bool{false, true} {
		args := testHarnessArgs("codex", t.TempDir(), t.TempDir())
		args.UrPath = filepath.Join(args.Home, urBinaryName)
		dir := filepath.Join(args.Home, ".codex")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "config.toml")
		first, second := filepath.Join(args.Home, "first"), filepath.Join(args.Home, "second")
		initial := []byte("# user config\n")
		for _, path := range []string{first, second} {
			if err := os.WriteFile(path, initial, 0o640); err != nil {
				t.Fatal(err)
			}
			// A private umask can strip group read when creating the file.
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(first, link); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		wantTarget := first
		if retarget {
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(second, link); err != nil {
				t.Fatal(err)
			}
			wantTarget = second
		}
		err = plan.Write()
		plan.Close()
		if (err != nil) != retarget {
			t.Fatalf("retarget %v, write %v", retarget, err)
		}
		if target, err := os.Readlink(link); err != nil || target != wantTarget {
			t.Fatalf("link target %q, want %q: %v", target, wantTarget, err)
		}
		for _, path := range []string{first, second} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o640 {
				t.Fatalf("mode %s: %v %v", path, info, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || !bytes.HasPrefix(data, initial) || bytes.Contains(data, []byte("[mcp_servers.ur]")) != (path == first && !retarget) {
				t.Fatalf("unexpected content at %s", path)
			}
		}
	}
}

// Reject a relative directory before any write. An override for the user's own settings cannot redirect a project.
func TestInstallLocationsRefuseAmbiguousRoots(t *testing.T) {
	args := testHarnessArgs("claude", t.TempDir(), t.TempDir())
	args.UrPath = filepath.Join(args.Home, urBinaryName)
	args.Locations.ConfigDirectory = "relative"
	if plan, err := PlanHarnessInstall(args); err == nil || plan != nil {
		t.Fatal("relative configuration root accepted")
	}
	args.Locations.ConfigDirectory = t.TempDir()
	args.ProjectDirectory = t.TempDir()
	if plan, err := PlanHarnessInstall(args); err == nil || plan != nil {
		t.Fatal("project redirected to user configuration")
	}
}
