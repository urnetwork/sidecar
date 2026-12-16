//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A project can disappear while a user is reading the uninstall diff. Neither
// a stale preview nor a fresh one can assume that the missing peer is safe.
// The user's independent ownership proof must still be present as well.
func TestCodexUninstallRechecksProjectAndProof(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixtures name POSIX paths")
	}
	for _, instance := range []string{"default", "test"} {
		t.Logf("case %s", instance)
		func() {
			base := t.TempDir()
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			for _, name := range []string{"profile", "state", "project", "trash"} {
				if err := root.Mkdir(name, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			home := filepath.Join(base, "profile")
			state := filepath.Join(base, "state")
			project := filepath.Join(base, "project")
			trash := filepath.Join(base, "trash")
			keep := filepath.Join(home, "keep")
			testWriteCodexUninstallFixture(t, keep, "unrelated profile data\n")
			testWriteCodexUninstallFixture(t, filepath.Join(trash, "keep"), "unrelated trash data\n")
			settings := filepath.Join(project, ".ur")
			if instance == "test" {
				testWriteCodexUninstallFixture(t, settings, "agent = \"kept\"\n")
			}

			install := testHarnessArgs(codexHookHarness, home, state)
			install.Instance = instance
			install.UrPath = filepath.Join(home, "ur")
			user := testInstallHarness(t, install)
			peer := *install
			peer.ProjectDirectory = project
			other := testInstallHarness(t, &peer)
			peerSeal := other.Seal.path(state)
			if other.Seal.ProjectDirectory != project || other.Seal.Home != "" || peerSeal == user.Seal.path(state) {
				t.Fatal("expected a distinct project seal")
			}
			if got := testCodexAuthorityBytes(t, settings); len(got) == 0 || instance == "test" && !bytes.Equal(got, []byte("agent = \"kept\"\n")) {
				t.Fatal("missing or changed project settings")
			}
			args := &HarnessUninstallArgs{
				Harness: install.Harness, Instance: instance, Home: home, StateDirectory: state,
				UrPath: install.UrPath, Ingest: install.Ingest,
			}
			config := filepath.Join(home, ".codex", "config.toml")
			hooks := filepath.Join(home, ".codex", "hooks.json")
			skill := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
			preview := func() *HarnessUninstallPlan {
				t.Helper()
				plan := testCodexUninstallPlan(t, args)
				diff := plan.Diff()
				for _, path := range []string{config, hooks, skill} {
					if !strings.Contains(diff, filepath.ToSlash(path)) {
						t.Fatalf("preview missed %s", path)
					}
				}
				if strings.Contains(diff, filepath.ToSlash(project)) || strings.Contains(diff, filepath.ToSlash(trash)) {
					t.Fatal("a user preview selected project or trash paths")
				}
				return plan
			}
			proof := filepath.Join("state", "harness", "codex.install.proof")
			for _, tc := range []struct{ path, reason string }{
				{"project", "cannot establish harness project identity for " + filepath.Base(peerSeal)},
				{proof, "does not match its independent proof"},
			} {
				plan := preview()
				held := filepath.Join("trash", filepath.Base(tc.path))
				if _, err := root.Lstat(held); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("trash destination already in use for %s", tc.path)
				}
				if err := root.Rename(tc.path, held); err != nil {
					t.Fatal(err)
				}
				unchanged := testCodexAuthoritySnapshot(t, base)
				if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("stale write with missing %s returned %v", tc.path, err)
				}
				unchanged()
				if fresh, err := PlanHarnessUninstall(args); fresh != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("fresh preview with missing %s returned %v, %v", tc.path, fresh, err)
				}
				unchanged()
				if err := root.Rename(held, tc.path); err != nil {
					t.Fatal(err)
				}
			}

			// Both witnesses are back. A fresh user plan can now remove
			// the user installation and leave the project in place.
			unchanged := testCodexAuthoritySnapshot(t, project, peerSeal, trash, keep)
			if err := preview().Write(); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{
				config, hooks, skill, user.Seal.path(state),
				filepath.Join(state, "harness", "codex.install"), filepath.Join(base, proof),
			} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s remains after user uninstall (%v)", path, err)
				}
			}
			if plan, err := PlanHarnessUninstall(args); err != nil || plan != nil {
				t.Fatalf("project remained selectable as a user install, got %v, %v", plan, err)
			}
			unchanged()
		}()
	}
}
