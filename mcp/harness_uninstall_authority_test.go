//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keep the complete contents and identities of the physical fixture trees.
// A refused preview must leave new files, absent files and existing files alone.
func testCodexAuthoritySnapshot(t *testing.T, roots ...string) func() {
	t.Helper()
	type entry struct {
		info os.FileInfo
		data []byte
	}
	read := func() map[string]entry {
		t.Helper()
		tree := make(map[string]entry)
		for _, root := range roots {
			err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				var data []byte
				if !info.IsDir() {
					if !info.Mode().IsRegular() {
						t.Fatalf("unexpected fixture entry at %s", path)
					}
					data, err = os.ReadFile(path)
					if err != nil {
						return err
					}
				}
				tree[path] = entry{info: info, data: data}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return tree
	}
	before := read()
	return func() {
		t.Helper()
		after := read()
		if len(after) != len(before) {
			t.Fatalf("fixture count changed from %d to %d", len(before), len(after))
		}
		for path, want := range before {
			got, ok := after[path]
			if !ok || !os.SameFile(want.info, got.info) || want.info.Mode() != got.info.Mode() ||
				!want.info.ModTime().Equal(got.info.ModTime()) || !bytes.Equal(want.data, got.data) {
				t.Fatalf("preview changed %s", path)
			}
		}
	}
}

func testCodexAuthorityBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The user command must never select a project's scoped seal, even when the
// same physical directory is supplied as home. Both new and existing .ur
// files belong to the project.
func TestCodexUninstallProjectIsSeparate(t *testing.T) {
	for _, instance := range []string{"default", "test"} {
		install, uninstall := testCodexUninstallArgs(t)
		install.Instance = instance
		uninstall.Instance = instance
		install.ProjectDirectory = t.TempDir()
		project := install.ProjectDirectory
		settings := filepath.Join(project, ".ur")
		if instance == "test" {
			testWriteCodexUninstallFixture(t, settings, "agent = \"kept\"\n")
		}
		installed := testInstallHarness(t, install)
		sum := sha256.Sum256([]byte(project))
		name := "codex.project." + hex.EncodeToString(sum[:16]) + ".json"
		path := filepath.Join(install.StateDirectory, "harness", name)
		if installed.Seal.path(install.StateDirectory) != path || installed.Seal.ProjectDirectory != project ||
			installed.Seal.Home != "" || installed.Seal.Gateway != nil || installed.Seal.TelemetryPort != 0 {
			t.Fatal("project install produced an unexpected seal")
		}
		seal := testCodexAuthorityBytes(t, path)
		if data := testCodexAuthorityBytes(t, settings); len(data) == 0 || instance == "test" && string(data) != "agent = \"kept\"\n" {
			t.Fatal("project settings were replaced")
		}
		for _, home := range []string{install.Home, project} {
			user := *uninstall
			user.Home = home
			unchanged := testCodexAuthoritySnapshot(t, project, install.Home, user.StateDirectory)
			if plan, err := PlanHarnessUninstall(&user); err != nil || plan != nil {
				t.Fatalf("a project appeared as a user install for %s: %v, %v", home, plan, err)
			}
			unchanged()
		}
		// A genuine project seal under the user filename still identifies a project.
		wrong := *uninstall
		wrong.Home, wrong.StateDirectory = project, t.TempDir()
		dir := filepath.Join(wrong.StateDirectory, "harness")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "codex.json"), seal, 0o600); err != nil {
			t.Fatal(err)
		}
		unchanged := testCodexAuthoritySnapshot(t, project, install.Home, install.StateDirectory, wrong.StateDirectory)
		if plan, err := PlanHarnessUninstall(&wrong); plan != nil || !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("misnamed project seal returned %v, %v", plan, err)
		}
		unchanged()
	}
}

// The same home yields identical strict seals in two isolated stores. Only
// the installer that actually inserted the entries can preview removing them.
func TestCodexUninstallEqualSealsDifferentOwnership(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	first := testInstallHarness(t, install)
	second := *install
	second.StateDirectory = t.TempDir()
	later := testInstallHarness(t, &second)
	original := testCodexAuthorityBytes(t, first.Seal.path(install.StateDirectory))
	observed := testCodexAuthorityBytes(t, later.Seal.path(second.StateDirectory))
	if !bytes.Equal(original, observed) {
		t.Fatal("fixture requires byte-identical strict seals")
	}
	unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory, second.StateDirectory)
	diff := testCodexUninstallPlan(t, uninstall).Diff()
	for _, name := range []string{"config.toml", "hooks.json", "SKILL.md"} {
		if !strings.Contains(diff, name) {
			t.Fatalf("first installation did not record %s", name)
		}
	}
	other := *uninstall
	other.StateDirectory = second.StateDirectory
	if diff := testCodexUninstallPlan(t, &other).Diff(); diff != "" {
		t.Fatalf("identical preexisting entries were adopted: %s", diff)
	}
	unchanged()
}

// Build incomplete states from an ordinary, fully acknowledged install. No
// install, repair, retirement or uninstall write runs against a partial state.
func TestCodexUninstallIncompleteMetadata(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	installed := testInstallHarness(t, install)
	state := install.StateDirectory
	metadata := filepath.Join(state, "harness")
	seal := testCodexAuthorityBytes(t, installed.Seal.path(state))
	record := testCodexAuthorityBytes(t, filepath.Join(metadata, "codex.install"))
	proof := testCodexAuthorityBytes(t, filepath.Join(metadata, "codex.install.proof"))
	if len(proof) != 3*sha256.Size {
		t.Fatal("fixture requires a complete ordinary proof")
	}
	for _, tc := range []struct {
		name  string
		seal  []byte
		row   []byte
		proof []byte
	}{
		{"absent", nil, nil, nil},
		{"seal_only", seal, nil, nil},
		{"record_only", nil, record, nil},
		{"proof_only", nil, nil, proof},
		{"missing_seal", nil, record, proof},
		{"missing_record", seal, nil, proof},
		{"missing_proof", seal, record, nil},
		{"invalid_seal", append(bytes.Clone(seal), '!'), record, proof},
		{"invalid_record", seal, append(bytes.Clone(record), '!'), proof},
		{"invalid_proof", seal, record, proof[:len(proof)-1]},
	} {
		t.Logf("case %s", tc.name)
		func() {
			args := *uninstall
			args.StateDirectory = t.TempDir()
			dir := filepath.Join(args.StateDirectory, "harness")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{
				"codex.json":          tc.seal,
				"codex.install":       tc.row,
				"codex.install.proof": tc.proof,
			} {
				if data != nil {
					if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			unchanged := testCodexAuthoritySnapshot(t, args.Home, state, args.StateDirectory)
			plan, err := PlanHarnessUninstall(&args)
			if plan != nil {
				t.Fatal("incomplete metadata gave a removal plan")
			}
			if tc.name == "absent" {
				if err != nil {
					t.Fatalf("no metadata returned %v", err)
				}
			} else if !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("wanted a configuration refusal, got %v", err)
			}
			unchanged()
		}()
	}
}
