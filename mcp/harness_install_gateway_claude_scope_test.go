//go:build !js && !ios && !android && !sdk_mobile_bind

// Changes between preview and publication in temporary, test-owned homes.

package mcp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testClaudeOverlayPreview(t *testing.T, args *HarnessInstallArgs) *HarnessInstallPlan {
	t.Helper()
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// Neither an absent directory nor an existing one permits a newly appeared
// user file to be treated as a fresh input for a confirmed whole-file write.
func TestClaudeGatewayRefusesAppearedOverlay(t *testing.T) {
	for _, haveDirectory := range []bool{false, true} {
		args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
		args.Gateway = testClaudeGatewayTemplate().gateway
		path := ClaudeGatewaySettingsPath(args.Home)
		if haveDirectory {
			if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		plan := testClaudeOverlayPreview(t, args)
		const personal = "personal settings\n"
		if err := harnessWriteFile(path, []byte(personal), 0o600, true); err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err == nil {
			t.Fatal("approved a newly appeared file")
		}
		if testGatewayRead(t, path) != personal {
			t.Fatal("overwrote the new file")
		}
		for _, absent := range []string{plan.Seal.path(args.StateDirectory), filepath.Join(args.Home, ".claude.json")} {
			if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published a stale plan")
			}
		}
	}
}

// Exercise both a changed overlay on a gateway update and an unchanged
// overlay on an ordinary reinstall. The stale preview authorizes neither.
func TestClaudeGatewayRefusesChangedOverlay(t *testing.T) {
	for _, ordinary := range []bool{false, true} {
		args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
		args.Gateway = testClaudeGatewayTemplate().gateway
		active := testInstallHarness(t, args)
		seal := active.Seal.path(args.StateDirectory)
		before := testGatewayRead(t, seal)
		if ordinary {
			args.Gateway = nil
		} else {
			args.Gateway.Port++
		}
		plan := testClaudeOverlayPreview(t, args)
		path := ClaudeGatewaySettingsPath(args.Home)
		const edit = "a concurrent edit\n"
		if err := os.WriteFile(path, []byte(edit), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err == nil || testGatewayRead(t, path) != edit || testGatewayRead(t, seal) != before {
			t.Fatal("a stale install rewrote a changed overlay or its seal")
		}
	}
}

func TestClaudeGatewayRemovalPinsOverlayIdentity(t *testing.T) {
	for _, replaceDirectory := range []bool{false, true} {
		args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
		args.Gateway = testClaudeGatewayTemplate().gateway
		active := testInstallHarness(t, args)
		seal := active.Seal.path(args.StateDirectory)
		before := testGatewayRead(t, seal)
		path := ClaudeGatewaySettingsPath(args.Home)
		content := testGatewayRead(t, path)
		remove, err := PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: args.Harness, Instance: args.Instance, Home: args.Home, StateDirectory: args.StateDirectory, UrPath: args.UrPath, Ingest: args.Ingest})
		if err != nil {
			t.Fatal(err)
		}
		if replaceDirectory {
			dir := filepath.Dir(path)
			parked := dir + ".old"
			if err := os.Rename(dir, parked); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			// Keep the same regular files. The parent alone changed.
			for _, name := range []string{"settings.json", claudeGatewayOverlayName} {
				if err := os.Rename(filepath.Join(parked, name), filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := remove.Write(); err == nil || testGatewayRead(t, path) != content || testGatewayRead(t, seal) != before {
			t.Fatal("a replacement with matching bytes was removed or resealed")
		}
	}
}

func TestClaudeGatewayRefreshRejectsChangedOverlay(t *testing.T) {
	args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
	args.Gateway = testClaudeGatewayTemplate().gateway
	active := testInstallHarness(t, args)
	seal := active.Seal.path(args.StateDirectory)
	before := testGatewayRead(t, seal)
	path := ClaudeGatewaySettingsPath(args.Home)
	const edit = "changed during rendering\n"
	changed, err := RefreshHarnessGateway(t.Context(), &HarnessGatewayRefreshArgs{Harness: args.Harness, StateDirectory: args.StateDirectory, Ingest: args.Ingest,
		Render: func(ctx context.Context, harness string, kept *HarnessGateway) (*HarnessGateway, error) {
			if err := os.WriteFile(path, []byte(edit), 0o600); err != nil {
				t.Fatal(err)
			}
			kept.Models[0].ContextWindow--
			return kept, nil
		}})
	if err == nil || changed || testGatewayRead(t, path) != edit || testGatewayRead(t, seal) != before {
		t.Fatal("refresh accepted a changed overlay")
	}
}

// Plant a new entry at the last prepublication callback. Exclusive publication
// must preserve it even after all earlier checks have passed.
func TestClaudeOverlayExclusivePublication(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	personal := []byte("mine\n")
	err = harnessPublishFile(root, claudeGatewayOverlayName, []byte("planned\n"), 0o600, true, func() error {
		return root.WriteFile(claudeGatewayOverlayName, personal, 0o600)
	}, true)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive publication returned %v", err)
	}
	got, err := root.ReadFile(claudeGatewayOverlayName)
	if err != nil || !bytes.Equal(got, personal) {
		t.Fatal("concurrent entry was replaced")
	}
}
