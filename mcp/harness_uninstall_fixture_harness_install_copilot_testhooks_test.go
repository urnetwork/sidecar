//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

// A serial test can exercise the dark Copilot CLI install (QD-1589) in its own home, under a private registration
// that opts it and Codex into recorded first-write ownership.
package mcp

import (
	"crypto/rand"
	"os"
	"syscall"
	"testing"
)

// The release's Copilot CLI install, its hooks file rendered as the release renders it, bound to one private home
// and state directory.
type testCopilotInstallAdapter struct {
	copilotInstallAdapter
	scope harnessInstallScope
}

// Replaces the release's Copilot CLI registration with one whose install carries a private scope, for the lifetime
// of a non-parallel test, and restores the release's registration afterwards. Returns its home and state directory
// without changing a release setting.
func RegisterTestCopilotHarness(t *testing.T) (string, string) {
	t.Helper()
	home, state := t.TempDir(), t.TempDir()
	identity := func(directory string) os.FileInfo {
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("expected a private temporary directory: %v", err)
		}
		root, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		opened, err := root.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			t.Fatalf("temporary directory changed during registration: %v", err)
		}
		return info
	}
	t.Setenv("HOME", home)
	release, registered := mcpHarnesses[copilotHookHarness]
	releaseInstall := harnessInstallAdapters[copilotHookHarness]
	if !registered || releaseInstall == nil {
		t.Fatal("Copilot CLI has no release registration")
	}
	if _, scoped := releaseInstall.(harnessOwnedScope); scoped {
		t.Fatal("Copilot CLI already has a private registration")
	}
	adapter := &testCopilotInstallAdapter{
		scope: harnessInstallScope{
			registration: rand.Text(),
			home:         home, homeInfo: identity(home), state: state, stateInfo: identity(state),
			stat: func(info os.FileInfo) (harnessFileIdentity, uint64, bool) {
				native, ok := info.Sys().(*syscall.Stat_t)
				if !ok {
					return harnessFileIdentity{}, 0, false
				}
				return harnessFileIdentity{Device: uint64(native.Dev), Inode: uint64(native.Ino)}, uint64(native.Nlink), true
			},
			// Keep a removed directory's inode from being reused for a
			// replacement until this private registration is gone.
			pin: func(root *os.Root) { t.Cleanup(func() { root.Close() }) },
		},
	}
	registration := release
	registration.install = adapter
	mcpHarnesses[copilotHookHarness] = registration
	harnessInstallAdapters[copilotHookHarness] = adapter
	t.Cleanup(func() {
		mcpHarnesses[copilotHookHarness] = release
		harnessInstallAdapters[copilotHookHarness] = releaseInstall
	})
	return home, state
}

// Both ordinary user installers in this test use the same private roots.
func (self *testCopilotInstallAdapter) installScope() *harnessInstallScope {
	return &self.scope
}
