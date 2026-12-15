//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

// A serial CLI test can exercise a dark install in its own home before
// §16.7 specifies the command entry (QD-1592).
package mcp

import (
	"bytes"
	"crypto/rand"
	"os"
	"syscall"
	"testing"
)

// Only the dedicated hook file needs a substitute. Its opaque contents are
// the existing design manifest, which defines no executable commands.
type testCopilotInstallAdapter struct {
	copilotInstallAdapter
	scope    harnessInstallScope
	manifest []byte
}

// Leave the ordinary hook renderer's refusal intact for any other scope.
func (self *testCopilotInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	files := self.copilotInstallAdapter.files(home, projectDirectory)
	if projectDirectory == "" && home == self.scope.home {
		hooks := files[1].kind.(*harnessGatewayOwnFile)
		hooks.render = func(*harnessTemplate) ([]byte, error) {
			return bytes.Clone(self.manifest), nil
		}
	}
	return files
}

// Register the real hook parser and the install with its one opaque test
// file for the lifetime of a non-parallel test. Returns its home and state
// directory without changing a release setting.
func RegisterTestCopilotHarness(t *testing.T, manifest []byte) (string, string) {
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
	if _, ok := mcpHarnesses[copilotHookHarness]; ok || harnessInstallAdapters[copilotHookHarness] != nil {
		t.Fatal("Copilot CLI already has a registration")
	}
	mcpHarnesses[copilotHookHarness] = mcpHarness{name: "Copilot CLI", hook: &copilotHookAdapter{}}
	harnessInstallAdapters[copilotHookHarness] = &testCopilotInstallAdapter{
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
		manifest: bytes.Clone(manifest),
	}
	t.Cleanup(func() {
		delete(harnessInstallAdapters, copilotHookHarness)
		delete(mcpHarnesses, copilotHookHarness)
	})
	return home, state
}

// Both ordinary user installers in this test use the same private roots.
func (self *testCopilotInstallAdapter) installScope() *harnessInstallScope {
	return &self.scope
}
