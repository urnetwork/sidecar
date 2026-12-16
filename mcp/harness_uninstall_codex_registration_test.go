//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

// An ordinary Codex user install already exists when the private Copilot
// registration appears. Only the paired test descriptor changes.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Compare the complete two-root fixture, including file and directory
// identities. A refused write must not even replace a file with equal bytes.
func testCodexRegistrationSnapshot(t *testing.T, home, state string) func() {
	t.Helper()
	type entry struct {
		info   os.FileInfo
		digest [sha256.Size]byte
	}
	read := func() map[string]entry {
		t.Helper()
		files := map[string]entry{}
		for _, root := range []string{home, state} {
			err := filepath.WalkDir(root, func(path string, file fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := file.Info()
				if err != nil {
					return err
				}
				item := entry{info: info}
				if !info.IsDir() {
					if !info.Mode().IsRegular() {
						t.Fatalf("unexpected non-regular fixture path: %s", path)
					}
					content, err := os.ReadFile(path)
					if err != nil {
						return err
					}
					item.digest = sha256.Sum256(content)
				}
				files[path] = item
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return files
	}
	before := read()
	return func() {
		t.Helper()
		after := read()
		if len(after) != len(before) {
			t.Fatal("a refusal changed the home or state inventory")
		}
		for path, original := range before {
			current, ok := after[path]
			if !ok || !os.SameFile(original.info, current.info) || original.info.Mode() != current.info.Mode() ||
				original.digest != current.digest {
				t.Fatalf("a refusal changed %s", path)
			}
		}
	}
}

// Reverse the transition in TestCopilotUninstallRegistrationBoundary.
// A paired installer or remover must not adopt an earlier ordinary writer.
// Only the original registration can finish the already previewed removal.
func TestCodexOrdinaryOwnershipAcrossCopilotRegistration(t *testing.T) {
	hooks, names := HookHarnesses(), HarnessNames()
	release, releaseInstall := mcpHarnesses[copilotHookHarness], harnessInstallAdapters[copilotHookHarness]
	t.Cleanup(func() {
		if _, scoped := harnessInstallAdapters[copilotHookHarness].(harnessOwnedScope); scoped ||
			harnessInstallAdapters[copilotHookHarness] != releaseInstall ||
			!slices.Equal(hooks, HookHarnesses()) || !slices.Equal(names, HarnessNames()) {
			t.Error("the serial fixture left a registration behind")
		}
	})
	peer, leave := testCopilotUninstallArgs(t)
	install := testHarnessArgs(codexHookHarness, peer.Home, peer.StateDirectory)
	install.UrPath = peer.UrPath
	remove := *leave
	remove.Harness, remove.Ingest = codexHookHarness, install.Ingest
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	ordinary := func(run func()) {
		t.Helper()
		adapter := harnessInstallAdapters[copilotHookHarness]
		registration, ok := mcpHarnesses[copilotHookHarness]
		if !ok || harnessScopeFor(codexHookHarness) == nil {
			t.Fatal("missing paired registration")
		}
		// the release's Copilot CLI registration, which carries no private scope, takes the private one's place
		mcpHarnesses[copilotHookHarness] = release
		harnessInstallAdapters[copilotHookHarness] = releaseInstall
		defer func() { harnessInstallAdapters[copilotHookHarness] = adapter }()
		defer func() { mcpHarnesses[copilotHookHarness] = registration }()
		if harnessScopeFor(codexHookHarness) != nil || !slices.Equal(hooks, HookHarnesses()) || !slices.Equal(names, HarnessNames()) {
			t.Fatal("failed to isolate the ordinary adapter")
		}
		run()
	}
	config := filepath.Join(install.Home, ".codex", "config.toml")
	original := "# keep the user's server\r\n[mcp_servers.mine]\r\ncommand = 'mine'\r\n"
	testWriteCodexUninstallFixture(t, config, original)
	preserved := func() {
		t.Helper()
		if got, err := os.ReadFile(config); err != nil || !bytes.Equal(got, []byte(original)) {
			t.Fatalf("the user's Codex configuration did not survive: %v", err)
		}
		if info, err := os.Lstat(config); err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("the user's Codex mode changed: %v", err)
		}
	}
	var reinstall *HarnessInstallPlan
	var removal *HarnessUninstallPlan
	ordinary(func() {
		testInstallHarness(t, install)
		owner, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
		if err != nil || owner == nil || owner.Registration != "" || owner.Installing != nil || owner.Uninstalling != nil {
			t.Fatalf("expected settled ordinary ownership: %v", err)
		}
		reinstall, err = PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := reinstall.Changed(); changed || err != nil {
			t.Fatalf("ordinary reinstall is not settled: %v, %v", changed, err)
		}
		removal = testCodexUninstallPlan(t, &remove)
	})
	defer reinstall.Close()
	unchanged := testCodexRegistrationSnapshot(t, install.Home, install.StateDirectory)
	if changed, err := reinstall.Changed(); changed || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("the old reinstall preview crossed registrations: %v, %v", changed, err)
	}
	unchanged()
	if err := reinstall.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("the ordinary install plan survived registration: %v", err)
	}
	unchanged()
	if err := removal.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("the ordinary removal plan survived registration: %v", err)
	}
	unchanged()
	for _, args := range []*HarnessUninstallArgs{&remove, leave} {
		if plan, err := PlanHarnessUninstall(args); plan != nil || !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("%s accepted the ordinary record under private registration: %v", args.Harness, err)
		}
		unchanged()
	}
	for _, args := range []*HarnessInstallArgs{install, peer} {
		plan, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatalf("%s did not reach the ownership check: %v", args.Harness, err)
		}
		unchanged()
		err = plan.Write()
		plan.Close()
		if !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("%s adopted the ordinary record: %v", args.Harness, err)
		}
		unchanged()
	}

	ordinary(func() {
		if err := removal.Write(); err != nil {
			t.Fatalf("the original scope lost its valid preview: %v", err)
		}
		if plan, err := PlanHarnessUninstall(&remove); plan != nil || err != nil {
			t.Fatalf("ordinary retirement left a second removal: %v", err)
		}
	})
	preserved()
	// The same private registration can now complete its own transaction.
	testInstallHarness(t, peer)
	owner, err := copilotOwnershipDomain.readOwnership(state, peer.Ingest)
	scope := harnessScopeFor(copilotHookHarness)
	if err != nil || owner == nil || scope == nil || owner.Registration == "" || owner.Registration != scope.registration {
		t.Fatalf("the new writer needs its own registered ownership: %v", err)
	}
	if err := testCodexUninstallPlan(t, leave).Write(); err != nil {
		t.Fatal(err)
	}
	if plan, err := PlanHarnessUninstall(leave); plan != nil || err != nil {
		t.Fatalf("private retirement left a second removal: %v", err)
	}
	preserved()
}
