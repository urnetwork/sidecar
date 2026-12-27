//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

// What a browser's own Harness has for cloud computers and spending, as every other app does: the eight tools at their
// tiers, the device's side of a rented room, and the invite that the room is let in with.

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A page's agent has the tools for enclaves and spending at the tiers they have elsewhere, so that one which spends or
// reaches out waits for its person here too.
func TestPageHasTheToolsForEnclavesAndSpending(t *testing.T) {
	for name, tier := range map[string]string{
		"enclave_list": HarnessToolTierRead, "enclave_create": HarnessToolTierOutward, "enclave_start": HarnessToolTierOutward,
		"enclave_stop": HarnessToolTierWrite, "enclave_delete": HarnessToolTierOutward,
		HarnessToolComputeBalance: HarnessToolTierRead, HarnessToolComputeSpend: HarnessToolTierRead, HarnessToolComputeBudgetRaise: HarnessToolTierOutward,
	} {
		spec := harnessToolSpecs[name]
		if spec == nil || !spec.BuiltIn || !slices.Contains(spec.Profiles, HarnessProfileLocal) {
			t.Errorf("%s is not a tool of a page's agent: %+v", name, spec)
			continue
		}
		tool, err := spec.New(&Harness{})
		if errors.Is(err, ErrHarnessToolOff) {
			// no compute behind this Harness; the tool says its tier all the same
			tool, err = &computeHarnessTool{name: name}, nil
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tool.Tier() != tier {
			t.Errorf("%s: tier %s, want %s", name, tool.Tier(), tier)
		}
	}
	// a page has no terminal to an enclave
	if harnessToolSpecs["ssh_exec"] != nil {
		t.Error("a page's agent has ssh_exec")
	}
}

// A page installs a template in its person's own agents' enclave, as every app does. A skill takes more, on a page too: a
// signed image that says it holds one.
func TestPageInstallsTemplates(t *testing.T) {
	settings := DefaultSidecarSettings()
	settings.Enclave.Client.Provision = EnclaveBrokerProvision
	if answer := *(&Sidecar{settings: settings}).EnclaveProvider(); answer != (EnclaveProviderAnswer{Templates: true}) {
		t.Errorf("a page answers %+v", answer)
	}
}

// A pull request of an import is made ready in a page's memory, which has no directory.
func TestPageHoldsAnImportsBranchInMemory(t *testing.T) {
	files, directory, closeFiles, err := programImportScratchFiles()
	if err != nil || directory != "" {
		t.Fatalf("a scratch repository at %q: %v", directory, err)
	}
	defer closeFiles()
	remote := (&GitRemoteUrl{Network: NewId().String(), RepoId: NewId()}).String()
	repository, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: files, Remote: remote, Branch: string(EvsMainRefName)})
	if err != nil {
		t.Fatal(err)
	}
	spool, closeSpool, err := (&programImportScratch{GitRepository: repository}).packSpool()
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool()
	pack := NewEvsGitPackWriter(spool)
	if _, err := pack.Add(evsGitBlobKind, strings.NewReader("one"), 3); err != nil || pack.PackByteCount() == 0 {
		t.Fatalf("a pack of %d bytes: %v", pack.PackByteCount(), err)
	}
}

// A page rents a room with the source every app has (TestTheOneSourceMakesInstallsAndImports), and lets it in with an
// invite of the length an app's has.
func TestPageRentsARoomByItself(t *testing.T) {
	if source, controls, err := EnclaveBrokerProvision(nil); source != nil || controls != nil || !errors.Is(err, ErrEnclaveNoProvider) {
		t.Errorf("no device: %v", err)
	}
	for lifetime, valid := range map[time.Duration]bool{
		15 * time.Minute: true, 5 * time.Minute: true, 16 * time.Minute: false, 4 * time.Minute: false, 5*time.Minute + time.Millisecond: false,
	} {
		if cloudInviteLifetimeValid(lifetime) != valid {
			t.Errorf("an invite of %s: %t", lifetime, !valid)
		}
	}
}
