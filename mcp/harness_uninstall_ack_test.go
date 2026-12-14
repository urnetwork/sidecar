//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Use the actual pending and completed digests from one install. A new
// plan may acknowledge the complete record but not an intent to retire.
func TestCodexWholeUninstallPendingAcknowledgement(t *testing.T) {
	install, _ := testCodexUninstallArgs(t)
	initial, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	home := testCodexRecoveryRoot(t, install.Home)
	intent, err := initial.prepareOwnedInstall(state, home, nil, nil)
	if err != nil || intent == nil || intent.Installing == nil {
		t.Fatalf("ownership intent: %v", err)
	}
	current := intent.digest
	if err := initial.resumeOwnedInstall(state, home, nil, intent); err != nil {
		t.Fatal(err)
	}
	completed := intent.digest
	if current == completed {
		t.Fatal("missing record transition")
	}
	proofPath := filepath.Join(harnessSealDirectoryName, codexOwnershipProofName)
	write := func(proof harnessOwnershipProof) {
		t.Helper()
		if err := harnessReplaceFile(state, proofPath, proof.bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(harnessOwnershipProof{Current: current, Next: completed})
	retry, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer retry.Close()
	if changed, err := retry.Changed(); err != nil || !changed || retry.Diff() != "" {
		t.Fatalf("expected metadata-only recovery: %v, %v", changed, err)
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	if proof, err := codexOwnershipDomain.readProof(state, install.Ingest); err != nil ||
		proof != (harnessOwnershipProof{Current: completed}) {
		t.Fatalf("wrong acknowledgement: %v", err)
	}
	write(codexOwnershipDomain.retirementProof(completed, install.Instance, install.Home, install.UrPath))
	retiring, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer retiring.Close()
	if changed, err := retiring.Changed(); !errors.Is(err, ErrHarnessConfig) || changed {
		t.Fatalf("retirement became install authority: %v, %v", changed, err)
	}
}

// Replacing either root after preview must not redirect an acknowledgement
// even when all bytes, including both proof digests, are copied exactly.
func TestCodexWholeUninstallProofRootReplacement(t *testing.T) {
	for _, replaceState := range []bool{false, true} {
		install, _ := testCodexUninstallArgs(t)
		testInstallHarness(t, install)
		state := testCodexRecoveryRoot(t, install.StateDirectory)
		owner, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
		if err != nil {
			t.Fatal(err)
		}
		proof := harnessOwnershipProof{Next: owner.digest}
		proof.Current[0] = 1
		path := filepath.Join(harnessSealDirectoryName, codexOwnershipProofName)
		if err := harnessReplaceFile(state, path, proof.bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.Close()
		if changed, err := plan.Changed(); err != nil || !changed {
			t.Fatalf("missing proof preview: %v, %v", changed, err)
		}
		root := install.Home
		if replaceState {
			root = install.StateDirectory
		}
		other := filepath.Join(t.TempDir(), "original")
		if err := os.Rename(root, other); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(root, os.DirFS(other)); err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("accepted replaced root: %v", err)
		}
		fresh := testCodexRecoveryRoot(t, install.StateDirectory)
		for _, dir := range []*os.Root{state, fresh} {
			if current, err := codexOwnershipDomain.readProof(dir, install.Ingest); err != nil || current != proof {
				t.Fatalf("unexpected proof change: %v", err)
			}
		}
	}
}
