//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// TestHarnessEvsWriteHarnessConfigInstallGuidance checks the refusal returned by the native tool.
func TestHarnessEvsWriteHarnessConfigInstallGuidance(t *testing.T) {
	network := newHarnessTestNetwork()
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	vaultId, vault := network.addRepo(protocol.RepoKind_REPO_KIND_VAULT)
	args := `{"repo":"` + vaultId.String() + `","path":"harness/config.json","content":"{}","base_version":0}`
	_, err := world.call(t, HarnessToolEvsWrite, args)
	if row := harnessDesignTestRow(t, err); row != harnessGuardRowHarnessConfig {
		t.Fatalf("evs_write refused by %q", row)
	}
	const want = "the Harness never writes the vault's harness config: run ur install in your own terminal"
	if got := err.Error(); got != want {
		t.Fatalf("evs_write returned %q, want %q", got, want)
	}
	if len(vault.written()) != 0 {
		t.Fatal("the refused write reached the vault")
	}
}
