//go:build !ios_extension && !sidecar_http && !js

// Who may ask for the models from a sponsored enclave. HarnessModelsDevice is no part of a page.
package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DESIGN-MCP.md §51.11. A session in the person's own live enclave may ask for the models, as one on their device may, though
// compute_spend refuses it there; in a revoked one it may not.
func TestEnclaveHarnessModelsFollowItsPerson(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	net.agentRepos(net.sponsorDevice, "the sponsor's")
	_, runner := net.sponsorVaultRunner(true)
	client, err := NewAgentsClient(&AgentsClientArgs{
		Self:      func() (Id, error) { return runner.sidecarId, nil },
		Authority: func() (AgentsAuthority, error) { return NewAgentsAuthority(net.log.State()) },
		Repo:      func(Id) AgentsRepoAccess { return &EvsRepo{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	core := &Sidecar{}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: agentsComponentName}, component: client}}})
	if _, err := core.captureComputeSpendPermission(); !errors.Is(err, ErrComputeSpendNotConsentedDevice) {
		t.Fatalf("an enclave's spend: %v", err)
	}
	if err := core.HarnessModelsDevice(); err != nil {
		t.Fatalf("the models in the person's own enclave: %v", err)
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if err := core.HarnessModelsDevice(); !errors.Is(err, ErrComputeSpendNotConsentedDevice) {
		t.Fatalf("the models in a revoked enclave: %v", err)
	}
}
