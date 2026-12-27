//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The approval gate of an agents' enclave's own daemon (DESIGN-COMPUTE IC-22). A mail enclave has one of its own
// (enclave_indexer_listen_gate.go).
package sidecar

import (
	"context"
	"sync"
)

// Installs the gate an enclave's outward acts go through (I-8), which refuses every one where no gate stands, so that no
// person could be asked either. The network's standing grants pass it, auto decides what a classifier may, nil where none
// runs, and the rest waits for the person on a device of theirs. A gate the host installed stays. The caller
// cancels ctx before it calls the answered removal, which waits for the inbox's poll.
func (self *Sidecar) installEnclaveGate(ctx context.Context, auto ApprovalAutoEvidence) (func(), error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	engine, client := follower.StandingPolicy()
	if client == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	sources := &ApprovalGateSources{States: func() (ApprovalStates, error) { return follower.ApprovalStates(client) }, Auto: auto}
	if engine != nil {
		sources.Grants = engine
		sources.Activations = NewAclGrantActivations(engine, client)
	}
	gate, remove, err := self.InstallApprovalGateIfAbsent(sources)
	if err != nil {
		return nil, err
	}
	if gate == nil {
		return func() {}, nil
	}
	if _, err := gate.Reconcile(ctx); err != nil {
		remove()
		return nil, err
	}
	var polling sync.WaitGroup
	polling.Go(func() { gate.Inbox().Run(ctx) })
	return func() {
		polling.Wait()
		remove()
	}, nil
}

// The gate of the agents' role: what their runs ask outside the enclave waits for their person, or for the enclave's own
// classifier where IC-22 lets it decide.
func (self *Sidecar) installEnclaveAgentsGate(ctx context.Context) (func(), error) {
	approver, err := self.SafetyAutoApprover()
	if err != nil {
		// no safety component runs here, so the gate files every request for the person
		return self.installEnclaveGate(ctx, nil)
	}
	return self.installEnclaveGate(ctx, approver)
}
