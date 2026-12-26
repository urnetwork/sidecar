//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A roster with one admitted agents' enclave, for the tests outside the package.

import (
	"sync/atomic"
	"testing"
)

// A roster with one admitted agents' enclave, as the live one answers for it: a tagged device its sponsor's vault takes
// by its admission, and no consented device of theirs.
type sessionEnclaveAuth struct {
	*scrubEnclaveAuth
	target SessionEnclaveTarget
	unread *atomic.Bool
}

// view with target admitted for its sponsor. While unread holds, the vault answers the enclave nothing.
func SessionEnclaveAuthForTest(view RecordAuthView, vault Id, target SessionEnclaveTarget, unread *atomic.Bool) RecordAuthView {
	enclave := ScrubEnclaveAuthForTest(view, target.SponsorId, vault, target.SidecarId).(*scrubEnclaveAuth)
	return &sessionEnclaveAuth{scrubEnclaveAuth: enclave, target: target, unread: unread}
}

// How an enclave reads the program of a run that starts an agent in it (Harness.childProgram).
func ProgramStoreAdmittedReadsForTest(store *ProgramStore) *ProgramStore {
	return store.admittedReads()
}

// What an enclave's Harness says to a child that an agent of program starts in it, the enclave reading the programs from
// store. The agent's card names the program, and its device is the one that asks.
func HarnessEnclaveChildProgramForTest(t *testing.T, store *ProgramStore, program Id) error {
	t.Helper()
	env := newTestAgentThreadEnv(t)
	parent, err := env.laptop.Register(t.Context(), &AgentRegisterArgs{Name: "starter", Harness: "ur 1.0", Program: program})
	if err != nil {
		t.Fatal(err)
	}
	harness := &Harness{
		container: newTestHarnessBashContainer(),
		skill:     &AgentsHarnessSkill{client: func() (*AgentsClient, error) { return env.laptop, nil }},
		programs:  &ProgramSession{store: func() (*ProgramStore, error) { return store, nil }},
	}
	offer := &harnessChildOffer{Card: parent.AgentId, ParentName: parent.Name, Depth: 2}
	_, err = harness.childProgram(t.Context(), offer, HarnessRunOrigin(NewId(), NewId(), false), env.world.laptop)
	return err
}

// Only the one admitted agents' device may receive runs.
func (self *sessionEnclaveAuth) AdmitsSessionEnclave(device Id, enclave Id, sponsor Id) bool {
	return self.target.SidecarId == device && self.target.EnclaveId == enclave && self.target.SponsorId == sponsor
}

// See RecordAuthView.
func (self *sessionEnclaveAuth) Reads(repoId Id, sidecarId Id) bool {
	return (sidecarId != self.target.SidecarId || !self.unread.Load()) && self.scrubEnclaveAuth.Reads(repoId, sidecarId)
}
