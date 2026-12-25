//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A roster with one admitted agents' enclave, for the tests outside the package.

import "sync/atomic"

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

// Only the one admitted agents' device may receive runs.
func (self *sessionEnclaveAuth) AdmitsSessionEnclave(device Id, enclave Id, sponsor Id) bool {
	return self.target.SidecarId == device && self.target.EnclaveId == enclave && self.target.SponsorId == sponsor
}

// See RecordAuthView.
func (self *sessionEnclaveAuth) Reads(repoId Id, sidecarId Id) bool {
	return (sidecarId != self.target.SidecarId || !self.unread.Load()) && self.scrubEnclaveAuth.Reads(repoId, sidecarId)
}
