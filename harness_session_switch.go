//go:build !ios_extension && !sidecar_http

// Switch: how a device takes the session of a run that another one had, while it starts a run of its own from it (DESIGN-COMPUTE 7.10, 24.7).
//
//	take     the claim is written against the version that was read as free, so of two devices that switch in the same moment one gets it, and
//	         a prompt on the device that had the session loses against it or wins
//	read     what the old device sent until then is read again: a run that grew since the plan is planned anew
//	start    the new run, with a claim of its own
//	pass on  the old run's claim is given up in this device's name, which tells the old device that the session went on here
//	         (harness_session_moved.go)
//
// Where the new run doesn't start the session is given back at once: a claim whose term has passed as soon as it is written. If this
// device ends before that, the claim lapses as any other.
//
// An enclave takes a session by its own way (session_enclave_reopen.go), and a fork takes none.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The term of a claim that is given back: nobody relies on it.
const sessionClaimBackMillis = 1

// A session that this device took and gave back.
type sessionClaimGivenBack struct {
	claim sessionClaim
	prior *sessionClaim
}

// The claim to judge the last holder by: what stood there before this device took the session and gave it back, else claim itself.
func (self *harnessSessionClaims) before(claim *sessionClaim) *sessionClaim {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if back := self.givenBack; back != nil && claim != nil && *claim == back.claim {
		return back.prior
	}
	return claim
}

// Takes the session of the run that work continues, nil where nothing is taken. ErrSessionContinueChanged where the run grew since work was
// planned.
func (self *SessionContinue) takeSession(ctx context.Context, work *sessionContinueWork) (*harnessSessionLease, error) {
	plan := work.plan
	if self.takeOver == nil || plan.Act != SessionContinueActContinue || plan.Enclave != nil || work.reopen != nil {
		return nil, nil
	}
	held, err := self.takeOver(ctx, plan.RunId)
	switch {
	case errors.Is(err, ErrSessionClaimHeld):
		return nil, fmt.Errorf("%w: its agent is %s", ErrSessionContinueLive, AgentStateWorking)
	case err != nil:
		return nil, fmt.Errorf("%w: its agent's status could not be read: %v", ErrSessionContinueLive, err)
	case held == nil:
		return nil, nil
	}
	count, err := self.nodeCount(ctx, plan.RunId)
	if err == nil && count != work.nodeCount {
		err = ErrSessionContinueChanged
	}
	if err != nil {
		held.passOn(false)
		return nil, err
	}
	work.isAway = !work.isOver && sessionWriterAway(held.prior, plan.WriterSidecarId, held.vault.device)
	return held, nil
}

// How many nodes the vault's log has of a run now.
func (self *SessionContinue) nodeCount(ctx context.Context, runId Id) (int, error) {
	vaultId, err := self.reader.VaultId()
	if err != nil {
		return 0, err
	}
	reader := self.reader.record.reader
	if err := reader.Sync(ctx, vaultId); err != nil {
		return 0, sessionContinueReadError(err)
	}
	return reader.sessionNodeCount(vaultId, runId), nil
}

// How many session entries of a run the reader holds in one log.
func (self *RecordReader) sessionNodeCount(logId Id, runId Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return 0
	}
	count := 0
	for _, entry := range log.ordered {
		if entry.Kind() == RecordKindSessionEntry && sessionEntryOfRun(entry, runId) {
			count += 1
		}
	}
	return count
}

// Ends the hold of a session that was taken for a new run: for good where that run stands, else given back.
func (self *harnessSessionLease) passOn(stands bool) {
	if self == nil {
		return
	}
	if !stands {
		// a second try finds it free
		self.isBack = true
		self.release()
		return
	}
	// the new run doesn't wait for it, and a shutdown does (harnessSessionClaims.seal)
	go self.release()
}
