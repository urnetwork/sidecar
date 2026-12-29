//go:build !ios_extension && !sidecar_http

// A chat that began without a network goes on without one after its app was killed (DESIGN-COMPUTE 7.10, owner decision 1696). Any other
// session that was open when its app ended asks first who has it (harness_session_moved.go). This one needn't, since the store was told
// nothing of it (record_untold.go) and so no other device can have it:
//
//	read     back from what this device has still to send (session_untold.go), before the claim is asked for
//	claim    asked for as at the chat's start: it goes on where nothing answers, and takes its claim once something does. Where the store
//	         may have heard of the run between the two and gives no answer, the run waits as any other
//	helpers  a helper goes on with the agent that leads it, never by itself, since that one's session may be another device's by now
//	acts     what the person approved in it still counts without the claim. Nobody else can have approved it, nor anybody before the
//	         network went. An act whose end isn't known waits as ever (harness_act_mark.go)
//
// A run that doesn't read here waits until the store has it all.

package sidecar

import (
	"context"
)

// A run reader that has a run that the store was told nothing of.
type harnessUntoldRunReader interface {
	// The whole run, nil where the store may know something of it.
	untoldRun(ctx context.Context, runId Id) (*harnessUntoldRun, error)
}

// Such a run, as recordedRun reads any other.
type harnessUntoldRun struct {
	nodes    []*HarnessJournalNode
	recorded *harnessRecordedRun
}

// See harnessUntoldRunReader.
func (self *harnessSidecarRunReader) untoldRun(ctx context.Context, runId Id) (*harnessUntoldRun, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, err
	}
	return record.untoldRun(ctx, runId)
}

// See harnessUntoldRunReader.
func (self *SidecarRecord) untoldRun(ctx context.Context, runId Id) (*harnessUntoldRun, error) {
	view, isUntold, err := self.SessionReader().untoldView(ctx, runId)
	if err != nil || !isUntold {
		return nil, err
	}
	nodes, err := harnessNodesFromSessionView(view, self.writer.sidecarId)
	if err != nil {
		return nil, err
	}
	return &harnessUntoldRun{nodes: nodes, recorded: newHarnessRecordedRun(view, self.writer.sidecarId)}, nil
}

// The registered run where it goes on without asking who has it, nil for one that asks.
func (self *Harness) untoldRun(ctx context.Context, open *harnessOpenRun, isOwn bool) (*harnessUntoldRun, error) {
	reader, canRead := self.runReader.(harnessUntoldRunReader)
	if !canRead || !isOwn || self.sessionClaims == nil {
		return nil, nil
	}
	if open.Parent != nil {
		if parent, isOpen := self.agentOf(*open.Parent); !isOpen || !parent.lease.isUntold() {
			return nil, nil
		}
	}
	return reader.untoldRun(ctx, open.RunId)
}

// Asks for the claim of a run that untoldRun read. Refused, to be tried again as any other run, where nothing answers and the store may
// have heard of the run since.
func (self *harnessSessionClaims) resumeUntold(ctx context.Context, runId Id) (*harnessSessionLease, error) {
	if self.stopping() {
		return nil, ErrHarnessClosed
	}
	vault, err := self.openCurrent()
	if err != nil {
		return nil, err
	}
	lease, err := self.acquireLease(ctx, runId, vault, sessionClaimStart{goesOn: true})
	if err != nil {
		return nil, err
	}
	// the claim takes the note away before it is asked for, so the note is looked at first
	isUntold := lease.isUntold()
	lease.stateLock.Lock()
	isAsked := !lease.isUnaskedWithLock()
	lease.stateLock.Unlock()
	if !isUntold && !isAsked {
		lease.release()
		return nil, ErrSessionNotAsked
	}
	return lease, nil
}

// Whether the store was told nothing of the lease's run. False where that can't be read.
func (self *harnessSessionLease) isUntold() bool {
	if self == nil || !self.goesOn {
		return false
	}
	untold, err := self.vault.untold.among([]Id{self.runId})
	return err == nil && 0 < len(untold)
}

// Notes the run of a lease that begins without an answer. A claim that was asked for may stand, whatever became of its answer. Without its
// note a run waits after its app was killed, as any other, so a note that isn't written ends nothing.
func (self *harnessSessionLease) noteUntold() {
	if self.isOffline() && !self.mayStand.Load() {
		_ = self.vault.untold.note(self.runId)
	}
}

// Forgets the note of a run that nobody opens again. One that stays costs its entries one more question to the store.
func (self *harnessSessionLease) forgetUntold() {
	if self != nil && self.goesOn {
		_ = self.vault.untold.tell(self.runId)
	}
}

// The approvals that can say whether the person approved approvalId in runId themselves.
type harnessRunApprovals interface {
	approvedIn(approvalId Id, runId Id) bool
}

var _ harnessRunApprovals = (*harnessGateApprovals)(nil)

// See harnessRunApprovals.
func (self *harnessGateApprovals) approvedIn(approvalId Id, runId Id) bool {
	return self.gate.Inbox().approvedIn(approvalId, runId)
}

// See harnessRunApprovals. Without a gate nobody approved anything.
func (self *harnessSidecarApprovals) approvedIn(approvalId Id, runId Id) bool {
	approvals, err := self.approvals()
	if err != nil {
		return false
	}
	inRun, ok := approvals.(harnessRunApprovals)
	return ok && inRun.approvedIn(approvalId, runId)
}
