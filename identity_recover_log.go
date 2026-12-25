//go:build !ios_extension

// What a device that joins by a recovery code reads of the log. Every build that recovers has it, ur.io's http leg too.

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reads the joining follower's log to evaluate the admission requested by a recovery code.
type codeRecoveryAuthority struct {
	*ConfigAuthority
}

// Prefers the follower's unconfirmed log and falls back to its published log.
func (self *codeRecoveryAuthority) log() *ConfigLog {
	if log := self.client.unconfirmed.Load(); log != nil {
		return log
	}
	return self.client.Log()
}

// Returns the version and chain hash at the recovery log's tip.
func (self *codeRecoveryAuthority) Pin() *bridge.AuthPin {
	if log := self.log(); log != nil {
		return log.Pin()
	}
	return nil
}

// Copies the sidecar's admission row from the recovery log, including any revocation.
func (self *codeRecoveryAuthority) Admission(sidecarId Id) *AclSidecar {
	if log := self.log(); log != nil {
		return configCloneAclSidecar(log.State().Sidecar(sidecarId))
	}
	return nil
}

// Reads the admission for a hash comparison from the log selected for this recovery.
func (self *codeRecoveryAuthority) admissionForKeyHash(sidecarId Id) *AclSidecar {
	if log := self.log(); log != nil {
		return log.State().admissionForKeyHash(sidecarId)
	}
	return nil
}

// Looks up the member's active recovery binding in the selected log.
func (self *codeRecoveryAuthority) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	if log := self.log(); log != nil {
		return log.State().CurrentBinding(memberId)
	}
	return nil
}

// Looks up a proposal that is still open at the recovery log's time.
func (self *codeRecoveryAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	log := self.log()
	if log == nil || len(proposalId) != 32 {
		return nil
	}
	proposal := log.State().proposals[[32]byte(proposalId)]
	if proposal == nil || !proposal.open(log.State().TimeMs()) {
		return nil
	}
	return proposal.row
}

// Who may stop the proposal and whether it needs nobody else, by the recovery log.
func (self *codeRecoveryAuthority) RecoveryRule(proposalId []byte) SidecarRecoveryRule {
	if log := self.log(); log != nil {
		return log.State().RecoveryRule(proposalId)
	}
	return SidecarRecoveryRule{}
}

// Why a filed admission can no longer take effect, once the log was read to its end.
func (self *codeRecoveryAuthority) RecoveryEnd(filed *SidecarRecoveryFiled) SidecarRecoveryEnd {
	return configRecoveryEnd(self.client.UnconfirmedState(), filed, self.statementTime())
}

// RecoveryEnd by a read of the log to its end now.
func (self *codeRecoveryAuthority) ReadRecoveryEnd(ctx context.Context, filed *SidecarRecoveryFiled) (SidecarRecoveryEnd, error) {
	state, err := self.client.ReadUnconfirmedState(ctx)
	if err != nil {
		return SidecarRecoveryEndNone, err
	}
	return configRecoveryEnd(state, filed, self.statementTime()), nil
}

// Checks a signed statement at the current recovery log tip without appending it.
func (self *codeRecoveryAuthority) JudgeStatement(signedBytes []byte) error {
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.log()
	if log == nil {
		return ErrConfigClientClosed
	}
	return configJudgeStatement(log, signedBytes, self.statementTime())
}

// Snapshots genesis, the newest base and retained entries for the recovery anchor.
func (self *codeRecoveryAuthority) RecoveryLog() (*SidecarRecoveryLog, error) {
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.log()
	if log == nil {
		return nil, ErrConfigClientClosed
	}
	return configRecoveryLog(log)
}
