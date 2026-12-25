// How a filed code-only recovery ends without its admission, and how the device goes on (§7.9's Recovery and its
// restart row; CORE-M2-06). identity_recover.go files one statement and waits on it. The log can take it and never let
// it act: an admin vetoes it, a RecoveryRebind or an AdminSet change voids it, its seven days pass. The log can also
// refuse it at a later post, once the first one's answer was lost, or it can lapse unposted. A device that then said
// that it still waits would keep its person waiting without end, who holds nothing but the words.
//
//	ended     the log took the statement and it is no open proposal and no admission there; or the log refuses it, or its
//	          not_after passed, when it goes again. A log that shows neither has not been read as far as the statement, and
//	          a post without an answer decides nothing: the recovery waits on
//	lost      a statement that neither the log nor the pending records hold, as after a kill between the record's write
//	          and the statement's, or a refusal while the daemon posted it, goes again with the bytes the record keeps:
//	          the log answers one it took with its entry, so it is never filed twice
//	again     the person typed the words just now, so an ended recovery is filed anew in the same call and says why. Its
//	          record replaces the ended one, which stands again where the log refuses the new one, so the gate of a device
//	          that recovers (checkRecoveryAnchorSign) never lifts on the word of a log that no anchor has checked
//	code      an ended recovery takes the code in effect now, as after the rebind that voided it, and so does one that
//	          admitted this device before a rebind: the anchor then holds the network to the newer code's genesis_sig.
//	          While a recovery may still admit the device, another code is refused
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why a filed recovery ended, for the person.
const (
	recoveryEndVetoed  = "an admin vetoed the admission filed before"
	recoveryEndVoided  = "a new recovery code or a change of the admins ended the admission filed before"
	recoveryEndClosed  = "the admission filed before ended and did not admit this device"
	recoveryEndRefused = "the network did not take the admission filed before"
)

// What a log says of a statement a recovery filed.
type sidecarRecoveryStanding struct {
	// The log took it, by the entries its state remembers (§7.9's replay row) and its proposals.
	applied bool
	// It is a proposal that may still take effect.
	open bool
	// Why the proposal closed, 0 for one that lapsed, that a base has left out since, or that is no proposal.
	closed ConfigProposalClose
}

// An authority that says how a recovery's statement stands. Optional beside SidecarAuthority: without it a recovery waits
// until its statement goes again.
type sidecarRecoveryStandingAuthority interface {
	// False before any state was read.
	recoveryStanding(statementId []byte) (sidecarRecoveryStanding, bool)
}

var _ sidecarRecoveryStandingAuthority = (*ConfigAuthority)(nil)

// See sidecarRecoveryStandingAuthority, by the newest verified state.
func (self *ConfigAuthority) recoveryStanding(statementId []byte) (sidecarRecoveryStanding, bool) {
	state := self.client.State()
	if state == nil {
		return sidecarRecoveryStanding{}, false
	}
	return state.recoveryStanding(statementId), true
}

// How the statement stands at this state.
func (self *ConfigState) recoveryStanding(statementId []byte) sidecarRecoveryStanding {
	standing := sidecarRecoveryStanding{}
	if len(statementId) != sha256.Size {
		return standing
	}
	id := [sha256.Size]byte(statementId)
	_, standing.applied = self.ringFind(self.n+1, id)
	if proposal := self.proposals[id]; proposal != nil {
		standing.applied = true
		standing.open = proposal.open(self.timeMs)
		standing.closed = proposal.closed
	}
	return standing
}

// Why the pending recovery of record can no longer admit this device by what authority's log says, "" while it may, and
// where the log does not say.
func (self *Sidecar) recoveryEnded(record *sidecarRecoveryRecord, authority SidecarAuthority) string {
	standings, ok := authority.(sidecarRecoveryStandingAuthority)
	if !ok || record.Phase != SidecarRecoveryPending {
		return ""
	}
	standing, read := standings.recoveryStanding(record.StatementId)
	// asked after the standing: the log only grows, so an admission that closed the proposal shows here
	if !read || !standing.applied || standing.open || self.admittedBy(authority) {
		return ""
	}
	switch standing.closed {
	case ConfigProposalVetoed:
		return recoveryEndVetoed
	case ConfigProposalVoided:
		return recoveryEndVoided
	}
	return recoveryEndClosed
}

// Takes up a pending recovery at the log in use once its pending statement went again and the log was read: why it
// ended, "" for one that may still admit this device or did. A statement neither the log nor the pending records hold
// goes again with the bytes the record keeps; entry is where it landed.
func (self *Sidecar) resumeRecovery(ctx context.Context, record *sidecarRecoveryRecord, authority SidecarAuthority) (entry *bridge.AuthPin, ended string, err error) {
	if self.admittedBy(authority) {
		return nil, "", nil
	}
	if ended := self.recoveryEnded(record, authority); ended != "" {
		return nil, ended, nil
	}
	if standings, ok := authority.(sidecarRecoveryStandingAuthority); ok {
		if standing, _ := standings.recoveryStanding(record.StatementId); standing.applied {
			return nil, "", nil
		}
	}
	if len(record.Signed) == 0 {
		return nil, "", nil
	}
	// stored: an earlier post of it may have landed
	pending := &sidecarPendingStatement{signed: record.Signed, notAfterMs: record.NotAfterMs, stored: true}
	stands, err := self.pendingStands(pending)
	if err != nil || stands {
		return nil, "", err
	}
	if err := self.keepPendingStatement(pending); err != nil {
		return nil, "", err
	}
	entry, err = self.postPendingStatement(ctx, pending)
	if errors.Is(err, ErrSidecarActRefused) {
		return nil, recoveryEndRefused, nil
	}
	if err != nil {
		// no answer: it stays pending, and goes again
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]a recovery's admission goes again: %s", err)
		}
		return nil, "", nil
	}
	recoveryCatchUp(ctx, authority)
	return entry, self.recoveryEnded(record, authority), nil
}

// Holds a recovery filed by another code to keys, where it admitted this device already and keys' code is the member's
// in effect: a rebind since retired the code it was filed by, and with it the wraps that open the network's keys.
// ErrSidecarRecoveryOtherCode otherwise.
func (self *Sidecar) recoverByCodeInEffect(secrets SidecarSecrets, record *sidecarRecoveryRecord, keys *RecoveryKeys, authority SidecarAuthority) error {
	if !self.admittedBy(authority) {
		return ErrSidecarRecoveryOtherCode
	}
	memberId, err := self.recoveryMember(authority, keys)
	if errors.Is(err, ErrSidecarRecoveryUnbound) || err == nil && memberId != record.MemberId {
		return ErrSidecarRecoveryOtherCode
	}
	if err != nil {
		return err
	}
	previous := record.KeySha256
	record.KeySha256 = keys.KeySha256()
	if err := persistSidecarRecoveryRecord(secrets, record); err != nil {
		record.KeySha256 = previous
		return err
	}
	return nil
}

// Says why the recovery filed before ended, where this one waits in its place.
func (self *SidecarRecovery) filedAgain(ended string) {
	if ended != "" && self.Phase == SidecarRecoveryPending {
		self.Waiting = ended + ", so it is filed again: " + self.Waiting
	}
}

// Whether record was filed by another code than keys'.
func (self *sidecarRecoveryRecord) byOtherCode(keys *RecoveryKeys) bool {
	return !bytes.Equal(self.KeySha256, keys.KeySha256())
}
