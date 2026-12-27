// How a filed code-only recovery ends without its admission, and how the device goes on (§7.9's Recovery and its
// restart row; CORE-M2-06). identity_recover.go files one statement and waits on it. The log can take it and never let
// it act: an admin vetoes it, a RecoveryRebind or an AdminSet change voids it, its seven days pass. The log can also
// refuse it at a later post, once the first one's answer was lost, or it can lapse unposted. A device that then said
// that it still waits would keep its person waiting without end, who holds nothing but the words.
//
//	ended     the log took the statement and it is no open proposal and no admission there; or the log refuses it, or its
//	          not_after passed, when it goes again (SidecarRecoveryEnd). A log that shows neither has not been read as far
//	          as the statement, and a post without an answer decides nothing: the recovery waits on
//	lost      a statement that neither the log nor the pending records hold and that api named no entry of, as after a
//	          kill between the record's write and the statement's, goes again with the bytes the record keeps: the log
//	          answers one it took with its entry, so it is never filed twice
//	again     the person typed the words just now, so an ended recovery is filed anew in the same call and says why, once
//	          the log was read to its end (recoveryOver). Its record replaces the ended one, which stands again where the
//	          log refuses the new one, so the gate of a device that recovers (checkRecoveryAnchorSign) never lifts on the
//	          word of a log that no anchor has checked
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

// An authority that says how a recovery's statement stands. Optional beside SidecarAuthority, and beside
// SidecarRecoveryEndView, which also knows the time and what api answered: without both a recovery waits until its
// statement goes again.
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

// Why the statement of record can no longer take effect by what authority's log remembers of it, none while it can and
// where the log does not say.
func recoveryStandingEnd(record *sidecarRecoveryRecord, authority SidecarAuthority) SidecarRecoveryEnd {
	standings, ok := authority.(sidecarRecoveryStandingAuthority)
	if !ok {
		return SidecarRecoveryEndNone
	}
	standing, read := standings.recoveryStanding(record.StatementId)
	if !read || !standing.applied || standing.open {
		return SidecarRecoveryEndNone
	}
	switch standing.closed {
	case ConfigProposalVetoed:
		return SidecarRecoveryVetoed
	case ConfigProposalVoided:
		return SidecarRecoveryVoided
	}
	return SidecarRecoveryGone
}

// Whether the log is known to have taken the statement of record: api named its entry, or authority's log remembers it.
func recoveryTaken(record *sidecarRecoveryRecord, authority SidecarAuthority) bool {
	if record.LandedAt != 0 {
		return true
	}
	standings, ok := authority.(sidecarRecoveryStandingAuthority)
	if !ok {
		return false
	}
	standing, _ := standings.recoveryStanding(record.StatementId)
	return standing.applied
}

// Why the recovery of record ended, for the person, empty for one that did not.
func (self *Sidecar) recoveryEndWhy(record *sidecarRecoveryRecord, end SidecarRecoveryEnd, authority SidecarAuthority) string {
	switch {
	case end == SidecarRecoveryEndNone:
		return ""
	case end == SidecarRecoveryVetoed:
		return recoveryEndVetoed
	case !recoveryTaken(record, authority):
		return recoveryEndRefused
	case end == SidecarRecoveryVoided:
		return recoveryEndVoided
	}
	return recoveryEndClosed
}

// Posts the statement of a pending recovery at the log in use once more, where neither the log nor the pending records
// hold it and api never named an entry of it, with the bytes the record keeps; entry is where it landed. Called once the
// pending statements went again and the log was read. A refusal is noted in record, which recoveryEnd then reads.
func (self *Sidecar) resumeRecovery(ctx context.Context, record *sidecarRecoveryRecord, authority SidecarAuthority) (entry *bridge.AuthPin, err error) {
	if len(record.Signed) == 0 || self.admittedBy(authority) || recoveryTaken(record, authority) || self.recoveryEnd(record, authority) != SidecarRecoveryEndNone {
		return nil, nil
	}
	// stored: an earlier post of it may have landed
	pending := &sidecarPendingStatement{signed: record.Signed, notAfterMs: record.NotAfterMs, stored: true}
	stands, err := self.pendingStands(pending)
	if err != nil || stands {
		return nil, err
	}
	if err := self.keepPendingStatement(pending); err != nil {
		return nil, err
	}
	entry, err = self.postPendingStatement(ctx, pending)
	if errors.Is(err, ErrSidecarActRefused) {
		record.Refused = true
		return nil, nil
	}
	if err != nil {
		// no answer: it stays pending, and goes again
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]a recovery's admission goes again: %s", err)
		}
		return nil, nil
	}
	record.LandedAt = entry.GetVersion()
	recoveryCatchUp(ctx, authority)
	return entry, nil
}

// Holds typed words to the recovery of record, a wrong code counting as a try: the code it was filed by, or, where it
// admitted this device already, the member's code in effect, since a rebind retired the other and with it the wraps that
// open the network's keys. The record then goes on by the newer code. ErrSidecarRecoveryOtherCode for any other words.
func (self *Sidecar) holdRecoveryCode(secrets SidecarSecrets, record *sidecarRecoveryRecord, keys *RecoveryKeys, authority SidecarAuthority) error {
	if !record.byOtherCode(keys) || record.Phase != SidecarRecoveryPending || !self.admittedBy(authority) {
		return self.instance.checkRecoveryCode(keys.KeySha256(), record.KeySha256, ErrSidecarRecoveryOtherCode)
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
	if err := self.keepRecoveryRecord(secrets, record); err != nil {
		record.KeySha256 = previous
		return err
	}
	return nil
}

// Says why the recovery filed before ended, where this one waits in its place.
func (self *SidecarRecovery) filedAgain(why string) {
	if why != "" && self.Phase == SidecarRecoveryPending {
		self.Waiting = why + ", so it is filed again: " + self.Waiting
	}
}

// Whether record was filed by another code than keys'.
func (self *sidecarRecoveryRecord) byOtherCode(keys *RecoveryKeys) bool {
	return !bytes.Equal(self.KeySha256, keys.KeySha256())
}
