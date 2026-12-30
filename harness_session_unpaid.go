//go:build !ios_extension && !sidecar_http

// A store that is read-only until the network pays (QD-2094) keeps a record of each push that it refuses: eight at most on
// a ref, each for ten minutes (evsservice/refuse.go). It puts off every further one, which says nothing of a claim, and so
// ended the turns of everybody whose credit had run out. So one refused write says that the store is read-only, and its
// answers to the reads say for how long: a session that needs no other device's word (standReadOnly) writes no claim there
// until they say that it takes writes. One that another device may have is always asked for with a write. Where the pushes of
// others filled those records first, the store only puts this write off, and the read before it says why (sessionClaimVault.unpaid).
//
// Another host of the store may hear of the payment, or of its lack, up to half a minute later. So an answer that
// contradicts the refusal, and one that says nothing, lets it count for SessionClaimAskAgainAfter, and then a write asks again.

package sidecar

import (
	"cmp"
	"context"
	"time"
)

// That a store refused this device's last write of a claim as read-only.
type sessionClaimUnpaid struct {
	enrollment *Id
	swapped    <-chan struct{}
	vaultId    Id
	at         time.Time
	// the last read's answer says so too
	isSaid bool
}

// Whether the refusal is that of the vault's store, under the enrollment that vault was opened with. False for none.
func (self *sessionClaimUnpaid) isOf(vault *sessionClaimVault) bool {
	return self != nil && self.enrollment == vault.enrollment && self.swapped == vault.swapped && self.vaultId == vault.repo.RepoId()
}

// Notes what a write to the vault said: refused as read-only, or landed.
func (self *harnessSessionClaims) noteUnpaidWithLock(vault *sessionClaimVault, isRefused bool, now time.Time) {
	if isRefused {
		self.unpaid = &sessionClaimUnpaid{enrollment: vault.enrollment, swapped: vault.swapped, vaultId: vault.repo.RepoId(), at: now}
	} else if self.unpaid.isOf(vault) {
		self.unpaid = nil
	}
}

// Notes what the answer to a fresh read just made says of writes (EvsReadArgs.takesWritesMs).
func (self *harnessSessionClaims) heard(vault *sessionClaimVault, takesWritesMs uint64) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.unpaid.isOf(vault) {
		return
	}
	self.unpaid.isSaid = takesWritesMs == 1
	// longer than any claim's term says no more than that
	elapsed := min(takesWritesMs, uint64(self.settings.SessionClaimMaxDuration.Milliseconds()))
	if 1 < elapsed && self.unpaid.at.Before(now.Add(-time.Duration(elapsed)*time.Millisecond)) {
		// no write was refused since then
		self.unpaid = nil
	}
}

// Whether the store takes no claim now, by its last refusal and the last read. So a decision on it follows a read.
func (self *harnessSessionClaims) isUnpaid(vault *sessionClaimVault) bool {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unpaid.isOf(vault) &&
		(self.unpaid.isSaid || !sessionLeaseElapsed(self.unpaid.at, now, self.unpaid.at.Add(self.settings.SessionClaimAskAgainAfter)))
}

// Writes a claim over the version just read, whose read said takesWritesMs, 0 for no read just before. Where isFree says that no
// other device can have the session there, a store known to be read-only is asked nothing, and the answer is its refusal.
func (self *harnessSessionClaims) write(ctx context.Context, vault *sessionClaimVault, claim sessionClaim, version uint64, takesWritesMs uint64, isFree bool) (uint64, error) {
	if isFree && self.isUnpaid(vault) {
		return 0, errSessionClaimStoreReadOnly
	}
	answers, ok := ctx.Value(storeAnswersKey{}).(*storeAnswers)
	if !ok {
		ctx, answers = withStoreAnswers(ctx)
	}
	written, err := vault.write(ctx, claim, version, self.settings)
	err = vault.unpaid(takesWritesMs, cmp.Or(answers.refused(), err), err)
	self.wrote(vault, err)
	return written, err
}

// Reads the lease's claim, and hears what the store says of writes with it.
func (self *harnessSessionLease) read(ctx context.Context) (*sessionClaim, uint64, error) {
	claim, version, _, err := self.readWithBreak(ctx)
	return claim, version, err
}

// read, and what the store said of writes (sessionClaimVault.readWithBreak).
func (self *harnessSessionLease) readWithBreak(ctx context.Context) (*sessionClaim, uint64, uint64, error) {
	claim, version, takesWritesMs, err := self.vault.readWithBreak(ctx, self.claim.RunId, self.claims.settings)
	if err == nil {
		self.claims.heard(self.vault, takesWritesMs)
	}
	return claim, version, takesWritesMs, err
}
