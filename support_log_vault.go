//go:build !ios_extension && !sidecar_http

// The vault's outcome boundary. No path, identity, delivery, feature or error text crosses into a support event.
package sidecar

import (
	"context"
	"errors"
	"net/http"
)

// The writer belongs to the host. A standalone client can omit it.
type vaultSupport struct {
	log SupportLogWriter
}

// Only these count-only codes aggregate in the ring, one counter per code per flush.
func vaultCountedCode(code SupportLogCode) bool {
	switch code {
	case SupportLogCodeEvsSyncStarted, SupportLogCodeEvsCaughtUp, SupportLogCodeEvsBehind, SupportLogCodeEvsConflictRetried,
		SupportLogCodeGkmGroupJoined, SupportLogCodeGkmRekeyed, SupportLogCodeGkmWelcomeLate, SupportLogCodeGkmDeliveryRefused,
		SupportLogCodeConfigBaseApplied, SupportLogCodeConfigWithheld, SupportLogCodeConfigRolledBack, SupportLogCodeRecordJournalAppended,
		SupportLogCodeDirectoryRefreshed:
		return true
	}
	return false
}

// Count a whole head walk including its stale-read retries.
func (self vaultSupport) evsStarted() {
	SupportLogOrNone(self.log).Event(SupportLogCodeEvsSyncStarted, SupportLogFieldCount(1))
}

// A valid head still behind its hint is distinct from a verification failure.
func (self vaultSupport) evsResult(err error, behind bool) {
	if self.log == nil {
		return
	}
	switch {
	case errors.Is(err, ErrEvsReadStale), errors.Is(err, ErrConfigPinAhead), err == nil && behind:
		self.log.Event(SupportLogCodeEvsBehind, SupportLogFieldCount(1))
	case err == nil:
		self.log.Event(SupportLogCodeEvsCaughtUp, SupportLogFieldCount(1))
	default:
		reason := SupportLogEvsRefusalUnavailable
		refusal, _ := EvsErrorOf(err)
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			reason = SupportLogEvsRefusalCanceled
		case errors.Is(err, ErrEvsUnauthorized), refusal != nil && refusal.Status == http.StatusForbidden:
			reason = SupportLogEvsRefusalAccess
		case errors.Is(err, ErrEvsChainBroken), errors.Is(err, ErrEvsHeadForked), errors.Is(err, ErrEvsStatementRefused), errors.Is(err, ErrEvsEntryRefused):
			reason = SupportLogEvsRefusalIntegrity
		}
		self.log.Event(SupportLogCodeEvsSyncRefused, SupportLogFieldEvsRefusal(reason))
	}
}

// The write has committed to trying another plan.
func (self vaultSupport) evsRetried() {
	SupportLogOrNone(self.log).Event(SupportLogCodeEvsConflictRetried, SupportLogFieldCount(1))
}

// A verified welcome installed the group.
func (self vaultSupport) groupJoined() {
	SupportLogOrNone(self.log).Event(SupportLogCodeGkmGroupJoined, SupportLogFieldCount(1))
}

// A new generation was claimed and kept locally.
func (self vaultSupport) rekeyed() {
	SupportLogOrNone(self.log).Event(SupportLogCodeGkmRekeyed, SupportLogFieldCount(1))
}

// A due welcome was confirmed missing.
func (self vaultSupport) welcomeLate() {
	SupportLogOrNone(self.log).Event(SupportLogCodeGkmWelcomeLate, SupportLogFieldCount(1))
}

// The delivery failed its checks. Its signer and alarm detail stay local.
func (self vaultSupport) deliveryRefused() {
	SupportLogOrNone(self.log).Event(SupportLogCodeGkmDeliveryRefused, SupportLogFieldCount(1))
}

// A verified base became the published state.
func (self vaultSupport) configBase() {
	SupportLogOrNone(self.log).Event(SupportLogCodeConfigBaseApplied, SupportLogFieldCount(1))
}

// The end of the projection fell short of a previously known position.
func (self vaultSupport) configWithheld() {
	SupportLogOrNone(self.log).Event(SupportLogCodeConfigWithheld, SupportLogFieldCount(1))
}

// The holder's log ends below the pin this device held.
func (self vaultSupport) configRolledBack() {
	SupportLogOrNone(self.log).Event(SupportLogCodeConfigRolledBack, SupportLogFieldCount(1))
}

// Distinguish an upgrade hold from a fork, keeping their evidence private.
func (self vaultSupport) configStopped(fork *ConfigForkError) {
	if fork.Held() {
		SupportLogOrNone(self.log).Event(SupportLogCodeConfigFeatureHeld)
	} else {
		SupportLogOrNone(self.log).Event(SupportLogCodeConfigForkStopped)
	}
}

// A sealed destination entered the journal queue.
func (self vaultSupport) journalAppended() {
	SupportLogOrNone(self.log).Event(SupportLogCodeRecordJournalAppended, SupportLogFieldCount(1))
}

// Only the closed coverage classes cross the support boundary.
func (self vaultSupport) recordGap(code string) {
	reason := SupportLogRecordGapOther
	switch code {
	case RecordCoverageGapNoVault:
		reason = SupportLogRecordGapNoVault
	case RecordCoverageGapSpoolDrop:
		reason = SupportLogRecordGapSpoolDrop
	}
	SupportLogOrNone(self.log).Event(SupportLogCodeRecordCoverageGap, SupportLogFieldRecordGap(reason))
}

// Report the settled refresh result after releasing the directory's sync lock.
func (self vaultSupport) directoryRefresh(err error) {
	if self.log == nil {
		return
	}
	if err == nil {
		self.log.Event(SupportLogCodeDirectoryRefreshed, SupportLogFieldCount(1))
		return
	}
	reason := SupportLogDirectoryRefusalUnavailable
	switch {
	case errors.Is(err, ErrDirectoryNone):
		reason = SupportLogDirectoryRefusalAbsent
	case errors.Is(err, ErrDirectoryReadLost):
		reason = SupportLogDirectoryRefusalAccess
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		reason = SupportLogDirectoryRefusalCanceled
	}
	self.log.Event(SupportLogCodeDirectoryRefreshRefused, SupportLogFieldDirectoryRefusal(reason))
}
