//go:build !ios_extension && !sidecar_http

// A member's grant of their mailbox outlasts the indexer's incarnations (§11.10): each new one, a machine with keys of
// its own, is let in by a device of the member's with nobody asked, once that device checked it itself.
//
//	due      compute.indexer_grant names the enclave that is the network's indexer, an incarnation of it runs, and the
//	         mailbox is not shared with that one
//	checked  as for a first grant (EnclaveIndexerGrant.seat): the evidence, the role, the provider and label the member
//	         agreed to, and that provider's disclosure as they read it. Another provider, another label or a newer
//	         disclosure seats nothing, and the member is asked again
//	who      each device of the member's that is on. They look in the order of their ids, IndexerReseatTurn apart, so
//	         that the first one's share is there when the next one looks
//	when     at each move of the network's log and at the mail component's start, so a device that was off at the restart
//	         does it once it is on. One that could not looks again, IndexerReseatMinWait to IndexerReseatMaxWait apart
//	signed   as the grant's own share is: the person confirmed that one, and it is what this one carries out
//	undone   a member who withdrew on another device while this one seated keeps their word: the share ends again
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// Lets the incarnation that runs into the member's mailbox where their standing grant covers it. The answer says
// whether it did now.
func (self *EnclaveIndexerGrant) Reseat(ctx context.Context) (bool, error) {
	running, _, err := self.unseated()
	if err != nil || running == nil {
		return false, err
	}
	granted, err := self.granted(ctx, running.EnclaveId)
	if err != nil || !granted {
		return false, err
	}
	review, err := self.Mailbox(ctx)
	if err != nil {
		return false, err
	}
	if err := self.seat(ctx, review); err != nil {
		return false, err
	}
	// a withdrawal elsewhere that read the readers before this share stood left it to this device
	granted, err = self.granted(ctx, review.Consent.EnclaveId)
	if err != nil || granted {
		return true, err
	}
	return false, self.unseat(ctx, review.Consent.EnclaveId)
}

// The indexer whose running incarnation has no share of the member's mailbox, nil for none, and this device's place
// among the member's that may give it one. It reads the log alone.
func (self *EnclaveIndexerGrant) unseated() (*ConfigEnclaveIndexer, int, error) {
	access, err := self.access()
	if err != nil {
		return nil, 0, err
	}
	indexer, ok := access.state.EnclaveIndexer(access.now, 0, self.Receives)
	if !ok || !indexer.HasRunning || slices.Contains(access.readers(indexer.EnclaveId), indexer.Running) {
		return nil, 0, nil
	}
	memberId, err := IdFromBytes(access.repo.GetOwnerMemberId())
	if err != nil {
		return nil, 0, err
	}
	turn := 0
	for _, id := range access.state.SidecarIds() {
		if id.Cmp(access.deviceId) < 0 && access.acl.ConsentedFor(id, memberId) && access.acl.ApprovalCapable(id) {
			turn += 1
		}
	}
	return indexer, turn, nil
}

// Whether the member's saved decision lets this enclave in, by the file as the vault has it now.
func (self *EnclaveIndexerGrant) granted(ctx context.Context, enclaveId Id) (bool, error) {
	read, err := self.Config.Read(ctx)
	if err != nil {
		return false, err
	}
	raw, ok := read.Key("compute", "indexer_grant")
	var saved EnclaveIndexerConsent
	return ok && read.Gap == "" && json.Unmarshal(raw, &saved) == nil && saved.EnclaveId == enclaveId, nil
}

// When this device looks again. It keeps a busy log from asking the vault or the indexer at each of its moves.
type enclaveIndexerReseatWait struct {
	settings *EnclaveSettings
	// The incarnation the waits are of. Another one starts them again.
	running Id
	// No look before it.
	next time.Time
	// The last wait after a failure.
	failed time.Duration
}

// How long this device still waits before it may let running in, zero once it may.
func (self *enclaveIndexerReseatWait) left(running Id, turn int, now time.Time) time.Duration {
	if self.running != running {
		self.running, self.failed = running, 0
		self.next = now.Add(time.Duration(turn) * self.settings.IndexerReseatTurn)
	}
	return max(0, self.next.Sub(now))
}

// Holds the next look back by wait.
func (self *enclaveIndexerReseatWait) hold(now time.Time, wait time.Duration) time.Duration {
	self.next = now.Add(wait)
	return wait
}

// Holds the next look back after one that failed.
func (self *enclaveIndexerReseatWait) again(now time.Time) time.Duration {
	self.failed = min(max(2*self.failed, self.settings.IndexerReseatMinWait), self.settings.IndexerReseatMaxWait)
	return self.hold(now, self.failed)
}

// Runs the looks until ctx ends, for the mail component's run.
func (self *Sidecar) runEnclaveIndexerReseat(ctx context.Context) {
	waits := &enclaveIndexerReseatWait{settings: self.enclaveNoticeSettings()}
	for ctx.Err() == nil {
		authority, authorityChanged := self.watchAuthority()
		var positionChanged <-chan struct{}
		var again <-chan time.Time
		if followed, ok := authority.(*ConfigAuthority); ok {
			_, positionChanged = followed.client.position.Get()
			if wait := self.reseatEnclaveIndexer(ctx, waits); 0 < wait {
				again = self.clock.After(wait)
			}
		}
		select {
		case <-ctx.Done():
		case <-authorityChanged:
		case <-positionChanged:
		case <-again:
		}
	}
}

// One look, and how long until the next one that no move of the log brings, zero for none. An app that may not work now
// looks once it may.
func (self *Sidecar) reseatEnclaveIndexer(ctx context.Context, waits *enclaveIndexerReseatWait) time.Duration {
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return 0
	}
	if indexer, ok := state.EnclaveIndexer(self.clock.Now().UnixMilli(), 0, nil); !ok || !indexer.HasRunning {
		return 0
	}
	release, err := self.awaitWorkItem(ctx)
	if err != nil {
		return 0
	}
	defer release()
	grant, err := self.EnclaveIndexerGrant()
	if err != nil {
		return self.enclaveNoticeSettings().IndexerReseatMinWait
	}
	return grant.look(ctx, waits, self.log)
}

// See reseatEnclaveIndexer.
func (self *EnclaveIndexerGrant) look(ctx context.Context, waits *enclaveIndexerReseatWait, log Logger) time.Duration {
	indexer, turn, err := self.unseated()
	if err != nil || indexer == nil {
		// no device of a member with a mailbox, or one whose mailbox is shared already: only the log changes either
		return 0
	}
	if left := waits.left(indexer.Running, turn, self.Clock.Now()); 0 < left {
		return left
	}
	granted, err := self.granted(ctx, indexer.EnclaveId)
	if err == nil && !granted {
		// a grant made now is seated by the device it is made on
		return waits.hold(self.Clock.Now(), waits.settings.IndexerReseatMaxWait)
	}
	seated := false
	if err == nil {
		seated, err = self.Reseat(ctx)
	}
	if err != nil {
		wait := waits.again(self.Clock.Now())
		log.Infof("[enclave]the mailbox is not yet open to the indexer that runs now, next try in %s: %v", wait, err)
		return wait
	}
	if seated {
		log.Infof("[enclave]the mailbox is open to the indexer that runs now, by the member's standing grant")
	}
	return 0
}
