//go:build !ios_extension

// The lease a followed index is kept current by (§16.10's sync row): a repo followed only for search holds one on its
// index root (§11.10), the .ur-index/ prefix of a file-mode ref or the whole ur/index ref, so evs hints this device of
// each push that changes the index. Without it a repo made while the app is open is synced at the hourly resync alone.
// The client's store keeps the subscription across processes, so the one an earlier process made for the same index
// ends once this one's stands.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// One followed index's lease. Safe for concurrent use.
type memberSearchLease struct {
	cancel context.CancelFunc
	// Closed once the lease stands or was given up, for a test to wait on.
	settled chan struct{}

	stateLock    sync.Mutex
	ended        bool
	subscription *EvsSubscription
}

// Gives the lease up, evs's copy too: the ref is searched here no longer.
func (self *memberSearchLease) end() {
	self.cancel()
	self.stateLock.Lock()
	self.ended = true
	subscription := self.subscription
	self.stateLock.Unlock()
	subscription.Close()
}

// Holds subscription until end, which may have come first.
func (self *memberSearchLease) keep(subscription *EvsSubscription) {
	self.stateLock.Lock()
	ended := self.ended
	self.subscription = subscription
	self.stateLock.Unlock()
	if ended {
		subscription.Close()
	}
}

// Leases the index under indexId and starts its first round. It waits for nothing: the lease lands beside the round,
// and the reread evs's 200 is followed by finds a push between the two.
func (self *memberSearchHost) leaseIndex(evs *EvsClient, syncer *SearchSync, repoId Id, indexId Id, companion bool) *memberSearchLease {
	ctx, cancel := context.WithCancel(self.ctx)
	lease := &memberSearchLease{cancel: cancel, settled: make(chan struct{})}
	args := &EvsSubscribeArgs{RefId: &indexId, Changes: func(change *EvsRepoChange) {
		// the hint that named a version has asked for its round already
		if change.Gap || evs.hintedVersion(repoId, indexId) < change.Version {
			syncer.Trigger(repoId, &indexId, SearchSyncHint)
		}
	}}
	if !companion {
		args.Paths = []string{strings.TrimSuffix(indexFileModePrefix, "/")}
	}
	syncer.Trigger(repoId, &indexId, SearchSyncResync)
	go func() {
		defer close(lease.settled)
		defer cancel()
		subscription, err := evs.subscribeOnceKeyed(ctx, repoId, args)
		if err == nil {
			lease.keep(subscription)
			err = evs.subscriber.dropStored(repoId, &indexId, args.Paths)
		}
		if err != nil && ctx.Err() == nil {
			// the hourly resync still brings the index
			self.running.log.Infof("[search]the lease of an index did not land: %s", err)
		}
	}()
	return lease
}

// Ends the subscriptions an earlier process left of the same ref, nil for the whole repo, and paths. A lease they share
// with a live one stays.
func (self *evsSubscriber) dropStored(repoId Id, refId *Id, paths []string) error {
	stored, err := self.storedOf(repoId)
	if err != nil {
		return err
	}
	for _, subscription := range stored {
		if evsSameRef(subscription.refId, refId) && slices.Equal(subscription.paths, paths) {
			self.unsubscribe(subscription.id)
		}
	}
	return nil
}
