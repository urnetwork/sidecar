//go:build !sidecar_http && !ios_extension

// The hints stream of the Community store an evs client reads (§6.8's Local stores, §9.9's kind 2): a store's holder
// sends its log's positions, its keys' and its repos' hints on each subscriber's open evs/store stream, and nothing else
// carries them. A device that attaches its evs component keeps the stream by it (evs_component.go). A page Worker
// attaches none, since that component also maps, repairs and delivers a write queue, which a page's replica does not:
// pageStoreHints keeps the stream alone for it, attached beside the replica's follower (attachConfigFollower), whose
// team and gkm subscriptions hear it. Without it, a browser that joined a store learned of a key another device sealed
// to it only at its follower's next retry (§7.9's join).

package sidecar

import (
	"context"
	"sync"
	"time"
)

// The hints stream of the store the client reaches now: nil for the hosted store, whose hints are api's, and for a
// transport that carries none. On a device that went over to the hosted store while the store it left still moves up it is
// that store's, which alone has hints of the repos still there; changed closes as that begins or ends, nil where it cannot.
// swapped closes as the client goes over to another store than the one source was read of.
func (self *EvsClient) storeHintSource() (source StorageHintSource, swapped <-chan struct{}, changed <-chan struct{}) {
	endpoint, swapped := self.http.endpointUntilSwapped()
	if !endpoint.peerAuthenticated {
		following, ok := endpoint.following.(storageFollowingHints)
		if !ok {
			return nil, swapped, nil
		}
		source, changed = following.leftHints()
		return source, swapped, changed
	}
	source, _ = endpoint.transport.(StorageHintSource)
	return source, swapped, nil
}

// Keeps the hints stream of the store the client reaches open into a holder lane of subprotocol's push feed, following
// each swap of that store, until ctx ends. A generation whose dispatcher has no push client runs none, as it subscribes
// to none.
func (self *EvsClient) runHolderHints(ctx context.Context, subprotocol *Subprotocol) {
	if subprotocol == nil {
		return
	}
	for ctx.Err() == nil {
		stop := func() {}
		source, swapped, changed := self.storeHintSource()
		if source != nil {
			lane, err := subprotocol.HolderLane(source.HintHolderId())
			if err != nil {
				return
			}
			stopFeed, err := source.FeedHints(ctx, lane, self.holderHintsOpened)
			if err != nil {
				self.log.Warningf("[evs]the store's hints did not open: %v", err)
			} else {
				stop = stopFeed
			}
		}
		select {
		case <-ctx.Done():
		case <-swapped:
		case <-changed:
		}
		// waits for the stream to close, so a device holds at most one hints stream to a holder (§9.9's count)
		stop()
	}
}

// The holder's hints stream opened and its reset completed (StorageHintDialerArgs.Opened): a holder that restarted
// lost every lease it kept in memory, so the subscriptions re-create theirs at once (§11.10's Local stores). The next
// round lists the caller's live leases on each subscribed repo, leases again each one the holder no longer holds and
// reads the repo fresh, as the hourly resync does; a holder that kept them is asked a listing a repo and nothing more.
// A store's handful of devices makes no storm of it, so no random wait comes first, as one does after api's incomplete
// reset on a background daemon. A device with no subscription asks nothing. A lease still owed is in no listing's
// comparison and is asked for at once too: its next try can be SubscribeResyncInterval away, after a final refusal of the
// store that the device left for this one, and in a repo that a followed move has yet to bring up that ask is what leases
// it at the holder (storage_follow.go's hints row). It never blocks.
func (self *EvsClient) holderHintsOpened() {
	subscriber := self.subscriber
	owed := func() bool {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		if len(subscriber.subscriptions) == 0 {
			return false
		}
		now := self.clock.Now()
		for _, state := range subscriber.subscriptions {
			if state.leasedAt.IsZero() {
				state.leaseDueAt = time.Time{}
			}
		}
		if subscriber.resetResyncAt.IsZero() || now.Before(subscriber.resetResyncAt) {
			subscriber.resetResyncAt = now
		}
		return true
	}()
	if owed {
		subscriber.wakeRounds()
	}
}

// A page replica's store hints stream, kept on each client generation until its replica's follower ends.
type pageStoreHints struct {
	client *EvsClient
	runs   sync.WaitGroup
}

var _ SidecarComponent = (*pageStoreHints)(nil)

// Names the component.
func (self *pageStoreHints) Name() string { return "store-hints" }

// Follows the client's store on this generation's push feed until env.Ctx ends.
func (self *pageStoreHints) Attach(env *SidecarEnv) error {
	self.runs.Add(1)
	go func() {
		defer self.runs.Done()
		self.client.runHolderHints(env.Ctx, env.Subprotocol)
	}()
	return nil
}

// Waits for the stream the last generation's end closed. The replica closes the client.
func (self *pageStoreHints) Close() { self.runs.Wait() }
