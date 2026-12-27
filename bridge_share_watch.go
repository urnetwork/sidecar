//go:build !ios_extension && !sidecar_http

// How a host that serves a share learns within a minute that it is over, though its own network's log says nothing of it
// (§17.9; owner decision 1593): whoever ends a share, from either side, takes its row away at api at once, and the log of
// the network that gives it may be on a device that is offline then (bridge_share_ending.go).
//
// The watch asks for the list of the network's shares, with no table and no statement in it, and drops the rows of those the list no
// longer has: the compile that follows serves nothing of them. An answer that is missing or cut short drops nothing. It
// starts with the first share a compile serves, so a device that serves none asks nobody.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// A row source that lists the network's shares too.
type bridgeShareLister interface {
	ListBridgeShares(ctx context.Context) (*BridgeShareListing, error)
}

var _ bridgeShareLister = (*bridgeComponentShareRows)(nil)

// The network's shares through the generation's api: an error before the first Attach.
func (self *bridgeComponentShareRows) ListBridgeShares(ctx context.Context) (*BridgeShareListing, error) {
	api := func() *SidecarApi {
		self.component.stateLock.Lock()
		defer self.component.stateLock.Unlock()
		return self.component.api
	}()
	if api == nil {
		return nil, errors.New("bridge component: no api")
	}
	return api.ListBridgeSharesStanding(ctx)
}

// Starts the watch once, as soon as compiled serves a share. On the binding fetcher's goroutine, which Close joins first.
func (self *BridgeComponent) watchShares(compiled *BridgeCompiled) {
	lister, lists := self.shareTables.api.(bridgeShareLister)
	if self.sharesWatched || !lists || self.settings.ShareWatchInterval <= 0 || len(compiled.State.GetShareKeys()) == 0 {
		return
	}
	self.sharesWatched = true
	self.shareWatch.Go(func() {
		for self.ctx.Err() == nil {
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.settings.ShareWatchInterval):
			}
			now := self.clock.Now()
			if self.shareTables.dropEnded(self.ctx, lister) {
				self.onRun(func() { self.wantCompileAt(now) })
			}
		}
	})
}

// Drops the row of each share that lister, read whole, lists no more. Answers whether one was dropped.
func (self *BridgeShareTableView) dropEnded(ctx context.Context, lister bridgeShareLister) bool {
	held := self.Rows()
	if len(held) == 0 {
		return false
	}
	listCtx, cancel := context.WithTimeout(ctx, self.settings.FetchTimeout)
	defer cancel()
	listing, err := lister.ListBridgeShares(listCtx)
	if err != nil || listing == nil || listing.Cut {
		return false
	}
	dropped := false
	for _, row := range held {
		if !slices.ContainsFunc(listing.Shares, func(listed *BridgeShareListed) bool { return listed.ShareId == row.ShareId }) {
			self.drop(row.ShareId)
			dropped = true
		}
	}
	return dropped
}
