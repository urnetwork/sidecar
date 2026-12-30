//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// What the stores of one computer's networks share (DESIGN-COMPUTE §37.13's there row; D-SCRUB-8). A daemon hosts a
// Sidecar for each network, each with its own redaction list and its own answers, over the same harnesses' homes:
//
//	rewrites  one file is rewritten at a time, whichever network's person accepted it: of two at once, the second swap
//	          would bring back what the first one masked
//	sessions  a session whose hooks told one network of it holds its files for every network's rewrites

package sidecar

import (
	"context"
	"slices"
	"sync"
)

// The harnesses' homes of one computer, as the networks one process hosts share them. Safe for concurrent use.
type HarnessHomes struct {
	// holds one token: one rewrite at a time
	rewrites chan struct{}

	stateLock sync.Mutex
	stores    []*redactionStores
}

// Homes with no network yet.
func NewHarnessHomes() *HarnessHomes {
	homes := &HarnessHomes{rewrites: make(chan struct{}, 1)}
	homes.rewrites <- struct{}{}
	return homes
}

// An optional capability of a SidecarHost that hosts several networks in one process: the homes they share. Without it
// a Sidecar shares them with none.
type HarnessHomesHost interface {
	HarnessHomes() *HarnessHomes
}

// Adds one network's stores, which leave when their context ends.
func (self *HarnessHomes) join(stores *redactionStores) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stores = append(slices.DeleteFunc(self.stores, func(other *redactionStores) bool { return other.ctx.Err() != nil }), stores)
}

// Each network's stores.
func (self *HarnessHomes) joined() []*redactionStores {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	joined := []*redactionStores{}
	for _, stores := range self.stores {
		if stores.ctx.Err() == nil {
			joined = append(joined, stores)
		}
	}
	return joined
}

// Takes the rewrites' token, answering how to give it back.
func (self *HarnessHomes) begin(ctx context.Context) (func(), error) {
	select {
	case <-self.rewrites:
		return func() { self.rewrites <- struct{}{} }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Runs do where no rewrite is under way in this process, and not at all where one is.
func (self *HarnessHomes) idle(do func()) {
	select {
	case <-self.rewrites:
		defer func() { self.rewrites <- struct{}{} }()
		do()
	default:
	}
}
