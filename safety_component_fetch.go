//go:build !ios_extension && !sidecar_http

// When a device fetches the classifier's files (DESIGN-COMPUTE §27.5's Shipping; SAFE-M13-10): at its first tainted
// run in auto mode, never at install and never for a person whose mode asks, or when the person asks for them. An input
// of a tainted run that finds no classifier starts the fetch, off the turn's path, and stays unscored, so that run asks;
// the runs after it are scored once the files verify. What a fetch wrote before it failed is kept, and the next one waits
// FetchRetryInterval, the person's own not. A look that wants none asked the api nothing, so the next waits
// FetchLookInterval alone: the person may turn auto on. A build that pins no classifier for this device, or ships its
// switch off, fetches nothing. One the person stopped is not taken up again by itself while this process runs.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Scoring for an input of a tainted run, which has the files fetched where they are missing.
func (self *SafetyComponent) scoringForRun(ctx context.Context) (*SafetyScoring, error) {
	scoring, err := self.Scoring(ctx)
	if err != nil {
		self.fetchForRun()
	}
	return scoring, err
}

// Starts one fetch on the Sidecar's lifetime where the files are missing and none runs, failed or was not wanted just
// now. It returns at once.
func (self *SafetyComponent) fetchForRun() {
	self.startFetch(false)
}

// Starts one fetch on the person's word where the files are missing and none runs. It returns at once.
func (self *SafetyComponent) fetchForPerson() {
	self.startFetch(true)
}

// Ends a fetch under way, on the person's word.
func (self *SafetyComponent) stopFetch() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fetching && self.fetchStop != nil {
		self.fetchStopped = true
		self.fetchStop()
	}
}

// See fetchForRun and fetchForPerson.
func (self *SafetyComponent) startFetch(asked bool) {
	now := self.clock.Now()
	ctx, cancel := context.WithCancel(self.fetchCtx)
	store := func() *SafetyModelStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.scorer == nil || self.store == nil || self.fetching {
			return nil
		}
		if asked {
			// a model that didn't start is tried again
			self.loadErr = nil
			self.fetchStopped = false
		} else if self.fetchStopped || now.Before(self.fetchAfter) {
			return nil
		}
		if self.store.Ready() {
			return nil
		}
		self.fetching, self.fetchStarted, self.fetchStop = true, asked, cancel
		self.fetchErr, self.fetchedByteCount = nil, 0
		self.fetches.Add(1)
		return self.store
	}()
	if store == nil {
		cancel()
		return
	}
	go func() {
		defer self.fetches.Done()
		defer cancel()
		wait := self.settings.FetchRetryInterval
		var fetchErr error
		switch {
		case !store.pins(ctx):
		case !asked && !self.wantsFetch(ctx):
			wait = self.settings.FetchLookInterval
		default:
			self.log.Infof("[safety]fetching the classifier's files")
			if err := self.Fetch(ctx, self.fetchProgress()); err != nil {
				self.log.Infof("[safety]the classifier's files were not fetched: %s", err)
				if !errors.Is(ctx.Err(), context.Canceled) {
					fetchErr = err
				}
			}
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.fetching, self.fetchStarted, self.fetchStop = false, false, nil
		if self.store == store {
			self.fetchErr = fetchErr
			self.fetchAfter = self.clock.Now().Add(wait)
		}
	}()
}

// Counts what is here of every file of a fetch, those before the one that comes being whole.
func (self *SafetyComponent) fetchProgress() func(progress *SafetyFetchProgress) {
	fileByteCount := map[string]int64{}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fetchStarted = true
	return func(progress *SafetyFetchProgress) {
		fileByteCount[progress.File] = progress.DoneByteCount
		byteCount := int64(0)
		for _, done := range fileByteCount {
			byteCount += done
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.fetchedByteCount = byteCount
	}
}

// Whether the check may decide for this device's member, so that its files are worth fetching.
func (self *SafetyComponent) decidesAlone(ctx context.Context) bool {
	vault, err := self.vault()
	return err == nil && safetyDecidesAlone(ctx, vault.MemberId, self.AutoSources())
}

// Whether the member's mode, their device and the network let the check decide any kind it may. The person need not
// have acknowledged approvals:auto yet: their first card asks for it, and the files are there once they do.
func safetyDecidesAlone(ctx context.Context, memberId Id, sources *SafetyAutoSources) bool {
	if sources == nil || sources.AutoCapable == nil || sources.Mode == nil || sources.Policy == nil {
		return false
	}
	if capable, err := sources.AutoCapable(memberId); err != nil || !capable {
		return false
	}
	return slices.ContainsFunc(safetyAutoKinds, func(kind SidecarActionKind) bool {
		if !sources.Policy.ApprovalAutoAllowed(kind) {
			return false
		}
		auto, _, err := sources.Mode.Mode(ctx, memberId, kind)
		return err == nil && auto
	})
}
