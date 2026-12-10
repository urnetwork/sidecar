// A network's per-sidecar gkm objects deleted at a downgrade grace's end (storage-grace-delete; FS-136's deletion;
// FI-31; DESIGN.md §11.13.1's delete row, §21.9; owner decision 526): for each of the network's sidecars, its
// KeyPackages and claims under gkm/kp/<sidecar_id>/, its ReaderKey gkm/rk/<sidecar_id> and its Welcome pointers under
// gkm/welcome/<sidecar_id>/ (DeleteSidecarObjects), and the network's forwarding Delegations' reader keys under
// gkm/dkey/<network_id>/ (DeleteDelegationKeys), all on the first cluster (objects.go). These are the network's and
// no one repo's, so every preservation hold of the network covers them: before each DELETE the network's holds are
// read at the bound (HoldSet.CoveringAtDelete, owner decision 629), and a cover stops the deletion there, the rest
// kept, answered with when to look again: the hold's end, or HoldRecheckInterval on, whichever comes first. A hold
// read that fails deletes nothing more and is the caller's error.
//
// Each LIST takes one page and each page is deleted before the next LIST, and no object's body is read, so the working
// set is one page of keys whatever a sidecar holds (§11.15). Every DELETE is P0 of kind shred on the budget, issued at
// once, and a key already gone is no error, so a rerun after a crash finishes what the first run left.

package gkmservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The deletion's tunables.
type SidecarObjectsDeleteSettings struct {
	// The most keys one LIST returns.
	ListPageCount int
	// How long until a held deletion is looked at again when its cover ends later than that, or has no end a reader
	// can trust: 1 h. A hold lifted or renewed early shows within it.
	HoldRecheckInterval time.Duration
}

// A new instance on every call.
func DefaultSidecarObjectsDeleteSettings() *SidecarObjectsDeleteSettings {
	return &SidecarObjectsDeleteSettings{
		ListPageCount:       1000,
		HoldRecheckInterval: time.Hour,
	}
}

// What the deletion runs on.
type SidecarObjectsDeleteDeps struct {
	// Every cluster; the first holds the objects.
	Blobs sidecar.BlobStore
	// The write budget each DELETE is issued to, P0 of kind shred. Required: no gkm write goes unbudgeted.
	Budget sidecar.WriteBudget
	// The holds read before each DELETE. nil reads hold/ through a set of the call's own over Blobs and Clock.
	Holds *sidecar.HoldSet
	// nil is real time.
	Clock sidecar.Clock
	// nil for the defaults.
	Prices   *GkmWritePrices
	Settings *SidecarObjectsDeleteSettings
}

// What one call did.
type SidecarObjectsDeleteResult struct {
	DeletedCount int
	// A hold of the network covers what is left: nothing more was deleted.
	Held bool
	// When to call again while Held.
	LookAgainAt time.Time
}

// Deletes the per-sidecar gkm objects of each of sidecarIds, sidecars of networkId (see the file header).
func DeleteSidecarObjects(ctx context.Context, deps *SidecarObjectsDeleteDeps, networkId sidecar.Id, sidecarIds []sidecar.Id) (*SidecarObjectsDeleteResult, error) {
	run, err := newSidecarObjectsDelete(deps, networkId)
	if err != nil {
		return nil, err
	}
	for _, sidecarId := range sidecarIds {
		for _, prefix := range []string{GkmKeyPackagePrefix(sidecarId), GkmWelcomePointerPrefix(sidecarId)} {
			if done, err := run.deletePrefix(ctx, prefix); err != nil || !done {
				return run.result, err
			}
		}
		if done, err := run.deleteOne(ctx, GkmReaderKeyKey(sidecarId)); err != nil || !done {
			return run.result, err
		}
	}
	return run.result, nil
}

// Deletes networkId's forwarding Delegations' reader keys, every object under gkm/dkey/<network_id>/ (see the file
// header).
func DeleteDelegationKeys(ctx context.Context, deps *SidecarObjectsDeleteDeps, networkId sidecar.Id) (*SidecarObjectsDeleteResult, error) {
	run, err := newSidecarObjectsDelete(deps, networkId)
	if err != nil {
		return nil, err
	}
	_, err = run.deletePrefix(ctx, GkmDelegationKeyNetworkPrefix(networkId))
	return run.result, err
}

// One call's state over deps, for networkId's objects on the first cluster.
func newSidecarObjectsDelete(deps *SidecarObjectsDeleteDeps, networkId sidecar.Id) (*sidecarObjectsDelete, error) {
	if deps == nil || deps.Blobs == nil {
		return nil, errors.New("gkm sidecar objects: no blobs")
	}
	if deps.Budget == nil {
		return nil, errGkmWriteUnbudgeted
	}
	if networkId == (sidecar.Id{}) {
		return nil, errors.New("gkm sidecar objects: no network")
	}
	settings := deps.Settings
	if settings == nil {
		settings = DefaultSidecarObjectsDeleteSettings()
	}
	if settings.ListPageCount <= 0 || settings.HoldRecheckInterval <= 0 {
		// a page of no keys deletes nothing, and a held caller told to look again at once would never pause
		return nil, errors.New("gkm sidecar objects: a page count or a recheck interval that is not positive")
	}
	prices := deps.Prices
	if prices == nil {
		prices = DefaultGkmWritePrices()
	}
	if err := prices.validate(); err != nil {
		return nil, err
	}
	clock := deps.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	holds := deps.Holds
	if holds == nil {
		holds = sidecar.NewHoldSet(deps.Blobs, clock, nil)
	}
	cluster, err := deps.Blobs.FirstCluster()
	if err != nil {
		return nil, err
	}
	return &sidecarObjectsDelete{
		networkId: networkId,
		cluster:   cluster,
		budget:    deps.Budget,
		holds:     holds,
		clock:     clock,
		prices:    prices,
		settings:  settings,
		result:    &SidecarObjectsDeleteResult{},
	}, nil
}

// One call's run: where it deletes, what it reads before each DELETE, and what it did so far.
type sidecarObjectsDelete struct {
	networkId sidecar.Id
	cluster   sidecar.BlobCluster
	budget    sidecar.WriteBudget
	holds     *sidecar.HoldSet
	clock     sidecar.Clock
	prices    *GkmWritePrices
	settings  *SidecarObjectsDeleteSettings
	// the last cover read, reused while it is fresh
	cover  *sidecar.HoldCover
	result *SidecarObjectsDeleteResult
}

// Deletes every key under prefix a page at a time; false when a hold stopped it.
func (self *sidecarObjectsDelete) deletePrefix(ctx context.Context, prefix string) (bool, error) {
	for {
		infos, _, err := self.cluster.List(ctx, prefix, "", self.settings.ListPageCount)
		if err != nil {
			return false, fmt.Errorf("gkm sidecar objects: list: %w", err)
		}
		if len(infos) == 0 {
			return true, nil
		}
		for _, info := range infos {
			if done, err := self.deleteKey(ctx, info.Key); err != nil || !done {
				return done, err
			}
		}
	}
}

// Deletes the one key when a LIST finds it, so a rerun counts and spends nothing; false when a hold stopped it.
func (self *sidecarObjectsDelete) deleteOne(ctx context.Context, key string) (bool, error) {
	infos, _, err := self.cluster.List(ctx, key, "", 1)
	if err != nil {
		return false, fmt.Errorf("gkm sidecar objects: list: %w", err)
	}
	if len(infos) == 0 || infos[0].Key != key {
		return true, nil
	}
	return self.deleteKey(ctx, key)
}

// Deletes key unless a hold of the network covers it; false when one does.
func (self *sidecarObjectsDelete) deleteKey(ctx context.Context, key string) (bool, error) {
	cover, err := self.holds.CoveringAtDelete(ctx, self.cover, self.networkId, sidecar.Id{})
	if err != nil {
		// a read that failed covers with unknown terms: nothing more is deleted
		self.held(cover)
		return false, fmt.Errorf("gkm sidecar objects: hold read: %w", err)
	}
	self.cover = cover
	if cover.Covered() {
		self.held(cover)
		return false, nil
	}
	deleteCtx := self.budget.IssueP0(ctx, self.cluster.ClusterId(), sidecar.WriteP0KindShred, self.prices.delete())
	if err := self.cluster.Delete(deleteCtx, key); err != nil {
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			return true, nil
		}
		return false, err
	}
	self.result.DeletedCount += 1
	return true, nil
}

// Marks the run stopped under cover, to be looked at again at the cover's end or HoldRecheckInterval on, whichever
// comes first; a nil cover, or one with no trusted end, at the interval.
func (self *sidecarObjectsDelete) held(cover *sidecar.HoldCover) {
	self.result.Held = true
	recheck := self.clock.Now().Add(self.settings.HoldRecheckInterval)
	self.result.LookAgainAt = recheck
	if cover == nil {
		return
	}
	if expireTime, bounded := cover.ExpireTime(); bounded && expireTime.Before(recheck) {
		self.result.LookAgainAt = expireTime
	}
}
