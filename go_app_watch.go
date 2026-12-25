//go:build !ios_extension && !sidecar_http

// A Go app follows a folder: the app's half of ur.Watch (DESIGN-COMPUTE.md §58.5.1; CO-199, CO-210; WASM-15). What
// changed there is worked out from the log by the storage client that the run's files go through (evs_follow.go).
//
//	asks     the first answer says that the person allowed it. From then on the file writes a WatchNext when it took what
//	         came before, and gets one WatchEvents, once there is something to tell
//	merged   between two of them changes wait here, the newest of each path with its own mark. Past WatchEventCount paths
//	         one rescan takes the place of them all. So a slow program misses no file, and nothing piles up
//	own      what this process's own sidecar wrote is told and marked. A program that asks for skipOwn doesn't get it,
//	         and still hears what somebody else changed before it at the same path
//	itself   a program that writes to the folder at each event sets itself off. It gets at most one answer for each time
//	         it asked, so each turn costs it a write, which the storage's own limits hold up
//	taint    a name that somebody outside or a tainted run wrote taints this run before the file gets it
//	away     while the storage can't be reached the watch waits, and goes on from where it was
//	ends     with the call, or as refused once the person or a rule takes the folder back

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// ur.evs watch.
func goAppEvsWatchCall(ctx context.Context, run *goAppRun, request *goAppRequest) error {
	args := &wire.WatchRequest{}
	if err := request.read(args); err != nil {
		return err
	}
	place, err := run.evsPlace(&wire.EvsRequest{Repo: args.Repo, Folder: args.Folder}, false, true)
	if err != nil {
		return err
	}
	if !run.beginWatch() {
		return newGoAppError(GoAppCodeOverLimit, fmt.Sprintf("a Go app follows at most %d folders at a time", run.settings.WatchMaxCount), nil)
	}
	defer run.endWatch()
	repo, err := run.evsAdmit(ctx, request, place, harnessRepoList)
	if err != nil {
		return err
	}
	follower, err := repo.FollowFolder(ctx, &EvsFollowArgs{Folder: place.path, Since: args.Since, Skip: func(signerId Id) bool {
		return args.SkipOwn && run.wrote(signerId)
	}})
	switch {
	case errors.Is(err, ErrEvsFollowSince):
		return newGoAppError(GoAppCodeInvalid, "that is no version of an event", err)
	case errors.Is(err, ErrEvsFollowFile):
		return newGoAppError(GoAppCodeInvalid, "that is a file: follow the folder it is in", err)
	case err != nil:
		return goAppEvsError(err)
	}
	defer follower.Close()
	run.recordRead(request.name(), place.need.name)
	if err := request.answer(nil, nil); err != nil {
		return err
	}
	watch := &goAppWatch{run: run, call: request.name(), place: place, follower: follower, pathChanges: map[string]*goAppWatchChange{}}
	return watch.serve(ctx, request.stream)
}

// A change that waits until the program asks.
type goAppWatchChange struct {
	change *EvsFolderChange
	// among all that the watch heard of
	order int
	// this one, or one of the same path that it took the place of, taints
	untrusted bool
}

// One followed folder. It belongs to the goroutine of its call.
type goAppWatch struct {
	run      *goAppRun
	call     string
	place    *goAppEvsPlace
	follower EvsFolderFollower

	pathChanges map[string]*goAppWatchChange
	count       int
	// takes the place of the changes, "" for none: where to go on after it
	rescanSince string
}

// Answers the program each time it asks, until the call ends.
func (self *goAppWatch) serve(ctx context.Context, stream *wire.Stream) error {
	asks, over := make(chan struct{}), make(chan error, 1)
	go func() {
		// ends with the stream, which is closed after this call at the latest
		for {
			if err := wire.ReadHead(stream, &wire.WatchNext{}); err != nil {
				over <- err
				return
			}
			select {
			case asks <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}()
	asked := false
	settings := self.run.settings
	wait := settings.PlaceInterval
	var again <-chan time.Time
	for {
		if asked && (self.rescanSince != "" || 0 < len(self.pathChanges)) {
			if err := self.send(ctx, stream); err != nil {
				return err
			}
			asked = false
		}
		select {
		case <-ctx.Done():
			if err := self.run.mayRead(self.place); err != nil {
				return err
			}
			return ctx.Err()
		case err := <-over:
			if errors.Is(err, io.EOF) {
				// it won't ask any more
				return nil
			}
			return newGoAppError(GoAppCodeInvalid, "the watch doesn't read", err)
		case <-asks:
			asked = true
			continue
		case <-self.follower.Changed():
		case <-again:
		}
		again = nil
		changes, err := self.follower.Next(ctx)
		if changes != nil {
			self.merge(ctx, changes)
		}
		switch {
		case err == nil:
			wait = settings.PlaceInterval
		case ctx.Err() != nil:
			// told above
		case evsDeliveryRetries(err, true):
			again = ClockAfterAt(self.run.clock, self.run.clock.Now().Add(wait))
			wait = min(2*wait, settings.FollowInterval)
		default:
			if refused := self.run.mayRead(self.place); refused != nil {
				return refused
			}
			return goAppEvsError(err)
		}
	}
}

// Puts what the log told to what waits.
func (self *goAppWatch) merge(ctx context.Context, changes *EvsFolderChanges) {
	network := self.run.network.design()
	for _, change := range changes.Changes {
		path := harnessEvsJoin(self.place.path, change.Path)
		if harnessGuardFamily(path, harnessEvsIndexName) || !harnessGuardAdmits(harnessEvsTarget(ctx, network, self.place.repoId, harnessRepoList, path)) {
			continue
		}
		if self.rescanSince != "" {
			// the program lists the folder after it hears of it, and finds this there
			self.rescanSince = change.Since
			continue
		}
		self.count += 1
		next := &goAppWatchChange{change: change, order: self.count}
		before := self.pathChanges[change.Path]
		next.untrusted = before != nil && before.untrusted ||
			harnessEvsTrust(&EvsFileInfo{SignerSidecarId: change.SignerSidecarId, Provenance: change.Provenance}, self.run.deviceId) == harnessDesignTrustUntrusted
		self.pathChanges[change.Path] = next
		if wire.WatchEventCount < len(self.pathChanges) {
			self.rescan(change.Since)
		}
	}
	if changes.Rescan {
		self.rescan(changes.Since)
	}
}

// Has one rescan take the place of all that waits.
func (self *goAppWatch) rescan(since string) {
	self.rescanSince = since
	clear(self.pathChanges)
}

// Tells the program what waits, the oldest first.
func (self *goAppWatch) send(ctx context.Context, stream *wire.Stream) error {
	if err := self.run.mayRead(self.place); err != nil {
		return err
	}
	events := []*wire.WatchEvent{}
	if self.rescanSince != "" {
		events = append(events, &wire.WatchEvent{Op: wire.WatchRescan, Version: self.rescanSince})
	} else {
		waiting, untrusted := []*goAppWatchChange{}, false
		for _, change := range self.pathChanges {
			waiting = append(waiting, change)
			untrusted = untrusted || change.untrusted
		}
		slices.SortFunc(waiting, func(a *goAppWatchChange, b *goAppWatchChange) int { return cmp.Compare(a.order, b.order) })
		if untrusted {
			// noted before a name of theirs is in the program
			if err := self.run.taint(ctx, RunTaintUntrustedData); err != nil {
				return err
			}
		}
		for _, waits := range waiting {
			event := &wire.WatchEvent{Op: wire.WatchWritten, Path: waits.change.Path, Version: waits.change.Since, Own: self.run.wrote(waits.change.SignerSidecarId)}
			switch waits.change.Op {
			case EvsFolderCreated:
				event.Op = wire.WatchCreated
			case EvsFolderRemoved:
				event.Op = wire.WatchRemoved
			}
			events = append(events, event)
		}
	}
	err := wire.WriteMessage(stream, &wire.WatchEvents{Events: events}, nil)
	if errors.Is(err, wire.ErrHead) {
		// paths too long for one answer
		err = wire.WriteMessage(stream, &wire.WatchEvents{Events: []*wire.WatchEvent{{Op: wire.WatchRescan, Version: events[len(events)-1].Version}}}, nil)
	}
	if err != nil {
		return err
	}
	self.run.recordRead(self.call, self.place.need.name)
	self.rescanSince = ""
	clear(self.pathChanges)
	return nil
}

// Whether the run may still read a folder that it was let into: a rule or the person can have taken it back since.
func (self *goAppRun) mayRead(place *goAppEvsPlace) error {
	now := self.clock.Now()
	if err := harnessDesignAllow(self.network.design(), now, harnessDesignRepoAccess(place.repoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return newGoAppError(GoAppCodeRefused, "a Go app can't reach this", err)
	}
	if self.agent != nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cover, _ := self.grants.covers(place.need, now); cover == goAppCoverNone {
		return errGoAppRefused
	}
	return nil
}

// Whether a push is this process's own: the process has a sidecar to itself, once it joined.
func (self *goAppRun) wrote(signerId Id) bool {
	writerId, joined := self.writerId()
	return joined && writerId == signerId
}

// Notes a watch, false where the run has as many as it may.
func (self *goAppRun) beginWatch() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.WatchMaxCount <= self.watchCount {
		return false
	}
	self.watchCount += 1
	return true
}

// Notes that a watch is over.
func (self *goAppRun) endWatch() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.watchCount -= 1
	self.lastActive = self.clock.Now()
}
