//go:build !ios_extension && !sidecar_http

// A thread two of the person's devices changed apart from each other has two versions that no other replaces
// (DESIGN-COMPUTE §36.5's apart). Every device joins them by one rule, from the versions alone:
//
//	decided  what only one of them did since they parted stands: a close, a Finish, or a drop that waits for its holder.
//	         Where both did something, a close stands over what is still open, else the later. Each report of a problem is
//	         an act of its own, so there the later stands
//	work     what is still open shows the work as the device that looked last found it. The holder of a waiting drop then
//	         asks again where that is not what the person dropped (thread_drop_waiting.go)
//	forked   a thread still open is marked until a version settles it, since no entry holds what the readers show, and an
//	         act of the person's rests on one. Two closes that differ are marked too
//
// The next version written names all of them (ThreadBody.joins), and settles it: a scan's, or the one the sheet of a decision
// writes first (settle). A reader from before joins goes by replaces alone, and sees the fork as it always did.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"
)

// The versions this one replaces: the one it was written from, then those it settled beside it.
func (self *ThreadVersion) parents() []Id {
	if self.Replaces == nil {
		return self.Joins
	}
	return append([]Id{*self.Replaces}, self.Joins...)
}

// The order of a thread's versions: by time, then by entry id.
func threadVersionOrder(a *ThreadVersion, b *ThreadVersion) int {
	return cmp.Or(cmp.Compare(a.TimeMillis, b.TimeMillis), a.EntryId.Cmp(b.EntryId))
}

// id and every version of its thread before it.
func threadVersionsBefore(versions map[Id]*ThreadVersion, id Id) map[Id]bool {
	before := map[Id]bool{}
	for next := []Id{id}; 0 < len(next); {
		version := versions[next[0]]
		next = next[1:]
		if version == nil || before[version.EntryId] || version.Thread.Id != versions[id].Thread.Id {
			continue
		}
		before[version.EntryId] = true
		next = append(next, version.parents()...)
	}
	return before
}

// One side of a fork, or what several came to.
type threadForkSide struct {
	// the version whose entry the next one replaces
	version *ThreadVersion
	thread  *Thread
	// every version it comes from
	before map[Id]bool
	// see ThreadVersion.Forked
	forked  bool
	flagged bool
	pending bool
}

// A thread by those of its versions that no other replaces: the one there is, else what they come to, Beside naming the
// others.
func threadJoined(versions map[Id]*ThreadVersion, unreplaced []*ThreadVersion) *ThreadVersion {
	if len(unreplaced) == 1 {
		return unreplaced[0]
	}
	slices.SortFunc(unreplaced, threadVersionOrder)
	// Two devices that filed the same thing under one id each wrote a first version. That is one filing, whatever
	// followed either, and no fork.
	parted := slices.DeleteFunc(slices.Clone(unreplaced), func(version *ThreadVersion) bool { return version.Replaces == nil })
	if len(parted) == 0 {
		parted = unreplaced[len(unreplaced)-1:]
	}
	var joined *threadForkSide
	for _, version := range parted {
		side := &threadForkSide{
			version: version, thread: version.Thread, before: threadVersionsBefore(versions, version.EntryId),
			flagged: version.Flagged, pending: version.Pending,
		}
		if joined != nil {
			side = joined.join(versions, side)
		}
		joined = side
	}
	held := joined.version.clone()
	held.Thread, held.Forked, held.Flagged, held.Pending = joined.thread.Clone(), joined.forked, joined.flagged, joined.pending
	for _, version := range unreplaced {
		if version.EntryId != held.EntryId {
			held.Beside = append(held.Beside, version.EntryId)
		}
	}
	return held
}

// The version both sides come from last, nil for none.
func (self *threadForkSide) parted(versions map[Id]*ThreadVersion, later *threadForkSide) *ThreadVersion {
	earlier := map[Id]bool{}
	for id := range self.before {
		if later.before[id] {
			for _, parent := range versions[id].parents() {
				earlier[parent] = true
			}
		}
	}
	var last *ThreadVersion
	for id := range self.before {
		if later.before[id] && !earlier[id] && (last == nil || threadVersionOrder(last, versions[id]) < 0) {
			last = versions[id]
		}
	}
	return last
}

// What this side and later come to: see the file's header.
func (self *threadForkSide) join(versions map[Id]*ThreadVersion, later *threadForkSide) *threadForkSide {
	state, dropMillis := ThreadStateOpen, int64(0)
	if parted := self.parted(versions, later); parted != nil {
		state, dropMillis = parted.Thread.State, parted.Thread.DropMillis
	}
	decided := func(side *threadForkSide) bool {
		return side.thread.State != state || side.thread.DropMillis != dropMillis
	}
	closed := func(side *threadForkSide) bool { return !side.thread.State.Counted() }
	stands, other := later, self
	if self.thread.Kind != ThreadKindProblem && decided(self) && (!decided(later) || closed(self) && !closed(later)) {
		stands, other = self, later
	}
	joined := &threadForkSide{
		version: stands.version, thread: stands.thread.Clone(), before: map[Id]bool{},
		flagged: stands.flagged, pending: stands.pending,
	}
	for _, side := range []*threadForkSide{self, later} {
		for id := range side.before {
			joined.before[id] = true
		}
	}
	if closed(stands) {
		joined.forked = closed(self) && self.forked || closed(later) && later.forked ||
			closed(other) && decided(other) && !self.thread.closedAs(later.thread)
		return joined
	}
	// its words may be from either
	joined.flagged, joined.pending = self.flagged || later.flagged, self.pending || later.pending
	// two devices that settled the same fork wrote the same
	joined.forked = self.forked || later.forked || !proto.Equal(threadBodyOf(self.thread, nil), threadBodyOf(later.thread, nil))
	if closed(other) {
		return joined
	}
	thread := joined.thread
	if thread.State != ThreadStateFinishing && thread.SeenMillis < other.thread.SeenMillis {
		thread = other.thread.Clone()
		if decided(stands) {
			by := joined.thread
			thread.State, thread.Close, thread.DropMillis = by.State, by.Close, by.DropMillis
			thread.Source, thread.WaitsOn, thread.Next = by.Source, by.WaitsOn, by.Next
		}
	}
	thread.OpenedMillis = min(self.thread.OpenedMillis, later.thread.OpenedMillis)
	thread.ActivityMillis = max(self.thread.ActivityMillis, later.thread.ActivityMillis)
	joined.thread = thread
	return joined
}

// Whether two devices closed a thread alike, whenever each did.
func (self *Thread) closedAs(other *Thread) bool {
	return self.State == other.State && self.Close != nil && other.Close != nil && self.Close.By == other.Close.By &&
		self.Close.Evidence == other.Close.Evidence && self.Close.Text == other.Close.Text
}

// The version of a thread that the person's act can rest on: version, or where it is an open one that two devices changed
// apart from each other, a version that settles it as version shows it, once the vault holds it. Settling decides nothing:
// it is this device's observation, and the person is shown its words.
func (self *ThreadStore) settle(ctx context.Context, version *ThreadVersion) (*ThreadVersion, error) {
	if !version.Forked || !version.Thread.State.Counted() || version.Thread.What == ThreadWhatRedacted {
		return version, nil
	}
	settled, err := func() (*ThreadVersion, error) {
		var notify func()
		defer func() {
			if notify != nil {
				notify()
			}
		}()
		self.writeLock.Lock()
		defer self.writeLock.Unlock()
		newest, syncErr, err := self.newest(ctx)
		if err := errors.Join(err, syncErr); err != nil {
			return nil, err
		}
		held := newest[version.Thread.Id]
		if held == nil {
			return nil, ErrThreadNotFound
		}
		if !held.Forked || !held.Thread.State.Counted() {
			return held, nil
		}
		thread := held.Thread.Clone()
		if holder := threadHolder(held); thread.Source.SidecarId == nil && holder != (Id{}) && (thread.Source.Kind == ThreadSourceRun || threadLocalWork(thread)) {
			// the run or the folder stays its device's, whichever device settles the thread
			thread.Source.SidecarId = &holder
		}
		return self.putWithLock(ctx, &notify, &ThreadPutArgs{Thread: thread, Replaces: held, Source: RecordSourceObserved})
	}()
	if err != nil || !settled.Pending {
		return settled, err
	}
	return self.land(ctx, settled.Thread.Id, settled.EntryId)
}
