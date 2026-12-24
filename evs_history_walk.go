//go:build !ios_extension

// A path's history walked one version at a time and kept between reads, for a reader that must go past however many
// versions others wrote (EvsReadArgs.After; the index's settings, evs_index_settings_walk.go, and a mailcfg record's
// lives, mail_config_read.go).
//
//	bound     its caller stops after a count of versions a read, and the next read goes on below them
//	notes     no version is kept: the caller notes what it needs of each one it goes past
//	joined    versions written since the last read are walked as a stretch of their own, down to where the one below
//	          it starts, so none is walked twice, and a writer that keeps writing holds up no walk that began below
//
// Not safe for concurrent use: a caller holds take's token.

package sidecar

import (
	"context"
)

// The most stretches a walk keeps: only a writer that writes more between two reads than one read walks leaves a
// second one to join.
const evsHistoryWalkMaxSpanCount = 4

// What a walk notes of the versions it went past.
type evsHistoryNotes[T any] interface {
	// Takes in the notes of the stretch below, whose versions are all older.
	joinBelow(older T)
}

// One path's walk.
type evsHistoryWalk[T evsHistoryNotes[T]] struct {
	newNotes func() T
	// held by the read that walks
	token chan struct{}
	// the stretches walked, newest first
	spans []*evsHistorySpan[T]
}

// Versions walked one below the other.
type evsHistorySpan[T evsHistoryNotes[T]] struct {
	newestVersion uint64
	newestPushId  Id
	// the answer that lists the version the walk stands at, which isn't noted yet, or none where evs shows no more
	at *EvsHistory
	// the walk came to the path's first version
	isWhole bool
	notes   T
}

// A walk of one path with nothing read yet, whose notes newNotes begins.
func newEvsHistoryWalk[T evsHistoryNotes[T]](newNotes func() T) *evsHistoryWalk[T] {
	return &evsHistoryWalk[T]{newNotes: newNotes, token: make(chan struct{}, 1)}
}

// Waits for the walk, until release.
func (self *evsHistoryWalk[T]) take(ctx context.Context) (release func(), err error) {
	select {
	case self.token <- struct{}{}:
		return func() { <-self.token }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Stands the walk at the path's newest version, which head lists: where it stood before, if nothing was written since.
func (self *evsHistoryWalk[T]) start(head *EvsHistory) {
	newest := head.Versions[0]
	if len(self.spans) != 0 && self.spans[0].startsAt(newest) {
		return
	}
	span := &evsHistorySpan[T]{newestVersion: newest.Version, newestPushId: newest.PushId, at: head, notes: self.newNotes()}
	self.spans = append([]*evsHistorySpan[T]{span}, self.spans...)
	self.spans = self.spans[:min(len(self.spans), evsHistoryWalkMaxSpanCount)]
}

// Forgets how far it came.
func (self *evsHistoryWalk[T]) reset() {
	self.spans = nil
}

// The newest stretch, joined to those below it that it came down to, and the version it stands at, nil where evs shows
// no more.
func (self *evsHistoryWalk[T]) current() (*evsHistorySpan[T], *EvsHistoryVersion) {
	for {
		span := self.spans[0]
		if len(span.at.Versions) == 0 {
			return span, nil
		}
		version := span.at.Versions[0]
		if len(self.spans) == 1 || !self.join(version) {
			return span, version
		}
	}
}

// Goes one version down, by below, which reads the one version after an answer. False where evs would not say now: the
// walk stands where it stood.
func (self *evsHistorySpan[T]) next(below func(at *EvsHistory) (*EvsHistory, error)) (bool, error) {
	next := &EvsHistory{Whole: self.at.Whole}
	if self.at.More() {
		var err error
		if next, err = below(self.at); err != nil {
			return false, err
		}
		if next.BelowUnknown && len(next.Versions) == 0 {
			return false, nil
		}
	}
	self.at = next
	self.isWhole = len(next.Versions) == 0 && next.Whole
	return true, nil
}

// Joins the first stretch to the one below it where version, the first's next, is where that one starts. A version
// below its start is another history than the one walked before, which goes.
func (self *evsHistoryWalk[T]) join(version *EvsHistoryVersion) bool {
	first, second := self.spans[0], self.spans[1]
	if second.newestVersion < version.Version {
		return false
	}
	if !second.startsAt(version) {
		self.spans = self.spans[:1]
		return false
	}
	first.notes.joinBelow(second.notes)
	first.at, first.isWhole = second.at, second.isWhole
	self.spans = append([]*evsHistorySpan[T]{first}, self.spans[2:]...)
	return true
}

// Whether version is the newest one the span was walked from, by its number and its push.
func (self *evsHistorySpan[T]) startsAt(version *EvsHistoryVersion) bool {
	return self.newestVersion == version.Version && self.newestPushId == version.PushId
}
