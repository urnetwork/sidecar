//go:build !ios_extension && !sidecar_http

// Calendar's native link snapshots for AN-7. Each observation belongs to one verified member and one running client
// generation. A snapshot carries the existing redacted views and a fingerprint of the verified link file versions,
// so replacing a credential can change the fingerprint while leaving every visible field the same.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// A snapshot failed to read while the observation's authority still stood.
var ErrCalendarLinksReadUnavailable = errors.New("calendar links could not be read")

// The enrollment lock prevented a Calendar observation from proving authority. A later attempt can recheck it.
var ErrCalendarLinksAuthorityBusy = errors.New("calendar link observation is waiting for enrollment")

// A native Calendar read bound to one admitted member and client generation. Safe for concurrent use.
type CalendarLinksObservation struct {
	sidecar *Sidecar
	store   *CalendarLinkStore
	scope   calendarLinkReadScope
}

// Redacted links and the verified revision observed in the same bounded store scan.
type CalendarLinksSnapshot struct {
	Links []*CalendarLinkView
	// Compare revisions for equality within one observation. Several writes can occur between reads.
	Revision [sha256.Size]byte
}

// Captures the running generation and its verified admission for the expected member without reading link files.
func (self *Sidecar) OpenCalendarLinksObservation(expectedMemberId Id) (*CalendarLinksObservation, error) {
	if expectedMemberId == (Id{}) {
		return nil, ErrCalendarLinkInvalid
	}
	store, err := self.CalendarLinkStore()
	if err != nil {
		return nil, ErrCalendarLinkRefused
	}
	scope := self.calendarLinkReadScope(store, expectedMemberId)
	if scope.enrollmentBusy && !self.isClosed() {
		return nil, ErrCalendarLinksAuthorityBusy
	}
	if scope.generation == nil {
		return nil, ErrCalendarLinkRefused
	}
	return &CalendarLinksObservation{sidecar: self, store: store, scope: scope}, nil
}

// Closes when the original client generation ends.
func (self *CalendarLinksObservation) Done() <-chan struct{} {
	return self.scope.generation.ctx.Done()
}

// Reads the member's verified links again. A change of authority discards the whole scan, including its error.
func (self *CalendarLinksObservation) Read(ctx context.Context) (*CalendarLinksSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := self.checkAuthority(); err != nil {
		return nil, err
	}
	readCtx, cancel := context.WithCancel(ctx)
	stopOnGenerationEnd := context.AfterFunc(self.scope.generation.ctx, cancel)
	defer func() {
		stopOnGenerationEnd()
		cancel()
	}()
	if self.scope.generation.ctx.Err() != nil {
		return nil, ErrCalendarLinkRefused
	}

	entries, readErr := self.store.list(readCtx, self.scope.memberId)
	var snapshot *CalendarLinksSnapshot
	if readErr == nil {
		snapshot = &CalendarLinksSnapshot{Links: calendarLinkViews(entries), Revision: calendarLinksRevision(entries)}
	}
	if err := self.checkAuthority(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, ErrCalendarLinksReadUnavailable
	}
	return snapshot, nil
}

// Checks the original scope. Busy proves nothing and never releases a snapshot. A known end remains a refusal.
func (self *CalendarLinksObservation) checkAuthority() error {
	current := self.sidecar.calendarLinkReadScope(self.store, self.scope.memberId)
	if current == self.scope {
		return nil
	}
	if current.enrollmentBusy && !self.sidecar.isClosed() &&
		self.scope.generation.ctx.Err() == nil && self.sidecar.runningGeneration() == self.scope.generation {
		return ErrCalendarLinksAuthorityBusy
	}
	return ErrCalendarLinkRefused
}

// Fingerprints the store's sorted set of valid link entries using only their repo IDs and verified path versions.
func calendarLinksRevision(entries []*CalendarLinkEntry) [sha256.Size]byte {
	hash := sha256.New()
	var version [8]byte
	for _, entry := range entries {
		hash.Write(entry.RepoId.Bytes())
		binary.BigEndian.PutUint64(version[:], entry.Version)
		hash.Write(version[:])
	}
	var revision [sha256.Size]byte
	hash.Sum(revision[:0])
	return revision
}
