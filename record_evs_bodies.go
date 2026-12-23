//go:build !ios_extension

// One fetch's body files over evs (record_evs.go's bodies row). A run opened, continued, forked or exported fetches a
// body an entry, hundreds for a long run, nearly all of them from one writer's stream. A ReadBody on its own reads and
// verifies that stream's whole signed history first, so a run cost its bodies times its pushes. The view of the binding
// that bodyReads answers takes one fetch:
//
//	walk      the first body of a stream walks and verifies it as ReadBody does, and its read leaves the verified
//	          history, the files a BASE removed and its own push's payload to the next
//	held      a later body of that stream is rebuilt from what the last left, each check of its content standing as it
//	          was, and reads its push's payload only where the last body was another push's
//	segments  a push's bodies lie in one segment, and evs sends a small one whole for any record of it, so a run
//	          fetched each segment once a body: the ranges the last body was rebuilt from stay for the next. Its slot
//	          is read again for each body, so a key an erasure took opens none
//	stale     the view does not see a push made after its walk, as one ReadStream does not while it rebuilds the entry
//	          files of its own walk; a body of a version past the walk walks again
//	refused   a body the held history does not give, removed, erased or failed, is asked for again on a fresh walk,
//	          whose answer is the one given
//
// One stream's history is held, the last one read, and the segments of one body, in the memory its budget allows
// (blob.go), so a fetch holds what one ReadBody did. The fetch closes the view when it ends.

package sidecar

import (
	"context"
	"sync"
)

// What a body's read leaves to the next body of its stream. Not changed once made.
type recordBodyWalk struct {
	streamKey recordStreamKey
	head      *EvsVerifiedHead
	// the token paths a BASE removed
	removed map[string]bool
	// the checked payload of the push that made the last body
	version uint64
	payload *EvsCheckedPayload
}

// The binding for one fetch of body files. Safe for concurrent use until it is closed.
type recordEvsBodyReads struct {
	*RecordEvsStreams
	stateLock sync.Mutex
	walk      *recordBodyWalk
	// the segments the last body was rebuilt from, one read's at a time, since a read adds to them
	segments *evsReadObjects
}

// A view of the binding for one fetch of bodies, and no longer.
func (self *RecordEvsStreams) bodyReads() recordBodyReads {
	return &recordEvsBodyReads{RecordEvsStreams: self}
}

// The walk held of key's stream where it reaches version, with the segments left by its last body, the caller's from
// here, else nil and none.
func (self *recordEvsBodyReads) take(key recordStreamKey, version uint64) (*recordBodyWalk, *evsReadObjects) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.walk == nil || self.walk.streamKey != key || self.walk.head.Version < version ||
		version <= self.walk.head.FromVersion {
		return nil, nil
	}
	segments := self.segments
	self.segments = nil
	return self.walk, segments
}

// Holds walk and segments in place of the last ones, nil to hold none.
func (self *recordEvsBodyReads) hold(walk *recordBodyWalk, segments *evsReadObjects) {
	replaced := func() *evsReadObjects {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		replaced := self.segments
		self.walk, self.segments = walk, segments
		return replaced
	}()
	replaced.close()
}

// Ends the fetch, giving back what it holds.
func (self *recordEvsBodyReads) close() {
	self.hold(nil, nil)
}

// ReadBody, from the walk the fetch holds where that gives the body.
func (self *recordEvsBodyReads) ReadBody(ctx context.Context, repoId Id, writerSidecarId Id, version uint64, path string) (*Blob, error) {
	key := recordStreamKey{repoId: repoId, writerSidecarId: writerSidecarId}
	if held, segments := self.take(key, version); held != nil {
		body := &recordStreamBodyRead{version: version, path: path, held: held, segments: segments}
		err := self.readBody(ctx, key, body)
		if err == nil {
			self.hold(body.walk, body.segments)
			return body.content, nil
		}
		body.segments.close()
		self.hold(nil, nil)
		if ctx.Err() != nil {
			return nil, err
		}
	}
	body := &recordStreamBodyRead{version: version, path: path}
	if err := self.readBody(ctx, key, body); err != nil {
		body.segments.close()
		return nil, err
	}
	self.hold(body.walk, body.segments)
	return body.content, nil
}
