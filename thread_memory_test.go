//go:build !ios_extension && !sidecar_http

// A memory-backed thread log for the repository scanner and for the
// private history tests on devices that do not run Git.
package sidecar

import (
	"context"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A store over memory, its versions written through the body's encoding as the vault's are.
type threadTestLog struct {
	stateLock sync.Mutex
	writer    Id
	clock     Clock
	versions  map[Id]*ThreadVersion
	// Set, a version reads only once it was sent, as from the vault, and the store itself keeps it as pending until then.
	held   bool
	unsent map[Id]bool
	// each body as encoded, for the check that nothing reads in the clear
	bodies [][]byte
}

// Share a writer and clock across the store and its encoded backing log.
func newThreadTestStore(clock Clock) (*ThreadStore, *threadTestLog) {
	log := &threadTestLog{writer: NewId(), clock: clockOrReal(clock), versions: map[Id]*ThreadVersion{}}
	return newThreadStoreOn(log, nil, clock), log
}

// Clone each version so a projected read cannot alter an earlier entry.
func (self *threadTestLog) read(ctx context.Context, settings *ThreadSettings) (map[Id]*ThreadVersion, error, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := map[Id]*ThreadVersion{}
	for entryId, version := range self.versions {
		if self.unsent[entryId] {
			continue
		}
		copied := *version
		copied.Thread = version.Thread.Clone()
		versions[entryId] = &copied
	}
	return versions, nil, nil
}

// Round-trip the wire body before assigning this version a fresh entry id.
func (self *threadTestLog) append(ctx context.Context, thread *Thread, replaces *Id, joins []Id, source RecordSource) (Id, Id, error) {
	encoded, err := proto.Marshal(threadBodyOf(thread, replaces, joins...))
	if err != nil {
		return Id{}, Id{}, err
	}
	body := &protocol.ThreadBody{}
	if err := proto.Unmarshal(encoded, body); err != nil {
		return Id{}, Id{}, err
	}
	read, readReplaces, err := threadFromBody(body, DefaultThreadSettings())
	if err != nil {
		return Id{}, Id{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entryId := NewId()
	self.versions[entryId] = &ThreadVersion{
		Thread: read, EntryId: entryId, Replaces: readReplaces, Joins: threadJoinsOf(body), WriterSidecarId: self.writer, TimeMillis: self.clock.Now().UnixMilli(),
	}
	self.bodies = append(self.bodies, encoded)
	if self.held {
		if self.unsent == nil {
			self.unsent = map[Id]bool{}
		}
		self.unsent[entryId] = true
	}
	return entryId, self.writer, nil
}

// Sends what waits, which every later read then has.
func (self *threadTestLog) flush(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.unsent)
	return ctx.Err()
}
