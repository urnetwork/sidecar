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
	// each body as encoded, for the check that nothing reads in the clear
	bodies [][]byte
	// the answer to each filing, where one is refused
	refused error
}

// Has every filing from now on end with err, nil for none.
func (self *threadTestLog) refuse(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused = err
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
		copied := *version
		copied.Thread = version.Thread.Clone()
		versions[entryId] = &copied
	}
	return versions, nil, nil
}

// See threadVersionLog.
func (self *threadTestLog) writerId() Id {
	return self.writer
}

// Round-trip the wire body before assigning this version a fresh entry id.
func (self *threadTestLog) append(ctx context.Context, thread *Thread, replaces *Id, source RecordSource) (Id, Id, error) {
	encoded, err := proto.Marshal(threadBodyOf(thread, replaces))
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
	if self.refused != nil {
		return Id{}, Id{}, self.refused
	}
	entryId := NewId()
	self.versions[entryId] = &ThreadVersion{
		Thread: read, EntryId: entryId, Replaces: readReplaces, WriterSidecarId: self.writer, TimeMillis: self.clock.Now().UnixMilli(),
	}
	self.bodies = append(self.bodies, encoded)
	return entryId, self.writer, nil
}
