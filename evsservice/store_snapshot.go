// The snapshot a held store keeps for the device exporting it (§11.12's store row; §11.13.1's export; D-EVS-79): a store
// another device holds is read through its holder's store routes (store_objects.go) as one consistent snapshot, as the
// holder's own export reads it, while writes and deletions go on.
//
//	take    GET /evs/v1/store/objects?snapshot=new takes the store's one export hold (StorageBackend.HoldExport) and
//	        answers its first page, naming the snapshot in Evs-Store-Snapshot and when it was taken in
//	        Evs-Store-Snapshot-Time, in ms. It ends the caller's own earlier snapshot, one a killed export left. While
//	        another device's stands, or the holder's own export runs, it answers 503, which refuses nothing
//	read    every later page and object names it, ?snapshot=<id>, and is what the snapshot froze. A name that is not the
//	        caller's standing snapshot is 404: it ended, or the store's writes outran the hold, and the export runs again
//	        with a new one, writing only what it lacks
//	damaged an object whose header the store's disk doesn't give stands in its page by its key, marked damaged, and the page
//	        goes on after it. ?check=<key> beside the name answers that object's own line once the store has read it whole,
//	        marked where its bytes don't read: the caller asks when an object's body broke off on the way
//	end     StoreSnapshotIdleTimeout after the caller's last answer, at the caller's next snapshot, or with the engine.
//	        What the hold kept aside goes then
//
// Safe for concurrent use.

package evsservice

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A store's frozen objects, as sidecar.StorageExportHold keeps them.
type StoreSnapshotHold interface {
	// The objects under keyPrefix after the key after, at most a page of them, the key the next page starts after, and
	// whether more may follow.
	List(ctx context.Context, keyPrefix string, after string, limit int) (objects []*sidecar.StorageObject, next string, more bool, err error)
	// The object at key, nil for none.
	Stat(ctx context.Context, key string) (*sidecar.StorageObject, error)
	// The object's bytes, checked against its SHA-256 by their end.
	Open(ctx context.Context, object *sidecar.StorageObject) (io.ReadCloser, error)
	// When the hold began.
	Time() time.Time
	// Ends the hold and removes what it kept aside.
	Release()
}

// One device's snapshot.
type evsStoreSnapshot struct {
	id        sidecar.Id
	sidecarId sidecar.Id
	hold      StoreSnapshotHold
	// The answers under way, during which it does not end for idleness, and the wait since the last one.
	useCount int
	stopIdle func() bool
	// When the wait since the last answer ends.
	idleAt time.Time
}

// The engine's snapshot, one at a time as the store's hold is.
type evsStoreSnapshots struct {
	// held across taking a hold, so two devices' first requests take one between them
	takeLock sync.Mutex

	stateLock sync.Mutex
	current   *evsStoreSnapshot
	closed    bool
}

// The engine has ended.
var errStoreSnapshotsClosed = errors.New("evsservice: the store's snapshots have ended")

// Ends the standing snapshot, and takes no other.
func (self *evsStoreSnapshots) close() {
	self.stateLock.Lock()
	self.closed = true
	self.stateLock.Unlock()
	self.end(func(snapshot *evsStoreSnapshot) bool { return true })
}

// Ends the standing snapshot where matches says so.
func (self *evsStoreSnapshots) end(matches func(snapshot *evsStoreSnapshot) bool) {
	ended := func() *evsStoreSnapshot {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		snapshot := self.current
		if snapshot == nil || !matches(snapshot) {
			return nil
		}
		self.current = nil
		if snapshot.stopIdle != nil {
			snapshot.stopIdle()
		}
		return snapshot
	}()
	if ended != nil {
		ended.hold.Release()
	}
}

// Takes a new snapshot for sidecarId, its own earlier one ended.
func (self *EvsEngine) takeStoreSnapshot(ctx context.Context, sidecarId sidecar.Id) (*evsStoreSnapshot, error) {
	snapshots := &self.storeSnapshots
	snapshots.takeLock.Lock()
	defer snapshots.takeLock.Unlock()
	snapshots.end(func(snapshot *evsStoreSnapshot) bool { return snapshot.sidecarId == sidecarId })
	snapshot := &evsStoreSnapshot{sidecarId: sidecarId, useCount: 1}
	if _, err := rand.Read(snapshot.id[:]); err != nil {
		return nil, err
	}
	hold, err := self.deps.StoreHold(ctx)
	if err != nil {
		return nil, err
	}
	snapshot.hold = hold
	kept := func() bool {
		snapshots.stateLock.Lock()
		defer snapshots.stateLock.Unlock()
		if snapshots.closed {
			return false
		}
		snapshots.current = snapshot
		return true
	}()
	if !kept {
		hold.Release()
		return nil, errStoreSnapshotsClosed
	}
	return snapshot, nil
}

// sidecarId's standing snapshot named id, in use until release; nil for none.
func (self *EvsEngine) useStoreSnapshot(sidecarId sidecar.Id, id sidecar.Id) *evsStoreSnapshot {
	snapshots := &self.storeSnapshots
	snapshots.stateLock.Lock()
	defer snapshots.stateLock.Unlock()
	snapshot := snapshots.current
	if snapshot == nil || snapshot.id != id || snapshot.sidecarId != sidecarId {
		return nil
	}
	snapshot.useCount += 1
	if snapshot.stopIdle != nil {
		snapshot.stopIdle()
		snapshot.stopIdle = nil
	}
	return snapshot
}

// Ends one use of snapshot: after the last, it stands StoreSnapshotIdleTimeout more.
func (self *EvsEngine) releaseStoreSnapshot(snapshot *evsStoreSnapshot) {
	snapshots := &self.storeSnapshots
	snapshots.stateLock.Lock()
	defer snapshots.stateLock.Unlock()
	snapshot.useCount -= 1
	if 0 < snapshot.useCount || snapshots.current != snapshot {
		return
	}
	snapshot.idleAt = self.clock.Now().Add(self.settings.StoreSnapshotIdleTimeout)
	snapshot.stopIdle = sidecar.ClockAfterFuncAtAsync(self.clock, snapshot.idleAt, func() {
		// a use since this wait was set has moved idleAt on
		snapshots.end(func(standing *evsStoreSnapshot) bool {
			return standing == snapshot && standing.useCount == 0 && !self.clock.Now().Before(standing.idleAt)
		})
	})
}

// The snapshot request names, in use until release: a new one where it asks for one and new says it may. nil once it
// has answered, and named false for a request that names none.
func (self *EvsEngine) storeSnapshotOf(request *EvsRequest, takesNew bool) (snapshot *evsStoreSnapshot, named bool) {
	query := request.Http.URL.Query()
	if !query.Has(sidecar.EvsStoreSnapshotParameter) {
		return nil, false
	}
	name := query.Get(sidecar.EvsStoreSnapshotParameter)
	if self.deps.StoreHold == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return nil, true
	}
	if name == sidecar.EvsStoreSnapshotNew && takesNew {
		snapshot, err := self.takeStoreSnapshot(request.Ctx, request.SidecarId)
		if err != nil {
			// another export's, or a store whose first hold could not read it: neither refuses the caller
			request.Unavailable(nil)
			return nil, true
		}
		return snapshot, true
	}
	id, err := sidecar.ParseId(name)
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return nil, true
	}
	if snapshot = self.useStoreSnapshot(request.SidecarId, id); snapshot == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	}
	return snapshot, true
}

// What a snapshot's failed read answers: 404 for one the store's writes outran, which goes, and 503 for a store that did
// not answer.
func (self *EvsEngine) refuseStoreSnapshot(request *EvsRequest, snapshot *evsStoreSnapshot, err error) {
	if errors.Is(err, sidecar.ErrStorageExportHoldLost) {
		self.storeSnapshots.end(func(standing *evsStoreSnapshot) bool { return standing == snapshot })
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return
	}
	request.Unavailable(nil)
}

// GET /evs/v1/store/objects?snapshot=: a page of the snapshot's objects after after. False for a request that names no
// snapshot, which it has not answered.
func (self *EvsEngine) serveStoreSnapshotObjects(request *EvsRequest, after string) bool {
	snapshot, named := self.storeSnapshotOf(request, true)
	if snapshot == nil {
		return named
	}
	defer self.releaseStoreSnapshot(snapshot)
	if key := request.Http.URL.Query().Get(sidecar.EvsStoreCheckParameter); key != "" {
		self.checkStoreSnapshotObject(request, snapshot, key)
		return true
	}
	pageCount := min(self.settings.ObjectListPageCount, self.settings.ObjectListMaxCount)
	reply := &protocol.EvsStoreObjectsReply{}
	for more := true; more && len(reply.Objects) < pageCount; {
		objects, next, following, err := sidecar.StoragePageWithUnreadable(snapshot.hold.List(request.Ctx, "", after, pageCount-len(reply.Objects)))
		if err != nil {
			self.refuseStoreSnapshot(request, snapshot, err)
			return true
		}
		for _, object := range objects {
			reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: object.Key, ByteCount: uint64(object.ByteCount), Sha256: object.Sha256, EntryState: object.EntryState, Damaged: object.Damaged})
		}
		if following && next <= after {
			request.Unavailable(nil)
			return true
		}
		after, more = next, following
		reply.After = ""
		if following {
			reply.After = next
		}
	}
	header := request.Writer.Header()
	header.Set(sidecar.EvsStoreSnapshotHeader, hex.EncodeToString(snapshot.id[:]))
	header.Set(sidecar.EvsStoreSnapshotTimeHeader, strconv.FormatInt(snapshot.hold.Time().UnixMilli(), 10))
	request.Reply(reply)
	return true
}

// GET /evs/v1/store/objects?snapshot=&check=<key>: the line of the object at key, damaged where the store's disk doesn't give it
// whole.
func (self *EvsEngine) checkStoreSnapshotObject(request *EvsRequest, snapshot *evsStoreSnapshot, key string) {
	if !evsStoreObjectKeyValid(key, self.settings.StoreObjectKeyMaxByteCount) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	line := &protocol.EvsListedObject{Key: key}
	object, err := snapshot.hold.Stat(request.Ctx, key)
	if err == nil && object == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return
	}
	if err == nil {
		line.ByteCount, line.Sha256, line.EntryState = uint64(object.ByteCount), object.Sha256, object.EntryState
		var body io.ReadCloser
		if body, err = snapshot.hold.Open(request.Ctx, object); err == nil {
			_, err = io.CopyBuffer(struct{ io.Writer }{Writer: io.Discard}, struct{ io.Reader }{Reader: body}, make([]byte, self.settings.ObjectStreamChunkByteCount))
			body.Close()
		}
	}
	if line.Damaged = errors.Is(err, sidecar.ErrStorageDamaged); err != nil && !line.Damaged {
		self.refuseStoreSnapshot(request, snapshot, err)
		return
	}
	request.Reply(&protocol.EvsStoreObjectsReply{Objects: []*protocol.EvsListedObject{line}})
}

// GET /evs/v1/store/object/<key>?snapshot=: the snapshot's object at key. False for a request that names no snapshot,
// which it has not answered.
func (self *EvsEngine) serveStoreSnapshotObject(request *EvsRequest, key string) bool {
	snapshot, named := self.storeSnapshotOf(request, false)
	if snapshot == nil {
		return named
	}
	defer self.releaseStoreSnapshot(snapshot)
	object, err := snapshot.hold.Stat(request.Ctx, key)
	if err != nil {
		self.refuseStoreSnapshot(request, snapshot, err)
		return true
	}
	if object == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return true
	}
	body, err := snapshot.hold.Open(request.Ctx, object)
	if err != nil {
		self.refuseStoreSnapshot(request, snapshot, err)
		return true
	}
	defer body.Close()
	request.ReplyStream(object.ByteCount, body, make([]byte, self.settings.ObjectStreamChunkByteCount))
	return true
}
