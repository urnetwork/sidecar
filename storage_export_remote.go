//go:build !sidecar_http && !ios_extension

// A store another device holds, as an export reads it (D-EVS-79; §11.12's store row; §11.13.1's export): the holder's
// store routes over evs/store, answering from one snapshot the holder keeps for this device while it reads
// (evsservice/store_snapshot.go). The export itself is the holder's own, object for object (storage_export.go): this
// device writes the folder and signs the manifest, and nothing is sealed again.
//
//	who       an Owner's consented device alone (ConfigState.OwnersConsentedDevice): this device refuses itself before it
//	          asks (ErrStorageExportOwner), and the holder judges the same by the store's own log, whatever this one says
//	log       the snapshot's log must hold the newest position this device verified before it asked: a holder whose
//	          store was put back to an earlier day, or that hands over another history, gets no signature on it
//	list      pages of the snapshot's objects by key, the newest StorageExportRemotePageCount of them kept, so the log's
//	          replay, the copy and a resume's checks, each of which goes by key, ask for a page once
//	object    streamed, its length and SHA-256 held to the list's by the end of its body
//	lost      a snapshot the holder ended or could not keep answers 404: ErrStorageExportHoldLost, and the export run
//	          again takes a new one and writes only what the folder lacks
//	damaged   an object whose header the holder's disk doesn't give is in its page by its key alone, and whether one reads there
//	          at all is asked by its key (storage_unreadable.go)
//	away      a holder that does not answer is *EvsHolderOfflineError, as every call to its store is

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This device may not export a store another device holds: an Owner's consented device alone reads one whole.
var ErrStorageExportOwner = errors.New("storage: only an Owner's own consented device exports a store another device holds")

// The routes' templates, for errors.
const (
	storageExportObjectsRoute = "GET /evs/v1/store/objects"
	storageExportObjectRoute  = "GET /evs/v1/store/object/{key}"
)

// One page of the snapshot's list: every object the store has after after, through through, or to the end where last.
type storageExportRemotePage struct {
	after   string
	through string
	last    bool
	objects []*StorageObject
}

// The snapshot another device's store keeps for this one. Safe for concurrent use.
type storageExportRemote struct {
	// the holder's evs as an export calls it: its pages, and its objects under a longer deadline
	http       *evsHttp
	objects    *evsHttp
	settings   *StorageExportSettings
	snapshotId Id
	time       time.Time

	stateLock sync.Mutex
	// the pages asked for last, the newest first
	pages []*storageExportRemotePage
}

// What NewStorageExportRemote reads.
type StorageExportRemoteArgs struct {
	// The holder's evs (StorageStoreHandle.Evs).
	Endpoint StorageEndpoint
	// The export's bounds and the evs client's; nil takes the defaults.
	Settings *StorageExportSettings
	Evs      *EvsSettings
	Clock    Clock
}

// Takes a snapshot of the store behind args.Endpoint, a holder's.
func NewStorageExportRemote(ctx context.Context, args *StorageExportRemoteArgs) (StorageExportFrozen, error) {
	if !args.Endpoint.PeerAuthenticated || args.Endpoint.Transport == nil {
		// a hosted store hands itself to nobody
		return nil, ErrStorageExportIncomplete
	}
	evsSettings := args.Evs
	if evsSettings == nil {
		evsSettings = DefaultEvsSettings()
	}
	settings := storageExportSettingsOrDefault(args.Settings)
	objectSettings := *evsSettings
	objectSettings.RequestTimeout = settings.RemoteObjectTimeout
	self := &storageExportRemote{
		http:     &evsHttp{settings: evsSettings, clock: clockOrReal(args.Clock)},
		objects:  &evsHttp{settings: &objectSettings, clock: clockOrReal(args.Clock)},
		settings: settings,
	}
	self.http.setEndpoint(args.Endpoint)
	self.objects.setEndpoint(args.Endpoint)
	if _, err := self.page(ctx, "", true); err != nil {
		return nil, err
	}
	return self, nil
}

// Asks the holder for the page after after, taking the snapshot where takes says so, and keeps it.
func (self *storageExportRemote) page(ctx context.Context, after string, takes bool) (*storageExportRemotePage, error) {
	query := url.Values{}
	query.Set(EvsStoreSnapshotParameter, EvsStoreSnapshotNew)
	if !takes {
		query.Set(EvsStoreSnapshotParameter, hex.EncodeToString(self.snapshotId[:]))
	}
	if after != "" {
		query.Set("after", after)
	}
	response, err := self.http.send(ctx, &evsCall{
		route: storageExportObjectsRoute, method: http.MethodGet, path: "/evs/v1/store/objects?" + query.Encode(), role: evsScopeRead, retry: !takes,
	})
	if err != nil {
		return nil, storageExportRemoteErr(err, takes)
	}
	defer response.Body.Close()
	body, err := readEvsResponseBody(response.Body, storageExportObjectsRoute, self.http.settings.ReplyMaxByteCount)
	if err != nil {
		return nil, err
	}
	reply := &protocol.EvsStoreObjectsReply{}
	if err := proto.Unmarshal(body, reply); err != nil {
		return nil, fmt.Errorf("%w: %s: a body that does not parse", ErrEvsReplyInvalid, storageExportObjectsRoute)
	}
	snapshotId, err := ParseId(response.Header.Get(EvsStoreSnapshotHeader))
	if err != nil {
		// a holder of an earlier release lists its store as it changes, which no export may be made of
		return nil, fmt.Errorf("%w: the holder keeps no snapshot", ErrStorageExportIncomplete)
	}
	takenMs, err := strconv.ParseInt(response.Header.Get(EvsStoreSnapshotTimeHeader), 10, 64)
	if err != nil || takenMs <= 0 {
		return nil, fmt.Errorf("%w: %s: a snapshot with no time", ErrEvsReplyInvalid, storageExportObjectsRoute)
	}
	if takes {
		self.snapshotId, self.time = snapshotId, time.UnixMilli(takenMs).UTC()
	} else if snapshotId != self.snapshotId {
		return nil, fmt.Errorf("%w: %s: another snapshot's page", ErrEvsReplyInvalid, storageExportObjectsRoute)
	}
	page := &storageExportRemotePage{after: after, through: reply.GetAfter(), last: reply.GetAfter() == ""}
	previous := after
	for _, listed := range reply.GetObjects() {
		if listed.GetKey() <= previous || !listed.GetDamaged() && len(listed.GetSha256()) != sha256.Size || (!page.last && page.through < listed.GetKey()) || int64(listed.GetByteCount()) < 0 {
			return nil, fmt.Errorf("%w: %s: a page out of order", ErrEvsReplyInvalid, storageExportObjectsRoute)
		}
		previous = listed.GetKey()
		page.objects = append(page.objects, &StorageObject{Key: listed.GetKey(), ByteCount: int64(listed.GetByteCount()), Sha256: bytes.Clone(listed.GetSha256()), EntryState: listed.GetEntryState(), Damaged: listed.GetDamaged()})
	}
	if !page.last && page.through <= after {
		return nil, fmt.Errorf("%w: %s: a listing that does not advance", ErrEvsReplyInvalid, storageExportObjectsRoute)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pages = append([]*storageExportRemotePage{page}, self.pages[:min(len(self.pages), self.settings.RemotePageCount-1)]...)
	return page, nil
}

// The page that says what the snapshot has right after after: one kept, or the holder's.
func (self *storageExportRemote) pageAfter(ctx context.Context, after string) (*storageExportRemotePage, error) {
	self.stateLock.Lock()
	for _, page := range self.pages {
		if page.after <= after && (page.last || after < page.through) {
			self.stateLock.Unlock()
			return page, nil
		}
	}
	self.stateLock.Unlock()
	return self.page(ctx, after, false)
}

// See StorageExportObjects. A prefix starts at its own directory's name, which sorts before all it holds.
func (self *storageExportRemote) List(ctx context.Context, keyPrefix string, after string, limit int) (objects []*StorageObject, next string, more bool, err error) {
	if limit <= 0 {
		return nil, "", false, fmt.Errorf("a list limit of %d", limit)
	}
	if directory, isDirectory := strings.CutSuffix(keyPrefix, "/"); isDirectory {
		after = max(after, directory)
	} else if keyPrefix != "" {
		after = max(after, storageExportKeyBefore(keyPrefix))
	}
	page, err := self.pageAfter(ctx, after)
	if err != nil {
		return nil, "", false, err
	}
	objects = []*StorageObject{}
	for _, object := range page.objects {
		switch {
		case object.Key <= after || object.Key < keyPrefix:
		case !strings.HasPrefix(object.Key, keyPrefix):
			// past the prefix: nothing under it follows
			return objects, object.Key, false, nil
		case len(objects) == limit:
			return objects, objects[limit-1].Key, true, nil
		case object.Damaged:
			return objects, object.Key, true, &storageUnreadableError{key: object.Key, err: ErrStorageDamaged}
		default:
			objects = append(objects, object)
		}
	}
	if page.last {
		return objects, after, false, nil
	}
	return objects, page.through, true, nil
}

// A name every key before key sorts under and key does not, among a store's keys, which are printable ASCII with no empty
// segment: a list after it begins at key, or at most a few keys before the longest one.
func storageExportKeyBefore(key string) string {
	last := len(key) - 1
	before := key[last] - 1
	if before == '/' {
		before = '.'
	}
	name := key[:last] + string(rune(before))
	if len(key) < DefaultStorageFormatSettings().KeyMaxByteCount {
		name += "\x7f"
	}
	return name
}

// See StorageExportObjects.
func (self *storageExportRemote) Stat(ctx context.Context, key string) (*StorageObject, error) {
	if _, err := storageKeyPath(key, DefaultStorageFormatSettings()); err != nil {
		return nil, nil
	}
	self.stateLock.Lock()
	var found *storageExportRemotePage
	for _, page := range self.pages {
		if page.after < key && (page.last || key <= page.through) {
			found = page
			break
		}
	}
	self.stateLock.Unlock()
	if found == nil {
		var err error
		if found, err = self.page(ctx, storageExportKeyBefore(key), false); err != nil {
			return nil, err
		}
	}
	for _, object := range found.objects {
		if object.Key == key && object.Damaged {
			return nil, &storageUnreadableError{key: key, err: ErrStorageDamaged}
		}
		if object.Key == key {
			return object, nil
		}
	}
	return nil, nil
}

// See storageObjectChecker: the holder reads it whole before it answers.
func (self *storageExportRemote) Reads(ctx context.Context, key string) (bool, error) {
	query := url.Values{EvsStoreSnapshotParameter: {hex.EncodeToString(self.snapshotId[:])}, EvsStoreCheckParameter: {key}}
	response, err := self.objects.send(ctx, &evsCall{
		route: storageExportObjectsRoute, method: http.MethodGet, path: "/evs/v1/store/objects?" + query.Encode(), role: evsScopeRead, retry: true,
	})
	if err != nil {
		return false, storageExportRemoteErr(err, false)
	}
	defer response.Body.Close()
	body, err := readEvsResponseBody(response.Body, storageExportObjectsRoute, self.http.settings.ReplyMaxByteCount)
	if err != nil {
		return false, err
	}
	reply := &protocol.EvsStoreObjectsReply{}
	if err := proto.Unmarshal(body, reply); err != nil || len(reply.GetObjects()) != 1 || reply.GetObjects()[0].GetKey() != key {
		return false, fmt.Errorf("%w: %s: another answer than about one object", ErrEvsReplyInvalid, storageExportObjectsRoute)
	}
	return !reply.GetObjects()[0].GetDamaged(), nil
}

// See StorageExportObjects.
func (self *storageExportRemote) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	segments := strings.Split(object.Key, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	query := url.Values{EvsStoreSnapshotParameter: {hex.EncodeToString(self.snapshotId[:])}}
	response, err := self.objects.send(ctx, &evsCall{
		route: storageExportObjectRoute, method: http.MethodGet, path: "/evs/v1/store/object/" + strings.Join(segments, "/") + "?" + query.Encode(),
		role: evsScopeRead, retry: true,
	})
	if err != nil {
		return nil, storageExportRemoteErr(err, false)
	}
	return &storageExportRemoteBody{body: response.Body, object: object, hash: sha256.New()}, nil
}

// When the holder took the snapshot, by its clock.
func (self *storageExportRemote) Time() time.Time {
	return self.time
}

// Nothing here: the holder ends the snapshot itself, a while after this device's last request or at its next export.
func (self *storageExportRemote) Release() {}

// An object's body as the holder sends it, held to the list's length and SHA-256 by its end.
type storageExportRemoteBody struct {
	body      io.ReadCloser
	object    *StorageObject
	hash      hash.Hash
	readCount int64
}

// See io.Reader. A body that is not the object's ends in ErrStorageDamaged and never in io.EOF.
func (self *storageExportRemoteBody) Read(p []byte) (int, error) {
	count, err := self.body.Read(p)
	self.hash.Write(p[:count])
	self.readCount += int64(count)
	if self.object.ByteCount < self.readCount ||
		errors.Is(err, io.EOF) && (self.readCount != self.object.ByteCount || !bytes.Equal(self.hash.Sum(nil), self.object.Sha256)) {
		return 0, fmt.Errorf("%w: %s came as other bytes", ErrStorageDamaged, self.object.Key)
	}
	return count, err
}

// Ends the request.
func (self *storageExportRemoteBody) Close() error {
	return self.body.Close()
}

// A holder's refusal as an export's: a device it does not hand the store to, a snapshot that ended, and one it cannot
// take now because another export holds the store. Any other error is the call's own.
func storageExportRemoteErr(err error, takes bool) error {
	refusal, ok := EvsErrorOf(err)
	if !ok {
		return err
	}
	switch {
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE:
		return fmt.Errorf("%w: %w", ErrStorageExportOwner, err)
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND && takes:
		return fmt.Errorf("%w: the holder keeps no snapshot", ErrStorageExportIncomplete)
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND:
		return fmt.Errorf("%w: %w", ErrStorageExportHoldLost, err)
	case refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE && takes:
		return fmt.Errorf("%w, or its holder is still starting: %w", ErrStorageExportHeld, err)
	}
	return err
}

// Takes the snapshot of networkId's store behind args.Endpoint and reads its log, which must hold follows, the newest
// position this device has verified of it: ErrStorageExportInvalid where it does not.
func NewStorageExportRemoteSnapshot(ctx context.Context, networkId Id, follows *bridge.AuthPin, args *StorageExportRemoteArgs) (*StorageExportSnapshot, error) {
	remote, err := NewStorageExportRemote(ctx, args)
	if err != nil {
		return nil, err
	}
	snapshot, err := NewStorageExportSnapshot(ctx, networkId, remote, args.Settings)
	if err != nil {
		return nil, err
	}
	if !snapshot.state.OnChain(follows) {
		return nil, fmt.Errorf("%w: the holder's log, at %d, is not the one this device follows, at %d", ErrStorageExportInvalid, snapshot.tip.GetVersion(), follows.GetVersion())
	}
	return snapshot, nil
}

// The snapshot of the network's store that this device's export reads from its holder, where another device holds it.
func (self *Sidecar) remoteExportSnapshot(ctx context.Context) (*StorageExportSnapshot, error) {
	identity := self.currentIdentity()
	follower := self.ConfigFollower()
	if identity == nil || follower == nil || follower.Client() == nil {
		return nil, ErrStorageExportIncomplete
	}
	handle := self.CurrentStore()
	ref := handle.Ref()
	if ref.Mode != StorageModeNetwork || ref.HolderId == nil || *ref.HolderId == identity.SidecarId {
		return nil, ErrStorageExportIncomplete
	}
	if err := handle.Err(); err != nil {
		return nil, err
	}
	state := follower.Client().State()
	if state == nil || state.NetworkId() != identity.NetworkId || !state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now()) {
		return nil, ErrStorageExportOwner
	}
	return NewStorageExportRemoteSnapshot(ctx, identity.NetworkId, state.Pin(), &StorageExportRemoteArgs{
		Endpoint: handle.Evs(), Evs: self.settings.Evs, Clock: self.clock,
	})
}
