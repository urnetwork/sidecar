//go:build !ios_extension

// The store handle (D-CORE-21; DESIGN §5.4's "clients take a transport"; STORAGE-814 T13): the one seam every client of
// a store, evs, gkm and the network's authorization log, takes its endpoint from.
//
//	hosted    Pro and Team (and Community before its limits are read): exactly today's values. evs at
//	          SidecarSettings.EvsUrl and gkm at SidecarSettings.GkmUrl over SidecarApi's transport with ServiceToken,
//	          GrantedServiceToken and ForgetServiceToken; the log is SidecarApi itself at ApiUrl, with its bearer and
//	          DPoP proof as today. Nothing a hosted client sends changes byte for byte.
//	island    Community, where this device holds the store: every endpoint is the device's own storage service in
//	          process (StorageService.Transport with an InProcess peer, storage_current.go) at StorageServiceUrl. No
//	          token is minted or sent and a 401 re-mints nothing (PeerAuthenticated): the service judges the caller by
//	          the peer its stream carries. The api jwt and DPoP proof never reach a store held on a device (I-7).
//	network   Community, where another device holds the store: closed until the dialer lands (storage-socket); the
//	          handle answers ErrStorageStoreUnreachable, never the hosted values, so no content of a Community network
//	          goes to the hosted store.
//
// Current and InUse (D-EVS-80): Current is where the network's content belongs, from StorageMode; InUse is the store
// this device's clients use, which follows Current except while a move this device runs is open (BeginStoreMove), and
// moves at CompleteStoreMove. CurrentStore answers InUse's handle; listeners hear each change of InUse.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"weak"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store the handle reaches that this device cannot reach yet: a Community network store another device holds, until
// the dialer lands, or an island whose service is not open.
var ErrStorageStoreUnreachable = errors.New("storage store unreachable")

// Names one store: where a network's content lives.
type StorageStoreRef struct {
	// hosted, island or network.
	Mode StorageMode
	// The holder's sidecar_id outside hosted; nil for hosted.
	HolderId *Id
	// The genesis chain C_0 of the network's log the store holds, nil where the device has not read it yet. A change
	// of it is a new store: the follower's anchor and authlog/ rebuild.
	GenesisSha256 []byte
	// The holder's config device name, "" for hosted.
	Name string
}

// Whether two refs name the same store.
func (self StorageStoreRef) Equal(other StorageStoreRef) bool {
	if self.Mode != other.Mode || self.Name != other.Name || !bytes.Equal(self.GenesisSha256, other.GenesisSha256) {
		return false
	}
	if (self.HolderId == nil) != (other.HolderId == nil) {
		return false
	}
	return self.HolderId == nil || *self.HolderId == *other.HolderId
}

// A copy that shares no bytes with the ref: its own holder id and genesis.
func (self StorageStoreRef) clone() StorageStoreRef {
	cloned := self
	if self.HolderId != nil {
		id := *self.HolderId
		cloned.HolderId = &id
	}
	cloned.GenesisSha256 = bytes.Clone(self.GenesisSha256)
	return cloned
}

// One service a client reaches: its base url and transport, and on hosted, today's token functions. A
// peer-authenticated endpoint carries no token function: its clients send no Authorization and re-mint nothing on 401.
type StorageEndpoint struct {
	// Absolute, no trailing slash.
	Url       string
	Transport http.RoundTripper
	// nil where PeerAuthenticated.
	Token EvsServiceTokenFunction
	// nil where PeerAuthenticated.
	ForgetToken EvsForgetServiceTokenFunction
	// nil where PeerAuthenticated.
	GrantedToken GkmGrantedServiceTokenFunction
	// The store judges the caller by the peer its stream carries, not by a token.
	PeerAuthenticated bool
}

// The log calls every client of a network's authorization log makes: the follower's reads, a statement's delta, a
// config writer's base and the site-loss upload.
type ConfigLogClient interface {
	ConfigProjectionReader
	ConfigBasePublisher
	ConfigReseedPoster
	PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error)
	PostConfigProjection(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error)
}

var _ ConfigLogClient = (*SidecarApi)(nil)

// One store's endpoints.
type StorageStoreHandle struct {
	ref StorageStoreRef
	evs StorageEndpoint
	gkm StorageEndpoint
	log StorageEndpoint
	// the log's client: SidecarApi on hosted, a StorageLogClient over log's transport otherwise
	logClient ConfigLogClient
	// non-nil for a store this device cannot reach now
	err error
}

// Which store the handle reaches, as a copy.
func (self *StorageStoreHandle) Ref() StorageStoreRef {
	return self.ref.clone()
}

// The endpoint evs clients take: today's url, transport and tokens on hosted, the device's own service on a store it
// holds.
func (self *StorageStoreHandle) Evs() StorageEndpoint {
	return self.evs
}

// The endpoint gkm clients take, on the same rule as Evs's.
func (self *StorageStoreHandle) Gkm() StorageEndpoint {
	return self.gkm
}

// The endpoint of the network's authorization log: api's on hosted, where SidecarApi sends its own bearer and DPoP
// proof, and the device's own service on a store it holds. LogClient answers its client.
func (self *StorageStoreHandle) Log() StorageEndpoint {
	return self.log
}

// The log's client, or ErrStorageStoreUnreachable.
func (self *StorageStoreHandle) LogClient() (ConfigLogClient, error) {
	if self.err != nil {
		return nil, self.err
	}
	if self.logClient == nil {
		return nil, ErrStorageStoreUnreachable
	}
	return self.logClient, nil
}

// nil, or why the store cannot be reached now.
func (self *StorageStoreHandle) Err() error {
	return self.err
}

// The hosted handle: exactly today's values.
func (self *Sidecar) hostedStoreHandle() *StorageStoreHandle {
	handle := &StorageStoreHandle{ref: StorageStoreRef{Mode: StorageModeHosted}}
	if self.sidecarApi == nil {
		handle.err = ErrStorageStoreUnreachable
		return handle
	}
	transport := self.sidecarApi.Transport()
	handle.evs = StorageEndpoint{
		Url: self.settings.EvsUrl, Transport: transport, Token: self.ServiceToken, ForgetToken: self.ForgetServiceToken,
		GrantedToken: self.GrantedServiceToken,
	}
	handle.gkm = StorageEndpoint{
		Url: self.settings.GkmUrl, Transport: transport, Token: self.ServiceToken, ForgetToken: self.ForgetServiceToken,
		GrantedToken: self.GrantedServiceToken,
	}
	// SidecarApi sends its own bearer and DPoP proof, as today
	handle.log = StorageEndpoint{Url: self.settings.ApiUrl, Transport: transport}
	handle.logClient = self.sidecarApi
	return handle
}

// A handle whose store cannot be reached.
func unreachableStoreHandle(ref StorageStoreRef, err error) *StorageStoreHandle {
	if err == nil {
		err = ErrStorageStoreUnreachable
	}
	return &StorageStoreHandle{ref: ref.clone(), err: err}
}

// The island's handle, where this leg runs a storage service (storage_current.go); nil on a leg with none.
var storageIslandStoreHandle func(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle

// The handle for ref: hosted's for hosted, the device's own service for an island this device holds, and an
// unreachable handle for any store this device cannot reach yet.
func (self *Sidecar) StoreHandle(ref StorageStoreRef) *StorageStoreHandle {
	switch ref.Mode {
	case StorageModeHosted, "":
		return self.hostedStoreHandle()
	case StorageModeIsland:
		identity := self.currentIdentity()
		if identity == nil || ref.HolderId == nil || *ref.HolderId != identity.SidecarId || storageIslandStoreHandle == nil {
			return unreachableStoreHandle(ref, nil)
		}
		return storageIslandStoreHandle(self, ref)
	case StorageModeNetwork:
		identity := self.currentIdentity()
		if identity != nil && ref.HolderId != nil && *ref.HolderId == identity.SidecarId && storageIslandStoreHandle != nil {
			// the network store's holder reaches its own service in process, as an island's does
			return storageIslandStoreHandle(self, ref)
		}
		// the dialer to another holder is storage-socket's
		return unreachableStoreHandle(ref, nil)
	default:
		return unreachableStoreHandle(ref, nil)
	}
}

// Where the network's content belongs now, from StorageMode.
func (self *Sidecar) currentStoreRef() StorageStoreRef {
	mode, holderId, name := self.storageModeAndHolder()
	ref := StorageStoreRef{Mode: mode, HolderId: holderId, Name: name}
	if mode == StorageModeHosted {
		ref.HolderId, ref.Name = nil, ""
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	ref.GenesisSha256 = bytes.Clone(tracker.genesisSha256)
	tracker.stateLock.Unlock()
	return ref
}

// The store this device's clients use (InUse, D-EVS-80), after re-reading Current.
func (self *Sidecar) CurrentStore() *StorageStoreHandle {
	return self.StoreHandle(self.RefreshCurrentStore())
}

// The refs Current and InUse, after re-reading Current.
func (self *Sidecar) StorageStoreRefs() (current StorageStoreRef, inUse StorageStoreRef) {
	inUse = self.RefreshCurrentStore()
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	return tracker.current.clone(), inUse
}

// Re-reads Current from StorageMode, moves InUse to it unless a move is open, tells the listeners of a change of
// InUse, and answers InUse. Called at each CurrentStore, and by whatever changes the mode.
func (self *Sidecar) RefreshCurrentStore() StorageStoreRef {
	current := self.currentStoreRef()
	return self.storeTracker().update(&current, nil, false)
}

// Opens a move: InUse stays where it is until CompleteStoreMove, whatever Current becomes (D-EVS-80). A person's
// confirmed act starts a move (storage-moves); nothing here starts one on its own.
func (self *Sidecar) BeginStoreMove() {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	tracker.moving = true
	tracker.stateLock.Unlock()
}

// Ends the open move: InUse becomes Current.
func (self *Sidecar) CompleteStoreMove() StorageStoreRef {
	current := self.currentStoreRef()
	return self.storeTracker().update(&current, nil, true)
}

// Records the genesis chain the device read for the current store; a change is a new store, which the listeners hear.
func (self *Sidecar) SetCurrentStoreGenesis(genesisSha256 []byte) StorageStoreRef {
	current := self.currentStoreRef()
	current.GenesisSha256 = bytes.Clone(genesisSha256)
	return self.storeTracker().update(&current, genesisSha256, false)
}

// Adds a listener of InUse's changes, called outside any lock with the new handle, in order of change. The answer
// removes it.
func (self *Sidecar) AddStoreListener(listener func(*StorageStoreHandle)) func() {
	if listener == nil {
		return func() {}
	}
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	tracker.nextId += 1
	id := tracker.nextId
	tracker.listeners = append(tracker.listeners, storeListenerEntry{id: id, listener: listener})
	return func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.listeners = slices.DeleteFunc(tracker.listeners, func(entry storeListenerEntry) bool { return entry.id == id })
	}
}

// A listener AddStoreListener took, with the id its remove names.
type storeListenerEntry struct {
	id       uint64
	listener func(*StorageStoreHandle)
}

// A Sidecar's Current and InUse (D-EVS-80), the genesis read for the store in use, and the listeners of InUse's
// changes.
type storageStoreTracker struct {
	sidecar weak.Pointer[Sidecar]
	// serializes the listeners' calls, outside stateLock
	notifyLock sync.Mutex

	stateLock     sync.Mutex
	initialized   bool
	current       StorageStoreRef
	inUse         StorageStoreRef
	moving        bool
	genesisSha256 []byte
	nextId        uint64
	listeners     []storeListenerEntry
}

// Sets Current, and genesis where given; completes an open move where complete; tells listeners where InUse changed.
func (self *storageStoreTracker) update(current *StorageStoreRef, genesisSha256 []byte, complete bool) StorageStoreRef {
	self.notifyLock.Lock()
	defer self.notifyLock.Unlock()
	self.stateLock.Lock()
	if genesisSha256 != nil {
		self.genesisSha256 = bytes.Clone(genesisSha256)
	}
	self.current = current.clone()
	if complete {
		self.moving = false
	}
	changed := false
	if !self.initialized {
		self.initialized = true
		self.inUse = self.current.clone()
	} else if !self.moving && !self.inUse.Equal(self.current) {
		self.inUse = self.current.clone()
		changed = true
	}
	inUse := self.inUse.clone()
	listeners := make([]storeListenerEntry, len(self.listeners))
	copy(listeners, self.listeners)
	self.stateLock.Unlock()
	if changed {
		if sidecar := self.sidecar.Value(); sidecar != nil {
			handle := sidecar.StoreHandle(inUse)
			for _, entry := range listeners {
				entry.listener(handle)
			}
		}
	}
	return inUse
}

var (
	storeTrackersLock sync.Mutex
	storeTrackers     = map[weak.Pointer[Sidecar]]*storageStoreTracker{}
)

// This Sidecar's tracker, made at first use and dropped with the Sidecar.
func (self *Sidecar) storeTracker() *storageStoreTracker {
	key := weak.Make(self)
	storeTrackersLock.Lock()
	defer storeTrackersLock.Unlock()
	tracker, ok := storeTrackers[key]
	if !ok {
		tracker = &storageStoreTracker{sidecar: key}
		storeTrackers[key] = tracker
		runtime.AddCleanup(self, func(key weak.Pointer[Sidecar]) {
			storeTrackersLock.Lock()
			delete(storeTrackers, key)
			storeTrackersLock.Unlock()
		}, key)
	}
	return tracker
}

// The log's client of the store this device's clients use: SidecarApi on hosted, as today.
func (self *Sidecar) storeLogClient() (ConfigLogClient, error) {
	return self.CurrentStore().LogClient()
}
