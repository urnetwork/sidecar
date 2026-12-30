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
//	network   Community, where another device holds the store: every endpoint rides evs/store streams to the holder
//	          (storage_current_remote.go), with no token, the holder judging the stream's Hello. A leg with no dialer,
//	          and a store whose Genesis this device cannot name, answer ErrStorageStoreUnreachable, never the hosted
//	          values, so no content of a Community network goes to the hosted store.
//
// Current and InUse (D-EVS-80): Current is where the network's content belongs, from StorageMode; InUse is the store
// this device's clients use. InUse moves to another store only at a join (CompleteStoreJoin), at the completion of a
// move this device runs (BeginStoreMove, CompleteStoreMove), or where a 409 MOVED or local_store_moved is followed to
// the store Current names (FollowStoreMoved): a re-read of Current alone never moves it between stores, and what a
// refresh may still change is storage_current_switch.go's. CurrentStore answers InUse's handle; listeners hear each
// change of InUse.
//
// A transport to a store a device holds carries that store's hints beside its routes (StorageHintSource), which the
// evs component feeds into its generation's push feed.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"weak"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store the handle names that this device cannot reach: a network store another device holds on a leg with no
// dialer or under no Genesis this device can name, another device's island, or an island whose service is not open.
// A holder that is away is not this: its handle stands, and its calls answer *EvsHolderOfflineError.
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

// A copy that shares nothing with self.
func (self StorageStoreRef) clone() StorageStoreRef {
	cloned := self
	if self.HolderId != nil {
		id := *self.HolderId
		cloned.HolderId = &id
	}
	cloned.GenesisSha256 = bytes.Clone(self.GenesisSha256)
	return cloned
}

// A store's hints stream as its transport carries it (§9.9's kind 2; §6.8's Local stores): the transport of a store a
// device holds, this device's own service in process or another holder over evs/store, answers it, and the evs
// component feeds its generation's push feed from it (evs_component.go), where gkm's hints and every other subscriber
// hear the holder's hints as they hear the resident's. The hosted transport is none: hosted hints are api's.
type StorageHintSource interface {
	// The holder whose stream the hints come from.
	HintHolderId() Id
	// Keeps one hints stream to the holder open into lane, reopening it as it is lost, until ctx ends or stop, which
	// waits for the stream to close. opened, nil for none, runs as each stream's reset completes, where the device
	// re-creates its leases (StorageHintDialerArgs.Opened); it must not block.
	FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (stop func(), err error)
}

// A storageFollowingTransport that gives the hints of the store followed.
type storageFollowingHints interface {
	storageFollowingTransport
	// The hints stream of the store left, whose holder alone hears of a push to a repo still there; nil while no move is
	// followed. changed closes as a move begins or ends to be followed.
	leftHints() (source StorageHintSource, changed <-chan struct{})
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
	// Optional observer for typed move refusals from the active store.
	observeStoreMove func(error)
	// The repos of this store that are with the hosted store by now, nil for a store that none leaves.
	repoRoute storageRepoRoute
	// Optional observer of the repos the active store refused a push of as stopped for a move.
	observeStoreStop func(repoId Id)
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
	// Nonzero for a handle bound to an active selection.
	selection uint64
	// the log's client: SidecarApi on hosted, a StorageLogClient over log's transport otherwise
	logClient ConfigLogClient
	// What of the store in use is with the hosted store by now: nil for the hosted store, and for a handle to a store
	// that isn't the one in use, whose calls all stay there.
	hosted *storageHostedRepos
	// the hosted store's log client, where hosted is set
	hostedLog ConfigLogClient
	// non-nil for a store this device cannot reach now
	err error
}

// The store the handle reaches.
func (self *StorageStoreHandle) Ref() StorageStoreRef {
	return self.ref.clone()
}

// Where the store's evs routes are reached.
func (self *StorageStoreHandle) Evs() StorageEndpoint {
	return self.evs
}

// Where the store's gkm routes are reached.
func (self *StorageStoreHandle) Gkm() StorageEndpoint {
	return self.gkm
}

// Where the store's authorization log is reached.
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
	if self.hosted != nil && self.hosted.follows() && self.hosted.hasLog() {
		return &storageHostedLogClient{log: self.hostedLog, hosted: self.hosted}, nil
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

// The handle to a network store another device holds, where this leg dials evs/store (storage_current_remote.go);
// nil on a leg with no dialer, whose handle stays unreachable.
var storageRemoteStoreHandle func(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle

// Puts the store that this device left behind the routes of the hosted handle its clients use, while that store moves up
// (storage_follow.go); nil on a leg that dials no holder.
var storageFollowedHandle func(sidecar *Sidecar, handle *StorageStoreHandle)

// Tells the storage join that this device's clients left a network store for the hosted one (storage_follow.go).
var storageStoreLeft func(sidecar *Sidecar)

// Whether the island in use, becoming the network's store in place, is another device's to take over, or was and is this
// device's own since (storage_give_island.go); nil on a leg that holds none.
var storageIslandGiven func(sidecar *Sidecar) (given bool, taken bool)

// The handle for ref: hosted's for hosted, the device's own service for a store this device holds, the holder's
// evs/store for a network store another device holds, and an unreachable handle for any store this device cannot
// reach: another device's island, which admits no other member device's storage calls (§11.13.1's caller row), and
// any store on a leg that neither serves nor dials one.
func (self *Sidecar) StoreHandle(ref StorageStoreRef) *StorageStoreHandle {
	switch ref.Mode {
	case StorageModeHosted, "":
		handle := self.hostedStoreHandle()
		handle.ref.GenesisSha256 = bytes.Clone(ref.GenesisSha256)
		return handle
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
		if identity == nil || ref.HolderId == nil || storageRemoteStoreHandle == nil {
			return unreachableStoreHandle(ref, nil)
		}
		return storageRemoteStoreHandle(self, ref)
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
	ref, err := self.refreshCurrentStore()
	if err != nil {
		return unreachableStoreHandle(ref, err)
	}
	return self.activeStoreHandle(ref)
}

// Binds the active handle's move observer to its selection. Explicit handles for other stores do not change InUse.
func (self *Sidecar) activeStoreHandle(ref StorageStoreRef) *StorageStoreHandle {
	handle := self.StoreHandle(ref)
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	active := tracker.initialized && tracker.inUse.Equal(ref)
	selection := tracker.selection
	tracker.stateLock.Unlock()
	if active {
		handle.selection = selection
	}
	if active && handle.Err() == nil {
		// also before the follower runs: its own first read, at a start in the middle of a move, asks for the settings
		if hosted := self.hostedStoreHandle(); !storageRefHosted(ref) && hosted.Err() == nil {
			handle.hosted, handle.hostedLog = self.hostedRepos(), hosted.logClient
			handle.evs.repoRoute, handle.gkm.repoRoute = handle.hosted, handle.hosted
		}
		observe := func(err error) {
			if handle.hosted != nil && handle.hosted.follows() && handle.hosted.heard(err) {
				return
			}
			claim, ok := StorageMoveClaimOf(err)
			if !ok {
				return
			}
			if sidecar := tracker.sidecar.Value(); sidecar != nil {
				_, _ = sidecar.followStoreMoved(&selection, claim)
			}
		}
		handle.evs.observeStoreMove = observe
		if storageRefHosted(ref) {
			handle.evs.observeStoreStop = func(repoId Id) {
				if sidecar := tracker.sidecar.Value(); sidecar != nil {
					sidecar.noteHostedRepoStopped(repoId)
				}
			}
		}
		if log, ok := handle.logClient.(*StorageLogClient); ok {
			log.observeStoreMove = observe
		}
	}
	if active && storageFollowedHandle != nil && storageRefHosted(ref) {
		storageFollowedHandle(self, handle)
	}
	return handle
}

// Keeps, where repoId is the config repo, that the hosted store refused a push of it as stopped for a move, which a
// hand-back of the log that never ended leaves so (storage_log_handback.go).
func (self *Sidecar) noteHostedRepoStopped(repoId Id) {
	state, err := self.verifiedConfigState()
	if err != nil || !bytes.Equal(state.Genesis().GetConfigRepoId(), repoId.Bytes()) {
		return
	}
	self.setHostedConfigStopped(true)
}

// Keeps whether the hosted config repo refused a push of this device's as stopped.
func (self *Sidecar) setHostedConfigStopped(stopped bool) {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	tracker.hostedConfigStopped = stopped
}

// The refs Current and InUse, after re-reading Current.
func (self *Sidecar) StorageStoreRefs() (current StorageStoreRef, inUse StorageStoreRef) {
	self.RefreshCurrentStore()
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	return tracker.current.clone(), tracker.inUse.clone()
}

// The mode of the store that this device's clients use, and whether this device holds it. Where the plan made the hosted store
// current, that is the one the network used before, until a move took what is in it.
func (self *Sidecar) ownStoreInUse() (mode StorageMode, own bool, err error) {
	mode, holderId, _ := self.storageModeAndHolder()
	deviceId := self.committedDeviceId()
	if mode == StorageModeHosted {
		inUse, err := self.refreshCurrentStore()
		if err != nil {
			return mode, false, err
		}
		if deviceId == nil || inUse.HolderId == nil || *inUse.HolderId != *deviceId {
			return mode, false, nil
		}
		mode, holderId = inUse.Mode, inUse.HolderId
	}
	switch mode {
	case StorageModeIsland:
		return mode, true, nil
	case StorageModeNetwork:
		return mode, deviceId != nil && holderId != nil && *holderId == *deviceId, nil
	}
	return mode, false, nil
}

// This device's id in its network. The store opens at a start before the run loop reads the keychain's identity, so until
// then it is the id that sidecar.json committed with that identity: without it a device whose plan had changed didn't open
// the store that still holds its files before api answered, and offline not at all. nil where that id is about to be
// replaced: a start over that waits, or a machine that was restored.
func (self *Sidecar) committedDeviceId() *Id {
	if identity := self.currentIdentity(); identity != nil {
		return &identity.SidecarId
	}
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil || self.instance.startOverPending(*networkId) || self.instance.networkRestored(networkId) {
		return nil
	}
	record, recorded := self.networkRecordOf(*networkId)
	if !recorded || record.SidecarId == (Id{}) {
		return nil
	}
	return &record.SidecarId
}

// Whether the mode is known: api answered the limits, or storage.state kept the last answer's mode. Until then
// StorageMode reads hosted for want of an answer, which says nothing of where the network's content is.
func (self *Sidecar) storageModeKnown() bool {
	if _, ok := self.StorageLimits(); ok {
		return true
	}
	record, err := self.storageStateRecord()
	return err == nil && record.LastMode != ""
}

// Re-reads Current from StorageMode, tells the listeners of a change of InUse, and answers InUse. InUse stays on its
// store whatever Current became, but for what a refresh alone may change (storageRefreshMoves): the first read, the
// first known mode, and a new name, mode or Genesis of the same holder. Called at each CurrentStore, and by whatever
// changes the mode.
func (self *Sidecar) RefreshCurrentStore() StorageStoreRef {
	ref, err := self.refreshCurrentStore()
	if err != nil {
		self.log.Warningf("[storage]the store selection was not kept: %s", err)
	}
	return ref
}

// Reads Current and returns a durable selection error before a client opens a store.
func (self *Sidecar) refreshCurrentStore() (StorageStoreRef, error) {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	// known is read first: an answer that lands between the two reads leaves InUse provisional one refresh longer
	known := self.storageModeKnown()
	current := self.currentStoreRef()
	inUse, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known)
	return inUse, err
}

// Opens a move: InUse stays where it is until CompleteStoreMove, whatever Current becomes (D-EVS-80). A person's
// confirmed act starts a move (storage-moves); nothing here starts one on its own.
func (self *Sidecar) BeginStoreMove() {
	if err := self.BeginStoreMoveDurably(); err != nil {
		self.log.Warningf("[storage]the open move was not kept: %s", err)
	}
}

// Records the open migration before the caller changes the source or destination. Retries and restarts retain it.
func (self *Sidecar) BeginStoreMoveDurably() error {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	record, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if !record.StoreMoveOpen {
		known := self.storageModeKnown()
		current := self.currentStoreRef()
		inUse, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known)
		if err != nil {
			return err
		}
		kept := storageStateStoreRef(inUse)
		if !known || !kept.valid() {
			return ErrStorageStoreUnreachable
		}
		if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.StoreInUse = &kept
			record.StoreMoveOpen = true
		}); err != nil {
			return err
		}
	}
	tracker.stateLock.Lock()
	tracker.moving = true
	tracker.stateLock.Unlock()
	return nil
}

// Ends the open move: InUse becomes Current.
func (self *Sidecar) CompleteStoreMove() StorageStoreRef {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	known := self.storageModeKnown()
	current := self.currentStoreRef()
	inUse, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchComplete, known)
	if err != nil {
		self.log.Warningf("[storage]the completed move was not kept: %s", err)
	}
	return inUse
}

// Records the genesis chain the device read from the log of the store its clients use, which the follower reads
// through CurrentStore; a change is a new store, which the listeners hear. Where Current names that store the
// Genesis is Current's too. Where Current names another store, as while a move or a join waits, the Genesis is the
// store in use's alone: Current keeps the one its own join or read gave it (storageSwitchGenesis).
func (self *Sidecar) SetCurrentStoreGenesis(genesisSha256 []byte) StorageStoreRef {
	inUse, err := self.setCurrentStoreGenesis(genesisSha256, nil, false)
	if err != nil {
		self.log.Warningf("[storage]the store Genesis was not kept: %s", err)
	}
	return inUse
}

// Commits a verified Genesis only for the active selection that obtained it. A hosted anchor probe also requires
// the tier still to name hosted storage and no open move.
func (self *Sidecar) setCurrentStoreGenesis(genesisSha256 []byte, source *StorageStoreHandle, requireHosted bool) (StorageStoreRef, error) {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	known := self.storageModeKnown()
	current := self.currentStoreRef()
	if source != nil {
		inUse, active := tracker.activeSelection(source.selection, requireHosted)
		if !active || (requireHosted && (!known || !storageRefHosted(current) || !storageRefHosted(inUse))) {
			return inUse, ErrStorageMoveUnnamed
		}
	}
	inUse, _, err := tracker.moveWithNotifyLock(&current, genesisSha256, storageSwitchGenesis, known)
	return inUse, err
}

// Allows a Genesis probe only to the hosted store currently selected under a paid tier.
func (self *Sidecar) allowsHostedAnchorProbe(source *StorageStoreHandle) bool {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	inUse, active := tracker.activeSelection(source.selection, true)
	return active && storageRefHosted(inUse) && self.storageModeKnown() && storageRefHosted(self.currentStoreRef())
}

// The store and enrollment that a first-use Genesis read must still belong to when it finishes.
type storageFirstUse struct {
	handle   *StorageStoreHandle
	identity *SidecarIdentity
	secrets  SidecarSecrets
	// For an island this device begins of its own (storage_leave.go), nil for a first use at enrollment: keeps the anchor
	// of its Genesis, whose first head the bootstrap leaves in head, and the enrollment's own stays the first store's.
	keepAnchor func(genesisSha256 []byte, head *bridge.AuthPin) error
	head       *bridge.AuthPin
}

// Binds the check to the original enrollment's keychain before issuing the network read.
func (self *Sidecar) firstUseStore(networkId Id) (*storageFirstUse, error) {
	identity := self.currentIdentity()
	if self.instance == nil || identity == nil || identity.NetworkId != networkId {
		return nil, ErrSidecarNoIdentity
	}
	return &storageFirstUse{handle: self.CurrentStore(), identity: identity,
		secrets: self.instance.secrets(networkId, sidecarCoreSecretsNamespace)}, nil
}

// Checks the store and enrollment that served the verified Genesis before persisting its anchor.
func (self *Sidecar) trustFirstUseAtStore(source *storageFirstUse, genesisSha256 []byte, clearDraft func() error) error {
	// Logout may be waiting for this work item to finish while it holds enrollLock.
	if !self.enrollLock.TryLock() {
		return ErrSidecarNoIdentity
	}
	defer self.enrollLock.Unlock()

	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	enrolled := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		current, expected := self.identity, source.identity
		return !self.closed && self.networkId != nil && *self.networkId == expected.NetworkId && current != nil &&
			current.NetworkId == expected.NetworkId && current.SidecarId == expected.SidecarId &&
			current.ClientId == expected.ClientId && current.Generation == expected.Generation
	}()
	if !enrolled {
		return ErrSidecarNoIdentity
	}
	known := self.storageModeKnown()
	current := self.currentStoreRef()
	if _, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known); err != nil {
		return err
	}
	selected, active := tracker.activeSelection(source.handle.selection, false)
	if !active {
		return fmt.Errorf("%w: the first-use store selection changed", ErrStorageMoveUnnamed)
	}
	if len(selected.GenesisSha256) != 0 && !bytes.Equal(selected.GenesisSha256, genesisSha256) {
		return ErrSidecarAnchorMismatch
	}
	if source.keepAnchor != nil {
		if selected.Mode != StorageModeIsland {
			return ErrStorageMoveUnnamed
		}
		// before the store in use says so, so a start that finds the Genesis finds its anchor
		if err := source.keepAnchor(genesisSha256, source.head); err != nil {
			return err
		}
	}
	if selected.Mode == StorageModeIsland && len(selected.GenesisSha256) == 0 {
		if _, _, err := tracker.moveWithNotifyLock(&current, genesisSha256, storageSwitchGenesis, known); err != nil {
			return err
		}
	}
	if clearDraft != nil {
		if err := clearDraft(); err != nil {
			return err
		}
	}
	if source.keepAnchor != nil {
		return nil
	}
	return trustFirstUseInSecrets(source.secrets, genesisSha256)
}

// Tells the listeners of the store in use again, once the service on this device that holds it opened. One told of the
// store before that got a handle it couldn't reach, and stayed where it was; one that has the transport of a service
// closed since takes this one's. Nothing where the store in use isn't this device's.
func (self *Sidecar) ownStoreOpened() {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	tracker.stateLock.Lock()
	selection := tracker.selection
	listeners := slices.Clone(tracker.listeners)
	tracker.stateLock.Unlock()
	known := self.storageModeKnown()
	current := self.currentStoreRef()
	inUse, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known)
	if err != nil {
		self.log.Warningf("[storage]the store selection was not kept: %s", err)
		return
	}
	identity := self.currentIdentity()
	if identity == nil || storageRefHosted(inUse) || inUse.HolderId == nil || *inUse.HolderId != identity.SidecarId {
		return
	}
	handle := self.activeStoreHandle(inUse)
	if handle.Err() != nil || handle.selection != selection {
		// closed again, or a change of InUse, which the listeners heard with the open service
		return
	}
	for _, entry := range listeners {
		entry.listener(handle)
	}
}

// Adds a listener of InUse's changes, called outside any lock with the new handle, in order of change, and again as
// the service that holds InUse on this device opens. The answer removes it.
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

// One listener of InUse's changes, by the id its removal names.
type storeListenerEntry struct {
	id       uint64
	listener func(*StorageStoreHandle)
}

// A store this Sidecar dials, as its tracker keeps it (storage_current_remote.go's): its link, its streams and its
// hints stream live until InUse names another store or the Sidecar closes.
type storageRemote interface {
	// Whether ref names the store this dials: its holder and its Genesis.
	serves(ref StorageStoreRef) bool
	// Ends the link, its idle streams and its hints. Safe to call again.
	close()
}

// A Sidecar's Current and InUse (D-EVS-80), the Genesis read for the store in use, the listeners of its changes,
// and the remote stores it dials.
type storageStoreTracker struct {
	sidecar weak.Pointer[Sidecar]
	// serializes the listeners' calls, outside stateLock
	notifyLock sync.Mutex

	stateLock   sync.Mutex
	initialized bool
	current     StorageStoreRef
	inUse       StorageStoreRef
	// Identifies the selection that issued a request, even if a later selection returns to the same ref.
	selection uint64
	// InUse was taken while the mode was not known, so the first known Current replaces it (storageRefreshMoves)
	provisional   bool
	moving        bool
	genesisSha256 []byte
	nextId        uint64
	listeners     []storeListenerEntry
	// hears that what InUse is became known, and each change of it after; the session component's (session_component.go)
	knownListener func()
	// the remote stores dialed, at most one per store
	remotes []storageRemote
	// the remote stores' status source is registered on the Sidecar, once for its life
	remoteStatus bool
	// what of the store in use is with the hosted store, made at first use
	hostedRepos *storageHostedRepos
	// a test's dial of a holder in place of the socket's, nil for the socket's: storage_current_remote.go's
	// storageRemoteDial, untyped here since this file also builds on the legs that dial no store
	remoteDial any
	// the hosted config repo refused a push of this device's as stopped for a move, until the claim that may have left it so
	// was looked for (storage_log_handback.go)
	hostedConfigStopped bool
	// what this process knows of the move it followed to the hosted store: storage_follow.go's storageFollow, untyped for the
	// same reason
	follow any
}

// What a tracker's follow is told as a store is left in the middle of its move, one it knew from an earlier move among them.
type storageStoreFollower interface {
	beginAgain()
}

// The selected reference, with whether its generation matches the originating request.
func (self *storageStoreTracker) activeSelection(selection uint64, requireIdle bool) (StorageStoreRef, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.inUse.clone(), selection != 0 && self.initialized && self.selection == selection &&
		(!requireIdle || !self.moving)
}

// Sets Current, and genesis where given; completes an open move where complete; tells listeners where InUse changed.
// Current is taken as known.
func (self *storageStoreTracker) update(current *StorageStoreRef, genesisSha256 []byte, complete bool) StorageStoreRef {
	reason := storageSwitchRefresh
	if complete {
		reason = storageSwitchComplete
	}
	inUse, _, _ := self.move(current, genesisSha256, reason, true)
	return inUse
}

// Sets Current, and its Genesis where one is given, and moves InUse to it where reason allows
// (storage_current_switch.go's rules): tells the listeners where InUse changed, closes the remote stores InUse no
// longer names, and answers InUse with whether it is Current now. An open move refuses a named switch without
// updating either ref. current is Current as currentStoreRef read it, under the Genesis kept so far. known is whether
// the mode Current was read from is known (storageModeKnown). A confirmed selection is kept durably before it takes
// effect. On a restart the last use and the latest known network destination can differ.
func (self *storageStoreTracker) move(current *StorageStoreRef, genesisSha256 []byte, reason storageSwitchReason, known bool) (StorageStoreRef, bool, error) {
	self.notifyLock.Lock()
	defer self.notifyLock.Unlock()
	return self.moveWithNotifyLock(current, genesisSha256, reason, known)
}

// Applies a selection while publication is serialized with its caller's source and destination checks.
func (self *storageStoreTracker) moveWithNotifyLock(current *StorageStoreRef, genesisSha256 []byte, reason storageSwitchReason, known bool) (StorageStoreRef, bool, error) {
	// before stateLock, which the log's own callbacks take
	given, taken := false, false
	if current.Mode == StorageModeNetwork && storageIslandGiven != nil {
		given, taken = storageIslandGiven(self.sidecar.Value())
	}
	self.stateLock.Lock()
	sidecar := self.sidecar.Value()
	initialized, previous, wasProvisional := self.initialized, self.inUse, self.provisional
	wasMoving := self.moving
	nextCurrent := current.clone()
	nextGenesis := self.genesisSha256
	if !initialized && sidecar != nil {
		record, err := sidecar.storageStateRecord()
		if err != nil && !errors.Is(err, errStorageStateNoNetwork) {
			self.stateLock.Unlock()
			return previous.clone(), false, err
		}
		if record != nil && record.StoreMoveOpen {
			wasMoving = true
		}
		if record != nil && record.StoreInUse != nil {
			initialized = true
			previous = StorageStoreRef(*record.StoreInUse)
			if storageSameStore(previous, nextCurrent) {
				nextGenesis = bytes.Clone(previous.GenesisSha256)
				nextCurrent.GenesisSha256 = nextGenesis
			}
		}
	}
	if wasMoving && reason == storageSwitchNamed {
		self.stateLock.Unlock()
		return previous.clone(), false, nil
	}
	if wasMoving && reason == storageSwitchComplete && !known {
		self.stateLock.Unlock()
		return previous.clone(), false, ErrStorageMoveUnnamed
	}
	// Current can come back to the sealed network store, or to this device's island, after startup resolves its holder.
	// That refresh has no new Genesis and must keep the selected store's verified digest, which names its directory.
	if initialized && reason == storageSwitchRefresh && genesisSha256 == nil &&
		previous.Mode == nextCurrent.Mode && (previous.Mode == StorageModeNetwork || previous.Mode == StorageModeIsland) &&
		storageSameStore(previous, nextCurrent) && len(nextCurrent.GenesisSha256) == 0 &&
		len(previous.GenesisSha256) == sha256.Size {
		nextGenesis = bytes.Clone(previous.GenesisSha256)
		nextCurrent.GenesisSha256 = nextGenesis
	}
	// the Genesis the follower read is the store in use's: Current's only where Current names that store
	inUseAlone := false
	if reason == storageSwitchGenesis {
		reason = storageSwitchRefresh
		inUseAlone = initialized && !storageSameStore(previous, nextCurrent)
	}
	if genesisSha256 != nil && !inUseAlone {
		nextGenesis = bytes.Clone(genesisSha256)
		nextCurrent.GenesisSha256 = nextGenesis
	}
	moving := wasMoving && reason != storageSwitchComplete
	inUse, provisional := previous, wasProvisional
	switch {
	case !initialized:
		inUse, provisional = nextCurrent, !known
	case previous.Equal(nextCurrent):
		provisional = wasProvisional && !known
	case storageSwitchAllowed(previous, nextCurrent, reason, moving, wasProvisional):
		inUse, provisional = nextCurrent, !known
	case inUseAlone && genesisSha256 != nil:
		// The follower read the store in use's own Genesis while Current already named another store.
		inUse.GenesisSha256 = bytes.Clone(genesisSha256)
	}
	changed := initialized && !inUse.Equal(previous)
	moved := changed && !storageSameStore(previous, inUse)
	followed, movedUp := storageStoreLeftFor(sidecar, previous, inUse, reason)
	if moved && !wasProvisional && sidecar != nil &&
		(storageRefHosted(previous) || storageRefHosted(inUse) || self.hostedReposWithLock().goesOnward()) {
		// what this device knew of a move up says nothing of the store it uses from now on: a storage that came home, from
		// our servers or while this device still used the one it had gone from, would read its log and its repos there
		// still. Before the record, so no start has the one without the other
		self.hostedReposWithLock().clear()
	}
	kept := storageStateStoreRef(inUse)
	keepSelection := !provisional && (changed || !initialized || wasProvisional) && kept.valid()
	if sidecar != nil && (keepSelection || wasMoving != moving || taken) {
		err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			if keepSelection {
				// the island this device begins has its Genesis: its directory goes by it from here on (storage_leave.go)
				if begun := record.ownStoreBegun(); begun != nil && inUse.Mode == StorageModeIsland &&
					storageSameStore(previous, inUse) && len(previous.GenesisSha256) == 0 && len(kept.GenesisSha256) == sha256.Size {
					begun.GenesisSha256 = bytes.Clone(kept.GenesisSha256)
				}
				record.StoreInUse = &kept
				record.noteIslandGiven(storageStateStoreRef(previous), kept, given)
			}
			if keepSelection && moved {
				record.StoreFollowed, record.StoreMovedUp = followed, movedUp
				record.StoreFollowOver, record.StoreFollowedHeardMs = nil, 0
				if identity := sidecar.currentIdentity(); identity != nil {
					record.noteStoreLeft(storageStateStoreRef(previous.clone()), kept, identity.SidecarId, sidecar.clock.Now())
				}
				record.NetworkStoreUsed = nil
				if previous.Mode == StorageModeNetwork && storageRefHosted(inUse) {
					used := true
					record.NetworkStoreUsed = &used
				}
				if followed != nil {
					record.StoreFollowedHeardMs = sidecar.clock.Now().UnixMilli()
				}
			}
			if taken {
				record.IslandGiven = false
			}
			record.StoreMoveOpen = moving
			if !moving {
				if arrived := record.StoreArriving; arrived != nil && storageSameStore(StorageStoreRef(*arrived), inUse) {
					record.StoreLeft = false
				}
				record.StoreArriving = nil
				if home := record.StoreHome; home != nil && storageSameStore(StorageStoreRef(*home), inUse) {
					// the person's move has come to its end
					record.StoreHome = nil
				}
			}
		})
		if err != nil && !errors.Is(err, errStorageStateNoNetwork) {
			self.stateLock.Unlock()
			return previous.clone(), false, err
		}
	}
	becameKnown := !provisional && (changed || !self.initialized || self.provisional)
	knownListener := self.knownListener
	if !self.initialized || changed {
		self.selection += 1
	}
	self.initialized = true
	self.current = nextCurrent
	self.inUse = inUse.clone()
	self.genesisSha256 = nextGenesis
	self.moving = moving
	self.provisional = provisional
	inUse = self.inUse.clone()
	if follow, ok := self.follow.(storageStoreFollower); ok && followed != nil {
		follow.beginAgain()
	}
	if storageStoreLeft != nil && (followed != nil || movedUp != nil) {
		defer storageStoreLeft(sidecar)
	}
	atCurrent := self.inUse.Equal(self.current)
	listeners := make([]storeListenerEntry, len(self.listeners))
	copy(listeners, self.listeners)
	closing := []storageRemote{}
	if changed {
		kept := self.remotes[:0:0]
		for _, remote := range self.remotes {
			if remote.serves(inUse) {
				kept = append(kept, remote)
			} else {
				closing = append(closing, remote)
			}
		}
		self.remotes = kept
	}
	self.stateLock.Unlock()
	if changed {
		if sidecar != nil {
			handle := sidecar.activeStoreHandle(inUse)
			for _, entry := range listeners {
				entry.listener(handle)
			}
		}
		// after the listeners swapped their clients to the new store
		for _, remote := range closing {
			remote.close()
		}
	}
	if becameKnown && knownListener != nil {
		knownListener()
	}
	return inUse, atCurrent, nil
}

// What is kept of the network store a switch to the hosted one leaves: followed where another device holds it, whose move
// goes on, and movedUp where this device held it and has moved it whole. Neither for any other switch.
func storageStoreLeftFor(sidecar *Sidecar, previous StorageStoreRef, inUse StorageStoreRef, reason storageSwitchReason) (followed *storageStateStoreRef, movedUp *storageStateMovedUp) {
	left := storageStateStoreRef(previous.clone())
	if sidecar == nil || previous.Mode != StorageModeNetwork || !storageRefHosted(inUse) || !left.valid() {
		return nil, nil
	}
	identity := sidecar.currentIdentity()
	switch {
	case identity == nil:
		return nil, nil
	case *left.HolderId != identity.SidecarId:
		return &left, nil
	case reason == storageSwitchComplete && len(left.GenesisSha256) == sha256.Size:
		return nil, &storageStateMovedUp{Store: left, TimeMs: sidecar.clock.Now().UnixMilli()}
	}
	return nil, nil
}

// Closes the remote stores that are neither in use nor followed.
func (self *storageStoreTracker) closeStoresLeft() {
	closing := []storageRemote{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept := self.remotes[:0:0]
		for _, remote := range self.remotes {
			if remote.serves(self.inUse) {
				kept = append(kept, remote)
			} else {
				closing = append(closing, remote)
			}
		}
		self.remotes = kept
	}()
	for _, remote := range closing {
		remote.close()
	}
}

// Whether InUse was read while no tier was known, so the next read may be the first that knows it.
func (self *storageStoreTracker) isProvisional() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.initialized && self.provisional
}

// Sets what hears that InUse became known, or changed, nil for nothing. It is called under notifyLock, so it may read no
// store.
func (self *storageStoreTracker) setKnownListener(listener func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.knownListener = listener
}

// This Sidecar's tracker, made at first use and dropped with the Sidecar.
func (self *Sidecar) storeTracker() *storageStoreTracker {
	self.storeTracking.lock.Lock()
	defer self.storeTracking.lock.Unlock()
	tracker, ok := self.storeTracking.value.(*storageStoreTracker)
	if !ok {
		tracker = &storageStoreTracker{sidecar: weak.Make(self)}
		self.storeTracking.value = tracker
	}
	return tracker
}

// The log's client of the store this device's clients use: SidecarApi on hosted, as today.
func (self *Sidecar) storeLogClient() (ConfigLogClient, error) {
	return self.CurrentStore().LogClient()
}

// The store that has the network's log by what this device knows: the hosted one also while the store at home is still in
// use and its log went up first (storage_upgrade_route.go).
func (self *StorageStoreHandle) logStore() StorageStoreRef {
	if client, err := self.LogClient(); err == nil {
		if _, up := client.(*storageHostedLogClient); up {
			return StorageStoreRef{Mode: StorageModeHosted}
		}
	}
	return self.ref
}

// Posts a statement's Signed bytes to the network's log. A store that handed its log on answers 409 local_store_moved
// (§11.13.1's log row), and our servers answer 409 local_store until the whole of a log that comes to them is there. By
// either this device finds out where the log is: where that is another store than the one that answered, the same bytes go
// there at once, so nobody is told that what they did waits. A statement that no log took or refused comes back with the
// first store's answer, which leaves it pending.
func (self *Sidecar) postConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	handle := self.CurrentStore()
	from := handle.logStore()
	client, err := handle.LogClient()
	if err != nil {
		return nil, err
	}
	pin, err := client.PostConfigDelta(ctx, signed)
	if _, moved := StorageMoveClaimOf(err); !moved && !sidecarLogIsElsewhere(err) || ctx.Err() != nil {
		return pin, err
	}
	next := self.CurrentStore()
	if storageSameStore(from, next.logStore()) {
		return nil, err
	}
	client, nextErr := next.LogClient()
	if nextErr != nil {
		return nil, err
	}
	pin, nextErr = client.PostConfigDelta(ctx, signed)
	if sidecarLogIsElsewhere(nextErr) {
		// the log is in neither place yet, as between its stop at the one and its start at the other
		return nil, err
	}
	return pin, nextErr
}
