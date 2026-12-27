//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The guest's side of a reopening (enclave_store_reopen.go). An enclave whose B says reopens_store follows no log, takes
// no settings and mounts nothing by itself. It answers two calls, to the device that made B alone: the log on its disk,
// and the opening. That device's session is a restricted one, since this side holds no state it could verify an
// admission in; the disk's own log then says whether the device is an Owner's under the key that its session proved, and
// before that says yes nothing of the log is answered.
//
// The first look mounts the disk. One that isn't attached yet, after a move to a newer image, is tried again by the next
// look. Nothing is ever formatted, and a disk with no store on it is refused.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an opener is made of.
type EnclaveStoreOpenerArgs struct {
	Reopening *EnclaveStoreReopening
	// The enrolled Sidecar, whose storage component is on Store.
	Running *Sidecar
	Store   *EnclaveCloudStore
	// Starts the follower of the network's log, which this computer's own store then serves.
	Follow func(ctx context.Context) error
	// Nil is DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
}

// Serves ENCLAVE_STORE_LOOK and ENCLAVE_STORE_OPEN to one device, until the store is open. A SidecarComponent.
type EnclaveStoreOpener struct {
	args        *EnclaveStoreOpenerArgs
	ctx         context.Context
	makerId     Id
	bootstrap   *protocol.EnclaveBootstrap
	incarnation *enclaveStoreIncarnation

	stateLock sync.Mutex
	// one mounting or opening at a time; what comes meanwhile is told to ask again
	busy bool
	disk *enclaveStoreDisk
	// the ENCLAVE_STORE_OPEN whose statements may be in the log, which alone goes on, with its bundle and the state after
	openSha256 [sha256.Size]byte
	bundle     *protocol.EnclaveProvisionBundle
	written    *ConfigState
	isOpen     bool
	opened     chan struct{}
}

// An opener for the incarnation that reopening names, whose work ends with ctx.
func NewEnclaveStoreOpener(ctx context.Context, args *EnclaveStoreOpenerArgs) (*EnclaveStoreOpener, error) {
	if args == nil || args.Reopening == nil || args.Reopening.Open == nil || args.Running == nil || args.Store == nil || args.Follow == nil {
		return nil, ErrEnclaveSettingsServerInvalid
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Reopening.Bootstrap, formats)
	if err != nil {
		return nil, err
	}
	makerId, err := IdFromBytes(bootstrap.GetSidecarId())
	if err != nil {
		return nil, err
	}
	identity := args.Running.currentIdentity()
	if identity == nil || identity.SidecarId != args.Reopening.SidecarId || makerId == identity.SidecarId {
		return nil, ErrEnclaveSettingsServerInvalid
	}
	incarnation, err := newEnclaveStoreIncarnation(args.Reopening.Bootstrap, formats, args.Reopening.GenesisSha256, identity.SidecarId, identity.IdentityPublicKey, args.Reopening.EvidenceSha256)
	if err != nil {
		return nil, err
	}
	return &EnclaveStoreOpener{
		args: args, ctx: ctx, makerId: makerId, bootstrap: bootstrap, incarnation: incarnation, opened: make(chan struct{}),
	}, nil
}

// "enclave-store-reopen".
func (self *EnclaveStoreOpener) Name() string {
	return "enclave-store-reopen"
}

// Serves the two calls on this generation's dispatcher. No other session than a restricted one can stand here before the
// disk is open, so they are on whatever the network's plan is.
func (self *EnclaveStoreOpener) Attach(env *SidecarEnv) error {
	if env.Subprotocol == nil {
		return ErrEnclaveSettingsServerInvalid
	}
	self.args.Running.SetRestrictedSessions(true)
	for messageType, handler := range map[protocol.MessageType]SubprotocolHandler{
		protocol.MessageType_ENCLAVE_STORE_LOOK: self.look, protocol.MessageType_ENCLAVE_STORE_OPEN: self.open,
	} {
		remove, err := env.Subprotocol.Handle(messageType, handler, nil)
		if err != nil {
			return err
		}
		context.AfterFunc(env.Ctx, remove)
	}
	return nil
}

// Gives up the disk where it wasn't opened.
func (self *EnclaveStoreOpener) Close() {
	self.stateLock.Lock()
	disk := self.disk
	self.disk = nil
	self.stateLock.Unlock()
	if disk != nil {
		disk.close()
	}
}

// Waits until the store is open and answers the settings that came with the yes. It waits as long as ctx: the person may
// confirm it a day after the cloud's restart, and until then this computer has nothing else to do.
func (self *EnclaveStoreOpener) Wait(ctx context.Context) (*protocol.EnclaveProvisionBundle, error) {
	select {
	case <-self.opened:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return proto.Clone(self.bundle).(*protocol.EnclaveProvisionBundle), nil
}

var (
	errEnclaveStoreDenied = &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	// The disk is being mounted or opened, or isn't attached yet.
	errEnclaveStoreBusy = &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "the disk is not ready", RetryAfter: 2 * time.Second}
)

// Whether request is the maker's.
func (self *EnclaveStoreOpener) fromMaker(request *SubprotocolRequest) bool {
	return self.ctx.Err() == nil && request != nil && request.Peer != nil && request.Peer.SidecarId == self.makerId && 0 < len(request.Peer.IdentityPublicKey)
}

// Takes the one turn, false while another has it. The caller gives it back by release.
func (self *EnclaveStoreOpener) turn() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.busy {
		return false
	}
	self.busy = true
	return true
}

// Gives the turn back.
func (self *EnclaveStoreOpener) release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.busy = false
}

// Mounts the disk and opens the store on it where that isn't done, in the turn. A check of a large disk outlasts a call,
// so it goes on past the one that began it, which then says to ask again.
func (self *EnclaveStoreOpener) mounted(ctx context.Context) (*enclaveStoreDisk, func(), error) {
	if !self.turn() {
		return nil, nil, errEnclaveStoreBusy
	}
	self.stateLock.Lock()
	disk, written := self.disk, self.written != nil
	self.stateLock.Unlock()
	if written {
		self.release()
		return nil, nil, enclaveStoreRefused(EnclaveStoreRefusedDone, "the store is this computer's already")
	}
	if disk != nil {
		return disk, self.release, nil
	}
	type result struct {
		disk *enclaveStoreDisk
		err  error
	}
	done := make(chan result, 1)
	go func() {
		disk, err := self.mount()
		if err == nil {
			self.stateLock.Lock()
			self.disk = disk
			self.stateLock.Unlock()
		}
		self.release()
		done <- result{disk: disk, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, nil, errEnclaveStoreBusy
	case mounted := <-done:
		if mounted.err != nil {
			return nil, nil, mounted.err
		}
	}
	return self.mounted(ctx)
}

// Mounts the disk as it is, and opens the store on it.
func (self *EnclaveStoreOpener) mount() (*enclaveStoreDisk, error) {
	running := self.args.Running
	volume, err := self.args.Store.mountKept(self.ctx, running, self.bootstrap)
	if err != nil {
		running.log.Infof("[enclave]the disk did not mount: %s", err)
		return nil, errEnclaveStoreBusy
	}
	signingKeys := func(networkId Id) SigningKeyFetcher { return nil }
	if running.sidecarApi != nil {
		signingKeys = func(networkId Id) SigningKeyFetcher { return running.sidecarApi }
	}
	return openEnclaveStoreDisk(self.ctx, &enclaveKeptFs{volume: volume}, filepath.Base(volume.directory), self.incarnation.networkId, running.clock, signingKeys)
}

// err as a call's answer: a refusal's word, and else that it goes again.
func (self *EnclaveStoreOpener) answerError(err error) error {
	var answered *SubprotocolError
	if errors.As(err, &answered) {
		return answered
	}
	self.args.Running.log.Infof("[enclave]the disk stays closed: %s", err)
	if refusal := EnclaveStoreRefusalOf(err); refusal != "" {
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: refusal}
	}
	return errEnclaveStoreBusy
}

// ENCLAVE_STORE_LOOK.
func (self *EnclaveStoreOpener) look(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if !self.fromMaker(request) {
		return nil, errEnclaveStoreDenied
	}
	look := &protocol.EnclaveStoreLook{}
	if proto.Unmarshal(request.Body, look) != nil || len(look.ProtoReflect().GetUnknown()) != 0 || look.GetRead() ||
		len(look.GetRowsSha256()) != 0 && len(look.GetRowsSha256()) != sha256.Size {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	disk, release, err := self.mounted(ctx)
	if err != nil {
		return nil, self.answerError(err)
	}
	defer release()
	if _, err := disk.admits(ctx, request.Peer.SidecarId, request.Peer.IdentityPublicKey); err != nil {
		return nil, self.answerError(err)
	}
	result, err := disk.look(ctx, look)
	if err != nil {
		return nil, self.answerError(err)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(result)
}

// ENCLAVE_STORE_OPEN. The same bytes answer the same, so a device whose answer was lost, or whose opening was cut off
// between two statements, sends them again; others are refused from the first statement on.
func (self *EnclaveStoreOpener) open(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if !self.fromMaker(request) {
		return nil, errEnclaveStoreDenied
	}
	open, ok := parseEnclaveStoreOpen(request.Body)
	if !ok {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	tip, err := self.openOnce(ctx, request.Peer, open, sha256.Sum256(request.Body))
	result := &protocol.EnclaveStoreOpenResult{Tip: tip, Refusal: EnclaveStoreRefusalOf(err)}
	if err != nil && result.Refusal == "" {
		return nil, self.answerError(err)
	}
	if err != nil {
		self.args.Running.log.Infof("[enclave]the disk stays closed: %s", err)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(result)
}

// Checks open, writes its statements and opens the store, each done once.
func (self *EnclaveStoreOpener) openOnce(ctx context.Context, peer *SubprotocolPeerIdentity, open *protocol.EnclaveStoreOpen, openSha256 [sha256.Size]byte) (*bridge.AuthPin, error) {
	self.stateLock.Lock()
	bundle, written, isOpen, same := self.bundle, self.written, self.isOpen, self.openSha256 == openSha256
	self.stateLock.Unlock()
	if bundle != nil && !same {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedDone, "another yes was used")
	}
	if isOpen {
		return written.Pin(), nil
	}
	if written == nil {
		disk, release, err := self.mounted(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		if _, err := disk.admits(ctx, peer.SidecarId, peer.IdentityPublicKey); err != nil {
			return nil, err
		}
		if bundle == nil {
			if err := self.takes(); err != nil {
				return nil, err
			}
			if err := disk.check(ctx, self.incarnation, peer.SidecarId, open); err != nil {
				return nil, err
			}
			if bundle, err = self.takeBundle(open.GetSealedSettings()); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			self.bundle, self.openSha256 = bundle, openSha256
			self.stateLock.Unlock()
		}
		if written, err = disk.write(ctx, self.incarnation, open.GetStatements()); err != nil {
			return nil, err
		}
		// the storage component takes the store's lock from here on
		if err := disk.close(); err != nil {
			self.args.Running.log.Warningf("[enclave]the store's log did not close whole: %s", err)
		}
		self.stateLock.Lock()
		self.disk, self.written = nil, written
		self.stateLock.Unlock()
	} else {
		if !self.turn() {
			return nil, errEnclaveStoreBusy
		}
		defer self.release()
	}
	testHookBarrier("enclave.store.reopen.serve", self.incarnation.sidecarId.String())
	if err := self.args.Running.serveReopenedStore(self.args.Store, written); err != nil {
		return nil, err
	}
	if err := self.args.Follow(self.ctx); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	first := !self.isOpen
	self.isOpen = true
	self.stateLock.Unlock()
	if first {
		close(self.opened)
	}
	return written.Pin(), nil
}

// Whether the network keeps its storage itself, as this computer's own api answer says: on another plan the store
// couldn't open, and nothing is written into its log for that.
func (self *EnclaveStoreOpener) takes() error {
	limits, known := self.args.Running.StorageLimits()
	local, told := storageLimitsStoreLocal(limits)
	switch {
	case !known || !told:
		return errEnclaveStoreBusy
	case !local:
		return enclaveStoreRefused(EnclaveStoreRefusedMoved, "the network's storage is not its own any more")
	}
	return nil
}

// Opens the settings with P, which opens one bundle: of this incarnation, this network, and no position before the
// invite's.
func (self *EnclaveStoreOpener) takeBundle(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
	bundle, err := self.args.Reopening.Open(sealed)
	if err != nil {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the settings: %w", err)
	}
	if !bytes.Equal(bundle.GetSidecarId(), self.incarnation.sidecarId.Bytes()) || !bytes.Equal(bundle.GetGenesisSha256(), self.incarnation.genesisSha256[:]) ||
		bundle.GetHead().GetVersion() < self.args.Reopening.HeadVersion {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the settings are another computer's")
	}
	return bundle, nil
}

// The kept disk before anything is admitted: the one directory, on the mounted device alone.
type enclaveKeptFs struct {
	volume *enclaveCloudVolume
}

// Opens the mounted store directory, never another and never one made anew.
func (self *enclaveKeptFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	if directory != filepath.Base(self.volume.directory) || !self.volume.currentDisk() {
		return nil, ErrEnclaveDataDiskFailed
	}
	root, err := os.OpenRoot(self.volume.directory)
	if err != nil {
		return nil, ErrEnclaveDataDiskFailed
	}
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(info, self.volume.identity) {
		root.Close()
		return nil, ErrEnclaveDataDiskFailed
	}
	return &storageOsRoot{root: root}, nil
}

// Mounts the disk of a store that is there already, before any log admits this computer: what is on it is sealed, and
// the store opens by the Owner's yes alone (indexerHolds). It may be called again until it has mounted, as for a disk that
// the cloud attaches later.
func (self *EnclaveCloudStore) mountKept(ctx context.Context, running *Sidecar, bootstrap *protocol.EnclaveBootstrap) (*enclaveCloudVolume, error) {
	if volume := self.disk.Load(); volume != nil {
		if !self.kept.Load() || !volume.currentDisk() {
			return nil, ErrEnclaveDataDiskFailed
		}
		return volume, nil
	}
	if !bootstrap.GetReopensStore() || self.started.Swap(true) && !self.kept.Load() {
		return nil, ErrEnclaveDataDiskFailed
	}
	self.kept.Store(true)
	volume, err := self.newVolume(ctx, running, bootstrap, cmp.Or(self.runtime, enclaveCloudRuntimeDirectory))
	if err != nil {
		return nil, err
	}
	plan, err := NewEnclaveDataDiskPlan(enclaveCloudDiskSettings(), bootstrap.GetCloud(), volume.directory)
	if err != nil {
		return nil, err
	}
	// nothing that could make a new file system is in the plan
	plan.Format = nil
	probe, err := self.bind(ctx, plan, bootstrap.GetCloud(), func() bool {
		current := running.currentIdentity()
		return !running.isClosed() && current != nil && current.equal(volume.host.identity)
	})
	if err != nil {
		return nil, err
	}
	if probe == nil {
		return nil, ErrEnclaveDataDiskFailed
	}
	volume.volume = probe
	if volume.identity, err = probe(); err != nil || volume.identity == nil || !volume.identity.IsDir() || !volume.currentDisk() {
		return nil, ErrEnclaveDataDiskFailed
	}
	self.disk.Store(volume)
	return volume, nil
}

// The state that admits a reopened store's computer until its follower's own does, which reads the log from that same
// store. A follower that read a fork, or a log that no longer admits this computer, ends it.
func (self *enclaveCloudVolume) reopenedState() *ConfigState {
	state, running := self.reopened.Load(), self.host.running
	if state == nil || self.host.ctx.Err() != nil || running.isClosed() {
		return nil
	}
	if follower := running.ConfigFollower(); follower != nil {
		if client := follower.Client(); client != nil && client.Fork() != nil {
			return nil
		}
		if verified := follower.VerifiedState(); verified != nil && !self.host.admits(verified) {
			return nil
		}
	}
	current := running.currentIdentity()
	if current == nil || !current.equal(self.host.identity) || !self.host.admits(state) {
		return nil
	}
	return state
}

// Makes the store that state's log lies in the one this computer uses and serves, before any follower runs: the log says
// so, and it can be read from nowhere else. The mode's own rules then keep it (storageJoinHolder).
func (self *Sidecar) serveReopenedStore(store *EnclaveCloudStore, state *ConfigState) error {
	volume, component, identity := store.disk.Load(), self.storageComponent(), self.currentIdentity()
	if volume == nil || component == nil || component.fs != store || identity == nil {
		return ErrEnclaveDataDiskFailed
	}
	inUse, _ := self.storageJoinInUse()
	if thisId := identity.SidecarId; inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != thisId {
		volume.reopened.Store(state)
		self.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "", true })
		_, err := self.completeStoreJoin(state.genesisChain[:], &thisId)
		self.setStorageHolderSource(self.storageJoinHolder)
		if err != nil {
			return err
		}
		go volume.follow(component)
	}
	component.reconcile()
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if component.service == nil || !component.network {
		return errors.Join(ErrStorageStoreUnreachable, component.openErr)
	}
	return nil
}
