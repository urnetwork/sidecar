// SidecarInstance: one instance's <state>, its sidecar.json and unlock.wrap, U in memory, and auto-lock
// (§5.9). It is shared by every Sidecar of the instance, so one Argon2id run opens every network, and it
// holds each network's keychain. A process has one per instance: §5.8's flock on <state>/lock keeps a
// second daemon out, and nothing here takes that lock.
//
// operationLock orders what changes the wraps: Unlock, Lock, a pass change, a rotation and a network's
// first keychain. It is held across a backend's and a key store's calls, which is why it is not
// stateLock. Order: operationLock, then a keychain's locks, then stateLock.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// The key store's item, unlock.wrap, or a network's keychain.wrap is lost with an identity recorded
	// (D-CORE-15). The pass, or that network's recovery code, may still open it. Otherwise this is
	// Unenrolled(keystore_lost), and nothing is created until the person confirms a new device.
	ErrSidecarKeystoreLost = errors.New("keystore lost")
	// A pass that opens nothing. The pass approves nothing: it only opens U (§5.9).
	ErrSidecarPassRefused = errors.New("pass refused")
	// Past §5.4's attempts in its interval, whether or not this pass was right.
	ErrSidecarPassLimited = errors.New("too many pass attempts")
)

// A confirmation of a new device with no loss to confirm, which changes nothing: only a loss may go
// past D-CORE-15's table, never a lock or a fault.
var errNothingLost = errors.New("nothing is lost")

var (
	// No lost network can be started over in this state.
	ErrSidecarStartOverNothingLost = errNothingLost
	// The backend cannot move and durably isolate one network's tree.
	ErrSidecarStartOverStore = errors.New("the state store does not support retaining a lost network")
	// The network is waiting for a fresh enrollment after a confirmed loss.
	ErrSidecarStartOverPending = errors.New("this network needs a fresh enrollment after starting over")
	// A local commit reached rename, but its directory did not sync. Reopen the instance to read the outcome.
	ErrSidecarStartOverCommitPending = errors.New("the start-over commit needs the state store reopened")
	// Signing out would discard the proof needed to finish a previous replacement's cleanup.
	ErrSidecarStartOverCleanupPending = errors.New("the old network files must be removed before signing out")
)

// A record with an id unset, which a reader of sidecar.json would refuse.
var errNetworkRecord = errors.New("a network record is missing an id")

// What SidecarInstance.State reads, which a Sidecar turns into its own state: Open is what lets one
// leave Locked, and Lost is Unenrolled(keystore_lost).
type SidecarInstanceState string

const (
	// U is not in memory: the store has not unlocked, or the pass has not been given.
	SidecarInstanceLocked SidecarInstanceState = "locked"
	// A fault or a value failing decoding or AEAD. As Locked, and it alarms (§5.9).
	SidecarInstanceFailed SidecarInstanceState = "failed"
	// §5.9's Absent with an identity recorded. Unlock with the pass may still open it.
	SidecarInstanceLost SidecarInstanceState = "lost"
	// U is in memory, and each network's keychain opens on demand.
	SidecarInstanceOpen SidecarInstanceState = "open"
)

// What a host opens an instance with.
type SidecarInstanceArgs struct {
	// Where <state> lives: NewSidecarOsBackend, a page Worker's IndexedDB, or
	// NewSidecarMemoryBackend for an ephemeral sidecar.
	Backend SidecarStoreBackend
	// The store holding W. Nil: pass only.
	KeyStore SidecarKeyStore
	// This machine's id, which sidecar.json keeps only as a hash salted by the instance id:
	// SidecarMachineId on a desktop. Empty on a host with none, where restored or copied state cannot
	// be told.
	MachineId []byte
	// Read for KeychainSettings, the service URLs, Log and SupportLog.
	Settings *SidecarSettings
}

// One instance's state. Safe for concurrent use.
type SidecarInstance struct {
	ctx       context.Context
	cancel    context.CancelFunc
	backend   SidecarStoreBackend
	keyStore  SidecarKeyStore
	machineId []byte
	urls      sidecarStateUrls
	settings  *SidecarKeychainSettings
	log       Logger
	// The host's process ring, which the host also closes.
	supportLog SupportLogWriter
	// seams, so a test runs on its own clock and bytes
	now    func() time.Time
	after  func(timeout time.Duration) <-chan time.Time
	random io.Reader

	state *MonitorValue[SidecarInstanceState]

	operationLock sync.Mutex
	// Serializes first enrollment writes from multiple Sidecars sharing the instance.
	firstEnrollmentLock sync.Mutex

	// The last use on the wall clock, which counts a sleep on, and since startedAt, which a clock that is set does not
	// move.
	startedAt            time.Time
	lastUseMillis        atomic.Int64
	lastUseElapsedMillis atomic.Int64
	holdCount            atomic.Int64
	// What idle means where a daemon serves the instance (SetAutoLockRule). Nil in an app's own.
	autoLockRule atomic.Pointer[SidecarAutoLockRule]
	// The instance locked itself, and nobody has opened or locked it since.
	autoLocked atomic.Bool
	// How the key store last refused, SidecarKeyStoreLocked or SidecarKeyStoreFailed, and when, since startedAt;
	// SidecarKeyStoreOk where it was read, or where somebody has opened or locked the instance since.
	storeRefusal              *MonitorValue[SidecarKeyStoreStatus]
	storeRefusedElapsedMillis atomic.Int64

	stateLock sync.Mutex
	// Nil once sidecar.json fails to decode, which holds this instance at Failed.
	document *sidecarStateDocument
	// U by generation. Holds more than one only during a rotation.
	generationUnlockKeys map[uint64][]byte
	unlockGeneration     uint64
	networkIdKeychains   map[Id]*keychain
	// The wrap files, unlock.wrap and each keychain.wrap, that this process wrote whole, so a power cut
	// cannot take back what they hold. A failed write leaves its path out, since its rename may have gone
	// through with its directory sync failing, and so does a file a killed process left, which this one
	// never wrote. Nothing goes under a key such a file names until it is written again (keys_rotate.go).
	durableWrapPaths map[string]bool
	// Native private record claims under stateLock. Each attempt owns its
	// network's durable record prefix until its completion channel closes.
	recordStoreClaims map[Id]<-chan struct{}
}

// Reads sidecar.json and sweeps a kill's temp files. An instance that cannot read its state comes back
// Failed rather than as an error, so a host can say so, and nothing reads it as a first run. Runs until
// ctx ends or Close.
func NewSidecarInstance(ctx context.Context, args *SidecarInstanceArgs) (*SidecarInstance, error) {
	return newSidecarInstance(ctx, args, time.Now, time.After, rand.Reader)
}

// NewSidecarInstance with its seams.
func newSidecarInstance(ctx context.Context, args *SidecarInstanceArgs, now func() time.Time,
	after func(timeout time.Duration) <-chan time.Time, random io.Reader) (*SidecarInstance, error) {
	if args == nil || args.Backend == nil || args.Settings == nil || args.Settings.KeychainSettings == nil {
		return nil, fmt.Errorf("%w: an instance needs a backend and keychain settings", errInvalidSettings)
	}
	err := checkSettingsNumbers("KeychainSettings", reflect.ValueOf(args.Settings.KeychainSettings), false)
	if err != nil {
		return nil, err
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &SidecarInstance{
		ctx:                cancelCtx,
		cancel:             cancel,
		backend:            args.Backend,
		keyStore:           args.KeyStore,
		machineId:          args.MachineId,
		urls:               stateUrlsFromSettings(args.Settings),
		settings:           args.Settings.KeychainSettings,
		log:                loggerOrDefault(args.Settings.Log),
		supportLog:         args.Settings.SupportLog,
		now:                now,
		after:              after,
		random:             random,
		startedAt:          now(),
		state:              NewMonitorValue(SidecarInstanceLocked),
		storeRefusal:       NewMonitorValue(SidecarKeyStoreOk),
		networkIdKeychains: map[Id]*keychain{},
		durableWrapPaths:   map[string]bool{},
	}
	self.touch()
	if err := self.loadDocument(); err != nil {
		self.state.Set(SidecarInstanceFailed)
	}
	if err := self.backend.RemoveTemp(); err != nil {
		self.log.Warningf("[keys]a killed write's temp files were not removed")
	}
	if 0 < self.settings.AutoLockTimeout {
		go self.run()
	}
	return self, nil
}

// Reads sidecar.json, or starts a document that reaches the disk with U, so a first run in front of a
// locked store writes nothing.
func (self *SidecarInstance) loadDocument() error {
	encoded, err := readBackendFile(self.backend, stateJsonPath, self.settings.StateJsonMaxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		instanceId := NewId()
		self.setDocument(&sidecarStateDocument{
			Version:        stateJsonVersion,
			InstanceId:     instanceId,
			MachineIdHash:  stateMachineIdHash(instanceId, self.machineId),
			Urls:           self.urls,
			NetworkRecords: []SidecarNetworkRecord{},
		})
		return nil
	}
	if err != nil {
		return err
	}
	document, err := decodeStateDocument(encoded)
	if err != nil {
		return err
	}
	machineIdHash := stateMachineIdHash(document.InstanceId, self.machineId)
	if document.MachineIdHash != "" && machineIdHash != "" && document.MachineIdHash != machineIdHash {
		for i := range document.NetworkRecords {
			document.NetworkRecords[i].ReplaceRequired = true
		}
	}
	self.setDocument(document)
	return nil
}

// What sidecar.json holds now. Read it, never change it: editDocumentWithLock does that.
func (self *SidecarInstance) currentDocument() *sidecarStateDocument {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.document
}

// Replaces the document in memory.
func (self *SidecarInstance) setDocument(document *sidecarStateDocument) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.document = document
}

// Applies edit to a copy of the document and writes it. Memory takes the copy only once it is durable.
func (self *SidecarInstance) editDocumentWithLock(edit func(document *sidecarStateDocument) error) error {
	document := self.currentDocument()
	if document == nil {
		return ErrSidecarStoreFailed
	}
	next := document.clone()
	if err := edit(next); err != nil {
		return err
	}
	encoded, err := next.encode()
	if err != nil {
		return storeFault(err)
	}
	if err := writeBackendFile(self.backend, stateJsonPath, encoded); err != nil {
		return err
	}
	self.setDocument(next)
	return nil
}

// What the instance reads as now, and the channel that closes on its next change.
func (self *SidecarInstance) State() (SidecarInstanceState, chan struct{}) {
	return self.state.Get()
}

// Whether sidecar.json's machine-id hash is not this machine's: restored or copied state (§5.9). This
// instance's keys open as ever, and each recorded identity waits for its own replacement bind.
func (self *SidecarInstance) Restored() bool {
	document := self.currentDocument()
	if document == nil {
		return false
	}
	hash := stateMachineIdHash(document.InstanceId, self.machineId)
	return (hash != "" && document.MachineIdHash != "" && hash != document.MachineIdHash) ||
		slices.ContainsFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool { return record.ReplaceRequired })
}

// Whether this particular network must replace its old client before it can run.
func (self *SidecarInstance) networkRestored(networkId *Id) bool {
	document := self.currentDocument()
	if networkId == nil || document == nil {
		return false
	}
	return slices.ContainsFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return record.NetworkId == *networkId && record.ReplaceRequired
	})
}

// Takes this machine as an empty instance's own. Recorded clients require their individual replacement bind.
func (self *SidecarInstance) AcceptRestored() error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		for _, record := range document.NetworkRecords {
			if record.ReplaceRequired {
				return ErrSidecarRestored
			}
		}
		document.MachineIdHash = stateMachineIdHash(document.InstanceId, self.machineId)
		return nil
	})
}

// The networks enrolled here.
func (self *SidecarInstance) Networks() []SidecarNetworkRecord {
	document := self.currentDocument()
	if document == nil {
		return nil
	}
	return slices.Clone(document.NetworkRecords)
}

// What the person can use to find the old device in the network's device list.
type SidecarStartOverResult struct {
	NetworkId    Id
	OldSidecarId Id
}

// The networks waiting for a replacement device. A host reopening a Sidecar for one of them
// passes that network's id to Store, even though Networks no longer lists it.
func (self *SidecarInstance) PendingStartOverNetworks() []SidecarStartOverResult {
	var pending []SidecarStartOverResult
	if document := self.currentDocument(); document != nil {
		for _, retained := range document.RetainedNetworks {
			if !retained.ReplacementCommitted {
				pending = append(pending, SidecarStartOverResult{NetworkId: retained.NetworkId, OldSidecarId: retained.OldSidecarId})
			}
		}
	}
	return pending
}

// The receipt at the latest local commit, if one exists for the network.
func (self *SidecarInstance) retainedStartOverNetwork(networkId Id) (sidecarRetainedNetwork, bool) {
	if document := self.currentDocument(); document != nil {
		if i := document.retainedNetworkIndex(networkId); i >= 0 {
			return document.RetainedNetworks[i], true
		}
	}
	return sidecarRetainedNetwork{}, false
}

// Whether the live tree holds at most an interrupted enrollment.
func (self *SidecarInstance) startOverPending(networkId Id) bool {
	retained, ok := self.retainedStartOverNetwork(networkId)
	return ok && !retained.ReplacementCommitted
}

// Records a network, the last step of an enrollment (CORE-M1-09). From here a lost key for this network
// is a loss and not a first run. A parent client id is optional and belongs only to a child.
func (self *SidecarInstance) RecordNetwork(record SidecarNetworkRecord) error {
	return self.recordNetwork(record, false)
}

// Commits the new client and its replacement of this network's previous machine in the same rename.
func (self *SidecarInstance) recordNetwork(record SidecarNetworkRecord, replace bool) error {
	return self.commitNetworkRecord(record, replace, nil)
}

// An enrollment may complete a pending start-over by passing its last check before the local commit.
// A caller that only records network metadata cannot complete one.
func (self *SidecarInstance) commitNetworkRecord(record SidecarNetworkRecord, replace bool, checkStartOver func() error) error {
	if record.NetworkId == (Id{}) || record.ClientId == (Id{}) || record.SidecarId == (Id{}) ||
		record.ConnectInstanceId == (Id{}) {
		return errNetworkRecord
	}
	if !record.validEnrollment() {
		return errors.New("a network record has invalid enrollment data")
	}
	return self.withNetworkRecordChange(record.NetworkId, func() error {
		edit := func(document *sidecarStateDocument) error {
			for _, other := range document.NetworkRecords {
				if other.NetworkId == record.NetworkId && other.ReplaceRequired && !replace {
					return ErrSidecarRestored
				}
			}
			if hash := stateMachineIdHash(document.InstanceId, self.machineId); hash != "" {
				document.MachineIdHash = hash
			}
			document.Urls = self.urls
			document.NetworkRecords = slices.DeleteFunc(document.NetworkRecords, func(other SidecarNetworkRecord) bool {
				return other.NetworkId == record.NetworkId
			})
			document.NetworkRecords = append(document.NetworkRecords, record)
			return nil
		}
		if !self.startOverPending(record.NetworkId) {
			if checkStartOver != nil {
				return ErrSidecarEnrolled
			}
			return self.editDocumentWithLock(edit)
		}
		if checkStartOver == nil {
			return ErrSidecarStartOverPending
		}
		if err := self.stateError(); err != nil {
			return err
		}
		document := self.currentDocument().clone()
		retained := &document.RetainedNetworks[document.retainedNetworkIndex(record.NetworkId)]
		if replace || record.Generation != 1 || record.SidecarId == retained.OldSidecarId {
			return ErrSidecarStartOverPending
		}
		if err := edit(document); err != nil {
			return err
		}
		retained.ReplacementCommitted = true
		return self.writeStartOverDocumentWithLock(document, checkStartOver)
	})
}

// Orders changes to a network's committed record and brackets the operation for fault schedules.
func (self *SidecarInstance) withNetworkRecordChange(networkId Id, change func() error) error {
	testHookBarrier("keys.record_network.before", networkId.String())
	err := func() error {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		return change()
	}()
	testHookBarrier("keys.record_network.after", networkId.String())
	return err
}

// The store a host's Store() answers for a Sidecar of networkId, or, with nil, for one not yet enrolled,
// whose files wait for a network. Its file calls refuse until Directory names a class.
func (self *SidecarInstance) Store(networkId *Id) SidecarStore {
	store := &sealedStore{instance: self}
	if networkId != nil {
		id := *networkId
		store.networkId = &id
	}
	return store
}

// The instance behind a host's Store(), and the network it was given. NewSidecar reads this to find
// what it shares with the instance's other Sidecars. False means the store is no instance's, which a
// Sidecar refuses, since it could not open a keychain through it.
func sidecarInstanceOfStore(store SidecarStore) (*SidecarInstance, *Id, bool) {
	sealed, ok := store.(*sealedStore)
	if !ok {
		return nil, nil, false
	}
	return sealed.instance, sealed.networkId, true
}

// Why nothing can be opened, or nil while open.
func (self *SidecarInstance) stateError() error {
	switch self.state.Value() {
	case SidecarInstanceOpen:
		return nil
	case SidecarInstanceFailed:
		return ErrSidecarStoreFailed
	case SidecarInstanceLost:
		return ErrSidecarKeystoreLost
	}
	return ErrSidecarStoreLocked
}

// This network's open keychain, opening it if it has to.
func (self *SidecarInstance) keychainFor(networkId Id) (*keychain, error) {
	var opened *keychain
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		opened = self.networkIdKeychains[networkId]
	}()
	if opened != nil {
		return opened, nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.keychainWithLock(networkId)
}

// §5.9's table for a network: a lost keychain.wrap is the same loss for n, one that does not decode or
// open is Failed, and neither creates anything. ErrSidecarStoreAbsent means nothing is here and nothing
// is recorded, so an enrollment may create R_n. A keychain.wrap this process did not write whole is
// written again before the keychain opens, once the keychain has read as open, and one that will not
// take the write does not open.
func (self *SidecarInstance) keychainWithLock(networkId Id) (*keychain, error) {
	if err := self.stateError(); err != nil {
		return nil, err
	}
	var opened *keychain
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		opened = self.networkIdKeychains[networkId]
	}()
	if opened != nil {
		return opened, nil
	}
	opened, wrap, err := self.readNetworkKeychainWithLock(networkId)
	if err != nil {
		return nil, err
	}
	// A write goes under the newest root, which must outlive what goes under it.
	if err := self.requireDurableWrapWithLock(keychainWrapPath(networkId), wrap.encode()); err != nil {
		opened.close()
		return nil, err
	}
	self.cacheKeychain(opened)
	return opened, nil
}

// Reads a keychain without updating its wrap or cache. A recorded network with a missing wrap or
// keychain is lost. A damaged one stays failed.
func (self *SidecarInstance) readNetworkKeychainWithLock(networkId Id) (*keychain, *keychainWrap, error) {
	recorded := self.currentDocument().recordsNetwork(networkId)
	wrap, err := self.readKeychainWrap(networkId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		if recorded {
			return nil, nil, ErrSidecarKeystoreLost
		}
		return nil, nil, ErrSidecarStoreAbsent
	}
	if err != nil {
		return nil, nil, err
	}
	roots, err := self.openRoots(wrap)
	if err != nil {
		return nil, nil, err
	}
	opened := newKeychain(self, networkId, roots, wrap.roots[0].generation)
	if err := opened.loadRecords(); err != nil {
		if !errors.Is(err, ErrSidecarStoreAbsent) {
			opened.close()
			return nil, nil, err
		}
		if recorded {
			opened.close()
			return nil, nil, ErrSidecarKeystoreLost
		}
	}
	return opened, wrap, nil
}

// Reads a network's keychain.wrap, which must name that network.
func (self *SidecarInstance) readKeychainWrap(networkId Id) (*keychainWrap, error) {
	encoded, err := readBackendFile(self.backend, keychainWrapPath(networkId), keychainWrapMaxByteCount)
	if err != nil {
		return nil, err
	}
	wrap, err := decodeKeychainWrap(encoded)
	if err != nil {
		return nil, err
	}
	if wrap.networkId != networkId {
		return nil, errKeychainWrapFormat
	}
	return wrap, nil
}

// Every root in wrap, each under the U it names. A file naming a U this instance never had is damaged,
// which is a failure and not a lock.
func (self *SidecarInstance) openRoots(wrap *keychainWrap) (map[uint64][]byte, error) {
	roots := map[uint64][]byte{}
	fail := func(err error) (map[uint64][]byte, error) {
		for _, opened := range roots {
			clear(opened)
		}
		return nil, err
	}
	for i := range wrap.roots {
		root := &wrap.roots[i]
		unlockKey, err := self.unlockKeyOf(root.unlockGeneration)
		if err != nil {
			return fail(err)
		}
		opened, err := root.open(wrap.networkId, unlockKey)
		clear(unlockKey)
		if err != nil {
			return fail(err)
		}
		roots[root.generation] = opened
	}
	return roots, nil
}

// Writes unlock.wrap or a keychain.wrap, and records whether the disk now holds it durably.
func (self *SidecarInstance) writeWrapWithLock(path string, content []byte) error {
	err := writeBackendFile(self.backend, path, content)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		self.durableWrapPaths[path] = true
	} else {
		delete(self.durableWrapPaths, path)
	}
	return err
}

// Writes the wrap file at path again, as content, which is what it holds now, unless this process wrote
// it whole.
func (self *SidecarInstance) requireDurableWrapWithLock(path string, content []byte) error {
	if self.wrapDurable(path) {
		return nil
	}
	return self.writeWrapWithLock(path, content)
}

// Whether this process wrote the wrap file at path whole, with no write of it failing since.
func (self *SidecarInstance) wrapDurable(path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.durableWrapPaths[path]
}

// Forgets what was written to path, which a removal takes.
func (self *SidecarInstance) forgetWrap(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.durableWrapPaths, path)
}

// Keeps an opened keychain, unless a lock got here first, which closes it.
func (self *SidecarInstance) cacheKeychain(opened *keychain) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.networkIdKeychains[opened.networkId] = opened
}

// Network n's keychain at its first enrollment (§5.9): R_n is created only here, and only when nothing
// is recorded for n. An existing wrap is an earlier enrollment that was killed before it recorded the
// network, so its root stands. Failed and lost create nothing.
func (self *SidecarInstance) createKeychain(networkId Id) (*keychain, error) {
	testHookBarrier("keys.create_keychain.before", networkId.String())
	var opened *keychain
	err := func() error {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		var err error
		opened, err = self.keychainWithLock(networkId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			opened, err = self.createKeychainWithLock(networkId)
		}
		return err
	}()
	testHookBarrier("keys.create_keychain.after", networkId.String())
	return opened, err
}

// A new R_n, wrapped under the current U.
func (self *SidecarInstance) createKeychainWithLock(networkId Id) (*keychain, error) {
	unlockKey, unlockGeneration, err := self.durableUnlockKeyWithLock()
	if err != nil {
		return nil, err
	}
	defer clear(unlockKey)
	root := make([]byte, localKeyByteCount)
	if _, err := io.ReadFull(self.random, root); err != nil {
		return nil, storeFault(err)
	}
	testHookSecret("R_n", root)
	wrapped, err := wrapKeychainRoot(networkId, 1, root, unlockGeneration, unlockKey, self.random)
	if err != nil {
		clear(root)
		return nil, storeFault(err)
	}
	wrap := &keychainWrap{networkId: networkId, roots: []keychainRoot{*wrapped}}
	if err := self.writeWrapWithLock(keychainWrapPath(networkId), wrap.encode()); err != nil {
		clear(root)
		return nil, err
	}
	opened := newKeychain(self, networkId, map[uint64][]byte{1: root}, 1)
	self.cacheKeychain(opened)
	return opened, nil
}

// The person confirmed re-enrollment as a new device after a loss of U (D-CORE-15). Only Lost allows
// this: a Locked or Failed store deletes nothing. Everything under the lost U goes, and so does the
// old instance id, so no item of the old key store can be read as this one's. Identity is recorded until
// the last step, so a kill here is still a loss, and the person confirms again.
func (self *SidecarInstance) ConfirmNewDevice() error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if self.state.Value() != SidecarInstanceLost {
		return errNothingLost
	}
	if err := self.removeTreeWithLock(networkTreeName + "/"); err != nil {
		return err
	}
	self.forgetWrap(unlockWrapPath)
	if err := self.backend.Remove(unlockWrapPath); err != nil {
		return err
	}
	if err := self.backend.SyncDirectory(unlockWrapPath); err != nil {
		return err
	}
	instanceId := NewId()
	err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.InstanceId = instanceId
		document.MachineIdHash = stateMachineIdHash(instanceId, self.machineId)
		document.NetworkRecords = []SidecarNetworkRecord{}
		document.PassAttemptMillis = nil
		return nil
	})
	if err != nil {
		return err
	}
	self.state.Set(SidecarInstanceLocked)
	return nil
}

// Retains a lost network after the trusted host checked the person's confirmation. Use the Sidecar's
// StartOverAsNewDevice entry for its lifecycle and confirmation checks.
func (self *SidecarInstance) ConfirmNewNetworkDevice(networkId Id) error {
	_, err := self.confirmNewNetworkDevice(networkId, self.ctx.Err)
	return err
}

// Removes every file under prefix.
func (self *SidecarInstance) removeTreeWithLock(prefix string) error {
	entries, err := self.backend.List(prefix)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		self.forgetWrap(entry.Name)
		if err := self.backend.Remove(entry.Name); err != nil {
			return err
		}
		if err := self.backend.SyncDirectory(entry.Name); err != nil {
			return err
		}
	}
	return nil
}

// What idle means for a daemon's instance (owner decision 284). The daemon follows its networks, syncs and searches with
// nobody at it, so its own keychain calls say nothing of the person; the requests on its local sockets do.
type SidecarAutoLockRule struct {
	// When the last request on a local socket came or was answered, now while one is being answered.
	LastRequest func() time.Time
	// Whether the daemon is busy (§5.8), which keeps the keychain open. Asked with no lock of the instance's held.
	Busy func() bool
}

// Has the instance count idle time by rule, in place of its keychain calls. A hold still counts.
func (self *SidecarInstance) SetAutoLockRule(rule *SidecarAutoLockRule) {
	self.autoLockRule.Store(rule)
}

// Opens the keychain again where it locked itself, or where the key store was locked or failed when it was last read,
// and the key store holds U, as the next local request does (owner decision 284; D-CORE-15's Locked row), and answers
// whether it is open. One the person locked waits for the person, and one the pass alone opens waits for the pass. A key
// store that just refused is not read again within StoreRetryInterval, so requests that waited behind one slow answer
// share it.
func (self *SidecarInstance) Reopen() bool {
	waits := func() bool {
		return !self.autoLocked.Load() && self.storeRefusal.Value() == SidecarKeyStoreOk
	}
	if waits() {
		return false
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if self.state.Value() == SidecarInstanceOpen {
		return true
	}
	if waits() || self.storeRefusal.Value() != SidecarKeyStoreOk && self.sinceStoreRefused() < self.settings.StoreRetryInterval {
		return false
	}
	return self.unlockWithLock(nil) == nil
}

// How the key store refused when it was last read, SidecarKeyStoreLocked or SidecarKeyStoreFailed, and the channel that
// closes on its next change: what a person is told of an instance that stays closed, and what a host waits out before it
// asks again. SidecarKeyStoreOk where the key store answered, or where the person has locked the instance since.
func (self *SidecarInstance) StoreRefusal() (SidecarKeyStoreStatus, chan struct{}) {
	return self.storeRefusal.Get()
}

// Notes what the key store answered a read or a write of W.
func (self *SidecarInstance) noteStoreAnswer(status SidecarKeyStoreStatus) {
	switch status {
	case SidecarKeyStorePresent, SidecarKeyStoreAbsent, SidecarKeyStoreOk:
		self.storeRefusal.Set(SidecarKeyStoreOk)
		return
	case SidecarKeyStoreLocked:
	default:
		status = SidecarKeyStoreFailed
	}
	self.storeRefusedElapsedMillis.Store(self.now().Sub(self.startedAt).Milliseconds())
	self.storeRefusal.Set(status)
}

// How long ago the key store last refused.
func (self *SidecarInstance) sinceStoreRefused() time.Duration {
	return self.now().Sub(self.startedAt) - time.Duration(self.storeRefusedElapsedMillis.Load())*time.Millisecond
}

// Marks a use of the keychain, which is what holds off auto-lock. Costs two atomic stores.
func (self *SidecarInstance) touch() {
	now := self.now()
	self.lastUseMillis.Store(now.UnixMilli())
	self.lastUseElapsedMillis.Store(now.Sub(self.startedAt).Milliseconds())
}

// Keeps auto-lock off until the answer is called: for work that must keep serving with no keychain call
// to show for it. An app's instance counts a keychain call or a hold as use, and a daemon's its requests
// (SetAutoLockRule) or a hold.
func (self *SidecarInstance) Hold() func() {
	self.holdCount.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.touch()
			self.holdCount.Add(-1)
		})
	}
}

// Drops U and every R_n from memory. The next use answers ErrSidecarStoreLocked until Unlock.
func (self *SidecarInstance) Lock() {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	self.autoLocked.Store(false)
	self.storeRefusal.Set(SidecarKeyStoreOk)
	self.lockWithLock()
}

// See Lock.
func (self *SidecarInstance) lockWithLock() {
	var keychains []*keychain
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, unlockKey := range self.generationUnlockKeys {
			clear(unlockKey)
		}
		self.generationUnlockKeys = nil
		self.unlockGeneration = 0
		for _, opened := range self.networkIdKeychains {
			keychains = append(keychains, opened)
		}
		self.networkIdKeychains = map[Id]*keychain{}
	}()
	for _, opened := range keychains {
		opened.close()
	}
	if self.state.Value() == SidecarInstanceOpen {
		self.state.Set(SidecarInstanceLocked)
	}
}

// Ends auto-lock and locks. Safe to call again.
func (self *SidecarInstance) Close() {
	self.cancel()
	self.Lock()
}

// How long until an open keychain has been idle for AutoLockTimeout. A hold counts as use, for a full
// timeout, which also keeps the loop from spinning while one stands. The longer of the two counts is the idle time: the
// wall clock's goes on while the computer sleeps, and the process's own goes on when a clock that was ahead is set right.
func (self *SidecarInstance) idleRemaining() time.Duration {
	if 0 < self.holdCount.Load() {
		return self.settings.AutoLockTimeout
	}
	now := self.now()
	lastUseMillis, lastUseElapsedMillis := self.lastUseMillis.Load(), self.lastUseElapsedMillis.Load()
	if rule := self.autoLockRule.Load(); rule != nil {
		lastRequest := rule.LastRequest()
		lastUseMillis, lastUseElapsedMillis = lastRequest.UnixMilli(), lastRequest.Sub(self.startedAt).Milliseconds()
	}
	idleMillis := max(now.UnixMilli()-lastUseMillis, now.Sub(self.startedAt).Milliseconds()-lastUseElapsedMillis)
	return max(self.settings.AutoLockTimeout-time.Duration(idleMillis)*time.Millisecond, 0)
}

// Auto-lock: waits out the idle time while the instance is open, and sleeps on its state otherwise. Each
// wake either locks, which ends the timer, or finds use, which sets a later one, so this never spins. A busy daemon is
// asked again a full timeout later.
func (self *SidecarInstance) run() {
	busy := func() bool {
		rule := self.autoLockRule.Load()
		return rule != nil && self.idleRemaining() == 0 && rule.Busy()
	}
	lockIfIdle := func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		if self.state.Value() == SidecarInstanceOpen && self.idleRemaining() == 0 {
			self.log.Infof("[keys]auto-lock after %v idle", self.settings.AutoLockTimeout)
			// first, so a request that finds it locked opens it again
			self.autoLocked.Store(true)
			self.lockWithLock()
		}
	}
	held := false
	for {
		state, changed := self.state.Get()
		var expired <-chan time.Time
		if state == SidecarInstanceOpen {
			remaining := self.idleRemaining()
			if held {
				remaining = self.settings.AutoLockTimeout
			}
			expired = self.after(remaining)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-changed:
			held = false
		case <-expired:
			if held = busy(); !held {
				lockIfIdle()
			}
		}
	}
}

// A network's id from a path in its directory, or false for any other path.
func networkIdOfPath(path string) (Id, bool) {
	rest, ok := strings.CutPrefix(path, networkTreeName+"/")
	if !ok {
		return Id{}, false
	}
	idStr, _, ok := strings.Cut(rest, "/")
	if !ok {
		return Id{}, false
	}
	networkId, err := ParseId(idStr)
	if err != nil {
		return Id{}, false
	}
	return networkId, true
}
