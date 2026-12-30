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
	// Past §5.4's attempts in its interval, of the pass and of a recovery code together, whether or not this one was
	// right.
	ErrSidecarPassLimited = errors.New("too many wrong attempts")
	// A caller that may not open a keychain (DaemonCall.MayOpenKeychain) asked to.
	ErrDaemonUnlockRefused = errors.New(
		"only the person can open the keychain, and under an agent or an editor ur can't tell the two apart: use the URnetwork app, or ur unlock in an ordinary terminal")
)

// A confirmation of a new device with no loss to confirm, which changes nothing: only a loss may go
// past D-CORE-15's table, never a lock or a fault.
var errNothingLost = errors.New("nothing is lost")

var (
	// No lost network can be started over in this state.
	ErrSidecarStartOverNothingLost = errNothingLost
	// The backend cannot move and durably isolate one network's tree.
	ErrSidecarStartOverStore = errors.New("the state store does not support retaining a lost network")
	// The network of a deleted account, or one this device signed out of, is not all gone from it yet: the network does
	// not open again, and the next start of the instance goes on erasing it.
	ErrSidecarErasePending = errors.New("the network's data is not all erased from this device yet; the next start goes on with it")
	// The network waits for its new device after a confirmed loss. The text says what helps: a logout is refused with it too.
	ErrSidecarStartOverPending = errors.New("this network waits for its new device after starting over: set this device up again in it, or take the start over back")
	// Nothing of a start over of this network is kept: there was none, or it stands since the new device's admission.
	ErrSidecarStartOverNothingKept = errors.New("no old device of this network is kept here: it was never started over, or another device has let the new one in since")
	// The old device's keychain had no pass, so only its member's recovery code opens it.
	ErrSidecarStartOverNoPass = errors.New("the old device kept here had no pass")
	// The network's log shows the new device admitted, so the start over stands.
	ErrSidecarStartOverAdmitted = errors.New("the new device has been let into this network, so starting over can't be taken back any more")
	// The network's log was not read to its tip, so nobody can say whether the start over stands, or who counts on the
	// device in place.
	ErrSidecarStartOverUnchecked = errors.New("whether starting over can be taken back couldn't be checked, so it isn't possible now: try again once this device is online")
	// Another device or person uses the storage that the device in place holds.
	ErrSidecarStartOverShared = errors.New("others use the storage on this device, so it stays in place while they do: remove them first, then go back to the old device")
	// The kept device's keys are not under the unlock key in use.
	ErrSidecarStartOverNeedsSecret = errors.New("this old device opens with its recovery code or the pass it had")
	// The network's log shows the old device revoked, so it would come back to nothing.
	ErrSidecarStartOverRevoked = errors.New("the old device was revoked in this network, so it can't come back")
	// The new device has cloud computers or servers in its log, which nothing here could list or stop once it is gone.
	ErrSidecarStartOverMachines = errors.New("this device has cloud computers or servers that only it can stop: remove them first, then take the start over back")
	// A local commit reached rename, but its directory did not sync. Reopen the instance to read the outcome.
	ErrSidecarStartOverCommitPending = errors.New("the start-over commit needs the state store reopened")
)

// Why no kept device can come back to its network now, as a daemon's answer and its status name it.
const (
	// Others use the storage of the device in place.
	SidecarTakeBackShared = "take_back_shared"
	// The device in place has cloud computers or servers that only it can stop.
	SidecarTakeBackMachines = "take_back_machines"
	// Another device let the one in place in.
	SidecarTakeBackAdmitted = "take_back_admitted"
	// Nobody can tell now.
	SidecarTakeBackUnchecked = "take_back_unchecked"
)

var sidecarTakeBackRefusals = []struct {
	reason string
	err    error
}{
	{reason: SidecarTakeBackShared, err: ErrSidecarStartOverShared},
	{reason: SidecarTakeBackMachines, err: ErrSidecarStartOverMachines},
	{reason: SidecarTakeBackAdmitted, err: ErrSidecarStartOverAdmitted},
	{reason: SidecarTakeBackUnchecked, err: ErrSidecarStartOverUnchecked},
}

// The fixed id of a refusal above, "" for any other error.
func SidecarTakeBackRefusalReason(err error) string {
	for _, refusal := range sidecarTakeBackRefusals {
		if errors.Is(err, refusal.err) {
			return refusal.reason
		}
	}
	return ""
}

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
	ctx      context.Context
	cancel   context.CancelFunc
	backend  SidecarStoreBackend
	keyStore SidecarKeyStore
	// Only reads the state (SidecarStateMember), so no new U is made in it.
	onlyReads bool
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
	// The last use somebody asked for, on both, which auto-lock runs from under AutoLockIgnoresReads.
	lastAskedMillis        atomic.Int64
	lastAskedElapsedMillis atomic.Int64
	holdCount              atomic.Int64
	// The holds of work that may stop getting on (HoldProgress).
	progressHolds *CallbackList[*keychainHold]
	// What idle means where a daemon serves the instance (SetAutoLockRule). Nil in an app's own.
	autoLockRule atomic.Pointer[SidecarAutoLockRule]
	// The instance locked itself, and nobody has opened or locked it since.
	autoLocked atomic.Bool
	// The person closed the keychain: only an unlock of theirs opens it.
	personLocked atomic.Bool
	// How often it closed while it was open, counted before anything of it is dropped.
	lockCount atomic.Uint64
	// How the key store last refused, SidecarKeyStoreLocked or SidecarKeyStoreFailed, and when, since startedAt;
	// SidecarKeyStoreOk where it was read, or where somebody has opened or locked the instance since.
	storeRefusal              *MonitorValue[SidecarKeyStoreStatus]
	storeRefusedElapsedMillis atomic.Int64
	// The last unlock didn't open the keychain, and nothing locked it since (PassOpens).
	unlockRefused atomic.Bool
	// What each host of this instance has at work (addBusyCheck).
	busyChecks *CallbackList[func() bool]

	stateLock sync.Mutex
	// Nil once sidecar.json fails to decode, which holds this instance at Failed.
	document *sidecarStateDocument
	// This process wrote or synced sidecar.json, so a power cut cannot take back what it says.
	documentDurable bool
	// U by generation. Holds more than one only during a rotation.
	generationUnlockKeys map[uint64][]byte
	unlockGeneration     uint64
	networkIdKeychains   map[Id]*keychain
	// The networks that ended here with a session's folder still standing (identity_erase.go).
	leftFolderNetworkIds map[Id]bool
	// The wrap files, unlock.wrap and each keychain.wrap, that this process wrote whole, so a power cut
	// cannot take back what they hold. A failed write leaves its path out, since its rename may have gone
	// through with its directory sync failing, and so does a file a killed process left, which this one
	// never wrote. Nothing goes under a key such a file names until it is written again (keys_rotate.go).
	durableWrapPaths map[string]bool
	// Native private record claims under stateLock. Each attempt owns its
	// network's durable record prefix until its completion channel closes.
	recordStoreClaims map[Id]<-chan struct{}

	// What writes each document whole that may have changes, under stateLock (state_document.go).
	documentFolds map[storeDocumentFold]func() error

	// Moves when a failed sync takes back batches a network's log held (SidecarStoreEpoch). One for every network, since
	// it moves so seldom.
	storeEpoch atomic.Uint64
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
		busyChecks:         NewCallbackList[func() bool](),
		progressHolds:      NewCallbackList[*keychainHold](),
		storeRefusal:       NewMonitorValue(SidecarKeyStoreOk),
		networkIdKeychains: map[Id]*keychain{},
		durableWrapPaths:   map[string]bool{},
		documentFolds:      map[storeDocumentFold]func() error{},
	}
	self.touchAsked()
	if err := self.loadDocument(); err != nil {
		self.state.Set(SidecarInstanceFailed)
	}
	if err := self.backend.RemoveTemp(); err != nil {
		self.log.Warningf("[keys]a killed write's temp files were not removed")
	}
	// before a return is finished: a network being erased comes back in no way
	self.resumeNetworkErases()
	self.resumeLeftStores(nil)
	// it moves files alone, so it waits for no unlock. A failure is met again where the network is read
	self.operationLock.Lock()
	if err := self.finishStartOverReturnsWithLock(); err != nil {
		self.log.Warningf("[identity]a start over that was taken back is not finished")
	}
	self.operationLock.Unlock()
	self.resumeKeptRemovals(nil)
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
		for i := range document.RetainedNetworks {
			if record := &document.RetainedNetworks[i].Record; record.valid() {
				record.ReplaceRequired = true
			}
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
	self.setDurableDocument(next)
	return nil
}

// setDocument for one this process has just written whole.
func (self *SidecarInstance) setDurableDocument(document *sidecarStateDocument) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.document = document
	self.documentDurable = true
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

// Who asks for an act on this device, as a host's own sign-in names it: the member (SidecarTokenMemberId) and the client
// the sign-in holds. The client proves the person of a sidecar enrolled under it that names nobody.
type SidecarSignIn struct {
	MemberId Id
	ClientId Id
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
		for i, retained := range document.RetainedNetworks {
			if document.awaitsNewDevice(retained.NetworkId) && document.retainedNetworkIndex(retained.NetworkId) == i {
				pending = append(pending, SidecarStartOverResult{NetworkId: retained.NetworkId, OldSidecarId: retained.OldSidecarId})
			}
		}
	}
	return pending
}

// Whether networkId is marked for erasing (identity_erase.go), so something of it may still be here.
func (self *SidecarInstance) networkErasePending(networkId Id) bool {
	document := self.currentDocument()
	return document != nil && document.erasesNetwork(networkId)
}

// The network's newest receipt at the latest local commit, if it has one.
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
	document := self.currentDocument()
	return document != nil && document.awaitsNewDevice(networkId)
}

// Records a network, the last step of an enrollment (CORE-M1-09). From here a lost key for this network
// is a loss and not a first run. A parent client id is optional and belongs only to a child.
func (self *SidecarInstance) RecordNetwork(record SidecarNetworkRecord) error {
	return self.commitNetworkRecord(record, false, nil)
}

// An enrollment may complete a pending start-over by passing its last check before the local commit.
// A caller that only records network metadata cannot complete one.
// replace commits the new client and its replacement of this network's previous machine in the same rename.
func (self *SidecarInstance) commitNetworkRecord(record SidecarNetworkRecord, replace bool, checkStartOver func() error) error {
	return self.commitCheckedNetworkRecord(record, replace, checkStartOver, nil)
}

// See commitNetworkRecord. checkKeys, nil for a caller that wrote no keys, runs under the operation lock that the commit
// takes, so what it finds still holds at the write.
func (self *SidecarInstance) commitCheckedNetworkRecord(record SidecarNetworkRecord, replace bool, checkStartOver func() error, checkKeys func() error) error {
	if record.NetworkId == (Id{}) || record.ClientId == (Id{}) || record.SidecarId == (Id{}) ||
		record.ConnectInstanceId == (Id{}) {
		return errNetworkRecord
	}
	if !record.validEnrollment() {
		return errors.New("a network record has invalid enrollment data")
	}
	return self.withNetworkRecordChange(record.NetworkId, func() error {
		if checkKeys != nil {
			if err := checkKeys(); err != nil {
				return err
			}
		}
		edit := func(document *sidecarStateDocument) error {
			if document.erasesNetwork(record.NetworkId) {
				// its account was deleted while this enrollment ran, and its keys are going
				return ErrSidecarErasePending
			}
			for _, other := range document.NetworkRecords {
				if other.NetworkId == record.NetworkId && other.ReplaceRequired && !replace {
					return ErrSidecarRestored
				}
				if other.NetworkId == record.NetworkId && other.SidecarId == record.SidecarId {
					// the same device's next generation goes on in its own storage
					record.StorePlaceId = other.StorePlaceId
				}
				if other.NetworkId == record.NetworkId && record.NetworkName == "" {
					record.NetworkName = other.NetworkName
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
			// storage a sign-out left here for this network is this device's again if its log can take it, which is told as
			// the store opens (storage_place.go); the note on it stays until then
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
		if replace || record.Generation != 1 || 0 <= document.retainedDeviceIndex(record.NetworkId, record.SidecarId) {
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
	if slices.ContainsFunc(wrap.roots, func(root keychainRoot) bool { return self.unlockKeyGivenUp(root.unlockGeneration) }) {
		// the key store has the lost U's item again: from here on the network is under the new one
		if wrap, err = self.rewrapRootsWithLock(wrap, opened.generationRoots); err != nil {
			opened.close()
			return nil, err
		}
		defer self.forgetLostUnlocksWithLock()
	}
	// A write goes under the newest root, which must outlive what goes under it.
	if err := self.requireDurableWrapWithLock(keychainWrapPath(networkId), wrap.encode()); err != nil {
		opened.close()
		return nil, err
	}
	// a kill's writes reach their files before any store reads one
	if err := opened.log.replay(); err != nil {
		opened.close()
		return nil, err
	}
	self.cacheKeychain(opened)
	return opened, nil
}

// Reads a keychain without updating its wrap or cache. A recorded network with a missing wrap or
// keychain is lost. A damaged one stays failed.
func (self *SidecarInstance) readNetworkKeychainWithLock(networkId Id) (*keychain, *keychainWrap, error) {
	// until a start over that was taken back is finished, the live tree is not the recorded device's
	if err := self.finishStartOverReturnWithLock(networkId); err != nil {
		return nil, nil, err
	}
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
	if errors.Is(err, ErrSidecarKeystoreLost) && !recorded {
		// an enrollment that never finished, under a U that was given up
		return nil, nil, ErrSidecarStoreAbsent
	}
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
// which is a failure and not a lock. One naming a U that was given up is lost while the key store has not got it back.
func (self *SidecarInstance) openRoots(wrap *keychainWrap) (map[uint64][]byte, error) {
	return self.openRootsUnder(wrap, self.namedUnlockKeyWithLock)
}

// openRoots with what answers a copy of U of a generation.
func (self *SidecarInstance) openRootsUnder(wrap *keychainWrap, unlockKeyOf func(generation uint64) ([]byte, error)) (map[uint64][]byte, error) {
	roots := map[uint64][]byte{}
	fail := func(err error) (map[uint64][]byte, error) {
		for _, opened := range roots {
			clear(opened)
		}
		return nil, err
	}
	for i := range wrap.roots {
		root := &wrap.roots[i]
		unlockKey, err := unlockKeyOf(root.unlockGeneration)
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
		// a network marked for erasing takes no new keychain, which the erase's next step would remove
		if err := self.finishNetworkEraseWithLock(networkId); err != nil {
			return err
		}
		var err error
		opened, err = self.keychainWithLock(networkId)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			if self.currentDocument().LostUnlockGeneration != 0 {
				// what an enrollment that never finished left under a U that was given up opens for nobody
				if err := self.removeTreeWithLock(networkDirectoryPath(networkId) + "/"); err != nil {
					return err
				}
			}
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
	// one an earlier enrollment's removal left is under a root that is gone
	if err := opened.log.removeSegments(); err != nil {
		opened.close()
		return nil, err
	}
	self.cacheKeychain(opened)
	return opened, nil
}

// Retains a lost network after the trusted host checked the person's confirmation, for the person whose it is. Use the
// Sidecar's StartOverAsNewDevice entry for its lifecycle and confirmation checks.
func (self *SidecarInstance) ConfirmNewNetworkDevice(networkId Id, signIn SidecarSignIn) error {
	_, err := self.confirmNewNetworkDevice(networkId, signIn, self.ctx.Err)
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
	// Whether the daemon is busy (§5.8) or offers an open session of a harness (owner decision 1716), which keeps the
	// keychain open. Asked with no lock of the instance's held.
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
		return self.personLocked.Load() || !self.autoLocked.Load() && self.storeRefusal.Value() == SidecarKeyStoreOk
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

// Marks a use of the keychain, which is what holds off auto-lock, but on a phone (AutoLockIgnoresReads) and on a daemon
// (SetAutoLockRule). Costs two atomic stores.
func (self *SidecarInstance) touch() {
	now := self.now()
	self.lastUseMillis.Store(now.UnixMilli())
	self.lastUseElapsedMillis.Store(now.Sub(self.startedAt).Milliseconds())
}

// Marks a use that somebody asked for, or work that is still going on, which holds off auto-lock everywhere.
func (self *SidecarInstance) touchAsked() {
	self.touch()
	now := self.now()
	self.lastAskedMillis.Store(now.UnixMilli())
	self.lastAskedElapsedMillis.Store(now.Sub(self.startedAt).Milliseconds())
}

// For what a person or a request asks of the keychain (§5.9's auto-lock): counts as a use, and opens one that the idle
// time closed, or whose key store could not answer before, where the key store alone can. One the person locked stays
// shut, and a failed or lost one waits for their word. Nothing that runs by itself calls this, or no lock would last.
func (self *SidecarInstance) Use() error {
	self.touchAsked()
	if self.state.Value() != SidecarInstanceLocked {
		return self.stateError()
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if self.state.Value() != SidecarInstanceLocked || self.personLocked.Load() || self.ctx.Err() != nil {
		return self.stateError()
	}
	return self.unlockWithLock(nil)
}

// Asks busy whenever the idle time is over: while it answers yes the keychain stays open (§5.8's busy rule). It runs on
// the auto-lock's goroutine, outside every lock, and must not block. The answer ends it, and is safe to call again.
func (self *SidecarInstance) addBusyCheck(busy func() bool) (remove func()) {
	checkId := self.busyChecks.Add(busy)
	return func() { self.busyChecks.Remove(checkId) }
}

// Whether any registered check says that the instance is busy.
func (self *SidecarInstance) busy() bool {
	return slices.ContainsFunc(self.busyChecks.Get(), func(busy func() bool) bool { return busy() })
}

// Keeps auto-lock off until the answer is called: for work that must keep serving with no keychain call
// to show for it. An app's instance counts a keychain call or a hold as use, and a daemon's its requests
// (SetAutoLockRule) or a hold.
func (self *SidecarInstance) Hold() func() {
	self.holdCount.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.touchAsked()
			self.holdCount.Add(-1)
		})
	}
}

// The hold of work that a person started and watches.
type keychainHold struct {
	// on the wall clock and since the instance's startedAt, as its last use
	lastProgressMillis        atomic.Int64
	lastProgressElapsedMillis atomic.Int64
}

// The key of the function that says work got on (workProgressed).
type workProgressKey struct{}

// Hold's, for work that a person started and watches: it holds only while the work gets on. The work runs under the
// answered context and says so there (workProgressed). HoldProgressTimeout after it last did, the idle time begins, and
// the work goes on or fails as it would after any lock. Lock and Close end a hold at once, and nothing here opens again.
func (self *SidecarInstance) HoldProgress(ctx context.Context) (context.Context, func()) {
	hold := &keychainHold{}
	progressed := func() {
		now := self.now()
		hold.lastProgressMillis.Store(now.UnixMilli())
		hold.lastProgressElapsedMillis.Store(now.Sub(self.startedAt).Milliseconds())
	}
	progressed()
	holdId := self.progressHolds.Add(hold)
	outer := workProgressed(ctx)
	ctx = context.WithValue(ctx, workProgressKey{}, func() {
		progressed()
		outer()
	})
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			self.touchAsked()
			self.progressHolds.Remove(holdId)
		})
	}
}

// What work calls, with the context it was given, whenever it gets on: a store answered, some bytes moved. A request that
// failed is none. Never nil.
func workProgressed(ctx context.Context) func() {
	if progressed, ok := ctx.Value(workProgressKey{}).(func()); ok {
		return progressed
	}
	return func() {}
}

// Drops U and every R_n from memory, for the person: every use answers ErrSidecarStoreLocked until Unlock.
func (self *SidecarInstance) Lock() {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	self.personLocked.Store(true)
	self.autoLocked.Store(false)
	self.storeRefusal.Set(SidecarKeyStoreOk)
	self.lockWithLock(false)
}

// See Lock. Answers the networks it closed, with every log cut that would be where isEnd says the instance closes.
func (self *SidecarInstance) lockWithLock(isEnd bool) []Id {
	if self.state.Value() == SidecarInstanceOpen {
		self.lockCount.Add(1)
	}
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
	networkIds := []Id{}
	for _, opened := range keychains {
		if isEnd {
			opened.log.end()
		}
		opened.close()
		networkIds = append(networkIds, opened.networkId)
	}
	if self.state.Value() == SidecarInstanceOpen {
		self.unlockRefused.Store(false)
		self.state.Set(SidecarInstanceLocked)
	}
	return networkIds
}

// Ends auto-lock and locks, leaving the state as an older version reads it. Safe to call again.
func (self *SidecarInstance) Close() {
	self.cancel()
	self.foldDocuments(func(Id) bool { return true })
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	self.forgetLoggedWithLock(self.lockWithLock(true))
}

// How long until an open keychain has been idle for AutoLockTimeout. A hold counts as use, for a full
// timeout, which also keeps the loop from spinning while one stands. One of work that may stop getting on counts as use
// until HoldProgressTimeout after it last did. Never more than a full timeout, since a hold may end sooner. The longer of
// the two counts is the idle time: the wall clock's goes on while the computer sleeps, and the process's own goes on when
// a clock that was ahead is set right.
func (self *SidecarInstance) idleRemaining() time.Duration {
	if 0 < self.holdCount.Load() {
		return self.settings.AutoLockTimeout
	}
	now := self.now()
	idleSince := func(millis int64, elapsedMillis int64) time.Duration {
		return time.Duration(max(now.UnixMilli()-millis, now.Sub(self.startedAt).Milliseconds()-elapsedMillis)) * time.Millisecond
	}
	var idle time.Duration
	if rule := self.autoLockRule.Load(); rule != nil {
		lastRequest := rule.LastRequest()
		idle = idleSince(lastRequest.UnixMilli(), lastRequest.Sub(self.startedAt).Milliseconds())
	} else if self.settings.AutoLockIgnoresReads {
		idle = idleSince(self.lastAskedMillis.Load(), self.lastAskedElapsedMillis.Load())
	} else {
		idle = idleSince(self.lastUseMillis.Load(), self.lastUseElapsedMillis.Load())
	}
	for _, hold := range self.progressHolds.Get() {
		idle = min(idle, idleSince(hold.lastProgressMillis.Load(), hold.lastProgressElapsedMillis.Load())-self.settings.HoldProgressTimeout)
	}
	return min(max(self.settings.AutoLockTimeout-idle, 0), self.settings.AutoLockTimeout)
}

// Auto-lock: waits out the idle time while the instance is open, and sleeps on its state otherwise. Each
// wake either locks, which ends the timer, or finds use or work, which sets a later one, so this never spins. A busy
// daemon is asked again a full timeout later.
func (self *SidecarInstance) run() {
	busy := func() bool {
		if self.idleRemaining() != 0 {
			return false
		}
		rule := self.autoLockRule.Load()
		return self.busy() || rule != nil && rule.Busy()
	}
	lockIfIdle := func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		if self.state.Value() == SidecarInstanceOpen && self.idleRemaining() == 0 {
			self.log.Infof("[keys]auto-lock after %v idle", self.settings.AutoLockTimeout)
			// first, so a request that finds it locked opens it again
			self.autoLocked.Store(true)
			self.lockWithLock(false)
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
			if held = busy(); held {
				self.touchAsked()
				continue
			}
			lockIfIdle()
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
