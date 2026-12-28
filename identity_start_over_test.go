//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A native fixture faults only at the selected start-over durability boundaries.
type startOverTestBackend struct {
	*osStoreBackend
	afterMove func()
	// after the move, and after each sidecar.json
	afterStep               func()
	beforeReplacementRename atomic.Pointer[func()]
	failReplacementSync     atomic.Bool
	failRemoval             atomic.Bool
	failReturn              atomic.Bool
	// a removal that is about to fail
	onRemoval func()
}

func (self *startOverTestBackend) retainStartOverNetwork(livePath string, retainedPath string) error {
	if err := self.osStoreBackend.retainStartOverNetwork(livePath, retainedPath); err != nil {
		return err
	}
	if self.afterMove != nil {
		self.afterMove()
	}
	if self.afterStep != nil {
		self.afterStep()
	}
	return nil
}

func (self *startOverTestBackend) returnStartOverNetwork(retainedPath string, livePath string) error {
	if self.failReturn.Load() {
		return errMediumFault
	}
	if err := self.osStoreBackend.returnStartOverNetwork(retainedPath, livePath); err != nil {
		return err
	}
	if self.afterStep != nil {
		self.afterStep()
	}
	return nil
}

func (self *startOverTestBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.osStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &startOverTestFile{SidecarStoreBackendFile: file, beforeReplacementRename: self.beforeReplacementRename.Load(), afterStep: self.afterStep}, nil
}

func (self *startOverTestBackend) removeStartOverNetwork(retainedPath string) error {
	if self.failRemoval.Load() {
		if self.onRemoval != nil {
			self.onRemoval()
		}
		return errMediumFault
	}
	return self.osStoreBackend.removeStartOverNetwork(retainedPath)
}

func (self *startOverTestBackend) SyncDirectory(path string) error {
	if path == stateJsonPath && self.failReplacementSync.Load() {
		document, err := readBackendFile(self.osStoreBackend, path, cheapKeychainSettings().KeychainSettings.StateJsonMaxByteCount)
		if err != nil {
			return err
		}
		if bytes.Contains(document, []byte(`"replacement_committed": true`)) {
			return errMediumFault
		}
	}
	return self.osStoreBackend.SyncDirectory(path)
}

type startOverTestFile struct {
	SidecarStoreBackendFile
	beforeReplacementRename *func()
	afterStep               func()
	replacement             bool
}

func (self *startOverTestFile) Rename(path string) error {
	if err := self.SidecarStoreBackendFile.Rename(path); err != nil {
		return err
	}
	if path == stateJsonPath && self.afterStep != nil {
		self.afterStep()
	}
	return nil
}

func (self *startOverTestFile) Write(data []byte) (int, error) {
	self.replacement = bytes.Contains(data, []byte(`"replacement_committed": true`))
	return self.SidecarStoreBackendFile.Write(data)
}

func (self *startOverTestFile) Sync() error {
	if err := self.SidecarStoreBackendFile.Sync(); err != nil {
		return err
	}
	if self.replacement && self.beforeReplacementRename != nil {
		(*self.beforeReplacementRename)()
	}
	return nil
}

// Neither the host nor platform reaches a real account, transport, or credential store.
type startOverTestHost struct{ *testSidecarHost }

func (self *startOverTestHost) HostCredentialStores() []SidecarHostCredentialStore { return nil }

type startOverTestPlatform struct {
	*testSidecarPlatform
	api *testEnrollApi
}

func (self *startOverTestPlatform) ApiTransport() http.RoundTripper { return self.api }

type startOverTestWorld struct {
	backend      *startOverTestBackend
	keyStore     *fakeKeyStore
	api          *testEnrollApi
	instance     *SidecarInstance
	sidecar      *Sidecar
	oldSidecarId Id
	retainedPath string
	sealedFile   []byte
	otherFile    []byte
	// the lost network's keychain.wrap, whose loss is all that is wrong with it
	keychainWrap []byte
}

const (
	startOverTestFileName = "start-over-fixture"
	startOverTestFilePath = "evs/" + startOverTestFileName
)

func newStartOverTestWorld(t *testing.T) *startOverTestWorld {
	t.Helper()
	return newStartOverTestWorldOf(t, testClientTokenOf)
}

// A world whose auth keys enroll the clients that token makes.
func newStartOverTestWorldOf(t *testing.T, token func(networkId Id, clientId Id) string) *startOverTestWorld {
	t.Helper()
	backend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	world := &startOverTestWorld{
		backend:  &startOverTestBackend{osStoreBackend: backend},
		keyStore: newFakeKeyStore(),
		api:      newTestEnrollApi(t),
	}
	world.api.mint = func(clientId Id) string { return token(world.api.networkId, clientId) }
	world.open(t, nil)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	_, err = world.sidecar.StartOverAsNewDevice(context.Background(), world.signIn(), SidecarActConfirmed, false)
	requireError(t, err, ErrSidecarStartOverNothingLost)
	world.oldSidecarId = world.sidecar.Identity().SidecarId
	world.retainedPath = (sidecarRetainedNetwork{NetworkId: world.api.networkId, OldSidecarId: world.oldSidecarId}).path()
	enrollTestNetwork(t, world.instance, otherTestNetworkId)
	writeStoreFile(t, storeOf(t, world.instance, world.api.networkId, "evs"), startOverTestFileName, []byte("first synthetic network"))
	writeStoreFile(t, storeOf(t, world.instance, otherTestNetworkId, "evs"), startOverTestFileName, []byte("second synthetic network"))
	world.sealedFile = readBackend(t, world.backend, networkFilePath(world.api.networkId, startOverTestFilePath))
	world.otherFile = readBackend(t, world.backend, networkFilePath(otherTestNetworkId, startOverTestFilePath))
	world.close(t)
	world.keychainWrap = readBackend(t, world.backend, keychainWrapPath(world.api.networkId))
	if err := world.backend.Remove(keychainWrapPath(world.api.networkId)); err != nil {
		t.Fatal(err)
	}
	if err := world.backend.SyncDirectory(keychainWrapPath(world.api.networkId)); err != nil {
		t.Fatal(err)
	}
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	return world
}

func (self *startOverTestWorld) open(t *testing.T, networkId *Id) {
	t.Helper()
	self.openWith(t, networkId, testPass, nil)
}

// Opens the world as a restart does, with want as its unlock's answer to passphrase.
func (self *startOverTestWorld) openWith(t *testing.T, networkId *Id, passphrase []byte, want error) {
	t.Helper()
	self.instance = newInstanceOn(t, self.backend, self.keyStore)
	if err := self.instance.Unlock(passphrase); !errors.Is(err, want) {
		t.Fatalf("the unlock answered %v, want %v", err, want)
	}
	self.sidecar = self.newSidecar(t, networkId, self.api)
}

func (self *startOverTestWorld) newSidecar(t *testing.T, networkId *Id, api *testEnrollApi) *Sidecar {
	t.Helper()
	host := &startOverTestHost{testSidecarHost: &testSidecarHost{store: self.instance.Store(networkId)}}
	platform := &startOverTestPlatform{testSidecarPlatform: newTestSidecarPlatform(), api: api}
	sidecar, err := NewSidecar(context.Background(), host, nil, testSidecarSettings(platform))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStartOverTestSidecar(t, sidecar) })
	return sidecar
}

func closeStartOverTestSidecar(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
	defer cancel()
	if err := sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
}

func (self *startOverTestWorld) close(t *testing.T) {
	t.Helper()
	closeStartOverTestSidecar(t, self.sidecar)
	self.instance.Close()
}

func (self *startOverTestWorld) confirm(t *testing.T) {
	t.Helper()
	result, err := self.sidecar.StartOverAsNewDevice(context.Background(), self.signIn(), SidecarActConfirmed, false)
	if err != nil || result == nil || result.NetworkId != self.api.networkId || result.OldSidecarId != self.oldSidecarId {
		t.Fatalf("confirmation = %+v, %v", result, err)
	}
	if status := self.sidecar.Status(); !startOverTestWaiting(status) {
		t.Fatalf("state on return = %+v", status)
	}
	self.requireRetained(t)
}

// The person of the world's clients: testClientTokenOf's owner is the network's.
func (self *startOverTestWorld) signIn() SidecarSignIn {
	return SidecarSignIn{MemberId: self.api.networkId, ClientId: NewId()}
}

func (self *startOverTestWorld) enroll() error {
	return self.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()})
}

func (self *startOverTestWorld) requireRetained(t *testing.T) {
	t.Helper()
	if got := readBackend(t, self.backend, self.retainedPath+"/"+startOverTestFilePath); !bytes.Equal(got, self.sealedFile) {
		t.Fatal("the retained file changed")
	}
	if got := readBackend(t, self.backend, networkFilePath(otherTestNetworkId, startOverTestFilePath)); !bytes.Equal(got, self.otherFile) {
		t.Fatal("another network's sealed file changed")
	}
}

// The authority as a follower installs it, which names nobody admitted yet.
func (self *startOverTestWorld) install(t *testing.T) *startOverTestAuthority {
	t.Helper()
	authority := &startOverTestAuthority{testActAuthority: newTestActAuthority()}
	t.Cleanup(self.sidecar.InstallAuthority(authority))
	return authority
}

// A log that a refresh reads to its tip, except where fault says why it can't.
type startOverTestAuthority struct {
	*testActAuthority
	fault atomic.Pointer[error]
	// what a refresh finds in the log
	atRefresh atomic.Pointer[func()]
	// the device whose own log this is
	founderId atomic.Pointer[Id]
	// another device or person uses it too
	shared atomic.Bool
	// a server or a cloud computer is in the log
	tagged atomic.Bool
	// the log can't say whether one is
	taggedUnread atomic.Bool
	// the recovery code that the log names for every member
	binding atomic.Pointer[bridge.RecoveryBindingRow]
}

func (self *startOverTestAuthority) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	return self.binding.Load()
}

func (self *startOverTestAuthority) hasTaggedDevices() (tagged bool, read bool) {
	return self.tagged.Load(), !self.taggedUnread.Load()
}

func (self *startOverTestAuthority) founded(sidecarId Id) bool {
	founderId := self.founderId.Load()
	return founderId != nil && *founderId == sidecarId
}

func (self *startOverTestAuthority) foundedAlone(sidecarId Id) bool {
	return self.founded(sidecarId) && !self.shared.Load()
}

func (self *startOverTestAuthority) usedByOthers(sidecarId Id) bool {
	return self.shared.Load()
}

func (self *startOverTestAuthority) Refresh(ctx context.Context) error {
	if fault := self.fault.Load(); fault != nil {
		return *fault
	}
	if atRefresh := self.atRefresh.Load(); atRefresh != nil {
		(*atRefresh)()
	}
	return nil
}

// An entry that admits the device, and at revokedAt, zero for never, revokes it.
func (self *startOverTestAuthority) admit(sidecarId Id, revokedAt uint64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sidecars[sidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), AdmittedAt: 41, RevokedAt: revokedAt}}
	}()
	self.apply(&SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: 41, Chain: make([]byte, 32)}})
}

// The old device's files outlive the new one's enrollment. They go once the network's log names the new one admitted.
func (self *startOverTestWorld) requireRemovedOnceAdmitted(t *testing.T) {
	t.Helper()
	self.requireRetained(t)
	self.install(t).admit(self.sidecar.Identity().SidecarId, 0)
	awaitSearchState(t, "the old device's files to go", func() bool {
		return self.instance.currentDocument().retainedNetworkIndex(self.api.networkId) < 0
	})
	self.requireRemoved(t)
}

func (self *startOverTestWorld) requireRemoved(t *testing.T) {
	t.Helper()
	entries, err := self.backend.List(self.retainedPath + "/")
	if err != nil || len(entries) != 0 {
		t.Fatalf("retained files remain: %v, %v", entries, err)
	}
	if self.instance.currentDocument().retainedNetworkIndex(self.api.networkId) >= 0 {
		t.Fatal("retention receipt remains")
	}
	if got := readBackend(t, self.backend, networkFilePath(otherTestNetworkId, startOverTestFilePath)); !bytes.Equal(got, self.otherFile) {
		t.Fatal("another network's sealed file changed")
	}
}

func startOverTestLost(status SidecarStatus) bool {
	return status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonKeystoreLost
}

func startOverTestWaiting(status SidecarStatus) bool {
	return status.State == SidecarStateUnenrolled && status.Reason == "" && status.Generation == 0
}

func TestStartOverRetainsUntilTheLogAdmitsTheNewDevice(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	if records := world.instance.Networks(); len(records) != 1 || records[0].NetworkId != otherTestNetworkId {
		t.Fatalf("networks after confirmation: %+v", records)
	}
	world.close(t)
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
	pending := world.instance.PendingStartOverNetworks()
	if len(pending) != 1 || pending[0].NetworkId != world.api.networkId || pending[0].OldSidecarId != world.oldSidecarId {
		t.Fatalf("pending = %+v", pending)
	}
	world.requireRetained(t)

	unpinned := world.newSidecar(t, nil, world.api)
	awaitSidecarStatus(t, unpinned, startOverTestWaiting)
	ctx := context.Background()
	requireError(t, unpinned.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}), ErrSidecarStartOverPending)
	closeStartOverTestSidecar(t, unpinned)
	wrong := world.newSidecar(t, &world.api.networkId, newTestEnrollApi(t))
	awaitSidecarStatus(t, wrong, startOverTestWaiting)
	requireError(t, wrong.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}), ErrSidecarEnrolled)
	closeStartOverTestSidecar(t, wrong)
	requireError(t, world.instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: world.api.networkId, SidecarId: NewId(), ClientId: NewId(), ConnectInstanceId: NewId(), Generation: 1,
	}), ErrSidecarStartOverPending)
	world.requireRetained(t)

	if err := world.sidecar.Enroll(ctx, &SidecarEnrollCredential{
		MintChild: func(context.Context, []byte) (*SidecarAuthClientResult, error) {
			clientId := NewId()
			return &SidecarAuthClientResult{
				ClientId: clientId, ByClientJwt: testPairChildToken(world.api.networkId, clientId, true),
				AdminRefused: true, StrictExp: true,
			}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.Identity()
	if identity == nil || identity.SidecarId == world.oldSidecarId || identity.NetworkId != world.api.networkId || !world.sidecar.Paired() {
		t.Fatalf("replacement identity = %+v", identity)
	}
	world.requireRemovedOnceAdmitted(t)
	world.api.stateLock.Lock()
	defer world.api.stateLock.Unlock()
	if len(world.api.removed) != 1 || world.api.removed[0] != world.api.clients[1] {
		t.Fatalf("removed clients = %v, issued = %v", world.api.removed, world.api.clients)
	}
}

// The key store lost the instance's own key: the person starts over in the running app, enrolls and goes online, with no
// restart between, and the pass that the lost key had opens the other network afterwards.
func TestStartOverWhereTheInstancesKeyIsLost(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.close(t)
	networkId := world.api.networkId
	if err := writeBackendFile(world.backend, keychainWrapPath(networkId), world.keychainWrap); err != nil {
		t.Fatal(err)
	}
	world.keyStore.lose()
	world.instance = newInstanceOn(t, world.backend, world.keyStore)
	requireError(t, world.instance.Unlock(nil), ErrSidecarKeystoreLost)
	world.sidecar = world.newSidecar(t, &networkId, world.api)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	before := backendSnapshot(t, world.backend)
	_, err := world.sidecar.StartOverAsNewDevice(t.Context(), world.signIn(), SidecarActConfirmed, true)
	requireError(t, err, ErrSidecarActMode)
	_, err = world.sidecar.StartOverAsNewDevice(t.Context(), SidecarSignIn{MemberId: NewId(), ClientId: NewId()}, SidecarActConfirmed, false)
	requireError(t, err, ErrSidecarOtherMember)
	requireSameBackend(t, before, world.backend)

	world.confirm(t)
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if world.sidecar.Identity().SidecarId == world.oldSidecarId {
		t.Fatal("the old device came back")
	}
	world.requireRemovedOnceAdmitted(t)
	_, err = world.instance.keychainFor(otherTestNetworkId)
	requireError(t, err, ErrSidecarKeystoreLost)
	if err := world.sidecar.UnlockLostNetworks(testPass); err != nil {
		t.Fatal(err)
	}
	requireStoreFile(t, storeOf(t, world.instance, otherTestNetworkId, "evs"), startOverTestFileName, []byte("second synthetic network"))
	requireNoLostKey(t, world.instance)
}

func TestStartOverRefusesWithoutChangingTheLostNetwork(t *testing.T) {
	world := newStartOverTestWorld(t)
	before := backendSnapshot(t, world.backend)
	ctx := context.Background()
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		_, err := world.sidecar.StartOverAsNewDevice(ctx, world.signIn(), origin, false)
		requireError(t, err, ErrSidecarActMode)
	}
	_, err := world.sidecar.StartOverAsNewDevice(ctx, world.signIn(), SidecarActConfirmed, true)
	requireError(t, err, ErrSidecarActMode)
	world.instance.Lock()
	_, err = world.sidecar.StartOverAsNewDevice(ctx, world.signIn(), SidecarActConfirmed, false)
	requireError(t, err, ErrSidecarStoreLocked)
	requireSameBackend(t, before, world.backend)
}

func TestStartOverCanceledAfterRetainingStillReadsAsLost(t *testing.T) {
	world := newStartOverTestWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	world.backend.afterMove = cancel
	_, err := world.sidecar.StartOverAsNewDevice(ctx, world.signIn(), SidecarActConfirmed, false)
	requireError(t, err, context.Canceled)
	world.requireRetained(t)
	world.close(t)
	world.backend.afterMove = nil
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	world.confirm(t)
}

func TestStartOverCanceledBeforeReplacementCommitKeepsTheRetainedNetwork(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	beforeRename := func() { cancel() }
	world.backend.beforeReplacementRename.Store(&beforeRename)
	requireError(t, world.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}), context.Canceled)
	world.requireRetained(t)
	staged, err := loadSidecarIdentity(world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace))
	if err != nil {
		t.Fatal(err)
	}
	defer staged.keys.erase()

	world.close(t)
	world.backend.beforeReplacementRename.Store(nil)
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, startOverTestWaiting)
	if world.sidecar.Identity() != nil || world.sidecar.BoundGeneration() != 0 {
		t.Fatal("the interrupted enrollment installed an identity")
	}
	_, err = world.sidecar.DpopSigner()
	requireError(t, err, ErrSidecarNoIdentity)
	genesis := sha256.Sum256([]byte("replacement genesis"))
	_, err = world.sidecar.Anchor()
	requireError(t, err, ErrSidecarNoIdentity)
	requireError(t, world.sidecar.TrustFirstUse(genesis[:]), ErrSidecarNoIdentity)
	world.requireRetained(t)
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if world.sidecar.Identity().SidecarId == staged.identity.SidecarId {
		t.Fatal("the canceled identity was reused")
	}
	if err := world.sidecar.TrustFirstUse(genesis[:]); err != nil {
		t.Fatal(err)
	}
	anchor, err := world.sidecar.Anchor()
	if err != nil || anchor == nil || anchor.Source != SidecarAnchorFirstUse || !bytes.Equal(anchor.GenesisSha256, genesis[:]) {
		t.Fatalf("replacement anchor = %+v, %v", anchor, err)
	}
	world.requireRemovedOnceAdmitted(t)
}

// Pause first use after selecting the namespace. While that call is in flight, lose the keychain,
// confirm a new device and open its candidate keychain without recording the replacement.
func TestStartOverCannotRedirectAnAnchorToTheCandidate(t *testing.T) {
	instance, backend, _ := enrolledInstance(t)
	sidecar := &Sidecar{instance: instance, networkId: &testNetworkId}
	original, err := sidecar.anchorSecrets()
	if err != nil {
		t.Fatal(err)
	}
	genesis := sha256.Sum256([]byte("original genesis"))
	selected := make(chan struct{})
	resume := make(chan struct{})
	var paused atomic.Bool
	now := instance.now
	instance.now = func() time.Time {
		if paused.CompareAndSwap(false, true) {
			close(selected)
			<-resume
		}
		return now()
	}
	result := make(chan error, 1)
	go func() { result <- sidecar.TrustFirstUse(genesis[:]) }()
	select {
	case err := <-result:
		t.Fatalf("first use returned before reading the keychain: %v", err)
	case <-selected:
	}
	var firstUseErr error
	func() {
		defer func() {
			close(resume)
			firstUseErr = <-result
		}()
		instance.Lock()
		if err := backend.Remove(keychainWrapPath(testNetworkId)); err != nil {
			t.Fatal(err)
		}
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		if err := instance.ConfirmNewNetworkDevice(testNetworkId, testEnrolledSignIn); err != nil {
			t.Fatal(err)
		}
		if _, err := instance.createKeychain(testNetworkId); err != nil {
			t.Fatal(err)
		}
	}()
	requireError(t, firstUseErr, ErrSidecarStoreLocked)
	requireError(t, original.Put(sidecarAnchorRecordName, genesis[:]), ErrSidecarStoreLocked)
	_, err = instance.secrets(testNetworkId, sidecarCoreSecretsNamespace).Get(sidecarAnchorRecordName)
	requireError(t, err, ErrSidecarStoreAbsent)
}

func TestStartOverUncertainReplacementCommitPreservesClientAndFiles(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	world.backend.failReplacementSync.Store(true)
	requireError(t, world.enroll(), ErrSidecarStartOverCommitPending)
	world.requireRetained(t)
	world.api.stateLock.Lock()
	removed := len(world.api.removed)
	world.api.stateLock.Unlock()
	if removed != 0 {
		t.Fatalf("removed %d clients after an uncertain commit", removed)
	}
	world.close(t)
	world.backend.failReplacementSync.Store(false)
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if world.sidecar.Identity().SidecarId == world.oldSidecarId {
		t.Fatal("the old identity was restored")
	}
	world.requireRemovedOnceAdmitted(t)
}

// A removal that fails is made again at the next start, once the log is read, and until then nothing of it is forgotten.
func TestStartOverRemovalGoesOnAfterAFailure(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	refused := make(chan struct{}, 1)
	world.backend.onRemoval = func() {
		select {
		case refused <- struct{}{}:
		default:
		}
	}
	world.backend.failRemoval.Store(true)
	world.install(t).admit(world.sidecar.Identity().SidecarId, 0)
	select {
	case <-refused:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the removal was not tried")
	}
	world.requireRetained(t)
	if _, ok := world.instance.retainedStartOverNetwork(world.api.networkId); !ok {
		t.Fatal("the receipt went before its files")
	}
	world.close(t)
	world.backend.onRemoval = nil
	world.backend.failRemoval.Store(false)
	world.open(t, &world.api.networkId)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	world.requireRemovedOnceAdmitted(t)
}

// Signing out takes the old device's files with the live ones, admitted or not, and with them what was kept of the lost key.
// While a start over waits for its new device it is refused as before.
func TestStartOverGoesWithTheLogout(t *testing.T) {
	world := newStartOverTestWorld(t)
	world.confirm(t)
	err := world.sidecar.Logout(t.Context())
	requireError(t, err, ErrSidecarStartOverPending)
	// ur prints the refusal as it is, so it names both ways on
	for _, way := range []string{"set this device up again", "take the start over back"} {
		if !strings.Contains(err.Error(), way) {
			t.Errorf("the refused logout says %q", err)
		}
	}
	world.requireRetained(t)
	if err := world.enroll(); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	world.requireRetained(t)
	world.install(t)
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.requireRemoved(t)
	networkId := world.api.networkId.String()
	for path := range backendSnapshot(t, world.backend) {
		if strings.Contains(path, networkId) {
			t.Errorf("%s stayed", path)
		}
	}
	if bytes.Contains(readBackend(t, world.backend, stateJsonPath), []byte(networkId)) {
		t.Error("sidecar.json still names the network")
	}
}
