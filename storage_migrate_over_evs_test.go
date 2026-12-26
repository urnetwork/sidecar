//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A move's clients over a store whose config repo evs serves, opened as a move opens them: the log's base names a head
// that is read from evs under the config key this device holds. Synthetic values only.

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network's store and the evs that holds its config repo: its owner pushed the head at the log's Genesis and named it in
// base 1, as a network is founded.
func newStoreOverEvsTestNet(t *testing.T, networkLabel string, ownerLabel string) (*testConfigNet, *evsTestWorld) {
	t.Helper()
	net := newStorageJoinTestNet(t, networkLabel, ownerLabel)
	log, err := NewConfigLog(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	configRepoId, err := storageMigrationConfigRepoId(log.State())
	if err != nil {
		t.Fatal(err)
	}
	world := newEvsTestWorldOf(t, configRepoId)
	world.signer = &evsTestSigner{sidecarId: net.owner.sidecarId, privateKey: net.owner.key}
	world.authAtGenesis, world.authChain = true, bytes.Clone(log.State().Pin().GetChain())
	version, chain := evsConfigHeadTestPush(t, world, net.signedGenesis, nil)

	// the same log from its Genesis on, its base naming that head
	base := net.entries[0]
	net.log, net.n, net.chain, net.timeMs, net.entries = log, 0, bridge.GenesisChain(net.signedGenesis), testConfigStartMs, nil
	net.statesAt, net.verdicts = map[uint64]*ConfigState{0: log.State()}, map[uint64]ConfigVerdict{}
	verdict := net.push(net.editedBase(base, func(header *bridge.ProjectionHeader) {
		header.ConfigVersion, header.ConfigHeadSha256 = version, bytes.Clone(chain[:])
	}))
	if !verdict.Accepted() {
		t.Fatalf("base 1 over the head evs holds: %v", verdict.Refusal)
	}
	return net, world
}

// Has the phone's handle of ref reach net's log and the evs that holds its config repo. Its gkm holds nothing for this
// device, as after a recovery by the words.
func (self *storageRestoreTestPhone) reachOverEvs(ref StorageStoreRef, net *testConfigNet, world *evsTestWorld) {
	self.t.Helper()
	self.serveHosted(newStorageJoinTestStore(net))
	log := self.sidecar.sidecarApi
	previous := storageIslandStoreHandle
	storageIslandStoreHandle = func(asked *Sidecar, asks StorageStoreRef) *StorageStoreHandle {
		if asked != self.sidecar || !bytes.Equal(asks.GenesisSha256, ref.GenesisSha256) {
			return previous(asked, asks)
		}
		return &StorageStoreHandle{
			ref:       asks.clone(),
			evs:       StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: world}, PeerAuthenticated: true},
			gkm:       StorageEndpoint{Url: "https://gkm.example", Transport: &evsTestTransport{handler: http.NotFoundHandler()}, PeerAuthenticated: true},
			log:       StorageEndpoint{PeerAuthenticated: true},
			logClient: log,
		}
	}
	self.t.Cleanup(func() { storageIslandStoreHandle = previous })
}

// Puts generation 1 of the world's repo and its group's form into the device's own keychain, as its own clients keep them.
func (self *storageRestoreTestPhone) ownWorldKey(world *evsTestWorld) {
	self.t.Helper()
	signer, groupId := newGkmTestSigner("the config repo's keys"), NewId()
	key, rotate, err := newGkmFirstGenerationOver(world.repoId, groupId, evsTestRepoKey(world.repoId, 1).repoKey, gkmTestArgs(GkmCauseRequest))
	if err != nil {
		self.t.Fatal(err)
	}
	held := &gkmHeldGeneration{generation: gkmTestGeneration(self.t, signer, rotate), key: key}
	encoded, err := held.encode()
	if err != nil {
		self.t.Fatal(err)
	}
	form, err := proto.Marshal(&protocol.GroupForm{
		RepoId: world.repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: NewId().Bytes(), Generation: 1, Auth: gkmTestAuth(1),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	signedForm, err := proto.Marshal(&bridge.Signed{Body: form, SignerId: self.device.sidecarId.Bytes()})
	if err != nil {
		self.t.Fatal(err)
	}
	pins := &gkmRepoPins{groupId: groupId, generation: 1, commitment: rotate.GetCommitment()}
	own := self.instance.secrets(self.networkId, gkmUpkeepSecretsNamespace)
	for name, value := range map[string][]byte{
		gkmGenerationRecordName(world.repoId, 1): encoded,
		gkmFormRecordName(world.repoId):          signedForm,
		gkmRepoRecordName(world.repoId, "pins"):  pins.encode(),
	} {
		if err := own.Put(name, value); err != nil {
			self.t.Fatal(err)
		}
	}
}

// A move into the store this device uses hands on the keys this device holds, those it made after the move's clients
// opened among them: before it reads a repo there, and where a delivery waits for a key the clients lack. That store
// wraps none of them to the device that made them, so the clients could take them nowhere else.
func TestAMoveTakesTheKeysThisDeviceHoldsOfTheStoreInUse(t *testing.T) {
	_, phone, _, _ := newAdmittedImportTestPhone(t)
	net, world := newStoreOverEvsTestNet(t, "restored network", "new phone")
	inUse := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &phone.device.sidecarId, GenesisSha256: storageJoinTestGenesis(net)}
	phone.reachOverEvs(inUse, net, world)
	phone.ownWorldKey(world)
	tracker := phone.sidecar.storeTracker()
	func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.initialized, tracker.inUse = true, inUse.clone()
	}()
	source := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: evsTestBytes("source Genesis", 32)}
	access, err := phone.sidecar.ScopedStorageMigrationAccess(StorageMigrationMergeAuthority{})(t.Context(), source, inUse, false)
	if err != nil {
		t.Fatalf("a move into the store in use: %v", err)
	}
	defer access.Close()

	scoped := phone.sidecar.storageMigrationSecrets(phone.networkId, storageMigrationScopeDigest(inUse))
	holds := func(repoId Id) bool {
		t.Helper()
		held, err := storageMigrationHeldGeneration(scoped, repoId, 1)
		if err != nil {
			t.Fatal(err)
		}
		return held != nil && held.key != nil
	}
	read, delivered := NewId(), NewId()
	phone.ownKeys(read)(1)
	phone.ownKeys(delivered)(1)
	if holds(read) || holds(delivered) {
		t.Fatal("CONTROL FAILED: the move's clients hold keys made after they opened")
	}
	if err := access.TargetKeys(t.Context(), read); err != nil || !holds(read) || holds(delivered) {
		t.Fatalf("before the move reads a repo there, its clients hold the device's key of it: %t, %v", holds(read), err)
	}
	carry, verified := access.Keys.(*verifiedStorageMigrateGkmKeys)
	if !verified || carry.args.CatchUp == nil {
		t.Fatalf("a delivery that waits has nothing to catch up with: %T", access.Keys)
	}
	if err := carry.args.CatchUp(t.Context(), delivered); err != nil || !holds(delivered) {
		t.Fatalf("where a delivery waits, the move's clients hold the device's key of the repo: %t, %v", holds(delivered), err)
	}
}

// An imported store that admits this device opens with the keys the device has of it, and is still held to the member's
// words: one whose binding signs another Genesis stops the import, though every key of it is held, and nothing moves.
func TestAnAdmittedImportIsHeldToTheWords(t *testing.T) {
	for _, signsOther := range []bool{false, true} {
		loss, phone, _, clients := newAdmittedImportTestPhone(t)
		net, world := newStoreOverEvsTestNet(t, "restored network", "new phone")
		keys := recoverTestKeys(t, loss.words)
		defer keys.Erase()
		signed := storageJoinTestGenesis(net)
		if signsOther {
			signed = evsTestBytes("another Genesis", 32)
		}
		genesisSig, err := keys.SignGenesis(net.networkId, signed)
		if err != nil {
			t.Fatal(err)
		}
		header := net.header()
		sealed, err := SealConfigBody(evsTestRepoKey(world.repoId, 1), NewConfigSealContext(bridge.SignedType_SIGNED_RECOVERY_BIND, header), &protocol.RecoveryBindBody{
			XwingPublicKey: keys.XwingPublicKey(), SigningPublicKey: keys.SigningPublicKey(), GenesisSig: genesisSig,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
			Header: header, MemberId: phone.memberId.Bytes(), SigningKeySha256: keys.KeySha256(), SealedBody: sealed,
		})

		restored := &storageStateRestored{
			RecoveryId: NewId(), ExportId: NewId(), ExportTimeMs: testConfigStartMs, GenesisSha256: storageJoinTestGenesis(net),
			Restored: true, Admitted: true, Merge: true,
		}
		phone.reachOverEvs(*storageImportedRef(phone.device.sidecarId, restored), net, world)
		phone.ownWorldKey(world)
		if _, err := clients.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		_, err = phone.sidecar.openAdmittedImport(t.Context(), phone.sidecar.currentIdentity(), restored, keys, clients.Config.Authority())
		if stopped := errors.Is(err, ErrSidecarRecoveryStopped); stopped != signsOther {
			t.Fatalf("a binding that signs another Genesis, %t: %v", signsOther, err)
		}
		migrations, listErr := phone.sidecar.StorageMigrations().List()
		if listErr != nil || signsOther && len(migrations) != 0 {
			t.Fatalf("the moves after an import that stopped: %d, %v", len(migrations), listErr)
		}
	}
}

// A move down reads its source's log whole and has this device's own store judge it before the source stops for it. Once
// the source has stopped, a log not written here leaves the move to go on: nothing sequences it anywhere else.
func TestStorageWholeTakesALogOnlyItsStoreTakes(t *testing.T) {
	net, world := newStoreOverEvsTestNet(t, "network of a store that moves down", "owner")
	ctx, networkId := t.Context(), net.networkId
	device := newStorageJoinTestDevice(t, networkId, net.owner)
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	setTestStorageMode(t, device.sidecar, StorageModeIsland, net.owner.sidecarId)
	component := newTestStorageComponent(t, device.sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: networkId, Log: device.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	config := &testConfigClientWorld{
		t: t, net: net, projection: newTestConfigProjection(net), heads: newTestConfigHeadReader(net), store: newTestConfigClientStore(),
		clock: newTestConfigClock(), gkm: &testConfigGkm{},
	}
	config.publish()
	client := config.client(nil)
	config.caughtUp(client)
	device.sidecar.configFollower.Store(&SidecarConfigFollower{
		sidecar: device.sidecar, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding),
	})
	t.Cleanup(func() { device.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })
	from := world.reader(t, net.owner.sidecarId).client
	from.args.Config = func() GkmAuthView { return client.State() }

	sequencer, migrationId := service.ConfigSequencer(), NewId()
	var run *ConfigAdoptedRun
	asked := 0
	whole := &storageWholeDown{
		sidecar: device.sidecar, service: service, from: from, source: StorageStoreRef{Mode: StorageModeHosted},
		log: &testLogReleaser{ConfigProjectionReader: config.projection, release: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) {
			asked += 1
			// while the source stops, another move takes the same log into this store and out of it again
			if err := sequencer.WriteRun(ctx, networkId, run); err != nil {
				t.Error(err)
			}
			if _, err := sequencer.StopMoved(ctx, networkId, NewId()); err != nil {
				t.Error(err)
			}
			return tip, nil
		}},
	}
	var err error
	if run, err = whole.readRun(ctx, migrationId, world.repoId); err != nil || run == nil {
		t.Fatalf("the source's log: %+v, %v", run, err)
	}
	if err := whole.takeLog(ctx, migrationId, world.repoId); asked != 1 || !errors.Is(err, errStorageMigrateRetryPending) || storageWholeRunRefused(err) {
		t.Fatalf("a log its source stopped %d times and this store did not write: %v", asked, err)
	}
	if err := whole.takeLog(ctx, migrationId, world.repoId); asked != 1 || !errors.Is(err, errStorageWholeNotTaken) || !storageWholeRunRefused(err) {
		t.Fatalf("a log this device's store refuses was stopped %d times: %v", asked, err)
	}
}
