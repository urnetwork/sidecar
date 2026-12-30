//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// What our servers are told of which device has the network's own storage, and when (storage_holder_tell.go). Synthetic values
// only.

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Our servers as a test has them: the holder that they have, those that they signed out, and what they were told.
type testStorageHolderApi struct {
	away bool
	// they don't know that the network let the device in
	notLetIn bool
	named    StorageHolderNamed
	removed  []Id
	told     []*storageHolderTell
}

func (self *testStorageHolderApi) install(sidecar *Sidecar) {
	sidecar.storageCopies().tellHolder = self.tell
}

func (self *testStorageHolderApi) tell(ctx context.Context, tell *storageHolderTell) error {
	self.told = append(self.told, tell)
	refused := func(code string, otherId *Id) error {
		return &SidecarApiError{Route: "POST /sidecar/storage-holder", Status: http.StatusOK, Code: code, SuccessorId: otherId}
	}
	switch {
	case self.away:
		return &SidecarApiError{Route: "POST /sidecar/storage-holder", Status: http.StatusServiceUnavailable}
	case self.notLetIn:
		return refused(SidecarLetInCodeNotLetIn, nil)
	case slices.Contains(self.removed, tell.HolderId):
		return refused("storage_to", nil)
	case self.named.HolderId == (Id{}), slices.Contains(self.removed, self.named.HolderId), self.named.HolderId == tell.HolderId, slices.Contains(tell.From, self.named.HolderId),
		self.named.EnclaveId != nil && slices.Contains(tell.From, *self.named.EnclaveId):
		self.named = StorageHolderNamed{HolderId: tell.HolderId, EnclaveId: tell.EnclaveTagId}
		return nil
	}
	holderId := self.named.HolderId
	return refused(sidecarRemoveStorageTaken, &holderId)
}

// The device that had the storage stops for the new one only once our servers have the new one: while they don't answer the
// move waits, and that one goes on. The person reads what they are to do about it, which isn't the same where our servers did
// answer and only don't know yet that this device was let in. A copy that took its place meanwhile keeps it. Where they still have the device of a move
// that ended halfway, the log that names this one is the better word.
func TestTheOldHolderStopsOnceOurServersHaveTheNewOne(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	net := across.net
	across.designate(across.next, across.holder)
	device := newStorageJoinTestDevice(t, net.networkId, across.next)
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	device.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &across.next.sidecarId, "", true })
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: device.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the network service did not open")
	}
	run, err := verifyConfigAdoptRun(service.ConfigSequencer().settings.Verifier, net.signedGenesis, net.entries, maps.Clone(net.source.rows))
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	holderId, nextId, otherId := across.holder.sidecarId, across.next.sidecarId, NewId()
	for name, c := range map[string]struct {
		api     testStorageHolderApi
		stops   bool
		waits   bool
		words   string
		namedBy int
	}{
		"nothing was said yet":            {stops: true, namedBy: 1},
		"the holder is known":             {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: holderId}}, stops: true, namedBy: 1},
		"the answer was lost before":      {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: nextId}}, stops: true, namedBy: 1},
		"our servers are away":            {api: testStorageHolderApi{away: true}, waits: true, words: "they didn't answer. Try again once this device is online", namedBy: 1},
		"they don't know who let it in":   {api: testStorageHolderApi{notLetIn: true}, waits: true, words: "Turn your other devices on and try again in a minute", namedBy: 1},
		"a copy took the holder's place":  {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: otherId}, removed: []Id{holderId}}, namedBy: 2},
		"another move ended halfway":      {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: otherId}}, stops: true, namedBy: 3},
		"a move into an enclave did that": {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: otherId, EnclaveId: &nextId}}, stops: true, namedBy: 3},
	} {
		func() {
			defer nameTestCase(t, name)()
			api := c.api
			api.install(device.sidecar)
			asked := 0
			whole := &storageWholeAcross{storageWholeDown: storageWholeDown{
				sidecar: device.sidecar, service: service, source: across.store(across.holder), destination: across.store(across.next),
				log: &testLogReleaser{release: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) {
					asked += 1
					if api.named.HolderId != nextId {
						t.Errorf("the holder stops while our servers have %s", api.named.HolderId)
					}
					return tip, nil
				}},
			}}
			tip, err := whole.askRelease(t.Context(), run)
			if len(api.told) != c.namedBy {
				t.Errorf("our servers were told %d times", len(api.told))
			}
			if c.stops {
				if err != nil || asked != 1 || !proto.Equal(tip, run.Tip()) {
					t.Errorf("the holder was asked %d times: %v, %v", asked, tip, err)
				}
				return
			}
			if err == nil || asked != 0 || errors.Is(err, errStorageHolderUntold) != c.waits || storageWholeRunRefused(err) == c.waits {
				t.Errorf("the holder was asked %d times: %v", asked, err)
			}
			if refusal := StorageActRefusal(err); c.waits && (refusal == nil || !strings.HasSuffix(refusal.Message, c.words)) {
				t.Errorf("the person reads %+v", refusal)
			}
			elsewhere := (*storageHolderElsewhereError)(nil)
			if !c.waits && (!errors.As(err, &elsewhere) || elsewhere.HolderId != otherId || StorageActRefusal(err) == nil) {
				t.Errorf("the refusal doesn't name the device that has the storage: %v", err)
			}
		}()
	}
}

// A move that is given back leaves the storage where it was, and our servers hear that too, however long they are away: the
// settings open again at once, and the move stays recorded until then.
func TestAMoveGivenBackTellsOurServersWhoKeepsTheStorage(t *testing.T) {
	world := newTestHandbackWorld(t)
	if err := world.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMoveOpen = true }); err != nil {
		t.Fatal(err)
	}
	holderId, nextId, migrationId := NewId(), NewId(), NewId()
	api := &testStorageHolderApi{away: true, named: StorageHolderNamed{HolderId: nextId}}
	api.install(world.sidecar)
	whole := &storageWholeAcross{storageWholeDown: storageWholeDown{
		sidecar: world.sidecar, from: world.evs,
		source: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}, destination: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nextId},
	}}
	requireOpen := func(open bool) {
		t.Helper()
		if record, err := world.sidecar.storageStateRecord(); err != nil || record.StoreMoveOpen != open {
			t.Fatalf("the move is open: %+v, %v", record, err)
		}
	}
	if err := whole.giveBack(t.Context(), migrationId, world.repoId); !errors.Is(err, errStorageHolderUntold) {
		t.Fatalf("with our servers away: %v", err)
	}
	requireOpen(true)
	if !slices.Equal(world.asked, []string{protocol.EvsRepoState_EVS_REPO_ACTIVE.String()}) {
		t.Fatalf("the settings stay closed: %v", world.asked)
	}
	// they answer, but don't know yet that this device was let in: it asks them again too
	api.away, api.notLetIn = false, true
	if err := whole.giveBack(t.Context(), migrationId, world.repoId); !errors.Is(err, errStorageHolderUntold) {
		t.Fatalf("while our servers don't know that this device was let in: %v", err)
	}
	requireOpen(true)
	api.notLetIn = false
	if err := whole.giveBack(t.Context(), migrationId, world.repoId); err != nil || api.named.HolderId != holderId {
		t.Fatalf("our servers have %s: %v", api.named.HolderId, err)
	}
	requireOpen(false)

	// and one that took the storage over meanwhile keeps it, which gives the move back all the same
	otherId := NewId()
	api.named.HolderId = otherId
	if err := whole.giveBack(t.Context(), migrationId, world.repoId); err != nil || api.named.HolderId != otherId {
		t.Fatalf("our servers have %s: %v", api.named.HolderId, err)
	}

	// a move into an enclave that the person takes back, after our servers were told of a start of it
	tagId, firstId := NewId(), NewId()
	api.named = StorageHolderNamed{HolderId: NewId(), EnclaveId: &tagId}
	taken := &SidecarMigration{
		Source: whole.source, Destination: &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &firstId},
		Home: &SidecarMigrationHome{Enclave: &SidecarMigrationEnclave{TagId: tagId, FirstId: firstId}},
	}
	if err := world.sidecar.keepCancelledHolder(t.Context(), taken); err != nil || api.named.HolderId != holderId || api.named.EnclaveId != nil {
		t.Fatalf("our servers have %+v: %v", api.named, err)
	}
}

// Before the log names another device, our servers have the one with the storage, so that a copy which takes the named one for
// the holder is refused too. While they are away nothing is named.
func TestNothingIsNamedBeforeOurServersKnowTheHolder(t *testing.T) {
	sidecar, actAuthority, deltaApi := newActTestSidecar(t)
	key := testConfigSealKey(1)
	t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: key}))
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	net := newTestConfigNet(t)
	signer := net.device("the person's desktop", net.ownerMemberId)
	signer.sidecarId = sidecar.currentIdentity().SidecarId
	holder, next := net.device("holder", net.ownerMemberId), net.device("next holder", net.ownerMemberId)
	for _, device := range []testConfigDevice{signer, holder, next} {
		net.admitDevice(net.owner, device, 0)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	t.Cleanup(sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: actAuthority, state: net.log.State()}))
	tracker := sidecar.storeTracker()
	tracker.stateLock.Lock()
	tracker.inUse = StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder.sidecarId, GenesisSha256: storageJoinTestGenesis(net)}
	tracker.initialized, tracker.provisional = true, false
	tracker.stateLock.Unlock()

	api := &testStorageHolderApi{away: true}
	api.install(sidecar)
	err := sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{
		SidecarId: next.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true,
	}, SidecarActConfirmed, nil)
	if !errors.Is(err, errStorageHolderUntold) || StorageActRefusal(err) == nil || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("with our servers away the log got %d statements: %v", len(deltaApi.postsSoFar()), err)
	}
	api.away = false
	if err := sidecar.storageHolderBefore(t.Context(), next.sidecarId); err != nil || api.named.HolderId != holder.sidecarId || api.named.EnclaveId != nil {
		t.Fatalf("our servers have %+v: %v", api.named, err)
	}
	// where they have another one already they aren't told otherwise, and naming the holder again tells them nothing
	otherId := NewId()
	api.named.HolderId = otherId
	if err := sidecar.storageHolderBefore(t.Context(), next.sidecarId); err != nil || api.named.HolderId != otherId {
		t.Fatalf("our servers have %+v: %v", api.named, err)
	}
	told := len(api.told)
	if err := sidecar.storageHolderBefore(t.Context(), holder.sidecarId); err != nil || len(api.told) != told {
		t.Fatalf("the holder named again: %v", err)
	}
}

// An enclave's disk opens only once our servers have the start that opens it, in the place of the one that the disk's log names.
// Until then, and where another device went on with the storage, it stays closed.
func TestAnEnclavesDiskOpensOnceOurServersHaveItsStart(t *testing.T) {
	for name, c := range map[string]struct {
		api   testStorageHolderApi
		opens bool
		code  string
	}{
		"our servers take it":                   {opens: true},
		"our servers are away":                  {api: testStorageHolderApi{away: true}, code: CloudCodeUnavailable},
		"a copy went on in the enclave's place": {api: testStorageHolderApi{named: StorageHolderNamed{HolderId: NewId()}}, code: CloudCodeOtherHolder},
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestReopenCloud(t)
			// the world's own servers, which requireOpen reads
			world.servers = c.api
			api := &world.servers
			tagId, posted := EnclaveIdTagAtom(*world.first.EnclaveId), len(world.posted(t))
			world.cloudRestarts("second")
			result, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
			if len(api.told) == 0 {
				t.Fatalf("our servers were told nothing: %v", err)
			}
			if tell := api.told[0]; tell.HolderId != world.enrolled.SidecarId || tell.EnclaveTagId == nil || *tell.EnclaveTagId != tagId ||
				!slices.Contains(tell.From, *world.first.SidecarId) || !slices.Contains(tell.From, tagId) {
				t.Fatalf("our servers were told %+v", tell)
			}
			if c.opens {
				world.requireOpen(result, err, 2)
				return
			}
			if err == nil || CloudErrorCode(err) != c.code || world.written != nil || len(world.opens) != 0 {
				t.Fatalf("the disk was opened %d times: %v", len(world.opens), err)
			}
			world.requireNothingFiled(posted)
			otherId := api.named.HolderId
			if shown := world.admit.sidecar.StorageStatus().OtherHolderId; shown != otherId {
				t.Fatalf("the person is asked about %s", shown)
			}
			if otherId == (Id{}) {
				return
			}
			// without the person's word another yes asks our servers again, and the disk stays closed
			told := len(api.told)
			if _, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil); CloudErrorCode(err) != c.code || len(api.told) == told ||
				api.named.HolderId != otherId || world.written != nil || len(world.opens) != 0 {
				t.Fatalf("a second yes: our servers were told %d times and have %s, the disk was opened %d times: %v",
					len(api.told)-told, api.named.HolderId, len(world.opens), err)
			}
			// the device is lost too, by the person's word, and the same yes opens the disk
			world.otherHolderLost(otherId)
			result, err = world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
			if err != nil || world.written == nil || api.named.HolderId != world.enrolled.SidecarId {
				t.Fatalf("after the word our servers have %s: %+v, %v", api.named.HolderId, result, err)
			}
			world.requireOpen(result, err, 2)
		}()
	}
}

// The person's word that holderId, by which our servers refused, is lost too: it is signed out there.
func (self *testReopenCloud) otherHolderLost(holderId Id) {
	self.t.Helper()
	self.admit.sidecar.storageCopies().endSignIns = func(ctx context.Context, signInIds []Id, succession *storageSuccession) error {
		if succession != nil || !slices.Equal(signInIds, []Id{holderId}) {
			self.t.Errorf("signed out %v with %+v", signInIds, succession)
		}
		self.servers.removed = append(self.servers.removed, signInIds...)
		return nil
	}
	if err := self.admit.sidecar.endStorageOtherHolder(self.t.Context(), holderId, nil); err != nil {
		self.t.Fatal(err)
	}
}

// A start in the background, as every app has it, that our servers refuse by another device: the page says so, and after the
// person's word the start goes on where it was (tellEnclaveStart). Its computer has proved itself, and isn't started again.
func TestAnEnclavesStartGoesOnAfterTheWordOnTheOtherHolder(t *testing.T) {
	world := newTestReopenCloud(t)
	otherId := NewId()
	world.servers.named = StorageHolderNamed{HolderId: otherId}
	world.cloudRestarts("second")
	press := func() {
		t.Helper()
		if _, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, func(run func(context.Context)) bool {
			run(t.Context())
			return true
		}); err != nil {
			t.Fatal(err)
		}
	}
	press()
	if status, err := world.currentWizard().EnclaveStore(t.Context()); err != nil || !status.Locked || status.Running || status.Code != CloudCodeOtherHolder {
		t.Fatalf("the refused start: %+v, %v", status, err)
	}
	if world.written != nil || len(world.opens) != 0 || world.servers.named.HolderId != otherId {
		t.Fatalf("the disk was opened %d times, and our servers have %s", len(world.opens), world.servers.named.HolderId)
	}
	world.otherHolderLost(otherId)
	press()
	if restarts := world.adapter.count("restart"); restarts != 1 {
		t.Fatalf("the computer was started %d times", restarts)
	}
	world.requireOpen(&CloudCreateResult{Record: world.stackRecord(t, world.first.StackId)}, nil, 2)
	if len(world.opens) != 1 {
		t.Fatalf("%d openings", len(world.opens))
	}
}

// What our servers hold verifies for them alone: in the network's log it counts for nothing, and for no other network, device
// or key.
func TestTheWordOnTheHolderIsNoStatementOfTheLog(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	enclaveId := NewId()
	named := &StorageHolderNamed{HolderId: NewId(), EnclaveId: &enclaveId}
	signedBytes, err := sidecar.signStorageHolder(identity.NetworkId, named)
	if err != nil {
		t.Fatal(err)
	}
	read, err := VerifyStorageHolder(signedBytes, identity.NetworkId, identity.SidecarId, identity.IdentityPublicKey)
	if err != nil || read.HolderId != named.HolderId || read.EnclaveId == nil || *read.EnclaveId != enclaveId {
		t.Fatalf("our servers read %+v: %v", read, err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		t.Fatal(err)
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_INDEXER_SET, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey); err == nil {
		t.Fatal("the network's log takes it")
	}
	otherKey := testConfigDevice{sidecarId: NewId(), key: testConfigDeviceKey("another device")}.publicKey()
	for name, refused := range map[string]func() (*StorageHolderNamed, error){
		"another network": func() (*StorageHolderNamed, error) {
			return VerifyStorageHolder(signedBytes, NewId(), identity.SidecarId, identity.IdentityPublicKey)
		},
		"another device": func() (*StorageHolderNamed, error) {
			return VerifyStorageHolder(signedBytes, identity.NetworkId, NewId(), identity.IdentityPublicKey)
		},
		"another key": func() (*StorageHolderNamed, error) {
			return VerifyStorageHolder(signedBytes, identity.NetworkId, identity.SidecarId, otherKey)
		},
	} {
		if read, err := refused(); err == nil {
			t.Errorf("%s: %+v", name, read)
		}
	}
	if _, err := sidecar.Sign(storageHolderPurpose, bridge.SignedType_SIGNED_INDEXER_SET, signed.GetBody(), nil); !errors.Is(err, ErrSidecarSignRefused) {
		t.Fatalf("any caller signs it: %v", err)
	}
}
