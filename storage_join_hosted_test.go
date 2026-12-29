//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// An island that joins, merges with or upgrades to a hosted log (storage_join_hosted.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Has api serve store's log to the device, as each of its Sidecars reads it from here on.
func (self *storageJoinTestDevice) serveHosted(store *storageJoinTestStore) {
	self.t.Helper()
	self.hosted = store
	api, err := newSidecarApi(self.sidecar.settings, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if !strings.HasSuffix(request.URL.Path, "/network/config/projection") {
			return syntheticResponse(request, http.StatusOK, `{"access_token":"synthetic-service-token","expires_in":900}`, nil), nil
		}
		served := request.Clone(request.Context())
		served.URL.Path = "/network/config/projection"
		recorder := httptest.NewRecorder()
		self.hosted.ServeHTTP(recorder, served)
		answer := recorder.Result()
		answer.Request, answer.Body = request, io.NopCloser(recorder.Body)
		return answer, nil
	}}, testApiClock)
	if err != nil {
		self.t.Fatal(err)
	}
	api.SetByJwt(testByJwt)
	installTestDpopSigner(self.t, api)
	self.sidecar.sidecarApi = api
}

// An island is the first of its network's stores to move up only where the listeners name no network store of another
// device's: its own move is not offered before a list ran, and it is in the pass whose list named none (§11.13.1's
// upgrade row; HOME-7).
func TestAnIslandOffersItsMoveUpOnceAListNamedNoNetworkStore(t *testing.T) {
	for _, beside := range []bool{false, true} {
		world := newStorageJoinTestWorld(t)
		island := newStorageJoinTestNet(t, "joined network", "joining phone")
		island.createRepo("notes")
		joiner := island.owner
		joiner.memberId = world.net.ownerMemberId
		device := newStorageJoinTestDeviceWith(t, world.net.networkId, joiner, &QuotaLimits{Tier: "pro"})
		if err := device.sidecar.TrustFirstUse(storageJoinTestGenesis(island)); err != nil {
			t.Fatal(err)
		}
		device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{newTestStorageComponent(t, device.sidecar, false)}}
		tracker := device.sidecar.storeTracker()
		tracker.stateLock.Lock()
		tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &joiner.sidecarId, GenesisSha256: storageJoinTestGenesis(island)}
		tracker.initialized, tracker.provisional = true, false
		tracker.stateLock.Unlock()
		device.ownIsland(island)
		hosted := newStorageJoinTestStore(world.net)
		hosted.refuse(&ConfigSequencerError{Status: http.StatusConflict, Code: storageLogLocalCode, Err: errors.New("no hosted log")})
		device.serveHosted(hosted)
		// the page offers this island's move unless it waits, and nothing is recorded before the person's yes
		waits := func(step string, want bool) {
			t.Helper()
			migrations, err := device.sidecar.StorageMigrations().List()
			if err != nil {
				t.Fatal(err)
			}
			if device.sidecar.storageJoinIslandWaits() != want || len(migrations) != 0 {
				t.Fatalf("%s, beside a network store %t: the island waits %t, recorded %+v", step, beside, !want, migrations)
			}
		}

		// a limits answer before any list
		if _, err := device.sidecar.ProposeStorageMoves(t.Context()); err != nil {
			t.Fatal(err)
		}
		waits("before a list", false)
		if beside {
			device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		}
		device.pass()
		waits("in the pass that listed", beside)
	}
}

// HOME-7's second store (§7.9's join, merge and upgrade rows; D-EVS-80): the NAS's log is the hosted one, and a phone
// that keeps an island of its own joins it only once its person compared the number and a device there admitted it. Its
// island's repos then wait as a merge into the hosted store, since api takes no second log of the network's whole, and
// the pin the join verified is what the phone holds api to from then on.
func TestAnIslandJoinsTheHostedLogOfAnotherStore(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	island := newStorageJoinTestNet(t, "joined network", "joining phone")
	repoId := island.createRepo("notes")
	joiner := island.owner
	joiner.memberId = world.net.ownerMemberId
	islandGenesis, hostedGenesis := storageJoinTestGenesis(island), storageJoinTestGenesis(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	if err := device.sidecar.TrustFirstUse(islandGenesis); err != nil {
		t.Fatal(err)
	}
	device.ownIsland(island)
	device.pass()
	stays := func(step string) {
		t.Helper()
		if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &joiner.sidecarId) {
			t.Fatalf("%s: the store in use is %+v", step, inUse)
		}
	}
	stays("on Community")

	// no log at api yet: the phone's own store may move up whole
	hosted := newStorageJoinTestStore(world.net)
	hosted.refuse(&ConfigSequencerError{Status: http.StatusConflict, Code: storageLogLocalCode, Err: errors.New("no hosted log")})
	device.serveHosted(hosted)
	device.limits = &QuotaLimits{Tier: "pro"}
	device.sidecar.setStorageLimits(device.limits)
	if status := device.pass(); status.Stage != StorageJoinIdle || len(status.Candidates) != 0 || status.ListError != "" {
		t.Fatalf("with no hosted log: %+v", status)
	}
	engine := device.sidecar.StorageMigrations()
	// a network store another of the network's devices holds goes first, so this island's own move waits
	nas := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, hostedGenesis)
	device.listing.set(nas)
	if status := device.pass(); status.NetworkEntries != 1 || len(status.Candidates) != 0 {
		t.Fatalf("beside a network store: %+v", status)
	}
	if !device.sidecar.storageJoinIslandWaits() {
		t.Fatal("the island's own move up goes before the network store's")
	}
	device.listing.set()
	device.pass()
	if device.sidecar.storageJoinIslandWaits() {
		t.Fatal("with no network store the island's own move waits")
	}

	// its own log there, as an adoption not finished here leaves it, is no store to join
	device.hosted = newStorageJoinTestStore(island)
	if status := device.pass(); len(status.Candidates) != 0 {
		t.Fatalf("its own log is offered: %+v", status)
	}

	// the NAS moved up first
	hosted.refuse(nil)
	device.hosted = hosted
	status := device.pass()
	founderId := world.net.owner.sidecarId
	candidate := status.Candidate(founderId)
	if status.Stage != StorageJoinCompare || candidate == nil || !candidate.Hosted || !candidate.Verified || candidate.Confirmed || candidate.Admitted ||
		candidate.SafetyNumber != world.number(t, joiner) || !bytes.Equal(candidate.GenesisSha256, hostedGenesis) {
		t.Fatalf("the hosted log: %+v, %+v", status, candidate)
	}
	stays("before the comparison")
	if err := device.sidecar.ConfirmStoreJoin(founderId, world.number(t, joiner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if status := device.pass(); status.Stage != StorageJoinAdmission || status.Joined != nil {
		t.Fatalf("confirmed and not admitted: %+v", status)
	}
	stays("before the admission")
	// its own store still serves it, open on its disk
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: world.net.networkId, Log: device.sidecar.log})
	if component.Service() == nil {
		t.Fatal("the island is not open before the join")
	}

	world.net.admitDevice(world.net.owner, joiner, 0)
	// named as a storage still to come it has a page of its own, and the join records nothing beside that
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, world.net.hostedIndexerSet(joiner, false))
	hosted.publish(world.net)
	if status := device.pass(); len(status.Candidates) != 0 || status.Joined != nil {
		t.Fatalf("a storage that is still to come: %+v", status)
	}
	stays("while the hosted log names it")
	if migrations, err := engine.List(); err != nil || len(migrations) != 0 {
		t.Fatalf("the join recorded %+v, %v", migrations, err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, world.net.hostedIndexerSet(joiner, true))
	hosted.publish(world.net)
	verified := world.net.log.Pin()
	if status := device.pass(); status.Stage != StorageJoinJoined || status.Joined == nil || !status.Joined.Hosted {
		t.Fatalf("once admitted: %+v", status)
	}
	inUse := device.inUse()
	if !storageRefHosted(inUse) || !bytes.Equal(inUse.GenesisSha256, hostedGenesis) {
		t.Fatalf("once joined the store in use is %+v", inUse)
	}
	migrations, err := engine.List()
	if err != nil || len(migrations) != 1 {
		t.Fatalf("the island's moves: %+v, %v", migrations, err)
	}
	merge := migrations[0]
	if merge.Whole || merge.Reason != SidecarMigrationUpgrade || merge.State != SidecarMigrationPending || len(merge.Repos) != 1 || merge.Repos[0].RepoId != repoId ||
		!bytes.Equal(merge.Source.GenesisSha256, islandGenesis) || len(merge.Destinations) != 1 || !storageMoveSameRef(merge.Destinations[0], inUse) {
		t.Fatalf("the island's merge: %+v", merge)
	}
	// the plan's mode did not move, the store in use did: the island closes and opens again as the merge's source,
	// where the merge finds the key service whose writes it freezes
	if component.Service() != nil || component.heldSource(device.sidecar, merge.Source) == nil {
		t.Fatal("the island the device left is not open as its merge's source")
	}

	// it joined once: no further look, and a restart follows the hosted log from the pin the join verified
	reads := hosted.readCount()
	if status := device.pass(); status.Joined == nil || hosted.readCount() != reads {
		t.Fatalf("a joined phone looked again: %+v", status)
	}
	for _, running := range []*Sidecar{device.sidecar, device.restart()} {
		if ref := running.RefreshCurrentStore(); !storageMoveSameRef(ref, inUse) {
			t.Fatalf("the store in use is %+v", ref)
		}
		follower := &SidecarConfigFollower{sidecar: running, settings: DefaultSidecarConfigFollowerSettings()}
		anchor, err := follower.anchor(world.net.networkId)
		if err != nil || anchor.Source != SidecarAnchorStoreMoved || !bytes.Equal(anchor.GenesisSha256, hostedGenesis) || !proto.Equal(anchor.Head, verified) {
			t.Fatalf("the hosted log's anchor: %+v, %v", anchor, err)
		}
	}
	// the plan's end leaves the merge: the island's content is nowhere else
	if err := device.sidecar.StorageMigrations().withdrawUpgrades(device.inUse()); err != nil {
		t.Fatal(err)
	}
	if _, err := device.sidecar.StorageMigrations().Get(merge.MigrationId); err != nil {
		t.Fatalf("the merge went with the plan: %v", err)
	}
}

// What api says of the hosted log is a listing's word: a log short of its tip, one of another network, and one a person
// declined are joined by nothing, and a plan that ends takes the offer with it. A pairing compared the founder's key
// already, so its log needs no second comparison.
func TestAnIslandJoinsNoHostedLogOnApisWord(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	island := newStorageJoinTestNet(t, "joined network", "joining phone")
	joiner := island.owner
	joiner.memberId = world.net.ownerMemberId
	world.net.admitDevice(world.net.owner, joiner, 0)
	founderId := world.net.owner.sidecarId
	open := func(t *testing.T, island *testConfigNet, served *storageJoinTestStore) *storageJoinTestDevice {
		t.Helper()
		device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
		device.ownIsland(island)
		device.pass()
		device.serveHosted(served)
		device.sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
		return device
	}
	stays := func(t *testing.T, device *storageJoinTestDevice) {
		t.Helper()
		if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &joiner.sidecarId) || device.sidecar.StoreJoinStatus().Joined != nil {
			t.Fatalf("the store in use is %+v", inUse)
		}
	}
	func() {
		defer nameTestCase(t, "a tip it does not reach")()
		served := newStorageJoinTestStore(world.net)
		served.publishThrough(world.net, uint64(len(world.net.entries)-1))
		served.tip = &sidecarConfigPinReply{N: world.net.log.Pin().GetVersion(), Chain: world.net.log.Pin().GetChain()}
		device := open(t, island, served)
		if status := device.pass(); len(status.Candidates) != 0 || !strings.Contains(status.ListError, "does not reach") {
			t.Fatalf("%+v", status)
		}
		stays(t, device)
	}()
	func() {
		defer nameTestCase(t, "another network's")()
		device := open(t, island, newStorageJoinTestStore(newStorageJoinTestNet(t, "another network", "designating device")))
		if status := device.pass(); len(status.Candidates) != 0 || !strings.Contains(status.ListError, "another network") {
			t.Fatalf("%+v", status)
		}
		stays(t, device)
	}()
	func() {
		defer nameTestCase(t, "declined")()
		device := open(t, island, newStorageJoinTestStore(world.net))
		if status := device.pass(); status.Stage != StorageJoinCompare {
			t.Fatalf("%+v", status)
		}
		if err := device.sidecar.DeclineStoreJoin(founderId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if status := device.pass(); status.Candidate(founderId) == nil || !status.Candidate(founderId).Declined {
			t.Fatalf("%+v", status)
		}
		stays(t, device)
		device.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if status := device.pass(); len(status.Candidates) != 0 {
			t.Fatalf("after the plan ended: %+v", status)
		}
	}()
	func() {
		defer nameTestCase(t, "paired")()
		paired := newStorageJoinTestNet(t, "joined network", "joining phone")
		designating := world.net.owner
		designating.memberId = paired.ownerMemberId
		paired.admitDevice(paired.owner, designating, configCapabilityPaired)
		device := open(t, paired, newStorageJoinTestStore(world.net))
		if status := device.pass(); status.Joined == nil || status.Joined.ConfirmedBy != StorageJoinConfirmedPaired || !storageRefHosted(device.inUse()) {
			t.Fatalf("%+v", status)
		}
	}()
}

// An engine that records and reaches no store.
func storageMergeTestNoClient(context.Context, StorageStoreRef) (*EvsClient, error) {
	return nil, ErrStorageStoreUnreachable
}

// A merge that waits names its destination where that store is now: a store that moved whole took its log and every
// repo with it. One with a repo part done, one that runs and one into another log keep the place they were given.
func TestAWaitingMergeFollowsItsDestination(t *testing.T) {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	phoneId, nasId := NewId(), NewId()
	islandGenesis, storeGenesis, otherGenesis := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	nas := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nasId, GenesisSha256: storeGenesis}
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: storeGenesis}
	record := func(genesis []byte, change func(migration *SidecarMigration)) Id {
		t.Helper()
		destination := nas.clone()
		destination.GenesisSha256 = genesis
		migration, err := engine.Propose(t.Context(), &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated, Destinations: []StorageStoreRef{destination},
			Source: StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: islandGenesis},
			Repos:  []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}, {RepoId: NewId(), Admin: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		change(migration)
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		return migration.MigrationId
	}
	begun := func(state SidecarMigrationState, step SidecarMigrationStep) func(migration *SidecarMigration) {
		return func(migration *SidecarMigration) {
			destination := migration.Destinations[0].clone()
			migration.State, migration.Destination, migration.Repos[0].Step = state, &destination, step
		}
	}
	for name, test := range map[string]struct {
		migrationId Id
		follows     bool
	}{
		"waiting":                 {migrationId: record(storeGenesis, func(*SidecarMigration) {}), follows: true},
		"paused between repos":    {migrationId: record(storeGenesis, begun(SidecarMigrationPaused, SidecarMigrationStepFreed)), follows: true},
		"paused in a repo's copy": {migrationId: record(storeGenesis, begun(SidecarMigrationPaused, SidecarMigrationStepCopied))},
		"running":                 {migrationId: record(storeGenesis, begun(SidecarMigrationRunning, SidecarMigrationStepNone))},
		"into another log":        {migrationId: record(otherGenesis, func(*SidecarMigration) {})},
		"a later device's": {migrationId: record(storeGenesis, func(migration *SidecarMigration) {
			migration.State, migration.Second = SidecarMigrationFailed, &SidecarMigrationSecond{}
		})},
	} {
		if err := engine.followMergeDestinations(hosted); err != nil {
			t.Fatal(err)
		}
		migration, err := engine.Get(test.migrationId)
		if err != nil {
			t.Fatal(err)
		}
		if follows := storageMoveSameRef(migration.Destinations[0], hosted); follows != test.follows ||
			migration.Destination != nil && storageMoveSameRef(*migration.Destination, hosted) != test.follows {
			t.Errorf("%s: it goes to %+v and %+v", name, migration.Destinations[0], migration.Destination)
		}
	}
	// the store it came from is no destination of its own
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: islandGenesis}
	if err := engine.followMergeDestinations(island); err != nil {
		t.Fatal(err)
	}
}

// The network's storage went to our servers and home again before a device that had joined it brought anything there: its merge
// waits for the store at home as the join recorded it, under the id it had. One of which something was entered stays.
func TestAJoinedDevicesMergeWaitsForTheStoreThatCameHome(t *testing.T) {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	phoneId, nasId := NewId(), NewId()
	islandGenesis, storeGenesis := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	nas := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nasId, GenesisSha256: storeGenesis}
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: storeGenesis}
	record := func(change func(migration *SidecarMigration)) (migrationId Id, repoId Id) {
		t.Helper()
		repo := &SidecarMigrationRepo{RepoId: NewId(), Admin: true, ObjectCount: 3, ByteCount: 7}
		migration := &SidecarMigration{
			MigrationId: NewId(), Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: StorageMoveStageAsk, Detected: true,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: islandGenesis},
			Destinations: []StorageStoreRef{hosted}, Destination: &hosted, Second: &SidecarMigrationSecond{}, Repos: []*SidecarMigrationRepo{repo},
		}
		change(migration)
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		return migration.MigrationId, repo.RepoId
	}
	list := &SidecarMigrationRepo{RepoId: NewId(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS, Admin: true}
	for name, test := range map[string]struct {
		inUse   StorageStoreRef
		change  func(migration *SidecarMigration)
		returns bool
	}{
		"asks":                  {inUse: nas, change: func(*SidecarMigration) {}, returns: true},
		"waits for its turn":    {inUse: nas, change: func(migration *SidecarMigration) { migration.Stage = StorageMoveStageWait }, returns: true},
		"the storage is hosted": {inUse: hosted, change: func(*SidecarMigration) {}},
		"a repo was entered": {inUse: nas, change: func(migration *SidecarMigration) {
			migration.Stage, migration.Repos[0].Step = StorageMoveStageFiles, SidecarMigrationStepPlaced
		}},
		"it was given over": {inUse: nas, change: func(migration *SidecarMigration) { migration.Second.Given = true }},
	} {
		migrationId, repoId := record(test.change)
		if err := engine.returnMerge(migrationId, []*SidecarMigrationRepo{{RepoId: repoId, Admin: true}, list}, test.inUse, phoneId); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		migration, err := engine.Get(migrationId)
		if err != nil {
			t.Fatal(err)
		}
		if returned := migration.Second == nil; returned != test.returns {
			t.Errorf("%s: it came back %t", name, returned)
			continue
		}
		if test.returns && (migration.State != SidecarMigrationPending || migration.toServers() || migration.Destination != nil ||
			!storageMoveSameRef(migration.Destinations[0], nas) || !storageBringsIsland(migration, phoneId) ||
			len(migration.Repos) != 2 || migration.Repos[0].ByteCount != 7 || migration.ByteCount != 7) {
			t.Errorf("%s: the merge is %+v", name, migration)
		}
	}
}

// A plan that ends before an island joined the hosted log takes the island's merge back: the island is still the store
// in use.
func TestAPlansEndWithdrawsTheMergeOfAnIslandStillInUse(t *testing.T) {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	phoneId := NewId()
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	proposal := storageMoveIslandMergeProposal(phoneId, island, true, island.GenesisSha256, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Repeat([]byte{2}, 32)})
	if proposal == nil || proposal.Reason != SidecarMigrationUpgrade {
		t.Fatalf("the merge into the hosted store: %+v", proposal)
	}
	proposal.MigrationId, proposal.Repos = NewId(), []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}}
	if _, err := engine.Propose(t.Context(), proposal); err != nil {
		t.Fatal(err)
	}
	if err := engine.withdrawUpgrades(island); err != nil {
		t.Fatal(err)
	}
	if migrations, err := engine.List(); err != nil || len(migrations) != 0 {
		t.Fatalf("still recorded: %+v, %v", migrations, err)
	}
}

// api's page as the join's reader takes it: each value as it was, found by its position and a base's rows by digest.
func TestApisLogPageSealsAsItIs(t *testing.T) {
	net := newStorageJoinTestNet(t, "joined network", "designating device")
	store := newStorageJoinTestStore(net)
	projection := &ConfigProjection{SignedGenesis: net.signedGenesis, Entries: store.entries, Rows: store.rows, Tip: net.log.Pin(), More: true}
	page, err := sealConfigProjection(projection, newTestMemoryStore(), 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	defer page.Close()
	genesis, err := page.Genesis()
	if err != nil || !page.More || !proto.Equal(page.Tip, projection.Tip) || page.EntryCount() != len(projection.Entries) {
		t.Fatalf("the page: %+v, %v", page, err)
	}
	if body, err := configProjectionBytes(genesis); err != nil || !bytes.Equal(body, projection.SignedGenesis) {
		t.Fatalf("its Genesis: %v", err)
	}
	for i, want := range projection.Entries {
		entry, err := page.Entry(i)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := configProjectionBytes(entry); err != nil || !bytes.Equal(body, want) {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	for _, want := range projection.Rows {
		rows, err := page.OpenRows(sha256.Sum256(want))
		if err != nil || rows.Size() != int64(len(want)) {
			t.Fatalf("a base's rows: %v", err)
		}
	}
	if _, err := sealConfigProjection(projection, newTestMemoryStore(), 8); err == nil {
		t.Fatal("a value past the limit sealed")
	}
}
