//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The moves a designation and a store move record (storage_migrate_designate.go; STORAGE-814 T48; §11.13.1's
// designate, join, move and bar rows): the designating island's whole move once its verified log designates another
// device, a joining island's merge into a store of another Genesis, the store move's driver and destination judged in
// the store's verified state, a move recorded once, and a whole move's run failing closed with the bar standing.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The designated row: nothing before the designation, then this island's whole move to the designated holder under the
// island's Genesis; nothing where the island is not this device's own in use, or the designation names this device.
func TestStorageMoveDesignatedProposesTheIslandsWholeMove(t *testing.T) {
	net := newTestConfigNet(t)
	holder := net.device("the store indexer", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	thisId := net.owner.sidecarId
	genesis := net.log.State().genesisChain[:]
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Clone(genesis)}
	if proposal := storageMoveDesignatedProposal(thisId, island, true, net.log.State()); proposal != nil {
		t.Fatalf("a move with no designation: %+v", proposal)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	state := net.log.State()
	proposal := storageMoveDesignatedProposal(thisId, island, true, state)
	if proposal == nil {
		t.Fatal("no move once the island's log designates another device")
	}
	if proposal.Reason != SidecarMigrationDesignated || proposal.Source.Mode != StorageModeIsland ||
		storageMigrateHolder(proposal.Source) != thisId || !bytes.Equal(proposal.Source.GenesisSha256, genesis) {
		t.Fatalf("the source: %+v", proposal)
	}
	if len(proposal.Destinations) != 1 || proposal.Destinations[0].Mode != StorageModeNetwork ||
		storageMigrateHolder(proposal.Destinations[0]) != holder.sidecarId || !bytes.Equal(proposal.Destinations[0].GenesisSha256, genesis) {
		t.Fatalf("the destination: %+v", proposal.Destinations)
	}
	otherId := NewId()
	otherGenesis := bytes.Repeat([]byte{7}, len(genesis))
	for _, inUse := range []StorageStoreRef{
		{Mode: StorageModeNetwork, HolderId: &holder.sidecarId, GenesisSha256: bytes.Clone(genesis)},
		{Mode: StorageModeIsland, HolderId: &otherId, GenesisSha256: bytes.Clone(genesis)},
		{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: otherGenesis},
		{Mode: StorageModeHosted},
	} {
		if proposal := storageMoveDesignatedProposal(thisId, inUse, true, state); proposal != nil {
			t.Errorf("a move from %+v", inUse)
		}
	}
	if proposal := storageMoveDesignatedProposal(thisId, island, false, state); proposal != nil {
		t.Error("a move before the store in use was read")
	}
	// the holder's own island designating it is the network store in place: no move
	if proposal := storageMoveDesignatedProposal(holder.sidecarId, StorageStoreRef{
		Mode: StorageModeIsland, HolderId: &holder.sidecarId, GenesisSha256: bytes.Clone(genesis),
	}, true, state); proposal != nil {
		t.Error("a move of the designated holder's own island")
	}
}

// The join row: this device's island in use merges into a store of another Genesis; the island's own Genesis, an
// unknown one, another device's store in use, or a holder that is this device records nothing.
func TestStorageMoveIslandMergeProposal(t *testing.T) {
	thisId, holderId := NewId(), NewId()
	islandGenesis, storeGenesis := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Clone(islandGenesis)}
	network := func(holderId Id, genesisSha256 []byte) StorageStoreRef {
		return StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: genesisSha256}
	}
	proposal := storageMoveIslandMergeProposal(thisId, island, true, islandGenesis, network(holderId, storeGenesis))
	if proposal == nil || proposal.Reason != SidecarMigrationDesignated || !bytes.Equal(proposal.Source.GenesisSha256, islandGenesis) ||
		storageMigrateHolder(proposal.Destinations[0]) != holderId || proposal.Destinations[0].Mode != StorageModeNetwork ||
		!bytes.Equal(proposal.Destinations[0].GenesisSha256, storeGenesis) {
		t.Fatalf("the island's merge: %+v", proposal)
	}
	// the store an export brought back to this device is an island of its own under another Genesis
	restored := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: storeGenesis}
	if proposal := storageMoveIslandMergeProposal(thisId, island, true, islandGenesis, restored); proposal == nil ||
		!storageMoveSameRef(proposal.Destinations[0], restored) || storageMigrateCheckHolders(proposal.Source, proposal.Destinations[0]) != nil {
		t.Fatalf("the merge into the restored store: %+v", proposal)
	}
	if err := storageMigrateCheckHolders(island, StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a merge into an island whose Genesis nobody read: %v", err)
	}
	for name, proposal := range map[string]*StorageMigrationProposal{
		"another's island":       storageMoveIslandMergeProposal(thisId, island, true, islandGenesis, StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId, GenesisSha256: storeGenesis}),
		"the island's own store": storageMoveIslandMergeProposal(thisId, island, true, islandGenesis, network(holderId, islandGenesis)),
		"an unknown Genesis":     storageMoveIslandMergeProposal(thisId, island, true, nil, network(holderId, storeGenesis)),
		"another island":         storageMoveIslandMergeProposal(NewId(), island, true, islandGenesis, network(holderId, storeGenesis)),
		"this device's store":    storageMoveIslandMergeProposal(thisId, island, true, islandGenesis, network(thisId, storeGenesis)),
		"no store read":          storageMoveIslandMergeProposal(thisId, island, false, islandGenesis, network(holderId, storeGenesis)),
		"a network store in use": storageMoveIslandMergeProposal(thisId, StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId}, true, islandGenesis, network(holderId, storeGenesis)),
	} {
		if proposal != nil {
			t.Errorf("%s: %+v", name, proposal)
		}
	}
}

// The driver row: an Owner's consented device standing under its identity key; never a member's device of another
// role, an Owner's read_only one, one presenting another key, a paired one or a device the store does not admit.
func TestStorageMigrateDriverStandsForAnOwnersConsentedDevice(t *testing.T) {
	net := newTestConfigNet(t)
	_, memberDevice := net.consentedMember("a member")
	second := net.device("the owner's laptop", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	readOnly := net.device("the owner's kiosk", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	paired := net.admitPaired("the owner's phone")
	state := net.log.State()
	now := time.UnixMilli(net.timeMs)
	if !storageMigrateDriverStanding(state, net.owner.sidecarId, net.owner.publicKey(), now) {
		t.Error("the owner's first device")
	}
	if !storageMigrateDriverStanding(state, second.sidecarId, second.publicKey(), now) {
		t.Error("the owner's device its consented device admitted")
	}
	for name, device := range map[string]testConfigDevice{
		"another member's device": memberDevice,
		"a read_only device":      readOnly,
		"a paired device":         paired,
		"a device not admitted":   net.device("a stranger", net.ownerMemberId),
	} {
		if storageMigrateDriverStanding(state, device.sidecarId, device.publicKey(), now) {
			t.Errorf("%s drives", name)
		}
	}
	if storageMigrateDriverStanding(state, second.sidecarId, net.owner.publicKey(), now) {
		t.Error("a device presenting another device's key drives")
	}
	if storageMigrateDriverStanding(state, second.sidecarId, nil, now) {
		t.Error("a device presenting no key drives")
	}
	if !storageMoveDestinationStanding(state, second.sidecarId, net.owner.sidecarId, now) ||
		storageMoveDestinationStanding(state, net.owner.sidecarId, net.owner.sidecarId, now) ||
		storageMoveDestinationStanding(state, paired.sidecarId, net.owner.sidecarId, now) ||
		storageMoveDestinationStanding(state, NewId(), net.owner.sidecarId, now) {
		t.Error("a store move's destination: a standing, unpaired device other than this one alone")
	}
}

// The once row and the whole run: a whole move recorded pending with the bar standing, recorded again as the same
// migration, refused at Start before anything is recorded, so no pause or resume takes it; a whole move needs its
// source's Genesis and keeps it at the destination.
func TestStorageMoveProposedOnceAndItsWholeRunFailsClosed(t *testing.T) {
	ctx := t.Context()
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			t.Error("a whole move's run reached a store's client")
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	thisId, holderId := NewId(), NewId()
	genesis := bytes.Repeat([]byte{3}, 32)
	repoIds := []Id{NewId(), NewId()}
	proposal := func() *StorageMigrationProposal {
		return &StorageMigrationProposal{
			Reason:       SidecarMigrationDesignated,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Clone(genesis)},
			Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Clone(genesis)}},
			Repos:        []*SidecarMigrationRepo{{RepoId: repoIds[0], Admin: true}, {RepoId: repoIds[1], Admin: true}},
		}
	}
	first, err := storageMoveProposeOnce(ctx, engine, proposal(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Whole || first.State != SidecarMigrationPending || len(first.Repos) != 2 {
		t.Fatalf("the whole move: %+v", first)
	}
	again, err := storageMoveProposeOnce(ctx, engine, proposal(), true)
	if err != nil || again.MigrationId != first.MigrationId {
		t.Fatalf("recorded twice: %v, %v", again, err)
	}
	if merge, err := storageMoveProposeOnce(ctx, engine, proposal(), false); err != nil || merge.MigrationId == first.MigrationId || merge.Whole {
		t.Fatalf("a merge of the same stores is another migration: %v, %v", merge, err)
	}
	if pending := engine.Pending(); len(pending) != 4 {
		t.Fatalf("the bar: %d repos", len(pending))
	}
	state := &SidecarStorageState{}
	engine.FillStorageStatus(state)
	if state.Migrations != 2 || state.Migration != string(SidecarMigrationPending) {
		t.Fatalf("the status: %+v", state)
	}
	if _, err := engine.Start(ctx, first.MigrationId, holderId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a whole move started: %v", err)
	}
	held, err := engine.Get(first.MigrationId)
	if err != nil || held.State != SidecarMigrationPending || held.Destination != nil {
		t.Fatalf("a refused start changed the record: %+v, %v", held, err)
	}
	// it never runs, so neither a pause nor a resume takes it
	if _, err := engine.Pause(first.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("the pause of a whole move that never ran: %v", err)
	}
	if _, err := engine.Resume(ctx, first.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("a whole move resumed: %v", err)
	}
	// a whole move's record left running, as another build might, is refused at its run before any store is dialed
	running := held.clone()
	running.MigrationId, running.State = NewId(), SidecarMigrationRunning
	destination := running.Destinations[0].clone()
	running.Destination = &destination
	if err := engine.save(running); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Resume(ctx, running.MigrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a running whole move resumed: %v", err)
	}
	noGenesis := proposal()
	noGenesis.Source.GenesisSha256 = nil
	if _, err := storageMoveProposeOnce(ctx, engine, noGenesis, true); err == nil {
		t.Fatal("a whole move with no source Genesis")
	}
	another := proposal()
	another.Destinations[0].GenesisSha256 = bytes.Repeat([]byte{4}, 32)
	if _, err := storageMoveProposeOnce(ctx, engine, another, true); err == nil {
		t.Fatal("a whole move into another Genesis")
	}
	itself := proposal()
	itself.Destinations[0].HolderId = &thisId
	itself.Destinations[0].Mode = StorageModeNetwork
	if _, err := storageMoveProposeOnce(ctx, engine, itself, true); err == nil {
		t.Fatal("a whole move into its own holder")
	}
	unnamed := proposal()
	unnamed.Reason = SidecarMigrationStoreMoved
	unnamed.Destinations[0].GenesisSha256 = nil
	taken, err := storageMoveProposeOnce(ctx, engine, unnamed, true)
	if err != nil || !bytes.Equal(taken.Destinations[0].GenesisSha256, genesis) {
		t.Fatalf("a destination naming no Genesis takes the source's: %+v, %v", taken, err)
	}
}

// The bar row's bytes: a move recorded as a device joins holds what each repo has in its source, before anyone starts
// it, so its bar shows. A repo the source refuses to list stays at 0, and a source that does not answer records nothing,
// so the join waits.
func TestStorageMoveCountsItsReposAsItIsRecorded(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 512)
	gone := test.sourceRepo("gone", protocol.RepoKind_REPO_KIND_GENERAL, "gone", 256)
	test.sourceClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, evsUrlId(gone.RepoId)) {
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
			})
			return
		}
		test.source.ServeHTTP(writer, request)
	}), newEvsTestStore(t)).client
	thisId, holderId := test.pixel, NewId()
	proposal := func() *StorageMigrationProposal {
		return &StorageMigrationProposal{
			Reason:       SidecarMigrationDesignated,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{1}, 32)},
			Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}},
			Repos:        []*SidecarMigrationRepo{{RepoId: notes.RepoId, Admin: true}, {RepoId: gone.RepoId, Admin: true}},
			Count:        true,
		}
	}
	away, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
		Store: newTestMemoryStore(),
		Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
			return nil, ErrStorageStoreUnreachable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storageMoveProposeOnce(t.Context(), away, proposal(), false); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a move from a store that does not answer: %v", err)
	}
	if held, err := away.List(); err != nil || len(held) != 0 {
		t.Fatalf("a move from a store that does not answer was recorded: %v, %v", held, err)
	}

	engine := test.engine()
	recorded, err := storageMoveProposeOnce(t.Context(), engine, proposal(), false)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.State != SidecarMigrationPending || recorded.ByteCount != 512 || len(recorded.Repos) != 2 ||
		recorded.Repos[0].ByteCount != 512 || recorded.Repos[0].ObjectCount != 1 || recorded.Repos[0].Step != SidecarMigrationStepNone ||
		recorded.Repos[1].ByteCount != 0 {
		t.Fatalf("the recorded move: %+v", recorded)
	}
	state := &SidecarStorageState{}
	engine.FillStorageStatus(state)
	if state.MigrationBytes != 512 || state.Migrations != 1 {
		t.Fatalf("the bar's bytes: %+v", state)
	}
}

// The hosted store's move home is recorded though this device does not administer every repo there, as the vault another
// device of the person made: api gives it no token to list that one, so it is not asked for, and the rest is counted.
func TestStorageMoveHomeIsRecordedWithARepoAnotherDeviceMade(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 512)
	vault := test.sourceRepo("vault", protocol.RepoKind_REPO_KIND_VAULT, "vault", 256)
	asked := 0
	// the hosted store, which the fixture's engine reaches as its destination's
	test.destinationClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, evsUrlId(vault.RepoId)) {
			asked += 1
		}
		test.source.ServeHTTP(writer, request)
	}), newEvsTestStore(t)).client
	thisId, laptopId, genesis := test.pixel, NewId(), bytes.Repeat([]byte{1}, 32)
	recorded, err := storageMoveProposeOnce(t.Context(), test.engine(), &StorageMigrationProposal{
		Reason:       SidecarMigrationLapse,
		Source:       StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis},
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis}},
		Repos:        []*SidecarMigrationRepo{{RepoId: notes.RepoId, Admin: true}, {RepoId: vault.RepoId, Vault: true, AdminDeviceId: &laptopId}},
		Count:        true,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if asked != 0 || len(recorded.Repos) != 2 || recorded.ByteCount != 512 {
		t.Fatalf("the move home, with the vault asked for %d times: %+v", asked, recorded)
	}
}

// api's log takes no entry of a network whose plan has ended, unless it can go home, and every other log takes what its
// rules do.
func TestHostedLogIsClosedOnceThePlanEnded(t *testing.T) {
	holderId := NewId()
	hosted, held := StorageStoreRef{Mode: StorageModeHosted}, StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}
	for _, test := range []struct {
		inUse  StorageStoreRef
		limits *QuotaLimits
		closed bool
	}{
		{inUse: hosted, limits: &QuotaLimits{Tier: storageTierCommunity}, closed: true},
		{inUse: hosted, limits: &QuotaLimits{Tier: storageTierCommunity, StorageHomeOpen: true}},
		{inUse: hosted, limits: &QuotaLimits{Tier: storageTierPro}},
		{inUse: hosted},
		{inUse: held, limits: &QuotaLimits{Tier: storageTierCommunity}},
	} {
		if have := storageHostedLogClosed(test.inUse, test.limits); have != test.closed {
			t.Errorf("the log of %+v with %+v is closed: %t", test.inUse, test.limits, have)
		}
	}
}

// A vault holds nothing where the store lists no object of it or says it never got a key; any other refusal says no such
// thing, so a sign-out's review and a merge name that vault.
func TestAVaultWithNoKeyHoldsNothing(t *testing.T) {
	for _, test := range []struct {
		name        string
		objectCount int64
		err         error
		none        bool
	}{
		{name: "nothing listed", none: true},
		{name: "an object", objectCount: 1},
		{name: "no key yet", err: &EvsError{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING}, none: true},
		{name: "not found", err: &EvsError{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}},
		{name: "no answer", err: ErrStorageStoreUnreachable},
	} {
		if have := storageMigrateHoldsNone(test.objectCount, test.err); have != test.none {
			t.Errorf("%s: holds nothing: %t", test.name, have)
		}
	}
}

// An island's merge leaves out a vault its source holds nothing of, and records nothing where that was all; one the
// source refuses to list, a vault with anything in it, any other empty repo and a whole move's empty vault stay.
func TestStorageMoveLeavesAnEmptyVaultOut(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 512)
	unused := test.sourceRepo("unused", protocol.RepoKind_REPO_KIND_GENERAL, "unused", 0)
	empty := test.sourceRepo("empty", protocol.RepoKind_REPO_KIND_VAULT, "empty", 0)
	full := test.sourceRepo("full", protocol.RepoKind_REPO_KIND_VAULT, "full", 64)
	listeners := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "listeners", 64)
	refused := test.sourceRepo("refused", protocol.RepoKind_REPO_KIND_VAULT, "refused", 64)
	unkeyed := test.sourceRepo("unkeyed", protocol.RepoKind_REPO_KIND_VAULT, "unkeyed", 0)
	test.sourceClient = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, evsUrlId(unkeyed.RepoId)) {
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
			})
			return
		}
		if strings.Contains(request.URL.Path, evsUrlId(refused.RepoId)) {
			evsTestRefuse(writer, &evsTestRefusal{
				status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
			})
			return
		}
		test.source.ServeHTTP(writer, request)
	}), newEvsTestStore(t)).client
	thisId, engine := test.pixel, test.engine()
	propose := func(whole bool, repos ...*SidecarMigrationRepo) []Id {
		t.Helper()
		holderId, genesis, destination := NewId(), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
		if whole {
			destination = genesis
		}
		proposal := &StorageMigrationProposal{
			Reason:           SidecarMigrationDesignated,
			Source:           StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: genesis},
			Destinations:     []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: destination}},
			Count:            true,
			LeaveEmptyVaults: true,
		}
		for _, repo := range repos {
			copied := repo.clone()
			copied.Vault = copied.Kind == protocol.RepoKind_REPO_KIND_VAULT
			proposal.Repos = append(proposal.Repos, copied)
		}
		recorded, err := storageMoveProposeOnce(t.Context(), engine, proposal, whole)
		if err != nil {
			t.Fatal(err)
		}
		if recorded == nil {
			return nil
		}
		repoIds := []Id{}
		for _, repo := range recorded.Repos {
			repoIds = append(repoIds, repo.RepoId)
		}
		return repoIds
	}
	if have, want := propose(false, notes, unused, empty, full, refused, unkeyed), []Id{notes.RepoId, unused.RepoId, full.RepoId, refused.RepoId}; !slices.Equal(have, want) {
		t.Errorf("an island's merge names %v, not %v", have, want)
	}
	before, err := engine.List()
	if err != nil {
		t.Fatal(err)
	}
	if have := propose(false, empty, unkeyed); have != nil {
		t.Errorf("a merge of an empty vault alone names %v", have)
	}
	if after, err := engine.List(); err != nil || len(after) != len(before) {
		t.Errorf("a merge of nothing was recorded: %d moves, %v", len(after), err)
	}
	// the list of what each device listens on goes with what else moves, and is no move of its own
	if have := propose(false, empty, listeners); have != nil {
		t.Errorf("a merge of an empty vault and the listeners' list names %v", have)
	}
	if after, err := engine.List(); err != nil || len(after) != len(before) {
		t.Errorf("a merge of the listeners' list alone was recorded: %d moves, %v", len(after), err)
	}
	if have := propose(true, empty); !slices.Equal(have, []Id{empty.RepoId}) {
		t.Errorf("a whole move names %v, not the store's empty vault", have)
	}
}

// The device's own two uses of the rule: the join that takes an island into another store records no merge for an empty
// vault alone, and the sign-out of the island's device shows no such vault as a loss. A repo beside it, and what the vault
// holds, are in both. The page that asks for the join says what comes along by the same rule: ur storage join waits for what
// the page names, and waited a minute for a vault that never came.
func TestAnIslandsEmptyVaultIsNoMergeAndNoLoss(t *testing.T) {
	for _, row := range []struct {
		name  string
		notes bool
		size  uint64
	}{{name: "an empty vault"}, {name: "an empty vault beside notes", notes: true}, {name: "a vault in use", size: 64}} {
		world := newStorageClashTest(t)
		island := newStorageJoinTestNet(t, "joined network", "vault phone")
		vaultId := testConfigId("the phone's vault")
		island.mustPost(island.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: island.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
		world.source.sizes[evsUrlId(vaultId)] = row.size
		want := []Id{}
		if row.size != 0 {
			want = append(want, vaultId)
		}
		if row.notes {
			notesId := island.createRepo("notes")
			world.source.sizes[evsUrlId(notesId)] = 512
			want = append(want, notesId)
		}
		device := newStorageJoinTestDevice(t, island.networkId, island.owner)
		if err := device.sidecar.TrustFirstUse(storageJoinTestGenesis(island)); err != nil {
			t.Fatal(err)
		}
		device.ownIsland(island)
		device.pass()
		device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{&EvsComponent{client: world.sourceClient}}}
		engine := world.engine()
		// an engine that brings an island's content over: without one the device stays with its own (storage_join_keep.go)
		engine.args.MergeAccess = func(context.Context, StorageStoreRef, StorageStoreRef, bool) (*StorageMigrationMergeAccess, error) {
			return nil, ErrStorageStoreUnreachable
		}
		engine.enrollment = device.sidecar.migrationEnrollment()
		device.sidecar.migrationEngine.value = engine
		device.sidecar.ctx = t.Context()
		driveOnline(t, device.sidecar, 1)
		// the sign-out reads the network's repos from the follower of its config
		client := &ConfigClient{position: NewMonitorValue(uint64(0))}
		client.configLog.Store(island.log)
		device.sidecar.authorities.authority = &ConfigAuthority{client: client}

		review, err := device.sidecar.ReviewLogout()
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		lost := []Id{}
		for _, repo := range review.OnlyCopies {
			lost = append(lost, repo.RepoId)
		}
		if !slices.Equal(lost, want) {
			t.Errorf("%s: a sign-out would lose %v, not %v", row.name, lost, want)
		}

		holderId := NewId()
		destination := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, sha256.Size)}
		join := device.sidecar.storageJoin()
		join.stateLock.Lock()
		join.candidates[holderId] = &StorageJoinCandidate{HolderId: holderId, GenesisSha256: destination.GenesisSha256, Verified: true}
		join.stateLock.Unlock()
		page, err := device.sidecar.StorageJoinPage(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		comes, wantComes := []string{}, []string{}
		for _, part := range page.Parts {
			comes = append(comes, part.Kind)
		}
		if row.notes {
			wantComes = append(wantComes, StorageBroughtRepositories)
		}
		if row.size != 0 {
			wantComes = append(wantComes, StorageBroughtVault)
		}
		if page.Stage != StorageJoinPageCompare || !slices.Equal(comes, wantComes) {
			t.Errorf("%s: the page %q says that %v come along, not %v", row.name, page.Stage, comes, wantComes)
		}
		join.stateLock.Lock()
		delete(join.candidates, holderId)
		join.stateLock.Unlock()

		merge, err := device.sidecar.proposeIslandMerge(t.Context(), destination)
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		if (merge != nil) == row.notes {
			t.Fatalf("%s: a merge to decide once the clients are retired: %t", row.name, merge != nil)
		}
		if merge != nil {
			device.sidecar.storageJoin().islandRepos = func(context.Context, StorageStoreRef, Id) ([]*SidecarMigrationRepo, bool, error) {
				return merge.Repos, row.size == 0, nil
			}
			if err := device.sidecar.proposeClosedIslandMerge(t.Context(), merge); err != nil {
				t.Fatalf("%s: %v", row.name, err)
			}
		}
		migrations, err := engine.List()
		if err != nil {
			t.Fatal(err)
		}
		merged := []Id{}
		for _, migration := range migrations {
			for _, repo := range migration.Repos {
				merged = append(merged, repo.RepoId)
			}
		}
		if len(migrations) != min(1, len(want)) || !slices.Equal(merged, want) {
			t.Errorf("%s: %d merges of %v were recorded, not of %v", row.name, len(migrations), merged, want)
		}
	}
}

// The bar and the wizard name the devices a move is between as the network's config names them now, and keep a name a
// record holds; a store no name is known for, and the hosted store, stay without one.
func TestStorageMigrationsAreNamedByTheConfig(t *testing.T) {
	sidecar := newTestSidecar(t)
	thisId, nasId, strangerId := NewId(), NewId(), NewId()
	sidecar.authorities.authority = &storageHolderNameTestAuthority{names: map[Id]string{thisId: "sam-phone", nasId: "nas"}}
	nas := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nasId}
	migrations := []*SidecarMigration{
		{Source: StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}, Destinations: []StorageStoreRef{nas}, Destination: &nas},
		{Source: StorageStoreRef{Mode: StorageModeHosted}, Destinations: []StorageStoreRef{
			{Mode: StorageModeIsland, HolderId: &strangerId}, {Mode: StorageModeIsland, HolderId: &nasId, Name: "attic"},
		}},
	}
	sidecar.NameStorageMigrations(migrations)
	if first := migrations[0]; first.Source.Name != "sam-phone" || first.Destinations[0].Name != "nas" || first.Destination.Name != "nas" {
		t.Errorf("an island's move is named %+v", first)
	}
	if second := migrations[1]; second.Source.Name != "" || second.Destination != nil || second.Destinations[0].Name != "" || second.Destinations[1].Name != "attic" {
		t.Errorf("a hosted store's move is named %+v", second)
	}
}

// A device that joined the destination a moment ago has no name in the config in use yet: a kept-both copy is called by
// the name the source's own config gives it, and by its short id once neither names it.
func TestStorageMigrationSourceIsNamedByItsOwnConfig(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "migration source names", testImplicitTagPreviewTags(t))
	owner := world.net.owner
	head, err := world.head.withDeviceName(owner.sidecarId, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	world.publish()
	if err := world.client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity := &SidecarIdentity{NetworkId: world.net.networkId, SidecarId: owner.sidecarId, IdentityPublicKey: owner.publicKey()}
	projection := &storageMigrationProjection{genesis: bridge.GenesisChain(world.net.signedGenesis)}
	projection.last.Store(&ConfigProjection{Tip: world.client.State().Pin()})
	source := &StorageMigrationStoreClients{
		Config: world.client, projection: projection,
		driver: storageMigrationDriver{
			ctx: t.Context(), sidecar: &Sidecar{identity: identity.clone(), lifecycle: sidecarLifecycle{state: SidecarStateOffline}},
			expected: identity,
		},
	}
	mover := newTestSidecar(t)
	strangerId := NewId()
	for _, c := range []struct {
		what   string
		used   map[Id]string
		holder Id
		source *StorageMigrationStoreClients
		want   string
	}{
		{what: "named by the source alone", holder: owner.sidecarId, source: source, want: "laptop"},
		{what: "named by the config in use", used: map[Id]string{owner.sidecarId: "desk"}, holder: owner.sidecarId, source: source, want: "desk"},
		{what: "named by neither", holder: strangerId, source: source, want: strangerId.String()[:8]},
		{what: "of a source not open yet", holder: owner.sidecarId, want: owner.sidecarId.String()[:8]},
	} {
		mover.authorities.authority = &storageHolderNameTestAuthority{names: c.used}
		ref := StorageStoreRef{Mode: StorageModeIsland, HolderId: &c.holder}
		if label := mover.storageMigrationSourceLabel(t.Context(), ref, c.source); label != c.want {
			t.Errorf("a source %s is called %q, not %q", c.what, label, c.want)
		}
	}
}

// A store move's act: the person's alone, and its reason and destination's mode one of the move row's.
func TestStorageMoveActRefusesWhatTheMoveRowDoesNot(t *testing.T) {
	sidecar := &Sidecar{}
	if _, err := sidecar.ProposeStoreMove(t.Context(), &StorageMoveParams{
		Reason: SidecarMigrationStoreMoved, HolderId: NewId(), Mode: StorageModeNetwork,
	}, SidecarActUnconfirmed); !errors.Is(err, ErrStorageRefused) {
		t.Fatalf("an unconfirmed store move: %v", err)
	}
	for _, params := range []*StorageMoveParams{
		nil,
		{Reason: SidecarMigrationStoreMoved, HolderId: NewId(), Mode: StorageModeIsland},
		{Reason: SidecarMigrationStoreRemoved, HolderId: NewId(), Mode: StorageModeNetwork},
		{Reason: SidecarMigrationHolderLost, HolderId: NewId(), Mode: StorageModeNetwork},
		{Reason: SidecarMigrationDesignated, HolderId: NewId(), Mode: StorageModeNetwork},
		{Reason: SidecarMigrationHolderStopped, HolderId: NewId(), Mode: StorageModeHosted},
	} {
		if _, err := sidecar.proposeStoreMove(t.Context(), params, NewId(), []byte{1}); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%+v: %v", params, err)
		}
	}
}
