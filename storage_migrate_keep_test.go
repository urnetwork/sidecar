//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What a store's removal keeps, and the notice of it (storage_migrate_keep.go).

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The removal's own steps as a test sets their ends.
type storageRemovalTestSteps struct {
	kept    []uint64
	keepErr error
	nameErr error
	// the nonce of the naming that Name signs, nil for none
	nonce []byte
}

// Has the naming signed where a nonce is set, and answers where it stands.
func (self *storageRemovalTestSteps) Name(_ context.Context, _ StorageStoreRef, naming StorageRemovalNaming, signs func(nonce []byte) error) (uint64, error) {
	if self.nonce != nil {
		if err := signs(self.nonce); err != nil {
			return 0, err
		}
	}
	return max(naming.NamedAt, 7), self.nameErr
}

// Records the position the store is kept from.
func (self *storageRemovalTestSteps) Keep(_ context.Context, _ StorageStoreRef, naming StorageRemovalNaming) error {
	self.kept = append(self.kept, naming.NamedAt)
	return self.keepErr
}

// A removal the nas keeps the store of, which holder holds.
func newStorageRemovalTest(holder Id, keeper Id) *SidecarMigration {
	return &SidecarMigration{
		MigrationId: testConfigId("removal"), Whole: true, Reason: SidecarMigrationStoreRemoved, State: SidecarMigrationPending,
		Source:       StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, Name: "laptop"},
		Destinations: []StorageStoreRef{{Mode: StorageModeIsland, HolderId: &keeper, Name: "nas"}},
		Destination:  &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &keeper},
		StoreNamedAt: 7,
		Leaves: []*SidecarMigrationLeave{
			{SidecarId: testConfigId("phone"), Name: "phone"}, {SidecarId: testConfigId("tablet")},
		},
	}
}

// The review names what moves and what stays put, a line for each device that is left, and where everything opens; it
// goes with the move's end, and any other move has none.
func TestStoreRemovalNoticeNamesEachDevice(t *testing.T) {
	laptop, nas := testConfigId("laptop"), testConfigId("nas")
	away, here := newStorageRemovalTest(laptop, nas), newStorageRemovalTest(nas, nas)
	for _, each := range []struct {
		migration *SidecarMigration
		first     string
	}{
		{migration: away, first: "moves from laptop to nas"},
		{migration: here, first: "nothing moves"},
	} {
		lines := StoreRemovalNotice(each.migration)
		if len(lines) != 4 || !strings.Contains(lines[0], each.first) || !strings.HasPrefix(lines[1], "phone keeps its own storage again") ||
			!strings.Contains(lines[1], "in new repos of the same names, which it makes by itself") ||
			!strings.HasPrefix(lines[2], "A device with no name keeps") || !strings.Contains(lines[3], "stays readable on nas") {
			t.Errorf("the review reads %q", lines)
		}
	}
	away.State = SidecarMigrationDone
	here.Reason = SidecarMigrationStoreMoved
	if lines := append(StoreRemovalNotice(away), StoreRemovalNotice(here)...); 0 < len(lines) {
		t.Errorf("a removal that ended, or a move, still says %q", lines)
	}
}

// The store arrives as the network's, so no stop leaves the other devices without one.
func TestStoreRemovalArrivesAsTheNetworksStore(t *testing.T) {
	migration := newStorageRemovalTest(testConfigId("laptop"), testConfigId("nas"))
	island := migration.Destinations[0]
	if arrival := migration.removalArrival(island); arrival.Mode != StorageModeNetwork || *arrival.HolderId != *island.HolderId {
		t.Errorf("the store arrives as %+v", arrival)
	}
	if island.Mode != StorageModeIsland {
		t.Error("the destination itself was changed")
	}
	migration.Reason = SidecarMigrationUpgrade
	if arrival := migration.removalArrival(island); arrival.Mode != StorageModeIsland {
		t.Errorf("another move arrives as %+v", arrival)
	}
}

// The last step ends the removal, is tried again after any other failure, and ends as an ordinary move where another
// device was named meanwhile.
func TestStoreRemovalsLastStepIsTriedAgainOrGivenUp(t *testing.T) {
	steps := &storageRemovalTestSteps{keepErr: errors.New("the disk is full")}
	migration := newStorageRemovalTest(testConfigId("laptop"), testConfigId("nas"))
	run := &storageMigrationRun{engine: &StorageMigrationEngine{args: &StorageMigrationEngineArgs{Removal: &StorageMigrationRemoval{Name: steps.Name, Keep: steps.Keep}}}, migration: migration}
	if err := run.keepRemoval(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || !migration.removesStore() {
		t.Fatalf("a failure left %+v, %v", migration, err)
	}
	steps.keepErr = nil
	if err := run.keepRemoval(t.Context()); err != nil || !migration.removesStore() {
		t.Fatalf("the last step left %+v, %v", migration, err)
	}
	steps.keepErr = errStorageRemovalGivenUp
	if err := run.keepRemoval(t.Context()); err != nil || migration.Reason != SidecarMigrationStoreMoved ||
		migration.Destinations[0].Mode != StorageModeNetwork || 0 < len(migration.Leaves) || migration.StoreNamedAt != 0 {
		t.Fatalf("a removal given up is %+v, %v", migration, err)
	}
	if len(steps.kept) != 3 || steps.kept[0] != 7 {
		t.Errorf("the last step ran for the namings at %d", steps.kept)
	}
}

// A person who names this device again once its removal began gives the removal up: the next run goes on as an ordinary
// move that lets no device go, and one that moves nothing has no more to do.
func TestStoreRemovalNamedAgainGoesOnAsAMove(t *testing.T) {
	nas := testConfigId("nas")
	for _, holder := range []Id{testConfigId("laptop"), nas} {
		migration := newStorageRemovalTest(holder, nas)
		migration.Source.GenesisSha256 = bytes.Repeat([]byte{1}, 32)
		migration.Destination.GenesisSha256 = migration.Source.GenesisSha256
		steps := &storageRemovalTestSteps{nameErr: errStorageRemovalGivenUp}
		opened := 0
		engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient,
			Removal: &StorageMigrationRemoval{Name: steps.Name, Keep: steps.Keep},
			WholeAccess: func(context.Context, StorageStoreRef, StorageStoreRef, bool) (*StorageMigrationWholeAccess, error) {
				opened += 1
				return nil, errStorageMigrateWholeIncomplete
			}})
		if err != nil {
			t.Fatal(err)
		}
		run, err := engine.newWholeRun(t.Context(), migration)
		if holder == nas && (err != nil || run == nil || opened != 0) || holder != nas && opened != 1 {
			t.Fatalf("a removal from %s given up opens %d stores, %v", holder, opened, err)
		}
		kept, err := engine.Get(migration.MigrationId)
		if err != nil || kept.removesStore() || kept.Reason != SidecarMigrationStoreMoved || 0 < len(kept.Leaves) || kept.StoreNamedAt != 0 {
			t.Fatalf("a removal from %s given up is kept as %+v, %v", holder, kept, err)
		}
		if len(steps.kept) != 0 {
			t.Error("a removal given up lets devices go")
		}
	}
}

// A removal whose start did not take is as it was, but for where it named this device: a person who names the device again
// gives it up all the same, and what waits then is an ordinary move that lets no device go.
func TestStoreRemovalReturnedToPendingIsGivenUp(t *testing.T) {
	nas := testConfigId("nas")
	migration := newStorageRemovalTest(testConfigId("laptop"), nas)
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	migration.State = SidecarMigrationRunning
	run := &storageMigrationRun{engine: engine, migration: migration}
	if err := run.returnToPending(errStorageMigrateWholeIncomplete); err != nil {
		t.Fatal(err)
	}
	waits, err := engine.Get(migration.MigrationId)
	if err != nil || waits.State != SidecarMigrationPending || waits.Destination != nil || !waits.removesStore() {
		t.Fatalf("a removal whose start did not take is %+v, %v", waits, err)
	}
	if waits.namedAgain(ConfigIndexer{At: 7}) || !waits.namedAgain(ConfigIndexer{At: 8}) {
		t.Fatalf("a removal that named its device at 7 keeps %d", waits.StoreNamedAt)
	}
	if running, err := engine.giveUpRemoval(migration.MigrationId); err != nil || running {
		t.Fatalf("a removal that waits is given up, running %t, %v", running, err)
	}
	moves, err := engine.Get(migration.MigrationId)
	if err != nil || moves.State != SidecarMigrationPending || moves.removesStore() || moves.Reason != SidecarMigrationStoreMoved ||
		moves.Destinations[0].Mode != StorageModeNetwork || 0 < len(moves.Leaves) || moves.namedAgain(ConfigIndexer{At: 9}) {
		t.Errorf("given up it waits as %+v, %v", moves, err)
	}
}

// A removal's own naming of its device is told from a person's by what the removal recorded before a stop: its place in
// the log, or its nonce alone. Any other naming since the removal was asked for is a person's newer word, which it
// neither goes on under nor signs over.
func TestStoreRemovalTellsItsNamingFromAPersons(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	net, keeperId := across.net, across.next.sidecarId
	stands := func() uint64 {
		t.Helper()
		indexer, named := net.log.State().StoreIndexer()
		if !named {
			t.Fatal("the log names no store indexer")
		}
		return indexer.At
	}
	judged := func(what string, naming StorageRemovalNaming, want uint64, wantErr error) {
		t.Helper()
		if at, err := naming.at(net.log.State(), keeperId); at != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: named at %d, %v, not %d, %v", what, at, err, want, wantErr)
		}
	}
	name := func(device testConfigDevice) []byte {
		t.Helper()
		designation := net.storeIndexerSet(device)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designation)
		return designation.GetHeader().GetNonce()
	}
	asked := stands()
	judged("nobody named the keeper", StorageRemovalNaming{ProposedAt: asked}, 0, nil)

	across.designate(across.next, across.holder)
	own, named := name(across.next), stands()
	judged("the removal's own, its place not recorded", StorageRemovalNaming{ProposedAt: asked, Nonce: own}, named, nil)
	judged("the removal's own, its place recorded", StorageRemovalNaming{ProposedAt: asked, NamedAt: named, Nonce: own}, named, nil)
	judged("a person's, before the removal signed one", StorageRemovalNaming{ProposedAt: asked}, 0, errStorageRemovalGivenUp)
	judged("one that stood as the removal was asked for", StorageRemovalNaming{ProposedAt: named}, named, nil)

	name(across.next)
	judged("a person's after the removal's own", StorageRemovalNaming{ProposedAt: asked, Nonce: own}, 0, errStorageRemovalGivenUp)
	judged("a person's after the recorded one", StorageRemovalNaming{ProposedAt: asked, NamedAt: named, Nonce: own}, 0, errStorageRemovalGivenUp)

	across.designate(across.holder, across.next)
	judged("a person's of another device", StorageRemovalNaming{ProposedAt: asked}, 0, errStorageWholeNotNamed)
	judged("a person's of another device, the removal's own overtaken", StorageRemovalNaming{ProposedAt: asked, Nonce: own}, 0, errStorageWholeNotNamed)
}

// A person's naming of a device is two statements. Between them the holder the removal was asked under still is the store
// indexer, and the removal names its own device over nobody's word but its own: signed there, its naming would stand
// beside the person's for good.
func TestStoreRemovalSignsNoNamingOverAPersonsFirstHalf(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	net, keeperId := across.net, across.next.sidecarId
	other := net.device("another device", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	asked, _ := net.log.State().StoreIndexer()
	for _, c := range []struct {
		name   string
		device testConfigDevice
	}{
		{name: "the device that keeps the store", device: across.next},
		{name: "another device", device: other},
	} {
		designation := net.storeIndexerSet(c.device)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, designation)
		state := net.log.State()
		if indexer, named := state.StoreIndexer(); !named || indexer.At != asked.At {
			t.Fatalf("%s: the store indexer after the first half is %+v", c.name, indexer)
		}
		if c.device.sidecarId == keeperId {
			own := StorageRemovalNaming{ProposedAt: asked.At, Nonce: designation.GetHeader().GetNonce()}
			if at, err := own.at(state, keeperId); at != 0 || err != nil {
				t.Errorf("the removal's own first half: named at %d, %v", at, err)
			}
		}
		persons := StorageRemovalNaming{ProposedAt: asked.At}
		if at, err := persons.at(state, keeperId); at != 0 || !errors.Is(err, errStorageWholeNotNamed) {
			t.Errorf("%s: a person's first half: named at %d, %v", c.name, at, err)
		}
		left := net.storeIndexerSet(c.device)
		left.Store, left.Retire = false, true
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, left)
		if at, err := persons.at(net.log.State(), keeperId); at != 0 || err != nil {
			t.Errorf("%s: that naming taken back: named at %d, %v", c.name, at, err)
		}
	}
}

// The nonce of the naming a removal signs is kept before anything is posted, so a run that a stop cuts off right after
// its post still knows its own word.
func TestStoreRemovalKeepsTheNonceOfItsNaming(t *testing.T) {
	migration := newStorageRemovalTest(testConfigId("laptop"), testConfigId("nas"))
	migration.StoreNamedAt = 0
	steps := &storageRemovalTestSteps{nonce: []byte("the naming's own"), nameErr: errStorageMigrateRetryPending}
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient,
		Removal: &StorageMigrationRemoval{Name: steps.Name, Keep: steps.Keep}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.nameRemoval(t.Context(), migration); !errors.Is(err, errStorageMigrateRetryPending) {
		t.Fatalf("a naming cut off: %v", err)
	}
	kept, err := engine.Get(migration.MigrationId)
	if err != nil || kept.StoreNamedAt != 0 || !kept.removesStore() {
		t.Fatalf("a removal whose naming was cut off is kept as %+v, %v", kept, err)
	}
	if kept.namedAgain(ConfigIndexer{At: 8, Nonce: steps.nonce}) || !kept.namedAgain(ConfigIndexer{At: 8, Nonce: []byte("a person's naming")}) {
		t.Errorf("a removal whose naming was cut off keeps the nonce %q", kept.StoreNamingNonce)
	}
}

// A pass over the removals recorded on the device that keeps the store: one whose start named the device itself stands,
// whether or not a stop left the place unrecorded. Once a person names the device, one that began goes on as an ordinary
// move, and one that no one started goes, the ordinary move of the store in its place. One that runs by then stands until
// its own last step reads the log, with no second move beside it.
func TestStoreRemovalStandsUnderItsOwnNamingAlone(t *testing.T) {
	for _, c := range []struct {
		name                   string
		begun, person, running bool
	}{
		{name: "its own naming", begun: true},
		{name: "a person's once it began", begun: true, person: true},
		{name: "a person's while it runs", begun: true, person: true, running: true},
		{name: "a person's before anyone started it", person: true},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			across := newStorageAcrossTestNet(t)
			net, held := across.net, across.store(across.holder)
			asked, _ := net.log.State().StoreIndexer()
			device := newStorageJoinTestDevice(t, net.networkId, across.next)
			component := newTestStorageComponent(t, device.sidecar, false)
			device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
			engine := newStorageMigrateDriverTestEngine(t)

			across.designate(across.next, across.holder)
			named, _ := net.log.State().StoreIndexer()
			migration := newStorageRemovalTest(across.holder.sidecarId, across.next.sidecarId)
			migration.Source, migration.StoreProposedAt, migration.StoreNamedAt = held, asked.At, 0
			migration.Destinations[0].GenesisSha256, migration.Destination.GenesisSha256 = held.GenesisSha256, held.GenesisSha256
			if c.begun {
				migration.State = SidecarMigrationPaused
			} else {
				migration.Destination = nil
			}
			if !c.person {
				migration.StoreNamingNonce = named.Nonce
			}
			if err := engine.save(migration); err != nil {
				t.Fatal(err)
			}
			if c.running {
				release, err := engine.claimRun(migration.MigrationId)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
			}
			standing, err := device.sidecar.proposeStoreTake(t.Context(), engine, device.sidecar.currentIdentity(), held, true, net.log.State())
			if err != nil || standing == nil {
				t.Fatalf("what stands is %+v, %v", standing, err)
			}
			recorded, err := engine.List()
			if err != nil || len(recorded) != 1 {
				t.Fatalf("%d moves are recorded, %v", len(recorded), err)
			}
			if recorded[0].removesStore() != (!c.person || c.running) || (recorded[0].MigrationId == migration.MigrationId) != c.begun {
				t.Errorf("recorded is %+v", recorded[0])
			}
		}()
	}
}

// A removal that had named this device and went back to waiting, for its start did not take, goes on as an ordinary move
// once a person names the device again. Withdrawn, as one that named nobody is, the person would see their move vanish.
func TestStoreRemovalThatWaitsAgainGoesOnAsAMoveOnceNamedAgain(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	net, held := across.net, across.store(across.holder)
	asked, _ := net.log.State().StoreIndexer()
	device := newStorageJoinTestDevice(t, net.networkId, across.next)
	engine := newStorageMigrateDriverTestEngine(t)
	across.designate(across.next, across.holder)
	own, _ := net.log.State().StoreIndexer()
	migration := newStorageRemovalTest(across.holder.sidecarId, across.next.sidecarId)
	migration.Source, migration.Destination = held, nil
	migration.Destinations[0].GenesisSha256 = held.GenesisSha256
	migration.StoreProposedAt, migration.StoreProposedThrough, migration.StoreNamedAt = asked.At, asked.At, own.At
	if err := engine.save(migration); err != nil {
		t.Fatal(err)
	}
	look := func() (*SidecarMigration, *SidecarMigration) {
		t.Helper()
		standing, err := device.sidecar.standingStoreRemoval(engine, device.sidecar.currentIdentity(), held, net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		recorded, err := engine.List()
		if err != nil || len(recorded) != 1 || recorded[0].MigrationId != migration.MigrationId {
			t.Fatalf("recorded are %+v, %v", recorded, err)
		}
		return standing, recorded[0]
	}
	if standing, recorded := look(); standing == nil || !recorded.removesStore() {
		t.Fatalf("under its own naming %+v stands, recorded as %+v", standing, recorded)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(across.next))
	if again, _ := net.log.State().StoreIndexer(); again.At == own.At || again.SidecarId != across.next.sidecarId {
		t.Fatalf("named again the store indexer is %+v", again)
	}
	if standing, recorded := look(); standing != nil || recorded.removesStore() || recorded.Reason != SidecarMigrationStoreMoved || recorded.State != SidecarMigrationPending {
		t.Fatalf("once a person named the device again %+v stands, recorded as %+v", standing, recorded)
	}
}

// A removal that nobody has started goes at the first half of a person's naming of a device, whichever it is: its start
// would be refused for as long as that half stands, and asking for it again would answer the same record. A second
// designation that stood as it was asked for takes nothing back.
func TestStoreRemovalNobodyStartedGoesAtANamingsFirstHalf(t *testing.T) {
	for _, c := range []struct {
		name          string
		keeper        bool
		before, since bool
	}{
		{name: "another device, before it was asked for", before: true},
		{name: "another device, since", since: true},
		{name: "the device that keeps the store, since", keeper: true, since: true},
		{name: "nobody"},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			across := newStorageAcrossTestNet(t)
			net, held := across.net, across.store(across.holder)
			named := net.device("another device", net.ownerMemberId)
			net.admitDevice(net.owner, named, 0)
			if c.keeper {
				named = across.next
			}
			firstHalf := func() {
				net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(named))
			}
			if c.before {
				firstHalf()
			}
			asked, _ := net.log.State().StoreIndexer()
			device := newStorageJoinTestDevice(t, net.networkId, across.next)
			engine := newStorageMigrateDriverTestEngine(t)
			migration := newStorageRemovalTest(across.holder.sidecarId, across.next.sidecarId)
			migration.Source, migration.Destination, migration.StoreNamedAt = held, nil, 0
			migration.Destinations[0].GenesisSha256 = held.GenesisSha256
			migration.StoreProposedAt, migration.StoreProposedThrough = asked.At, net.log.State().Pin().GetVersion()
			if err := engine.save(migration); err != nil {
				t.Fatal(err)
			}
			if c.since {
				firstHalf()
			}
			state := net.log.State()
			if indexer, _ := state.StoreIndexer(); indexer.At != asked.At {
				t.Fatalf("the store indexer after a first half is %+v", indexer)
			}
			standing, err := device.sidecar.standingStoreRemoval(engine, device.sidecar.currentIdentity(), held, state)
			if err != nil || (standing == nil) != c.since {
				t.Fatalf("what stands is %+v, %v", standing, err)
			}
			if recorded, err := engine.List(); err != nil || (len(recorded) == 0) != c.since {
				t.Fatalf("%d moves are recorded, %v", len(recorded), err)
			}
		}()
	}
}

// Asking for a removal again answers the one recorded while it stands. Where the ask itself is what brings a person's naming
// since, the old one goes and the new one stands: the next look over what is recorded does not take away what they asked for.
func TestStoreRemovalAskedForAgainStandsAfterANaming(t *testing.T) {
	for _, c := range []struct {
		name  string
		named bool
	}{
		{name: "nobody named a device since"},
		{name: "a first half since", named: true},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			across := newStorageAcrossTestNet(t)
			net, held := across.net, across.store(across.holder)
			named := net.device("another device", net.ownerMemberId)
			net.admitDevice(net.owner, named, 0)
			device := newStorageJoinTestDevice(t, net.networkId, across.next)
			engine, identity := newStorageMigrateDriverTestEngine(t), device.sidecar.currentIdentity()
			ask := func() *SidecarMigration {
				state := net.log.State()
				indexer, _ := state.StoreIndexer()
				removal := newStorageRemovalTest(across.holder.sidecarId, across.next.sidecarId)
				removal.Destinations[0].GenesisSha256 = held.GenesisSha256
				migration, err := device.sidecar.recordStoreRemoval(t.Context(), engine, identity, held, state, &StorageMigrationProposal{
					Reason: SidecarMigrationStoreRemoved, Source: held, Destinations: removal.Destinations, Repos: []*SidecarMigrationRepo{},
					StoreProposedAt: indexer.At, StoreProposedThrough: state.Pin().GetVersion(),
				})
				if err != nil {
					t.Fatal(err)
				}
				return migration
			}
			first := ask()
			if c.named {
				net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(named))
			}
			again := ask()
			if (again.MigrationId == first.MigrationId) == c.named {
				t.Errorf("asked for again it is %s after %s", again.MigrationId, first.MigrationId)
			}
			standing, err := device.sidecar.standingStoreRemoval(engine, identity, held, net.log.State())
			if err != nil || standing == nil || standing.MigrationId != again.MigrationId {
				t.Fatalf("what stands is %+v, %v", standing, err)
			}
			if recorded, err := engine.List(); err != nil || len(recorded) != 1 {
				t.Fatalf("%d moves are recorded, %v", len(recorded), err)
			}
		}()
	}
}

// A daemon that starts again counts the devices a removal leaves before it can read their names: each keeps the name the
// review had, a new name replaces it, and a device that joined since is named once its name is read.
func TestStoreRemovalKeepsTheNamesItsReviewHad(t *testing.T) {
	phoneId, tabletId, newId := testConfigId("phone"), testConfigId("tablet"), testConfigId("new")
	recorded := []*SidecarMigrationLeave{{SidecarId: phoneId, Name: "phone"}, {SidecarId: tabletId, Name: "tablet"}}
	leaves := storageRemovalNamed([]*SidecarMigrationLeave{{SidecarId: phoneId}, {SidecarId: tabletId, Name: "kitchen"}, {SidecarId: newId}}, recorded)
	want := []SidecarMigrationLeave{{SidecarId: phoneId, Name: "phone"}, {SidecarId: tabletId, Name: "kitchen"}, {SidecarId: newId}}
	if len(leaves) != len(want) {
		t.Fatalf("%d devices, not %d", len(leaves), len(want))
	}
	for i, leave := range leaves {
		if *leave != want[i] {
			t.Errorf("device %d is %+v, not %+v", i, *leave, want[i])
		}
	}
}

// Before a removal's last step this device sends what it signed while the log was stopped for the move: a naming of a
// store indexer that the log does not take yet holds the step up, since it may give the removal up, and nothing else
// that waits does.
func TestStoreRemovalWaitsForANamingNotSentYet(t *testing.T) {
	for _, named := range []bool{true, false} {
		sidecar, _, deltaApi := newActTestSidecar(t)
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if named {
			err = act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
				SidecarId: act.identity.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true})
		} else {
			err = act.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes()})
		}
		if err != nil {
			t.Fatal(err)
		}
		deltaApi.stateLock.Lock()
		deltaApi.answers = []string{"lost", "lost"}
		deltaApi.stateLock.Unlock()
		if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a statement whose post was lost: %v", err)
		}
		if err := sidecar.settleStoreNaming(t.Context()); (err != nil) != named {
			t.Errorf("a statement that waits, a naming %v: %v", named, err)
		}
		if err := sidecar.settleStoreNaming(t.Context()); err != nil {
			t.Errorf("once the log takes it: %v", err)
		}
		if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 || len(deltaApi.postsSoFar()) != 3 {
			t.Errorf("%d statements wait after %d posts, %v", len(pendings), len(deltaApi.postsSoFar()), err)
		}
	}
}
