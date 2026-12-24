//go:build !sidecar_http && !js && !ios_extension

// STORAGE-814 T58's receiver move (§15.4's move, D-MAIL-17; FS-137's one-receiver case): the receiver moves only with
// the mail repos' migration. On the shared listeners list of mail_receiver_community_test.go, the engine's hooks as a
// wizard's move of the mail repos from D's island to E's tells them: E posts its key during the copy rounds without
// listening, D takes mail until the cut-over, then unlistens and keeps the move, and E listens once its store holds
// the mail repos and the list shows no other; D never listens from that store again. A deposit evs refuses for the move
// tells an old receiver whose engine did not run the migration, and the engine's records tell the composition what a
// skipped hook missed. On the clash rows' engine, a migration's run tells its registered hooks of the cut-over and the
// activation, and nothing once the hook is removed.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The hook events of a migration of a mail repo from source to destination.
func testMailMoveEvent(point StorageMigrationHookPoint, source StorageStoreRef, destination StorageStoreRef) *StorageMigrationHookEvent {
	return &StorageMigrationHookEvent{
		Point: point, MigrationId: NewId(), Reason: SidecarMigrationStoreMoved, Source: source, Destination: destination,
		Repo: &SidecarMigrationRepo{RepoId: NewId(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX, Mail: true},
	}
}

// An island held by holderId, of genesis's first byte.
func testMailMoveIsland(holderId Id, genesis byte) StorageStoreRef {
	return StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId, GenesisSha256: slices.Repeat([]byte{genesis}, 32)}
}

// D receives; the wizard moves the mail repos to E's island. E posts its key at the copy and does not listen; D takes
// mail until the cut, unlistens there and keeps the move; E listens once the repos have arrived and the list shows no
// other device, and D's next listen is refused.
func TestMailReceiverMoveCutsOverWithTheMailRepos(t *testing.T) {
	list := newMailCommunityTestList()
	dId, eId := testMailCommunityId(0x10), testMailCommunityId(0x20)
	source, destination := testMailMoveIsland(dId, 0xdd), testMailMoveIsland(eId, 0xee)
	d := newMailCommunityTestDevice(t, list, dId, nil, mailCommunityStoreKey(source))
	e := newMailCommunityTestDevice(t, list, eId, nil, mailCommunityStoreKey(destination))
	e.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) { store.HoldsMail = false })
	d.world.startServing()
	if err := e.world.start(); !errors.Is(err, ErrMailReceiverCommunity) {
		t.Fatalf("E's start before the move: %v", err)
	}
	ctx := context.Background()
	dHook, eHook := d.world.receiver.migrationHook(dId), e.world.receiver.migrationHook(eId)
	hooks := func(point StorageMigrationHookPoint) {
		event := testMailMoveEvent(point, source, destination)
		dHook(ctx, event)
		eHook(ctx, event)
	}

	// copying: E's key goes out ahead of its listen
	if count := len(e.world.publisher.publishes()); count != 0 {
		t.Fatalf("E posted %d keys before the move", count)
	}
	hooks(StorageMigrationHookCopying)
	e.world.publisher.awaitCount(1)
	if calls := e.world.listenCalls.Value(); calls != 0 {
		t.Fatal("E listened during the copy rounds")
	}
	if listed, serving := list.listed(dId); !listed || !serving {
		t.Fatal("D stopped taking mail before the cut-over")
	}

	// cut: D unlistens and keeps it
	hooks(StorageMigrationHookCut)
	list.awaitListed(dId, false)
	if record := testMailCommunityRecord(t, d.world.store); !slices.Equal(record.MovedOut, []string{mailCommunityStoreKey(source)}) {
		t.Fatalf("D's record %+v", record)
	}
	if listed, _ := list.listed(eId); listed {
		t.Fatal("E listened before the mail repos arrived")
	}

	// activated: E's store holds them now, and the list shows no other
	e.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) { store.HoldsMail = true })
	hooks(StorageMigrationHookActivated)
	list.awaitListed(eId, true)
	if count := len(e.world.publisher.publishes()); count != 1 {
		t.Fatalf("E posted its key %d times", count)
	}

	// D's next listen goes through the admission, which the move refuses
	retry := DefaultMailReceiverSettings().ListenRetryInterval
	d.world.clock.awaitWaitAt(d.world.clock.Now().Add(retry))
	armed := d.world.clock.armed()
	d.world.clock.Advance(retry)
	d.world.clock.awaitArmedPast(armed)
	d.awaitProblem(t, "moved to another store")
	if listed, _ := list.listed(dId); listed || d.world.listenCalls.Value() != 1 {
		t.Fatal("D listened again after its mail repos moved")
	}
}

// Where another device's engine ran the move, the old receiver learns of the cut-over from evs's refusal of a
// deposit into its moving repo: it unlistens and keeps the move.
func TestMailReceiverMoveTakesADepositRefusedForTheMove(t *testing.T) {
	list := newMailCommunityTestList()
	dId := testMailCommunityId(0x10)
	source := testMailMoveIsland(dId, 0xdd)
	d := newMailCommunityTestDevice(t, list, dId, nil, mailCommunityStoreKey(source))
	d.world.startServing()
	d.world.receiver.depositMoved(NewId(), &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING})
	list.awaitListed(dId, false)
	if record := testMailCommunityRecord(t, d.world.store); !slices.Equal(record.MovedOut, []string{mailCommunityStoreKey(source)}) {
		t.Fatalf("D's record %+v", record)
	}
	if status := d.world.receiver.Status(); status.Serving || !strings.Contains(status.Problem, "moved") {
		t.Fatalf("D's status %+v", status)
	}
}

// The engine's records say whether the mail repos have left a store: a mail repo of a migration out of it at or past
// its cut-over, one that failed there among them.
func TestMailReceiverMoveFindsTheCutInTheEngineRecords(t *testing.T) {
	dId := testMailCommunityId(0x10)
	source, other := testMailMoveIsland(dId, 0xdd), testMailMoveIsland(dId, 0xde)
	migration := func(from StorageStoreRef, state SidecarMigrationState, step SidecarMigrationStep, mail bool) *SidecarMigration {
		return &SidecarMigration{
			MigrationId: NewId(), State: state, Source: from,
			Repos: []*SidecarMigrationRepo{{RepoId: NewId(), Mail: mail, Step: step}},
		}
	}
	cases := []struct {
		migration *SidecarMigration
		moved     bool
	}{
		{migration: migration(source, SidecarMigrationRunning, SidecarMigrationStepCopied, true), moved: false},
		{migration: migration(source, SidecarMigrationRunning, SidecarMigrationStepCut, true), moved: true},
		{migration: migration(source, SidecarMigrationDone, SidecarMigrationStepFreed, true), moved: true},
		{migration: migration(source, SidecarMigrationRunning, SidecarMigrationStepMerged, true), moved: true},
		{migration: migration(source, SidecarMigrationFailed, SidecarMigrationStepCut, true), moved: true},
		{migration: migration(source, SidecarMigrationFailed, SidecarMigrationStepCopied, true), moved: false},
		{migration: migration(source, SidecarMigrationRunning, SidecarMigrationStepCut, false), moved: false},
		{migration: migration(source, SidecarMigrationRunning, SidecarMigrationStepSkipped, true), moved: false},
		{migration: migration(other, SidecarMigrationRunning, SidecarMigrationStepCut, true), moved: false},
	}
	for i, c := range cases {
		if moved := mailMovedOutOf([]*SidecarMigration{c.migration}, source); moved != c.moved {
			t.Errorf("case %d: moved %v", i, moved)
		}
	}
	if mailMovedOutOf(nil, StorageStoreRef{Mode: StorageModeIsland}) {
		t.Error("a store of no key read as moved")
	}
}

// A run of the clash rows' engine tells its hooks of a merged repo's cut-over and its activation, in that order, each
// with the migration's stores and the repo's record, and a removed hook hears nothing more.
func TestStorageMigrationHooksHearTheCutAndTheActivation(t *testing.T) {
	test := newStorageClashTest(t)
	test.merges = NewStorageMergeRegistry()
	test.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		return &StorageMergeResult{}, nil
	})
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	test.heldRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes")
	engine := test.engine()
	var stateLock sync.Mutex
	heard := []string{}
	remove := engine.RegisterStorageMigrationHook("test", func(ctx context.Context, event *StorageMigrationHookEvent) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if event.MigrationId != test.migrationId || event.Repo.RepoId != notes.RepoId || event.Source.Mode != StorageModeIsland ||
			event.Destination.Mode != StorageModeHosted {
			t.Errorf("an event %+v", event)
		}
		heard = append(heard, string(event.Point)+" "+string(event.Repo.Step))
	})
	removed := engine.RegisterStorageMigrationHook("removed", func(ctx context.Context, event *StorageMigrationHookEvent) {
		t.Errorf("a removed hook heard %s", event.Point)
	})
	removed()
	test.propose(engine)
	migration := test.startClashed(engine)
	done, err := engine.ResolveClash(t.Context(), *storageClashTestClashOf(t, migration, notes).ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the merge: %v, %v", done, err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	want := []string{"cut cut", "activated merged", "activated freed"}
	if !slices.Equal(heard, want) {
		t.Fatalf("heard %v, wanted %v", heard, want)
	}
	remove()
}
