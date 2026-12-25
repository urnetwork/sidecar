//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A second device's record at its last stage, with a moved repo that is still to be freed here and one pair, between two
// stand-in stores.
func newTestSecondTogether(t *testing.T) (run *storageSecondRun, repo *SidecarMigrationRepo, home *testUpgradeStore, hosted *testUpgradeStore) {
	t.Helper()
	upgrade, repo, home, hosted := newTestUpgradeRun(t)
	migration := upgrade.migration
	migration.Upgrade, migration.Stage, migration.Source.Name = nil, StorageMoveStageTogether, "Laptop"
	migration.Second = &SidecarMigrationSecond{Given: true, Pairs: []*SidecarMigrationPair{{
		RepoId: evsTestId("own address list"), WithRepoId: evsTestId("the network's address list"), Kind: protocol.RepoKind_REPO_KIND_MAILCFG,
	}}}
	digest := sha256.Sum256([]byte("what was opened"))
	repo.Step, repo.ActivationDigest = SidecarMigrationStepFreeing, digest[:]
	if err := upgrade.engine.save(migration); err != nil {
		t.Fatal(err)
	}
	return &storageSecondRun{
		mover: upgrade.mover, engine: upgrade.engine, migration: migration,
		move: &storageMigrationRun{
			engine: upgrade.engine, migration: migration, source: upgrade.source, destination: upgrade.destination,
			mergeAccess: &StorageMigrationMergeAccess{}, keys: &StorageMigrateKeys{},
		},
	}, repo, home, hosted
}

// What isn't proven to be with the hosted store stays here: a pair is through only once a pass that wrote nothing found
// nothing missing, and a repo that the hosted store doesn't show open is not freed. What can't be carried is counted.
func TestStorageMergeFreesNothingThatIsMissing(t *testing.T) {
	run, repo, home, hosted := newTestSecondTogether(t)
	recorded := func() *SidecarMigration {
		t.Helper()
		migration, err := run.engine.Get(run.migration.MigrationId)
		if err != nil {
			t.Fatal(err)
		}
		return migration
	}
	broken := errors.New("a read that failed")
	for _, c := range []struct {
		name     string
		merged   error
		compared *StorageMergeResult
		err      error
		want     error
	}{
		{name: "the merge fails", merged: broken, want: broken},
		{name: "the comparing pass fails", err: broken, want: broken},
		{name: "one is missing", compared: &StorageMergeResult{Missing: 1, Behind: 4}, want: errStorageSecondMissing},
		{name: "nothing is missing", compared: &StorageMergeResult{Kept: 7, Behind: 2}},
	} {
		passes := []bool{}
		err := run.mergePair(t.Context(), run.migration.Second.Pairs[0], func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
			passes = append(passes, args.Compare)
			if !args.LeaveBehind || args.Source.repoId != evsTestId("own address list") || args.Destination.repoId != evsTestId("the network's address list") {
				t.Errorf("%s: the merge is given %+v", c.name, args)
			}
			if !args.Compare {
				return &StorageMergeResult{Written: 3}, c.merged
			}
			return c.compared, c.err
		})
		pair := recorded().Second.Pairs[0]
		if !errors.Is(err, c.want) || pair.Compared != (c.want == nil) {
			t.Fatalf("%s: %v, the pair %+v", c.name, err, pair)
		}
		if c.merged == nil && !slices.Equal(passes, []bool{false, true}) {
			t.Fatalf("%s: the passes compare %v", c.name, passes)
		}
		if c.want == nil && pair.BehindCount != 2 {
			t.Fatalf("%d stay behind", pair.BehindCount)
		}
	}

	for _, state := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING} {
		hosted.set(func() { hosted.state = state })
		if err := run.freeRepo(t.Context(), repo); err == nil {
			t.Fatalf("freed while the hosted store's is %s", state)
		}
		if step := recorded().Repos[0].Step; step != SidecarMigrationStepFreeing || home.state != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(home.moves) != 0 {
			t.Fatalf("while the hosted store's is %s: step %q, home %s after %v", state, step, home.state, home.moves)
		}
	}
}

// Two folders of one name are two: each keeps its own id, and nothing of one goes into the other. What the second device
// brings into a list that the network has already is told apart by the device's name.
func TestStorageMergeSameNamesStayApart(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	own, hosted := world.home, world.hosted
	create := func(net *testConfigNet, label string) Id {
		t.Helper()
		repoId := testConfigId(label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		return repoId
	}
	ownId, hostedId := create(own, "the laptop's notes"), create(hosted, "the network's notes")
	split, err := splitStorageSecond(own.log.State(), hosted.log.State(), world.laptop.sidecarId, []*SidecarMigrationRepo{
		{RepoId: ownId, Name: "notes", ByteCount: 10, Admin: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(split.moving) != 1 || split.moving[0].RepoId != ownId || len(split.pairs) != 0 || len(split.stays) != 0 || len(split.deletedThere) != 0 {
		t.Fatalf("the folder of the same name goes %+v", split)
	}
	run, _, _, _ := newTestSecondTogether(t)
	pair := run.migration.Second.Pairs[0]
	split.record(run.migration, 0)
	args := run.mergeArgs(pair)
	for sourceId, targetId := range args.Targets {
		if targetId == hostedId || sourceId == ownId && targetId != ownId {
			t.Fatalf("%s goes into %s", sourceId, targetId)
		}
	}
	if name := StorageMigrateKeepBothName("notes", args.SourceLabel); name != "notes (Laptop)" {
		t.Fatalf("the second one is called %q", name)
	}
}

// A repo's copy is made anew three times, each under the id that the move's entry brings next.
func TestStorageMergeCopyIsMadeAnewThreeTimes(t *testing.T) {
	moveId := NewId()
	merge := ConfigHostedMerge{MigrationId: moveId}
	repo := &SidecarMigrationRepo{RepoId: NewId()}
	run := &storageSecondRun{migration: &SidecarMigration{MigrationId: moveId}}
	copies := []Id{run.arrivalId(repo)}
	for {
		nextId, ok := storageSecondNextArrival(moveId, repo.ArrivalId)
		if !ok {
			break
		}
		repo.ArrivalId = &nextId
		copies = append(copies, run.arrivalId(repo))
	}
	if len(copies) != 1+HostedMergeCopyMaxCount || copies[0] != moveId {
		t.Fatalf("the copies are %v", copies)
	}
	for i, arrivalId := range copies {
		if !merge.Brings(arrivalId) || slices.Contains(copies[:i], arrivalId) {
			t.Errorf("copy %d arrives under %s", i, arrivalId)
		}
	}
	foreignId := NewId()
	if nextId, ok := storageSecondNextArrival(moveId, &foreignId); ok {
		t.Errorf("a copy of no move is followed by %s", nextId)
	}
}

// The keys of a copy as a merge's provider proves them: the form that was signed, and what the closed source still has.
type testGivenKeys struct {
	source      GkmHolders
	destination GkmHolders
	formed      GkmCause
	changed     bool
}

func (self *testGivenKeys) SourceHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return self.source, nil
}

func (self *testGivenKeys) DestinationHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return self.destination, nil
}

func (self *testGivenKeys) Form(ctx context.Context, repoId Id) error {
	return nil
}

func (self *testGivenKeys) Deliver(ctx context.Context, repoId Id, holder GkmHolder) error {
	return nil
}

func (self *testGivenKeys) RecoveryWrap(ctx context.Context, repoId Id, memberId []byte) error {
	return nil
}

func (self *testGivenKeys) MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error {
	self.formed = cause
	return nil
}

func (self *testGivenKeys) CheckMigrationCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error {
	if self.changed || cause != self.formed {
		return ErrGkmReformRefused
	}
	return nil
}

// Once the merge entry stands a copy opens whoever the network let in or removed since its keys were formed, also after a cut
// that had planned the deliveries: its form is never made anew. One whose source isn't what the form carries doesn't.
func TestStorageMergeGivenCopyOpensWhoeverCameOrWent(t *testing.T) {
	laptop, agent, tablet := GkmHolder{Kind: GkmHolderLeaf, Id: evsTestId("laptop").Bytes()}, GkmHolder{Kind: GkmHolderAgent, Id: evsTestId("agent").Bytes()},
		GkmHolder{Kind: GkmHolderLeaf, Id: evsTestId("tablet").Bytes()}
	api := &testGivenKeys{source: GkmHolders{laptop, agent}, destination: GkmHolders{laptop, agent}}
	keys, err := NewStorageMigrateKeys(evsTestDiskStore(t), api, nil)
	if err != nil {
		t.Fatal(err)
	}
	moveId, repoId := NewId(), NewId()
	if err := keys.prepareGivenDeliveries(t.Context(), moveId, repoId); !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("a copy without keys: %v", err)
	}
	if err := keys.Form(t.Context(), moveId, repoId); err != nil || api.formed != GkmCauseRequest {
		t.Fatalf("formed with %d: %v", api.formed, err)
	}
	for _, destination := range []GkmHolders{{laptop, agent}, {laptop}, {laptop, agent, tablet}} {
		api.destination = destination
		if err := keys.prepareGivenDeliveries(t.Context(), moveId, repoId); err != nil {
			t.Fatalf("with %d holders there: %v", len(destination), err)
		}
		record, err := keys.load(moveId, repoId)
		if err != nil {
			t.Fatal(err)
		}
		plan := PlanStorageMigrateKeys(api.source, destination)
		if !record.Planned || GkmCause(record.Cause) != GkmCauseRequest || !slices.Equal(record.Deliver, storageMigrateHolderNames(plan.Deliver)) ||
			!slices.Equal(record.Behind, storageMigrateHolderNames(plan.Behind)) {
			t.Fatalf("with %d holders there the record is %+v", len(destination), record)
		}
	}
	api.changed = true
	if err := keys.prepareGivenDeliveries(t.Context(), moveId, repoId); !errors.Is(err, ErrGkmReformRefused) {
		t.Fatalf("a source that isn't the form's: %v", err)
	}
}

// A repo that the network deleted after the store was given over ends on this device, whose other repos go on. What wasn't
// freed here stays, and is counted.
func TestStorageMergeDeletedRepoEndsAlone(t *testing.T) {
	run, repo, home, _ := newTestSecondTogether(t)
	world := newStorageMergeHomeWorld(t)
	hosted := world.hosted
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: hosted.header(), RepoId: repo.RepoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	config := &ConfigClient{}
	config.configLog.Store(hosted.log)
	run.hosted = &StorageMigrationStoreClients{Config: config}
	if run.deletedThere(repo.RepoId) {
		t.Fatal("a repo that stands counts as deleted")
	}
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: hosted.header(), RepoId: repo.RepoId.Bytes(), DeletionId: testConfigId("a deletion").Bytes(),
	})
	if !run.deletedThere(repo.RepoId) {
		t.Fatal("a deleted repo counts as one that stands")
	}
	if err := run.endDeleted(repo); err != nil || repo.Step != SidecarMigrationStepSkipped || run.migration.KeptCount != 1 || run.migration.KeptByteCount != repo.ByteCount {
		t.Fatalf("%v: at step %q, %+v", err, repo.Step, run.migration)
	}
	if len(home.moves) != 0 || home.state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("home was freed: %s after %v", home.state, home.moves)
	}
	repo.Step = SidecarMigrationStepDelivering
	if err := run.endDeleted(repo); err != nil || repo.Step != SidecarMigrationStepFreed || run.migration.KeptCount != 1 {
		t.Fatalf("%v: a repo freed here ends at step %q", err, repo.Step)
	}
}
