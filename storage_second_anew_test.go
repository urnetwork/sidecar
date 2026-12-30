//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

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

// A mover's own store that keeps no list of a source's refs while err is set, so a round ends with err.
type testRoundStore struct {
	SidecarStore
	err error
}

// See SidecarStore: a mover's mirrors lie in directories.
func (self *testRoundStore) Directory(name string, class string) (SidecarStore, error) {
	directory, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &testRoundStore{SidecarStore: directory, err: self.err}, nil
}

// See sidecarFlatFileCounter.
func (self *testRoundStore) CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error) {
	return self.SidecarStore.(sidecarFlatFileCounter).CountFlatFiles(ctx, directory, pageCount)
}

// See SidecarStore.
func (self *testRoundStore) Create(name string) (SidecarStoreWriter, error) {
	if self.err != nil && strings.HasSuffix(name, evsMigrationListedRefs) {
		return nil, self.err
	}
	return self.SidecarStore.Create(name)
}

// A hidden copy that is past what a git version was written on is taken back at the hosted store and begins again under the
// next id, with the repo here in use and asked for nothing; after the last copy that may be made the move ends with why.
func TestStorageMergeCopyThatIsPastAGitVersionIsMadeAnew(t *testing.T) {
	run, repo, home, hosted := newTestSecondTogether(t)
	run.migration.Second, run.migration.Stage = &SidecarMigrationSecond{}, StorageMoveStageFiles
	repo.Step, repo.ActivationDigest = SidecarMigrationStepPlaced, nil
	store := &testRoundStore{SidecarStore: evsTestDiskStore(t), err: errEvsReplayOrderPassed}
	run.move.source = evsTestPipeClient(t, home, store, nil)
	recorded := func() *SidecarMigrationRepo {
		t.Helper()
		migration, err := run.engine.Get(run.migration.MigrationId)
		if err != nil {
			t.Fatal(err)
		}
		if migration.Stage != StorageMoveStageWait {
			t.Fatalf("the move is at %q", migration.Stage)
		}
		return migration.Repos[0]
	}
	if err := run.copyRepo(t.Context(), repo); err != nil {
		t.Fatalf("a copy that is past a version ends the move: %v", err)
	}
	if noted := recorded(); !noted.GivenUp || noted.MismatchKey != "refs" || len(hosted.moves) != 0 {
		t.Fatalf("the record says %+v before the hosted store is asked, which was asked for %v", noted, hosted.moves)
	}

	// as the next call does first
	if err := run.takeCopyBack(t.Context(), repo); err != nil {
		t.Fatal(err)
	}
	nextId, _ := storageSecondNextArrival(run.migration.MigrationId, nil)
	if anew := recorded(); anew.GivenUp || anew.MismatchKey != "" || anew.Step != SidecarMigrationStepNone || anew.ArrivalId == nil || *anew.ArrivalId != nextId {
		t.Fatalf("the next copy begins as %+v", anew)
	}
	if !slices.Equal(hosted.moves, []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_MOVED}) {
		t.Fatalf("the hosted store was asked for %v", hosted.moves)
	}

	for {
		nextId, ok := storageSecondNextArrival(run.migration.MigrationId, repo.ArrivalId)
		if !ok {
			break
		}
		repo.ArrivalId = &nextId
	}
	repo.Step = SidecarMigrationStepPlaced
	if err := run.copyRepo(t.Context(), repo); !errors.Is(err, errEvsReplayOrderPassed) || repo.GivenUp {
		t.Fatalf("after the last copy: %v, given up %t", err, repo.GivenUp)
	}
	if home.state != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(home.moves) != 0 {
		t.Fatalf("the repo here is %s after %v", home.state, home.moves)
	}
}

// So it is where the last round before the change-over finds that: nothing here was closed yet, and the move goes back to
// the start of the next copy.
func TestStorageMergeCopyThatIsPastAGitVersionAtTheChangeOverIsMadeAnew(t *testing.T) {
	run, repo, home, hosted := newTestSecondTogether(t)
	run.migration.Second = &SidecarMigrationSecond{}
	repo.Step, repo.ActivationDigest = SidecarMigrationStepCopied, nil
	store := &testRoundStore{SidecarStore: evsTestDiskStore(t), err: errEvsReplayOrderPassed}
	run.move.source = evsTestPipeClient(t, home, store, nil)
	// the settings here can't be read, so nothing says that the repo was deleted
	ended, end := context.WithCancel(t.Context())
	end()
	run.home = &StorageMigrationStoreClients{projection: &storageMigrationProjection{}, driver: storageMigrationDriver{ctx: ended}}
	sidecar := run.mover.sidecar
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{&EvsComponent{client: run.move.source}}}
	// as a running device's record does at its start, since nothing may still be written here
	record, err := sidecar.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if goesOn, err := run.giveOver(t.Context()); err != nil || goesOn {
		t.Fatalf("a copy that is past a version changes over or ends the move: %t, %v", goesOn, err)
	}
	migration, err := run.engine.Get(run.migration.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	if noted := migration.Repos[0]; migration.Stage != StorageMoveStageWait || migration.Second.Closed || !noted.GivenUp || noted.MismatchKey != "refs" {
		t.Errorf("the move is at %q, closed %t, its repo %+v", migration.Stage, migration.Second.Closed, noted)
	}
	if len(home.moves) != 0 || len(hosted.moves) != 0 {
		t.Errorf("the stores were asked for %v and %v", home.moves, hosted.moves)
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

func (self *testGivenKeys) movedFormCause(migrationId Id, repoId Id) (GkmCause, error) {
	if self.formed == 0 {
		return 0, ErrGkmReformRefused
	}
	return self.formed, nil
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

// One repo at a store after the merge entry: at the hosted one a hidden copy, by what its device filed of it, and at home
// the repo in some state.
type testGivenStore struct {
	object *protocol.EvsRepoObject
	// why the copy doesn't open
	refusal protocol.EvsRefusalCode
	opened  int
}

func (self *testGivenStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	status, message := http.StatusOK, proto.Message(self.object)
	refuse := func(code protocol.EvsRefusalCode) {
		status, _ = EvsRefusalStatus(code)
		message = &protocol.EvsRefusalReply{Code: code}
	}
	switch {
	case strings.HasSuffix(request.URL.Path, "/activate/migration") && request.URL.Query().Get("expect") == EvsMergeActivationHeld:
		self.opened += 1
		if self.refusal != 0 {
			refuse(self.refusal)
		}
	case self.object.GetState() == protocol.EvsRepoState_EVS_REPO_MOVED:
		refuse(protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	case !strings.HasSuffix(request.URL.Path, "/move/migration") && self.object.GetMigrationSourceCut() != nil:
		// a repo's own page names no cut
		shown := proto.Clone(self.object).(*protocol.EvsRepoObject)
		shown.MigrationSourceCut = nil
		message = shown
	}
	body, _ := proto.Marshal(message)
	writer.Header().Set("Content-Type", evsHttpContentType)
	writer.WriteHeader(status)
	writer.Write(body)
}

// With a record from a backup, which is older than what was filed, a copy opens by what the hosted store holds of it. Home
// is freed only where it's still closed for that copy and its keys are here. One that isn't whole stays closed, and nothing
// of it changes here.
func TestStorageMergeOpensByWhatTheHostedStoreHolds(t *testing.T) {
	const active, moving, moved = protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_MOVED
	for _, c := range []struct {
		name    string
		home    protocol.EvsRepoState
		formed  GkmCause
		anew    bool
		refusal protocol.EvsRefusalCode
		step    SidecarMigrationStep
		kept    int64
	}{
		{name: "closed for the copy", home: moving, formed: GkmCauseRequest, step: SidecarMigrationStepFreeing},
		{name: "a later copy", home: moving, formed: GkmCauseRequest, anew: true, step: SidecarMigrationStepFreeing},
		{name: "keys that aren't here", home: moving, step: SidecarMigrationStepDelivering, kept: 1},
		{name: "open since the backup", home: active, formed: GkmCauseRequest, step: SidecarMigrationStepDelivering, kept: 1},
		{name: "freed before", home: moved, formed: GkmCauseRequest, step: SidecarMigrationStepDelivering},
		{name: "not whole", home: moving, formed: GkmCauseRequest, refusal: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, step: SidecarMigrationStepCopied},
	} {
		run, repo, _, _ := newTestSecondTogether(t)
		repo.Step, repo.ActivationDigest = SidecarMigrationStepCopied, nil
		moveId, cutId, digest := run.migration.MigrationId, NewId(), sha256.Sum256([]byte(c.name))
		arrivalId := moveId
		if c.anew {
			arrivalId = NextHostedMergeArrivalId(moveId)
		}
		home := &testGivenStore{object: &protocol.EvsRepoObject{RepoId: repo.RepoId.Bytes(), State: c.home}}
		if c.home == moving {
			home.object.MigrationId, home.object.MigrationSourceCut = arrivalId.Bytes(), cutId.Bytes()
		}
		hosted := &testGivenStore{refusal: c.refusal, object: &protocol.EvsRepoObject{
			RepoId: repo.RepoId.Bytes(), State: active, MigrationActivationReceipt: append(arrivalId.Bytes(), digest[:]...),
		}}
		run.move.source, run.move.destination = evsTestPipeClient(t, home, evsTestDiskStore(t), nil), evsTestPipeClient(t, hosted, evsTestDiskStore(t), nil)
		keys, err := NewStorageMigrateKeys(evsTestDiskStore(t), &testGivenKeys{formed: c.formed}, nil)
		if err != nil {
			t.Fatal(err)
		}
		run.move.keys = keys
		err = run.openHeld(t.Context(), repo, moveId)
		if repo.Step != c.step || run.migration.KeptCount != c.kept || hosted.opened != 1 {
			t.Fatalf("%s: %v: at step %q, %d kept", c.name, err, repo.Step, run.migration.KeptCount)
		}
		if c.refusal != 0 {
			if !storageMergeNotWhole(err) || repo.ActivationDigest != nil {
				t.Fatalf("%s: %v, %+v", c.name, err, repo)
			}
			continue
		}
		if err != nil || run.arrivalId(repo) != arrivalId || !slices.Equal(repo.ActivationDigest, digest[:]) || c.step == SidecarMigrationStepFreeing && *repo.SourceCutId != cutId {
			t.Fatalf("%s: %v, %+v", c.name, err, repo)
		}
	}
}

// The replay of repo's hidden copy, whose keys are formed.
func testSecondReplay(t *testing.T, run *storageSecondRun, repo *SidecarMigrationRepo) (*EvsMirror, *evsMigrationSlots) {
	t.Helper()
	keys, err := NewStorageMigrateKeys(evsTestDiskStore(t), &testGivenKeys{formed: GkmCauseRequest}, nil)
	if err != nil {
		t.Fatal(err)
	}
	run.move.keys = keys
	if err := keys.save(&storageMigrateKeysRecord{
		MigrationId: run.arrivalId(repo), RepoId: repo.RepoId, Formed: true, Cause: uint32(GkmCauseRequest),
	}); err != nil {
		t.Fatal(err)
	}
	mirror, err := run.moveOf(repo).mirror(repo.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	slots, err := openEvsMigrationSlots(mirror.store.store)
	if err != nil {
		t.Fatal(err)
	}
	return mirror, slots
}

// Notes staged segments as a move's copy does, whose mirror holds each.
func testNoteStaged(t *testing.T, mirror *EvsMirror, segments ...*protocol.EvsListedObject) {
	t.Helper()
	staged, err := openEvsMigrationStaged(mirror.store.store)
	if err != nil {
		t.Fatal(err)
	}
	for _, segment := range segments {
		if err := staged.note(segment.GetSha256(), true); err != nil {
			t.Fatal(err)
		}
	}
}

// A small versionless file's segment stays in its push's record at the closed store here until that is evacuated, up to 26
// hours, and the store lists nothing of it. The hidden copy has it as an upload from the start. That is no difference, for
// a copy that was made anew either. A segment that no version staged is one, and so are other bytes under a staged one's
// name. One that the copy has lost since is a difference too, though the store here lists nothing of it.
func TestStorageMergeStagedSegmentIsNoDifference(t *testing.T) {
	run, repo, home, hosted := newTestSecondTogether(t)
	refId := evsTestId("a ref")
	statementName, err := EvsMirrorStatementKey(refId, 1).Name()
	if err != nil {
		t.Fatal(err)
	}
	listed := func(name string, content string) *protocol.EvsListedObject {
		digest := sha256.Sum256([]byte(content))
		if name == "" {
			name, err = EvsMirrorSegmentKey(digest[:]).Name()
			if err != nil {
				t.Fatal(err)
			}
		}
		return &protocol.EvsListedObject{Key: name, ByteCount: uint64(len(content)), Sha256: digest[:]}
	}
	statement := listed(statementName, "the statement")
	staged, foreign := listed("", "staged"), listed("", "of no version")
	other := listed(staged.GetKey(), "other bytes")
	// the copy made anew first: nothing is noted under the move's own id yet
	for _, isAnew := range []bool{true, false} {
		repo.ArrivalId = nil
		if isAnew {
			arrivalId := NextHostedMergeArrivalId(run.migration.MigrationId)
			repo.ArrivalId = &arrivalId
		}
		mirror, _ := testSecondReplay(t, run, repo)
		testNoteStaged(t, mirror, staged)
		for _, c := range []struct {
			name   string
			home   []*protocol.EvsListedObject
			hosted []*protocol.EvsListedObject
			key    string
		}{
			{name: "staged here", home: []*protocol.EvsListedObject{statement}, hosted: []*protocol.EvsListedObject{staged, statement}},
			{name: "nothing else listed here", hosted: []*protocol.EvsListedObject{staged}},
			{name: "evacuated here", home: []*protocol.EvsListedObject{staged, statement}, hosted: []*protocol.EvsListedObject{staged, statement}},
			{name: "of no version", home: []*protocol.EvsListedObject{statement}, hosted: []*protocol.EvsListedObject{foreign, statement}, key: foreign.GetKey()},
			{name: "of no version, at the end", hosted: []*protocol.EvsListedObject{foreign}, key: foreign.GetKey()},
			{name: "other bytes", home: []*protocol.EvsListedObject{statement}, hosted: []*protocol.EvsListedObject{other, statement}, key: other.GetKey()},
			{name: "lost there", home: []*protocol.EvsListedObject{statement}, hosted: []*protocol.EvsListedObject{statement}, key: staged.GetKey()},
		} {
			home.set(func() { home.objects = c.home })
			hosted.set(func() { hosted.objects = c.hosted })
			err := run.compareClosed(t.Context(), repo)
			var mismatch *storageSecondMismatchError
			if c.key == "" && err != nil || c.key != "" && (!errors.As(err, &mismatch) || mismatch.key != c.key) {
				t.Errorf("%s, made anew %t: %v", c.name, isAnew, err)
			}
		}
	}
}

// A larger versionless file that is replaced while its repo is copied: the hidden copy got the content that was replaced, and
// each store lets go of it by itself, at a time of its own. So one of the two still has it at the comparison, which is no
// difference, whichever that is. Content that a later version of the file still names is one, under another name too. The
// same goes for the slot that holds such a file's key, in a repo that keeps its keys in slots.
func TestStorageMergeReplacedVersionlessSegmentIsNoDifference(t *testing.T) {
	run, repo, home, hosted := newTestSecondTogether(t)
	run.move.source = evsTestPipeClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/refs") {
			home.ServeHTTP(writer, request)
			return
		}
		body, err := proto.Marshal(&protocol.EvsRefsReply{Format: EvsRepoFormat1, All: true})
		if err != nil {
			t.Error(err)
		}
		writer.Header().Set(EvsMigrationRefsNextHeader, EvsMigrationRefsEnd)
		writer.Write(body)
	}), evsTestDiskStore(t), nil)
	mirror, _ := testSecondReplay(t, run, repo)
	refId := evsTestId("a ref")
	log := &evsMigrationLog{store: mirror.store.store, repoId: repo.RepoId, refId: refId}
	// small content, which the mirror has in its push's record alone
	stagedSegment := func(content string) *protocol.EvsListedObject {
		digest := sha256.Sum256([]byte(content))
		name, err := EvsMirrorSegmentKey(digest[:]).Name()
		if err != nil {
			t.Fatal(err)
		}
		return &protocol.EvsListedObject{Key: name, ByteCount: uint64(len(content)), Sha256: digest[:]}
	}
	// an upload, which the mirror took from the store here before it was replaced
	segment := func(content string) *protocol.EvsListedObject {
		listed := stagedSegment(content)
		if err := mirror.store.Put(EvsMirrorSegmentKey(listed.GetSha256()), strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
		return listed
	}
	replaced, next, grown, moved := segment("replaced"), segment("next"), segment("grown since"), segment("under another name")
	small, smallReplaced := stagedSegment("small"), stagedSegment("small and replaced")
	slot := func(label string) *protocol.EvsListedObject {
		slotId, digest := evsTestId(label), sha256.Sum256([]byte(label))
		if err := mirror.store.Put(EvsMirrorSlotKey(slotId.Bytes()), strings.NewReader(label)); err != nil {
			t.Fatal(err)
		}
		name, err := EvsMirrorSlotKey(slotId.Bytes()).Name()
		if err != nil {
			t.Fatal(err)
		}
		return &protocol.EvsListedObject{Key: name, ByteCount: uint64(len(label)), Sha256: digest[:]}
	}
	versioned := segment("of a file that is versioned since")
	removedSlot, standingSlot, movedSlot := slot("a removed file's"), slot("a standing file's"), slot("a file's that has another name")
	path := func(name string) EvsTokenPath {
		return EvsTokenPath{EvsToken(evsTestId(name))}
	}
	// a change that writes the path with these segments and slots, or removes it where there are none
	change := func(name string, objects ...*protocol.EvsListedObject) *EvsCheckedChange {
		if len(objects) == 0 {
			return &EvsCheckedChange{Change: &protocol.EvsChange{}, TokenPath: path(name)}
		}
		entry := &protocol.EvsEntryVersion{Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)}
		for _, object := range objects {
			key, err := ParseEvsMirrorName(object.GetKey())
			if err != nil {
				t.Fatal(err)
			}
			if key.Family == EvsMirrorSlots {
				entry.SlotIds = append(entry.SlotIds, key.ObjectId)
				continue
			}
			entry.Chain = append(entry.Chain, &protocol.EvsLocator{
				Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT), Id: key.ObjectId,
			})
		}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(entryBytes)
		return &EvsCheckedChange{Change: &protocol.EvsChange{EntrySha256: digest[:]}, TokenPath: path(name), EntryVersion: entryBytes}
	}
	// a change that writes the path with versioning on, and goes on with a segment that the path had
	versionedChange := func(name string, object *protocol.EvsListedObject) *EvsCheckedChange {
		entryBytes, err := proto.Marshal(&protocol.EvsEntryVersion{
			Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT),
			Chain:      []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: object.GetSha256()}},
		})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(entryBytes)
		return &EvsCheckedChange{Change: &protocol.EvsChange{EntrySha256: digest[:]}, TokenPath: path(name), EntryVersion: entryBytes}
	}
	versions := [][]*EvsCheckedChange{
		{change("a database", replaced), change("a log", grown), change("a draft", moved), change("a note", small), change("a memo", smallReplaced)},
		{change("a database", next), change("a log", grown, segment("what it grew by"))},
		{change("a draft"), change("a letter", moved), change("a memo")},
		{change("a key", removedSlot), change("a token", standingSlot), change("a pin", movedSlot)},
		{change("a key"), change("a token", standingSlot), change("a pin"), change("a password", movedSlot)},
		{change("a page", versioned)},
		{versionedChange("a page", versioned)},
		{change("a page")},
	}
	// as a round does: the source's whole history is indexed, and what it holds staged is noted
	for i, changes := range versions {
		if err := log.index(uint64(i+1), &evsPushContent{Payload: &EvsCheckedPayload{Changes: changes}}); err != nil {
			t.Fatal(err)
		}
	}
	testNoteStaged(t, mirror, small, smallReplaced)
	other := sha256.Sum256([]byte("other bytes"))
	for _, c := range []struct {
		name string
		one  *protocol.EvsListedObject
		// whether it is a difference where only the store here has it, and where only the hosted one has
		here, there bool
	}{
		{name: "replaced", one: replaced},
		{name: "the newest version's", one: next, here: true, there: true},
		{name: "of an older version that the newest one goes on from", one: grown, here: true, there: true},
		{name: "of a file that has another name now", one: moved, here: true, there: true},
		// the hosted store has to have it; the store here lists it only from its evacuation on
		{name: "staged, the newest version's", one: small, here: true},
		{name: "staged and replaced", one: smallReplaced},
		{name: "of a file whose versioning was turned on, which has older versions", one: versioned, here: true, there: true},
		{name: "a removed file's slot", one: removedSlot},
		{name: "a standing file's slot", one: standingSlot, here: true, there: true},
		{name: "the slot of a file that has another name now", one: movedSlot, here: true, there: true},
	} {
		for _, isHere := range []bool{true, false} {
			isDifference := isHere && c.here || !isHere && c.there
			objects := map[bool][]*protocol.EvsListedObject{isHere: {c.one}}
			if c.one != small {
				// the copy has what the store here holds staged
				objects[false] = append(objects[false], small)
				slices.SortFunc(objects[false], func(a *protocol.EvsListedObject, b *protocol.EvsListedObject) int {
					return strings.Compare(a.GetKey(), b.GetKey())
				})
			}
			home.set(func() { home.objects = objects[true] })
			hosted.set(func() { hosted.objects = objects[false] })
			err := run.compareClosed(t.Context(), repo)
			var mismatch *storageSecondMismatchError
			if !isDifference && err != nil || isDifference && (!errors.As(err, &mismatch) || mismatch.key != c.one.GetKey()) {
				t.Errorf("%s, only the store here has it %t: %v", c.name, isHere, err)
			}
		}
	}
	// other bytes under its name
	for _, objects := range [][]*protocol.EvsListedObject{nil, {replaced}} {
		home.set(func() { home.objects = objects })
		hosted.set(func() {
			hosted.objects = []*protocol.EvsListedObject{{Key: replaced.GetKey(), ByteCount: replaced.GetByteCount(), Sha256: other[:]}}
		})
		var mismatch *storageSecondMismatchError
		if err := run.compareClosed(t.Context(), repo); !errors.As(err, &mismatch) || mismatch.key != replaced.GetKey() {
			t.Errorf("other bytes there, with %d here: %v", len(objects), err)
		}
	}
}

// A store that was given over, or whose entry was sent, is gone on with where its record is lost; one in use, or one whose
// designation ended, isn't.
func TestStorageMergeGoesOnWithoutItsRecord(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	look := func(mark *storageMergeMark) *storageMergeLook {
		laptop := world.laptop
		return &storageMergeLook{
			ownId: laptop.sidecarId, ownKey: laptop.publicKey(),
			sourceGenesisSha256: [sha256.Size]byte(world.home.chain0()), mark: mark, hosted: world.hosted.log.State(), trusted: true,
		}
	}
	require := func(when string, mark *storageMergeMark, want bool) {
		t.Helper()
		if moveId, given := storageSecondGivenMove(look(mark)); given != want || given && moveId != world.moveId {
			t.Fatalf("%s: %s, %t", when, moveId, given)
		}
	}
	require("in use", nil, false)
	sent := world.sent()
	require("sent", sent, true)
	world.file(world.laptop, world.laptop)
	require("the entry stands", sent, true)
	require("a disk from before it was sent", nil, true)
	world.retire()
	require("its turn is over", sent, false)
}
