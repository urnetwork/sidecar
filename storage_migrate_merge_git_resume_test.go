//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// A git repo's merge that paused between two branches, resumed after the destination's people deleted the branch it had
// brought by then, or committed on it.

package sidecar

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Deletes the branch of name as a client of the mount's own device does.
func (self *evsTestPublisher) deleteBranch(name string, sync *evsTestSync) {
	self.t.Helper()
	refId, err := self.writer.repo.resolveRefId(self.t.Context(), []byte(name), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	state, err := sync.Ref(self.t.Context(), refId)
	if err != nil || state.Tip == nil {
		self.t.Fatalf("%s stands at %+v, %v", name, state, err)
	}
	self.mount.sync()
	if _, err := EvsLocalPublish(self.t.Context(), &EvsLocalPublishArgs{
		Mount: self.mount.repo, Repo: self.writer.repo, RefName: []byte(name), Old: state.Tip, BaseVersion: state.Version,
		BaseChain: state.Chain, State: sync,
	}); err != nil {
		self.t.Fatal(err)
	}
	if err := sync.Replay(self.t.Context(), refId); err != nil {
		self.t.Fatal(err)
	}
}

// A move of a repo whose source has the branches main and side, up to its pause in side's import.
type storageResumeTestGit struct {
	*storageClashTest
	args            *StorageMergeArgs
	sourcePublisher *evsTestPublisher
	destination     *evsTestPublisher
	sync            *evsTestSync
	mainTip         EvsGitOid
	sideTip         EvsGitOid
}

// The move, proposed; own is what the destination's main holds, "" for a destination with no branch.
func newStorageResumeTestGit(t *testing.T, own string) *storageResumeTestGit {
	t.Helper()
	source, destination, args := storageMergeGitTest(t)
	destination.writer.test.client.stateLock.Lock()
	sync := destination.writer.test.client.localTier.(*EvsMounts).gitSync().(*evsTestSync)
	destination.writer.test.client.stateLock.Unlock()
	test := &storageResumeTestGit{
		storageClashTest: newStorageClashTest(t), args: args, sourcePublisher: source, destination: destination, sync: sync,
	}
	test.mainTip = source.commit(map[string]string{"lib.c": "the source's main\n"})
	test.sideTip = source.commit(map[string]string{"lib.c": "the source's side\n"})
	for _, branch := range []struct {
		name string
		tip  *EvsGitOid
	}{{name: "main", tip: &test.mainTip}, {name: "side", tip: &test.sideTip}} {
		if _, err := source.publish(branch.name, branch.tip); err != nil {
			t.Fatal(err)
		}
	}
	if own != "" {
		tip := destination.commit(map[string]string{"lib.c": own})
		if _, err := destination.publish("main", &tip); err != nil {
			t.Fatal(err)
		}
	}
	// the source's lifecycle is the clash test's store's
	test.source = newStorageClashTestStore(source.writer.server)
	test.sourceClient, test.destinationClient = source.writer.test.client, destination.writer.test.client
	test.sourceClient.args.Transport = &evsTestTransport{handler: test.source}
	test.sourceClient.http.transport = wrapSidecarApiTransport(test.sourceClient.args.Transport)
	repoId := source.writer.world.repoId
	test.repos = []*SidecarMigrationRepo{{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "code", Admin: true}}
	test.held = []*SidecarMigrationRepo{{RepoId: destination.writer.world.repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "code"}}
	test.propose(test.engine())
	return test
}

// An engine started anew, which merges git refs.
func (self *storageResumeTestGit) engine() *StorageMigrationEngine {
	self.t.Helper()
	engine := self.storageClashTest.engine()
	engine.args.ScratchDir, engine.args.GitPath = self.args.ScratchDir, self.args.GitPath
	return engine
}

// Has run drive the move until the second import, side's, is overtaken, and requires it paused with first brought.
func (self *storageResumeTestGit) pause(first string, run func() (*SidecarMigration, error)) {
	self.t.Helper()
	defer func() { evsImportKillHook = nil }()
	imports := 0
	evsImportKillHook = func(point string) error {
		imports += 1
		if imports == 1 {
			if tip := storageMergeGitTestTip(self.t, self.destination, first); tip != self.mainTip {
				self.t.Errorf("%s stands at %s after the first import", first, tip)
			}
			return nil
		}
		return ErrEvsReadStale
	}
	paused, err := run()
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused || imports != 2 {
		self.t.Fatalf("the move held up after %d imports: %+v, %v", imports, paused, err)
	}
}

// Resumes the move on an engine started anew, requiring that it ends and asks nothing.
func (self *storageResumeTestGit) resume() {
	self.t.Helper()
	done, err := self.engine().Resume(self.t.Context(), self.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.openClash() {
		self.t.Fatalf("the resume: %+v, %v", done, err)
	}
	if tip := storageMergeGitTestTip(self.t, self.destination, "side"); tip != self.sideTip {
		self.t.Errorf("side stands at %s, the source's at %s", tip, self.sideTip)
	}
}

// A paused move had brought a branch, and the person deleted it in the destination. The resume brought it back.
func TestStorageMigrateGitResumeLeavesADeletedBranchDeleted(t *testing.T) {
	test := newStorageResumeTestGit(t, "")
	test.pause("main", func() (*SidecarMigration, error) {
		return test.engine().Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	})
	test.destination.deleteBranch("main", test.sync)
	test.resume()
	refId, err := test.destination.writer.repo.RefIdOf(t.Context(), EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := test.sync.Ref(t.Context(), refId); err != nil || !state.Deleted || state.Tip != nil {
		t.Errorf("the deleted branch stands at %+v, %v", state, err)
	}
}

// A paused move had brought a branch beside the destination's own of its name, and the person committed on it. The resume
// was refused over that branch, and asked again without merge, though the branch had arrived whole.
func TestStorageMigrateGitResumeLeavesACopyWithNewCommits(t *testing.T) {
	test := newStorageResumeTestGit(t, "the store's main\n")
	clash := storageClashTestClashOf(t, test.startClashed(test.engine()), test.repos[0])
	test.pause("main-Pixel", func() (*SidecarMigration, error) {
		return test.engine().ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	})
	later := test.destination.pushOnTop("main-Pixel", test.sync, map[string]string{"lib.c": "the person's, on the copy\n"})
	test.resume()
	if tip := storageMergeGitTestTip(t, test.destination, "main-Pixel"); tip != later {
		t.Errorf("main-Pixel stands at %s, the person's commit is %s", tip, later)
	}
}

// A branch whose history takes several pushes pauses the move after the first of them. The resume brings the rest onto the
// same branch and asks nothing. It took its own half-way cut for another history: an extension stopped at a clash nobody
// has, and a merge left the branch half brought, with a whole copy beside it.
func TestStorageMigrateGitResumeGoesOnWithAHalfBroughtBranch(t *testing.T) {
	test := newStorageResumeTestGit(t, "")
	tip := test.mainTip
	for i := range 40 {
		tip = test.sourcePublisher.commit(map[string]string{"lib.c": fmt.Sprintf("the source's main, %d\n", i)}, tip)
	}
	if _, err := test.sourcePublisher.publish("main", &tip); err != nil {
		t.Fatal(err)
	}
	defer func() { evsImportKillHook = nil }()
	evsImportKillHook = func(point string) error { return ErrEvsReadStale }
	paused, err := test.engine().Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("the move held up half-way: %+v, %v", paused, err)
	}
	if at := storageMergeGitTestTip(t, test.destination, "main"); at == tip || at == (EvsGitOid{}) {
		t.Fatalf("main stands at %s after the first push, the source's at %s", at, tip)
	}
	evsImportKillHook = nil
	test.resume()
	if at := storageMergeGitTestTip(t, test.destination, "main"); at != tip {
		t.Errorf("main stands at %s, the source's at %s", at, tip)
	}
	if left := test.destination.importSources(); left != "" {
		t.Errorf("a finished move left the import source %s", left)
	}
}

// Marks tell the repo a ref went into, its name and the tip that was brought apart, and a record takes no more of them
// than its settings let it.
func TestStorageMigrateGitMarks(t *testing.T) {
	repoId, tip := evsTestId("destination"), EvsGitOid{1}
	mark := storageMergeGitMark(repoId, EvsMainRefName, tip)
	for name, other := range map[string]string{
		"another repo":   storageMergeGitMark(evsTestId("another"), EvsMainRefName, tip),
		"another branch": storageMergeGitMark(repoId, []byte("side"), tip),
		"another tip":    storageMergeGitMark(repoId, EvsMainRefName, EvsGitOid{2}),
	} {
		if other == mark {
			t.Errorf("%s has the same mark", name)
		}
	}
	test := newStorageClashTest(t)
	test.sourceRepo("one", protocol.RepoKind_REPO_KIND_GENERAL, "one", 1)
	test.sourceRepo("two", protocol.RepoKind_REPO_KIND_GENERAL, "two", 1)
	engine := test.engine()
	settings := *engine.mergeSettings
	settings.BroughtGitRefMaxCount = 2
	engine.mergeSettings = &settings
	test.propose(engine)
	migration, err := engine.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	run := &storageMigrationRun{engine: engine, migration: migration}
	if err := errors.Join(run.noteBroughtGitRef(migration.Repos[0], "a"), run.noteBroughtGitRef(migration.Repos[0], "a"),
		run.noteBroughtGitRef(migration.Repos[1], "b"), run.noteBroughtGitRef(migration.Repos[1], "c")); err != nil {
		t.Fatal(err)
	}
	saved, err := test.engine().Get(test.migrationId)
	if err != nil || len(saved.Repos[0].BroughtGitRefs) != 1 || len(saved.Repos[1].BroughtGitRefs) != 1 {
		t.Fatalf("the record notes %+v, %v", saved, err)
	}
}
