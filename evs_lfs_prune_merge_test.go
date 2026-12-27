//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

// A prune of git-lfs objects while a store's merge brings branches that need them.

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Admits a stand-in's writer to storage format 2 with its git-lfs ref, whose objects at paths it is told of.
func evsTestAdmitLfs(t *testing.T, writer *evsTestWriter, oids ...EvsLfsOid) {
	t.Helper()
	writer.server.format2 = true
	writer.test.client.SetFormat2Source(func() bool { return true })
	writer.test.client.EnableFormat2Reader()
	objects := writer.world.otherRef(EvsLfsRefName)
	objects.mode = protocol.EvsRefMode_EVS_REF_FILE
	evsPrefixTestSealName(t, objects, string(EvsLfsRefName))
	for _, oid := range oids {
		writer.server.know(EvsLfsPath(oid))
	}
}

// A repo merged into another while the other's daily prune runs brings a branch that needs an object the destination
// holds already, unneeded there for longer than its window. Whichever step of the merge the prune meets, before it, from
// its start read, from its removal, or between the objects and the branch, the branch arrives with its object whole, and
// the prunes after that keep it. What nothing needs goes.
func TestEvsLfsPruneDuringAStorageMerge(t *testing.T) {
	const day = 24 * time.Hour
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no system git")
	}
	const content = "an object both stores hold"
	for _, meets := range []string{"before the merge", "at its start", "before its removal", "between the objects and the branch"} {
		prune := newEvsTestMountPrune(t)
		pointer, shared := prune.put(content)
		_, unneeded := prune.put("an object nothing needs")
		prune.commit(prune.clock().Now(), "the destination's own", map[string]*string{"notes.md": evsTestText("notes\n")})
		prune.push("HEAD:refs/heads/main")
		prune.clock().advance(31 * day)

		source := newEvsTestPublisher(t)
		evsTestAdmitLfs(t, source.writer, shared)
		if _, err := NewEvsLfsStore(source.writer.repo).Put(t.Context(), shared, int64(len(content)), strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
		for _, publisher := range []*evsTestPublisher{source, prune.publisher} {
			publisher.writer.server.know("big.bin")
			publisher.writer.server.know(".gitattributes")
			evsPrefixTestSealName(t, publisher.writer.world.otherRef([]byte("team")), "team")
		}
		tip := source.commit(map[string]string{".gitattributes": evsTestLfsAttributes, "big.bin": *pointer})
		if _, err := source.publish("team", &tip); err != nil {
			t.Fatal(err)
		}
		merge := func() {
			result, err := storageMergeGeneral(t.Context(), &StorageMergeArgs{
				MigrationId: evsTestId("merge beside a prune"), Source: source.writer.repo, Destination: prune.repo,
				SourceLabel: "sam phone", Store: newEvsTestStore(t), ScratchDir: t.TempDir(), GitPath: gitPath, KeepBoth: true,
				Settings: DefaultStorageMergeSettings(),
			})
			if err != nil || result.Refs != 1 || (result.Written == 1) != (meets == "before the merge") {
				t.Fatalf("%s: the merge: %+v, %v", meets, result, err)
			}
		}
		runPrune := func(args *EvsLfsPruneArgs) *EvsLfsPruneResult {
			result, err := EvsLfsPrune(t.Context(), args)
			if err != nil {
				t.Fatalf("%s: the prune: %+v, %v", meets, result, err)
			}
			return result
		}
		func() {
			args := prune.args()
			merged := false
			once := func(context.Context) {
				if !merged {
					merged = true
					merge()
				}
			}
			switch meets {
			case "before the merge":
				if result := runPrune(args); len(result.Removed) != 2 || prune.present(shared) {
					t.Fatalf("%s: the prune left %+v", meets, result)
				}
				merge()
			case "at its start":
				args.afterStart = once
				runPrune(args)
			case "before its removal":
				args.beforeRemove = once
				if result := runPrune(args); result.RerunCount != 1 {
					t.Fatalf("%s: the prune ran again %d times", meets, result.RerunCount)
				}
			default:
				branch := storageMergeGitRef
				defer func() { storageMergeGitRef = branch }()
				storageMergeGitRef = func(ctx context.Context, args *StorageMergeArgs, refName []byte, result *StorageMergeResult) error {
					runPrune(prune.args())
					return branch(ctx, args, refName, result)
				}
				merge()
			}
		}()
		check := func(when string) {
			t.Helper()
			if got := storageMergeGitTestTip(t, prune.publisher, "team"); got != tip {
				t.Fatalf("%s, %s: the branch at %s, the source's at %s", meets, when, got, tip)
			}
			out := &bytes.Buffer{}
			if _, err := NewEvsLfsStore(prune.repo).Get(t.Context(), shared, out); err != nil || out.String() != content {
				t.Fatalf("%s, %s: the branch's object: %d bytes, %v", meets, when, out.Len(), err)
			}
			if prune.present(unneeded) {
				t.Errorf("%s, %s: the object nothing needs stands", meets, when)
			}
		}
		check("after the merge")
		prune.clock().advance(31 * day)
		runPrune(prune.args())
		check("after the next prune")
	}
}

// Two copies of one store went their ways: the one whose branch no longer needed an object pruned it, the other grew a
// branch that needs it, and wrote nothing to its own git-lfs store for that, the object being fresh there. Brought
// together again, the store that pruned it holds the object before the branch comes, though the other's git-lfs store
// never moved past the fork.
func TestStorageMigrateReplayBringsWhatTheDestinationPruned(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"a.txt": "at the fork"})
	const content = "an object both held at the fork"
	_, oid := evsTestLfsPointerOf([]byte(content))
	forks := []*StorageMigrateFork{}
	for _, writer := range []*evsTestWriter{test.source, test.destination} {
		evsTestAdmitLfs(t, writer, oid)
		objects := writer.world.otherRef(EvsLfsRefName)
		if _, err := NewEvsLfsStore(writer.repo).Put(t.Context(), oid, int64(len(content)), strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
		if writer == test.destination {
			version, _ := objects.head()
			mainVersion, _ := writer.world.head()
			forks = append(forks, &StorageMigrateFork{RefId: objects.refId, Version: version},
				&StorageMigrateFork{RefId: writer.world.refId, Version: mainVersion})
		}
	}
	held := func() bool {
		objects, err := NewEvsLfsStore(test.destination.repo).Newest(t.Context(), []EvsLfsOid{oid}, true)
		if err != nil {
			t.Fatal(err)
		}
		return objects[0].Present()
	}
	pruning := NewEvsLfsStore(test.destination.repo)
	objects, err := pruning.Newest(t.Context(), []EvsLfsOid{oid}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pruning.RemoveMany(t.Context(), objects); err != nil || held() {
		t.Fatalf("the destination's prune: %v", err)
	}
	branch := test.source.world.otherRef([]byte("team"))
	branch.mode = protocol.EvsRefMode_EVS_REF_GIT
	evsPrefixTestSealName(t, branch, "team")
	branch.push(&evsTestChange{path: "big.bin", content: []byte("a branch's change")})

	ready, bring := storageMergeGitReady, storageMergeGitRef
	defer func() { storageMergeGitReady, storageMergeGitRef = ready, bring }()
	brought := 0
	storageMergeGitReady = func(*StorageMergeArgs) error { return nil }
	storageMergeGitRef = func(_ context.Context, _ *StorageMergeArgs, refName []byte, _ *StorageMergeResult) error {
		brought += 1
		if string(refName) != "team" || !held() {
			t.Errorf("%s comes before the object it needs", refName)
		}
		return nil
	}
	args := &StorageMergeArgs{
		Source: test.source.repo, Destination: test.destination.repo, Store: test.records, SourceLabel: "Pixel", KeepBoth: true, Forks: forks,
	}
	for _, written := range []int{1, 0} {
		if result, err := storageMigrateReplay(t.Context(), args); err != nil || result.Written != written {
			t.Fatalf("the replay: %+v, %v, want %d written", result, err, written)
		}
	}
	if brought != 2 || !held() {
		t.Fatalf("the branch came %d times, its object held %t", brought, held())
	}
}

// After a loss the devices send evs back what they hold, ref by ref, while another device's daily prune comes round. An
// object that only another device's branch needs, one the pruning device never held, stays while the host says so, and
// so does one whose branch evs has only the start of. With all of it back the prune takes what nothing needs.
func TestEvsLfsPruneDuringAReseed(t *testing.T) {
	const day = 24 * time.Hour
	prune := newEvsTestMountPrune(t)
	pointer, needed := prune.put("an object of another device's branch")
	own, neededHere := prune.put("an object of this device's branch")
	_, unneeded := prune.put("an object nothing needs")
	prune.commit(prune.clock().Now(), "first", map[string]*string{".gitattributes": evsTestText(evsTestLfsAttributes)})
	prune.push("HEAD:refs/heads/main")
	prune.push("HEAD:refs/heads/side")
	prune.commit(prune.clock().Now(), "with its object", map[string]*string{"o.bin": own})
	prune.push("HEAD:refs/heads/side")
	publisher := prune.publisher
	publisher.writer.server.know("big.bin")
	evsPrefixTestSealName(t, publisher.writer.world.otherRef([]byte("team")), "team")
	tip := publisher.commit(map[string]string{".gitattributes": evsTestLfsAttributes, "big.bin": *pointer})
	if _, err := publisher.publish("team", &tip); err != nil {
		t.Fatal(err)
	}
	prune.clock().advance(31 * day)

	world := publisher.writer.world
	reseed := func(on bool) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.reseeding = on
	}
	// takes every commit of a branch past the first count from evs, and answers how to put them back
	lose := func(name string, count int) func() {
		branch := world.otherRef([]byte(name))
		branch.stateLock.Lock()
		defer branch.stateLock.Unlock()
		commits := branch.commits
		if len(commits) <= count {
			t.Fatalf("%s has %d versions", name, len(commits))
		}
		branch.commits = commits[:count:count]
		return func() {
			branch.stateLock.Lock()
			defer branch.stateLock.Unlock()
			branch.commits = commits
		}
	}
	refused := func(what string, want error) {
		t.Helper()
		result, err := EvsLfsPrune(t.Context(), prune.args())
		if !errors.Is(err, want) || len(result.Removed) != 0 || !prune.present(needed) || !prune.present(neededHere) || !prune.present(unneeded) {
			t.Fatalf("%s: %+v, %v", what, result, err)
		}
	}
	reseed(true)
	giveBack := lose("team", 0)
	refused("before the other device sent its branch", ErrEvsLfsPruneReseeding)
	giveBack()
	reseed(false)
	giveBack = lose("side", 1)
	refused("with the start of a branch alone", ErrEvsLfsPruneRefMissing)
	giveBack()
	if result, err := EvsLfsPrune(t.Context(), prune.args()); err != nil || len(result.Removed) != 1 || result.Removed[0] != unneeded {
		t.Fatalf("with everything back: %+v, %v", result, err)
	}
}

// An import of a repository without its git-lfs files, whose tip needs an object the network's store holds, unneeded
// there for longer than the window, while the daily prune runs: the import keeps the object, or finds it gone and stops
// before it publishes a tip without it.
func TestEvsLfsPruneDuringAnImport(t *testing.T) {
	const day = 24 * time.Hour
	for _, first := range []string{"the import", "the prune"} {
		prune := newEvsTestMountPrune(t)
		prune.publisher.writer.world.autoRefs = true
		pointer, needed := prune.put("an object of an old branch")
		prune.commit(prune.clock().Now(), "the network's own", map[string]*string{"notes.md": evsTestText("notes\n")})
		prune.push("HEAD:refs/heads/main")
		prune.clock().advance(31 * day)
		for _, path := range []string{"big.bin", ".gitattributes"} {
			prune.publisher.writer.server.know(path)
		}
		tip := prune.publisher.foreignCommit(map[string]string{".gitattributes": evsTestLfsAttributes, "big.bin": *pointer})
		dir := prune.publisher.sourceRepository(tip)
		run := func() (*EvsImportResult, error) {
			return prune.repo.Import(t.Context(), &EvsImportArgs{Dir: dir, Target: []byte("imported")})
		}
		args := prune.args()
		imported := false
		if first == "the import" {
			args.beforeRemove = func(context.Context) {
				if !imported {
					imported = true
					if result, err := run(); err != nil || result.Tip != tip {
						t.Fatalf("the import: %+v, %v", result, err)
					}
				}
			}
		}
		result, err := EvsLfsPrune(t.Context(), args)
		if err != nil || prune.present(needed) != imported || (result.RerunCount == 1) != imported {
			t.Fatalf("%s first: the prune: %+v, %v, the object held %t", first, result, err, prune.present(needed))
		}
		if !imported {
			if result, err := run(); !errors.Is(err, ErrEvsLfsObjectsMissing) || len(result.PushIds) != 0 {
				t.Fatalf("an import whose object a prune took: %+v, %v", result, err)
			}
		}
	}
}
