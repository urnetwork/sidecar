//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// A store's move onto a repo that other devices write meanwhile: their pushes move the index's files and the directories
// above a path that the move writes, which says nothing of the path itself.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives every push of the clients the index writer's stand-in: its one slot, over the version that stands in world.
func storageOvertakenTestIndex(t *testing.T, writer *evsTestWriter, clients ...*EvsClient) {
	t.Helper()
	indexPath := indexFileModePrefix + "i1/b/20340/w/aa/" + strings.Repeat("aa", 16) + "/0"
	writer.server.know(indexPath)
	storageSameIdAdmitFormat2(writer)
	for i, client := range clients {
		client.SetFormat2Source(func() bool { return true })
		client.EnableFormat2Reader()
		plans := 0
		client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
			writer.world.stateLock.Lock()
			version := uint64(0)
			if state := writer.world.paths[indexPath]; state != nil {
				version = state.newest
			}
			writer.world.stateLock.Unlock()
			plans += 1
			plan.addIndexWrites(&EvsPathWrite{
				Path: indexPath, Content: strings.NewReader(fmt.Sprintf("slot %d of %d", plans, i)), IfVersion: &version,
				Options: &EvsWriteOptions{Reserved: EvsReservedIndex},
			})
			return nil
		})
	}
}

// Has other write paths into the destination, one as each of the next pushes there arrives.
func storageOvertakenTestRace(t *testing.T, destination *evsTestWriter, other *evsTestWriter, paths ...string) {
	t.Helper()
	destination.server.know(paths...)
	(&evsQueueTestWriter{evsTestWriter: destination}).raceNextPushes(len(paths), func(nth int) {
		if _, err := other.write(t, paths[nth], []byte("theirs")); err != nil {
			t.Error(err)
		}
	})
}

// evs refuses the destination's next count pushes over a path that none of them names.
func storageOvertakenTestRefuse(destination *evsTestWriter, count int) {
	destination.server.stateLock.Lock()
	defer destination.server.stateLock.Unlock()
	destination.server.pushRefusals = nil
	for range count {
		destination.server.pushRefusals = append(destination.server.pushRefusals, evsQueueTestOvertakenRefusal())
	}
}

// The args of a same-id replay of test's source past the head the destination holds now.
func storageOvertakenTestReplay(test *storageSameIdTest, keepBoth bool) *StorageMergeArgs {
	fork, _ := test.destination.world.head()
	return &StorageMergeArgs{
		Source: test.source.repo, Destination: test.destination.repo, Store: test.records, SourceLabel: "Pixel", KeepBoth: keepBoth,
		Forks: []*StorageMigrateFork{{RefId: test.source.world.refId, Version: fork}},
	}
}

// The index of the destination moves under every push that one write of a move is given. What the person changed or
// deleted on the source since the fork arrives all the same, once: the 409s named the index's file alone. Each was taken
// for a change of the file itself: a diverged repo's merge kept a needless second copy, or let the deletion go, so the
// deleted file came back, and an extension stopped as a conflict.
func TestStorageMigrateReplayOutlastsTheDestinationsIndex(t *testing.T) {
	const filePath, besidePath = "notes/plan.txt", "notes/plan (Pixel).txt"
	for _, content := range [][]byte{nil, []byte("the source's plan")} {
		for _, keepBoth := range []bool{true, false} {
			label := fmt.Sprintf("content %q, keep both %t", content, keepBoth)
			test := newStorageSameIdTest(t, map[string]string{filePath: "the plan at the fork"})
			args := storageOvertakenTestReplay(test, keepBoth)
			test.write(test.source, filePath, content)
			other := test.destination.otherWriter(t, "phone")
			storageOvertakenTestIndex(t, test.destination, test.destinationClient, other.test.client)
			paths := []string{}
			for i := range test.destinationClient.settings.PushRebuildCount + 1 {
				paths = append(paths, fmt.Sprintf("notes/theirs-%d.txt", i))
			}
			test.destination.server.know(besidePath)
			storageOvertakenTestRace(t, test.destination, other, paths...)
			result, err := storageMigrateReplay(t.Context(), args)
			if err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Written: 1}) {
				t.Errorf("%s: the replay: %+v, %v", label, result, err)
				continue
			}
			for path, want := range map[string][]byte{filePath: content, besidePath: nil, paths[len(paths)-1]: []byte("theirs")} {
				read, _, err := test.destination.read(t, path)
				if want == nil && !errors.Is(err, ErrEvsPathAbsent) || want != nil && (err != nil || string(read) != string(want)) {
					t.Errorf("%s: %s reads %q, %v; wanted %q", label, path, read, err, want)
				}
			}
		}
	}
}

// Other devices make the directories that a moved file goes into, one under each plan the write makes. The file arrives
// at its own path. A replay took the 409 for a file the destination holds, and a merge ended on the path it then read,
// where nothing stands.
func TestStorageMigrateWritesBelowDirectoriesOthersMake(t *testing.T) {
	const filePath = "trip/day/mine.txt"
	for _, kind := range []string{"a diverged repo's replay", "an extension's replay", "a merge"} {
		var source, destination *evsTestWriter
		var args *StorageMergeArgs
		if kind == "a merge" {
			test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
			source, destination, args = test.source, test.destination, test.args
			test.write(source, filePath, []byte("mine"))
			test.write(destination, "seed.txt", []byte("seed"))
		} else {
			test := newStorageSameIdTest(t, map[string]string{"seed.txt": "seed"})
			source, destination = test.source, test.destination
			args = storageOvertakenTestReplay(test, kind == "a diverged repo's replay")
			test.write(source, filePath, []byte("mine"))
		}
		destination.server.know("trip/day/mine (Pixel).txt")
		others := []string{"trip/theirs.txt", "trip/day/theirs.txt"}
		storageOvertakenTestRace(t, destination, destination.otherWriter(t, "phone"), others...)
		result, err := storageMergeGeneral(t.Context(), args)
		if err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Written: 1}) {
			t.Errorf("%s: %+v, %v", kind, result, err)
			continue
		}
		for path, want := range map[string]string{filePath: "mine", others[0]: "theirs", others[1]: "theirs"} {
			if read, _, err := destination.read(t, path); err != nil || string(read) != want {
				t.Errorf("%s: %s reads %q, %v; wanted %q", kind, path, read, err, want)
			}
		}
	}
}

// Another device makes the moved file's own path after a push that met only the directory it made: a conflict, as before.
// Its content stands, and the source's goes beside it, or stops an extension.
func TestStorageMigrateWritesNeverGoOverWhatOthersMakeMeanwhile(t *testing.T) {
	const filePath, besidePath = "trip/day/mine.txt", "trip/day/mine (Pixel).txt"
	for _, keepBoth := range []bool{true, false} {
		test := newStorageSameIdTest(t, map[string]string{"seed.txt": "seed"})
		args := storageOvertakenTestReplay(test, keepBoth)
		test.write(test.source, filePath, []byte("mine"))
		test.destination.server.know(besidePath)
		storageOvertakenTestRace(t, test.destination, test.destination.otherWriter(t, "phone"), "trip/theirs.txt", filePath)
		result, err := storageMigrateReplay(t.Context(), args)
		if keepBoth && (err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Beside: 1})) || !keepBoth && !errors.Is(err, ErrStorageMergeConflict) {
			t.Errorf("keep both %t: %+v, %v", keepBoth, result, err)
			continue
		}
		storageSameIdRequire(t, test.destination, filePath, "theirs")
		if keepBoth {
			storageSameIdRequire(t, test.destination, besidePath, "mine")
		}
	}
}

// The destination's git-lfs store is overtaken over none of the object's own path, more often than a merge tries an
// object that a prune takes: one it lacks is written, and one it holds for long is touched. Each ended the merge as busy.
func TestStorageMigrateLfsObjectOutlastsOtherWriters(t *testing.T) {
	const content = "an object the source's branch needs"
	_, oid := evsTestLfsPointerOf([]byte(content))
	for _, held := range []bool{false, true} {
		test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
		for _, writer := range []*evsTestWriter{test.source, test.destination} {
			evsTestAdmitLfs(t, writer, oid)
			if writer == test.destination && !held {
				continue
			}
			if _, err := NewEvsLfsStore(writer.repo).Put(t.Context(), oid, int64(len(content)), strings.NewReader(content)); err != nil {
				t.Fatal(err)
			}
		}
		client := test.args.Destination.Client()
		newest := func() *EvsLfsObject {
			objects, err := NewEvsLfsStore(test.destination.repo).Newest(t.Context(), []EvsLfsOid{oid}, true)
			if err != nil {
				t.Fatal(err)
			}
			return objects[0]
		}
		before := newest()
		test.destination.test.clock.advance(client.settings.LfsFreshAge)
		// a creation's write is planned twice each time, a touch once
		storageOvertakenTestRefuse(test.destination, 2*(client.settings.LfsPruneRerunCount+1))
		result := &StorageMergeResult{}
		err := storageMergeLfsObject(t.Context(), test.args, EvsLfsPath(oid), result)
		if want := map[bool]StorageMergeResult{false: {Written: 1}, true: {Kept: 1}}[held]; err != nil || !reflect.DeepEqual(*result, want) {
			t.Errorf("held %t: %+v, %v", held, result, err)
			continue
		}
		if after := newest(); !after.Present() || after.Version <= before.Version {
			t.Errorf("held %t: the object at version %d, %d before", held, after.Version, before.Version)
		}
	}
}

// This device's own listeners file goes into the store its source extends though evs refuses the first pushes over the
// directory of every device's file, which another device's push moved. The clash that asked the person was none.
func TestListenersMergeExtensionOutlastsOtherDevices(t *testing.T) {
	me := newEvsTestSigner("world writer").sidecarId
	path := ListenersFilePath(me)
	test := newStorageSameIdListenersTest(t, map[string]string{path: string(listenersMergeTestFile(t, me, 5432))})
	fork, _ := test.destination.world.head()
	mine := listenersMergeTestFile(t, me, 6543)
	test.write(test.source, path, mine)
	version, _ := test.source.world.head()
	storageOvertakenTestRefuse(test.destination, 3)
	result, err := storageMergeListeners(t.Context(), &StorageMergeArgs{
		Kind: protocol.RepoKind_REPO_KIND_LISTENERS, Source: test.source.repo, Destination: test.destination.repo, Store: test.records,
		Forks: []*StorageMigrateFork{{
			RefId: test.source.world.refId, Mode: protocol.EvsRefMode_EVS_REF_FILE, Kind: protocol.EvsRefKind_EVS_REF_SHARED,
			Version: fork, SourceVersion: version, DestinationVersion: fork,
		}},
	})
	if err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Written: 1}) {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	storageSameIdRequire(t, test.destination, path, string(mine))
}

// A move that the destination's other writers overtake for as long as it tries leaves the source as it was cut, asks the
// person nothing and pauses, and the resume moves what is left. It ended as failed, or asked about a file that nobody
// else had changed.
func TestStorageMigrateOvertakenThroughoutPausesAndResumes(t *testing.T) {
	for label, overtake := range map[string]func(test *storageSameIdTest, on bool){
		"a directory": func(test *storageSameIdTest, on bool) {
			storageOvertakenTestRefuse(test.destination, map[bool]int{true: 1000}[on])
		},
		"the index": func(test *storageSameIdTest, on bool) {
			test.destinationClient.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
				return map[bool]error{true: errEvsIndexMoved}[on]
			})
		},
		"a read": func(test *storageSameIdTest, on bool) {
			test.destinationClient.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
				return map[bool]error{true: ErrEvsReadStale}[on]
			})
		},
	} {
		test := newStorageSameIdTest(t, map[string]string{"notes/gone.txt": "at the fork"})
		test.write(test.source, "notes/gone.txt", nil)
		engine := test.engine()
		test.propose(engine)
		overtake(test, true)
		migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
		repoId := test.repos[0].RepoId
		if err == nil || migration.State != SidecarMigrationPaused || migration.Error == "" || len(migration.Clashes) != 0 {
			t.Errorf("%s: a move overtaken throughout is %s with %d clashes: %v", label, migration.State, len(migration.Clashes), err)
			continue
		}
		if calls := test.storageClashTest.source.callsOf(repoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING"}) {
			t.Errorf("%s: the source of a paused move: %v", label, calls)
		}
		overtake(test, false)
		done, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
		if err != nil || done.State != SidecarMigrationDone {
			t.Errorf("%s: the resume: %+v, %v", label, done, err)
			continue
		}
		if read, _, err := test.destination.read(t, "notes/gone.txt"); !errors.Is(err, ErrEvsPathAbsent) {
			t.Errorf("%s: the deleted file reads %q, %v", label, read, err)
		}
	}
}

// The detection's own read is overtaken for as long as it tries, before anything moved. The move pauses, and the resume
// detects again and ends it. It ended as failed.
func TestStorageMigrateOvertakenDetectionPausesAndResumes(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"notes/kept.txt": "at the fork"})
	test.write(test.source, "notes/later.txt", []byte("the phone's"))
	engine := test.engine()
	test.propose(engine)
	repos := engine.args.Repos
	engine.args.Repos = func(ctx context.Context, ref StorageStoreRef) ([]*SidecarMigrationRepo, error) {
		return nil, fmt.Errorf("the destination's repos: %w", ErrEvsReadStale)
	}
	paused, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err == nil || paused.State != SidecarMigrationPaused || paused.Error == "" || paused.Detected {
		t.Fatalf("a move whose detection was overtaken: %+v, %v", paused, err)
	}
	if calls := test.storageClashTest.source.callsOf(test.repos[0].RepoId); len(calls) != 0 {
		t.Errorf("the source before the detection: %v", calls)
	}
	engine.args.Repos = repos
	done, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the resume: %+v, %v", done, err)
	}
	storageSameIdRequire(t, test.destination, "notes/later.txt", "the phone's")
}
