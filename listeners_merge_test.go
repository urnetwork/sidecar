//go:build !ios_extension && !sidecar_http

// The listeners repo's merge (FS-133's listeners case; DESIGN-COMPUTE §26.6's Visibility paragraph and writers row;
// listeners_merge.go): two repos on two stand-in stores, an island's merged into the destination's through this
// device's writes. The union: this device's own file written where the destination lacks it, every other device's
// left for it to write, the destination's own kept, a rerun writing nothing; nothing a reader would refuse laundered,
// and a path that is no device's file refusing the merge before it writes; the engine offering a listeners clash merge
// or skip by the registered merge.

package sidecar

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// sidecarId's file listing port, as its publisher writes it.
func listenersMergeTestFile(t *testing.T, sidecarId Id, port uint32) []byte {
	t.Helper()
	data, err := MarshalListenersFile(&protocol.ListenersFile{
		V: ListenersFileVersion, Sidecar: sidecarId.Bytes(), Updated: time.Date(2026, time.December, 1, 9, 30, 0, 0, time.UTC).UnixMilli(),
		Entries: []*protocol.ListenersEntry{{
			Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port: port, Bind: "0.0.0.0", Desc: "postgres", DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM,
		}},
	}, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A merge of two listeners repos, this device the source's and the destination's writer.
func newListenersMergeTest(t *testing.T) (*storageMergeTest, Id) {
	t.Helper()
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_LISTENERS)
	return test, test.destination.world.signer.sidecarId
}

// The sidecar writer signs as: otherWriter's own, which its world's signer is not.
func listenersMergeTestWriterId(writer *evsTestWriter) Id {
	return writer.test.client.args.Identity().SidecarId
}

// Requires path to stand nowhere in the destination.
func listenersMergeTestAbsent(t *testing.T, test *storageMergeTest, path string) {
	t.Helper()
	if got, _, err := test.destination.read(t, path); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("%s reads %q, %v in the destination", path, got, err)
	}
}

// The union (§26.6's Visibility paragraph, the writers row): this device's file goes over, each at its own device's
// path; another device's, which only its own push may write, stays for it to write; the destination's other devices'
// files stand; a rerun finds its own write and pushes nothing.
func TestListenersMergeTakesTheUnionEachAtItsOwnPath(t *testing.T) {
	test, me := newListenersMergeTest(t)
	other := test.source.otherWriter(t, "another island's tagged sidecar")
	third := test.destination.otherWriter(t, "a device of the destination")
	otherId, thirdId := listenersMergeTestWriterId(other), listenersMergeTestWriterId(third)
	if otherId == me || thirdId == me {
		t.Fatal("the other writers sign as this device")
	}
	mine := listenersMergeTestFile(t, me, 5432)
	test.write(test.source, ListenersFilePath(me), mine)
	test.write(other, ListenersFilePath(otherId), listenersMergeTestFile(t, otherId, 8080))
	thirds := listenersMergeTestFile(t, thirdId, 22)
	test.write(third, ListenersFilePath(thirdId), thirds)

	result, err := storageMergeListeners(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 1 || result.Kept != 0 || result.Beside != 0 {
		t.Fatalf("the merge: %+v", result)
	}
	test.require(ListenersFilePath(me), mine)
	test.require(ListenersFilePath(thirdId), thirds)
	listenersMergeTestAbsent(t, test, ListenersFilePath(otherId))
	// what a reader takes: this device's file under its own push
	_, info, err := test.destination.read(t, ListenersFilePath(me))
	if err != nil || info.SignerSidecarId != me {
		t.Fatalf("the merged file's signer: %v, %v", info, err)
	}

	posted := test.posted()
	again, err := storageMergeListeners(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if again.Written != 0 || again.Kept != 1 || test.posted() != posted {
		t.Fatalf("a rerun: %+v, %d pushes more", again, test.posted()-posted)
	}
}

// A file this device holds on both sides keeps the destination's, which its publisher replaces at its next write;
// a source with no file of this device's writes nothing.
func TestListenersMergeKeepsTheDestinationsOwnFile(t *testing.T) {
	test, me := newListenersMergeTest(t)
	test.write(test.source, ListenersFilePath(me), listenersMergeTestFile(t, me, 5432))
	held := listenersMergeTestFile(t, me, 6543)
	test.write(test.destination, ListenersFilePath(me), held)
	result, err := storageMergeListeners(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 0 || result.Kept != 1 {
		t.Fatalf("the merge: %+v", result)
	}
	test.require(ListenersFilePath(me), held)

	empty, _ := newListenersMergeTest(t)
	posted := empty.posted()
	if result, err := storageMergeListeners(t.Context(), empty.args); err != nil || !reflect.DeepEqual(result, &StorageMergeResult{}) || empty.posted() != posted {
		t.Fatalf("an empty source: %+v, %v", result, err)
	}
}

// Nothing a reader would refuse is laundered by this device's write: its own path under another's push, a file that
// does not parse, or one naming another sidecar, each left behind, the merge going on.
func TestListenersMergeLeavesWhatAReaderWouldRefuse(t *testing.T) {
	for name, write := range map[string]func(test *storageMergeTest, me Id){
		"another's push": func(test *storageMergeTest, me Id) {
			forger := test.source.otherWriter(t, "a forger")
			test.write(forger, ListenersFilePath(me), listenersMergeTestFile(t, me, 5432))
		},
		"oversized": func(test *storageMergeTest, me Id) {
			test.write(test.source, ListenersFilePath(me), make([]byte, DefaultListenersSettings().FileMaxByteCount+1))
		},
		"no file": func(test *storageMergeTest, me Id) {
			test.write(test.source, ListenersFilePath(me), []byte(`{"v":1}`))
		},
		"another's file": func(test *storageMergeTest, me Id) {
			test.write(test.source, ListenersFilePath(me), listenersMergeTestFile(t, evsTestId("another sidecar"), 5432))
		},
	} {
		test, me := newListenersMergeTest(t)
		write(test, me)
		posted := test.posted()
		result, err := storageMergeListeners(t.Context(), test.args)
		if err != nil || result.Written != 0 || result.Kept != 0 || test.posted() != posted {
			t.Errorf("%s: the merge: %+v, %v, %d pushes", name, result, err, test.posted()-posted)
			continue
		}
		if got, _, err := test.destination.read(t, ListenersFilePath(me)); !errors.Is(err, ErrEvsPathAbsent) {
			t.Errorf("%s: this device's file reads %q, %v in the destination", name, got, err)
		}
	}
}

// A path that is no device's file, s/<canonical id>, refuses the merge before anything is written, this device's own
// file, judged first, included.
func TestListenersMergeRefusesAPathThatIsNoDevicesFile(t *testing.T) {
	device := evsTestId("a device")
	undashed := strings.ReplaceAll(device.String(), "-", "")
	for name, path := range map[string]string{
		"outside s/":           "notes.txt",
		"no id":                "s/postgres",
		"a path under a file":  ListenersFilePath(device) + "/x",
		"an id not canonical":  "s/" + undashed,
		"a directory under s/": "s/x/y",
	} {
		test, me := newListenersMergeTest(t)
		test.write(test.source, ListenersFilePath(me), listenersMergeTestFile(t, me, 5432))
		test.write(test.source, path, []byte("not a device's file"))
		posted := test.posted()
		if _, err := storageMergeListeners(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) {
			t.Errorf("%s: the merge: %v", name, err)
		}
		if test.posted() != posted {
			t.Errorf("%s: a refused merge wrote", name)
		}
	}
	for path, want := range map[string]bool{
		ListenersFilePath(device): true,
		"s/" + undashed:           false,
		"s/":                      false,
		"s":                       false,
		"x/" + device.String():    false,
	} {
		if _, ok := listenersFilePathSidecar(path); ok != want {
			t.Errorf("%q: %t, wanted %t", path, ok, want)
		}
	}
}

// The engine offers a listeners clash, a singleton's, merge or skip by the registered merge (§11.12's merge table,
// FS-133: from M13a the listeners repo's merge is the union), and runs this merge for it.
func TestListenersMergeIsTheEnginesSingletonMerge(t *testing.T) {
	merge := StorageMerges().Lookup(protocol.RepoKind_REPO_KIND_LISTENERS)
	if merge == nil {
		t.Fatal("no listeners merge registered")
	}
	test := newStorageClashTest(t)
	listeners := test.sourceRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "", 10)
	test.heldRepo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, "")
	storageClashTestInboxRows(test)
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, listeners)
	if clash.Reason != SidecarMigrationClashSingleton ||
		!slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) {
		t.Fatalf("the listeners clash: %s, %v", clash.Reason, clash.Choices)
	}
	// the registered merge is this file's: a source holding only another device's file writes nothing
	union, _ := newListenersMergeTest(t)
	other := union.source.otherWriter(t, "another device")
	otherId := listenersMergeTestWriterId(other)
	union.write(other, ListenersFilePath(otherId), listenersMergeTestFile(t, otherId, 80))
	if result, err := merge(t.Context(), union.args); err != nil || result.Written != 0 {
		t.Fatalf("the registered merge: %+v, %v", result, err)
	}
	listenersMergeTestAbsent(t, union, ListenersFilePath(otherId))
}

// A same-id extension must use the listeners merge. Generic replay would put the source writer's
// signature on a different device's file. The destination only gets the signed file at this writer's path.
func TestListenersMergeSameIdExtensionPreservesWriters(t *testing.T) {
	test := newStorageSameIdListenersTest(t, nil)
	test.merges = StorageMerges()
	kind := protocol.RepoKind_REPO_KIND_LISTENERS
	test.useListenerRows()
	test.repos[0].Kind, test.held[0].Kind = kind, kind
	me := test.source.world.signer.sidecarId
	writer := test.source.otherWriter(t, "other listeners writer")
	other := listenersMergeTestWriterId(writer)
	storageSameIdAdmitRow(test.source.world, other)
	mine := listenersMergeTestFile(t, me, 5432)
	test.write(test.source, ListenersFilePath(me), mine)
	test.write(writer, ListenersFilePath(other), listenersMergeTestFile(t, other, 80))
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || migration.State != SidecarMigrationDone || migration.Repos[0].SameId != StorageMigrateSameIdExtends {
		t.Fatalf("same-id listeners migration: %+v, %v", migration, err)
	}
	storageSameIdRequire(t, test.destination, ListenersFilePath(me), string(mine))
	if _, _, err := test.destination.read(t, ListenersFilePath(other)); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("another writer's file moved: %v", err)
	}
}

// Only a proven extension may replace this device's previously published file. A destination write since the fork
// reopens the clash. An identical retry never creates another version. A removal of this device's file since the fork
// is no case: only a config writer's cleanup of a revoked device's file removes one (checkListenersRepoWrite), and a
// revoked device moves nothing.
func TestListenersMergeSameIdExtensionAtCommonHead(t *testing.T) {
	for _, change := range []string{"unchanged", "write"} {
		func(t *testing.T) {
			me := newEvsTestSigner("world writer").sidecarId
			path := ListenersFilePath(me)
			previous := listenersMergeTestFile(t, me, 80)
			test := newStorageSameIdListenersTest(t, map[string]string{path: string(previous)})
			kind := protocol.RepoKind_REPO_KIND_LISTENERS
			test.useListenerRows()
			test.repos[0].Kind, test.held[0].Kind = kind, kind
			test.merges = StorageMerges()
			mine := listenersMergeTestFile(t, me, 443)
			test.write(test.source, path, mine)
			var moved []byte
			if change == "write" {
				moved = listenersMergeTestFile(t, me, 5432)
				test.detected = func() {
					test.detected = nil
					test.write(test.destination, path, moved)
				}
			}
			engine := test.engine()
			test.propose(engine)
			migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
			if err != nil {
				t.Fatal(err)
			}
			if change == "write" {
				if migration.State != SidecarMigrationClashed || migration.Repos[0].SameId != StorageMigrateSameIdDiverged {
					t.Fatalf("destination change did not reopen the clash: %+v", migration)
				}
				storageSameIdRequire(t, test.destination, path, string(moved))
				return
			}
			if migration.State != SidecarMigrationDone || migration.Repos[0].SameId != StorageMigrateSameIdExtends {
				t.Fatalf("extension did not complete: %+v", migration)
			}
			storageSameIdRequire(t, test.destination, path, string(mine))
			result, err := storageMergeListeners(t.Context(), &StorageMergeArgs{
				Source: test.source.repo, Destination: test.destination.repo, Kind: kind, Forks: migration.Repos[0].Forks,
			})
			if err != nil || result.Written != 0 || result.Kept != 1 {
				t.Fatalf("extension retry: %+v, %v", result, err)
			}
		}(t)
	}
}

// A device that gives its whole store over brings no listeners (decision 1347): it files its own anew, so nothing is
// written or missing, and only a path that is no device's file is left out by name. Another merge's comparing pass
// misses this device's file until the destination holds one.
func TestListenersMergeWholeLeavesTheListToTheDestination(t *testing.T) {
	test, me := newListenersMergeTest(t)
	test.write(test.source, ListenersFilePath(me), listenersMergeTestFile(t, me, 5432))
	posted := test.posted()
	compare := *test.args
	compare.Compare = true
	if result, err := storageMergeListeners(t.Context(), &compare); err != nil || result.Missing != 1 || result.Written != 0 {
		t.Fatalf("the comparing pass: %+v, %v", result, err)
	}
	whole := *test.args
	whole.LeaveBehind = true
	if result, err := storageMergeListeners(t.Context(), &whole); err != nil || !reflect.DeepEqual(result, &StorageMergeResult{}) {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	test.write(test.source, "notes.txt", []byte("not a device's file"))
	for _, isComparing := range []bool{false, true} {
		whole.Compare = isComparing
		if result, err := storageMergeListeners(t.Context(), &whole); err != nil || result.Behind != 1 || result.Missing != 0 || !slices.Equal(result.BehindNames, []string{"notes.txt"}) {
			t.Fatalf("no device's file: %+v, %v", result, err)
		}
	}
	if test.posted() != posted {
		t.Fatal("a merge that brings no listeners wrote")
	}
	test.write(test.destination, ListenersFilePath(me), listenersMergeTestFile(t, me, 6543))
	if result, err := storageMergeListeners(t.Context(), &compare); err == nil && result.Missing != 0 {
		t.Fatalf("held: %+v", result)
	}
}
