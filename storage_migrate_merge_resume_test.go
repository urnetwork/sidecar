//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// A merge that a store's other writers paused half-way, resumed after the destination's people changed, deleted or
// renamed what it had written by then.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Holds up every write of path that client makes, as others who move the index under each of its plans do, until the
// answered function is called.
func storageResumeTestHold(client *EvsClient, path string) func() {
	client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		if slices.ContainsFunc(plan.Paths, func(planned *EvsPlannedPath) bool { return planned.Path == path }) {
			return errEvsIndexMoved
		}
		return nil
	})
	return func() { client.SetWritePlanHook(nil) }
}

// Requires every path of want to read its content from writer's store, an empty one to be absent.
func storageResumeTestRequire(t *testing.T, writer *evsTestWriter, want map[string]string) {
	t.Helper()
	for path, content := range want {
		read, _, err := writer.read(t, path)
		if content == "" && !errors.Is(err, ErrEvsPathAbsent) || content != "" && (err != nil || string(read) != content) {
			t.Errorf("%s reads %q, %v; wanted %q", path, read, err, content)
		}
	}
}

// The clash test of the repos of merge's two stores, which meet by their name.
func storageResumeTestClash(t *testing.T, merge *storageMergeTest) *storageClashTest {
	t.Helper()
	test := newStorageClashTest(t)
	test.sourceClient, test.destinationClient = merge.source.test.client, merge.destination.test.client
	test.repos = []*SidecarMigrationRepo{{RepoId: merge.source.world.repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes", Admin: true}}
	test.held = []*SidecarMigrationRepo{{RepoId: merge.destination.world.repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes"}}
	return test
}

// A merge of two repos of one name pauses half-way. Until the resume the person edits one file it brought, deletes a
// second, and settles two that both sides had: the copy beside one goes, and of the other the copy alone stays. The
// resume, on an engine started anew, brings the file that was left and leaves the rest as the person did.
func TestStorageMigrateMergeResumeKeepsWhatWasDoneMeanwhile(t *testing.T) {
	merge := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for path, content := range map[string]string{
		"a-edited.txt": "from the phone", "b-deleted.txt": "from the phone", "c-both.txt": "the phone's", "d-both.txt": "the phone's", "z-last.txt": "from the phone",
	} {
		merge.write(merge.source, path, []byte(content))
	}
	for _, path := range []string{"c-both.txt", "d-both.txt"} {
		merge.write(merge.destination, path, []byte("the store's"))
	}
	merge.destination.server.know("a-edited (Pixel).txt", "b-deleted (Pixel).txt", "c-both (Pixel).txt", "d-both (Pixel).txt", "z-last (Pixel).txt")
	test := storageResumeTestClash(t, merge)
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	release := storageResumeTestHold(test.destinationClient, "z-last.txt")
	paused, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("the merge held up half-way: %+v, %v", paused, err)
	}
	storageResumeTestRequire(t, merge.destination, map[string]string{
		"a-edited.txt": "from the phone", "b-deleted.txt": "from the phone", "c-both (Pixel).txt": "the phone's", "d-both (Pixel).txt": "the phone's", "z-last.txt": "",
	})
	person := merge.destination.otherWriter(t, "laptop")
	for path, content := range map[string][]byte{
		"a-edited.txt": []byte("edited since"), "b-deleted.txt": nil, "c-both (Pixel).txt": nil, "d-both.txt": nil,
	} {
		if _, err := person.write(t, path, content); err != nil {
			t.Fatal(err)
		}
	}
	release()
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the resume: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, merge.destination, map[string]string{
		"a-edited.txt": "edited since", "a-edited (Pixel).txt": "", "b-deleted.txt": "", "b-deleted (Pixel).txt": "",
		"c-both.txt": "the store's", "c-both (Pixel).txt": "", "d-both.txt": "", "d-both (Pixel).txt": "the phone's",
		"z-last.txt": "from the phone",
	})
}

// What a person wrote in the destination themselves is no file the merge brought: the source's goes beside it on a
// resume as on a first run, on this device too, and a file the destination held and lost before the merge arrives.
func TestStorageMigrateMergeResumeStillBringsWhatNeverArrived(t *testing.T) {
	merge := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	for _, path := range []string{"a-first.txt", "b-old.txt", "z-last.txt"} {
		merge.write(merge.source, path, []byte("from the phone"))
	}
	merge.write(merge.destination, "b-old.txt", []byte("from the phone"))
	merge.write(merge.destination, "b-old.txt", nil)
	merge.destination.test.clock.advance(time.Second)
	merge.destination.server.know("z-last (Pixel).txt")
	test := storageResumeTestClash(t, merge)
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	release := storageResumeTestHold(test.destinationClient, "b-old.txt")
	paused, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("the merge held up half-way: %+v, %v", paused, err)
	}
	release()
	merge.write(merge.destination, "z-last.txt", []byte("made here meanwhile"))
	done, err := engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the resume: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, merge.destination, map[string]string{
		"a-first.txt": "from the phone", "b-old.txt": "from the phone", "z-last.txt": "made here meanwhile", "z-last (Pixel).txt": "from the phone",
	})
}

// A repo that extends the destination's pauses half-way through its later versions, and the destination's people change
// one file it brought and delete another. The resume brings the rest and asks nothing: it stopped at a clash nobody has.
func TestStorageMigrateReplayResumeKeepsWhatWasDoneMeanwhile(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"a-edited.txt": "at the fork", "b-deleted.txt": "at the fork", "c-brought-back.txt": "at the fork"})
	for path, content := range map[string][]byte{
		"a-edited.txt": []byte("the phone's"), "b-deleted.txt": []byte("the phone's"), "c-brought-back.txt": nil, "z-last.txt": []byte("the phone's"),
	} {
		test.write(test.source, path, content)
	}
	test.destination.server.know("a-edited (Pixel).txt", "b-deleted (Pixel).txt")
	engine := test.engine()
	test.propose(engine)
	// the removal goes last, after every file the source holds
	release := storageResumeTestHold(test.destinationClient, "z-last.txt")
	paused, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("the move held up half-way: %+v, %v", paused, err)
	}
	storageSameIdRequire(t, test.destination, "a-edited.txt", "the phone's")
	person := test.destination.otherWriter(t, "laptop")
	for path, content := range map[string][]byte{"a-edited.txt": []byte("edited since"), "b-deleted.txt": nil} {
		if _, err := person.write(t, path, content); err != nil {
			t.Fatal(err)
		}
	}
	release()
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || len(done.Clashes) != 0 {
		t.Fatalf("the resume: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, test.destination, map[string]string{
		"a-edited.txt": "edited since", "a-edited (Pixel).txt": "", "b-deleted.txt": "", "b-deleted (Pixel).txt": "",
		"c-brought-back.txt": "", "z-last.txt": "the phone's",
	})
}

// A diverged repo's merge pauses half-way, and the person deletes the copy it had put beside a file both had changed.
// The resume does not bring it back.
func TestStorageMigrateReplayResumeLeavesADeletedCopyDeleted(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"a-both.txt": "at the fork"})
	test.write(test.source, "a-both.txt", []byte("the phone's"))
	test.write(test.source, "z-last.txt", []byte("the phone's"))
	test.write(test.destination, "a-both.txt", []byte("the store's"))
	test.destination.server.know("a-both (Pixel).txt")
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	release := storageResumeTestHold(test.destinationClient, "z-last.txt")
	paused, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err == nil || paused == nil || paused.State != SidecarMigrationPaused {
		t.Fatalf("the merge held up half-way: %+v, %v", paused, err)
	}
	storageSameIdRequire(t, test.destination, "a-both (Pixel).txt", "the phone's")
	if _, err := test.destination.otherWriter(t, "laptop").write(t, "a-both (Pixel).txt", nil); err != nil {
		t.Fatal(err)
	}
	release()
	done, err := test.engine().Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the resume: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, test.destination, map[string]string{
		"a-both.txt": "the store's", "a-both (Pixel).txt": "", "z-last.txt": "the phone's",
	})
}

// An address a paused merge had brought, removed in the destination before the resume, stays removed.
func TestStorageMigrateMergeMailcfgResumeLeavesARemovedAddress(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILCFG)
	me, mailbox := test.source.world.signer.sidecarId, evsTestId("source mailbox")
	test.args.Targets[mailbox] = evsTestId("destination mailbox")
	record := func(mailbox Id) []byte {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.MailAddress{Mailbox: mailbox.Bytes(), Creator: me.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const removed, last = "addr/aa/sam@example.com", "addr/bb/ann@example.com"
	test.write(test.source, removed, record(mailbox))
	test.write(test.source, last, record(mailbox))
	test.args.BeganMillis = test.args.Destination.Client().clock.Now().UnixMilli()
	release := storageResumeTestHold(test.destination.test.client, last)
	if _, err := storageMergeMailcfg(t.Context(), test.args); !evsWriteOvertaken(err) {
		t.Fatalf("the merge held up half-way: %v", err)
	}
	release()
	test.require(removed, record(evsTestId("destination mailbox")))
	test.write(test.destination, removed, nil)
	result, err := storageMergeMailcfg(t.Context(), test.args)
	if err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Written: 1, Kept: 1}) {
		t.Fatalf("the resume: %+v, %v", result, err)
	}
	if read, _, err := test.destination.read(t, removed); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("the removed address reads %q, %v", read, err)
	}
}

// Two repos of one name, where the source has a file at the place of a directory of the destination's: it goes beside,
// as it does where a file stands there. The merge ended as failed at each try, its source cut.
func TestStorageMigrateMergeFileBesideADirectory(t *testing.T) {
	merge := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	merge.write(merge.source, "trip", []byte("the phone's"))
	merge.write(merge.source, "z-last.txt", []byte("the phone's"))
	merge.write(merge.destination, "trip/day.txt", []byte("the store's"))
	merge.destination.server.know("trip (Pixel)")
	result, err := storageMergeGeneral(t.Context(), merge.args)
	if err != nil || !reflect.DeepEqual(*result, StorageMergeResult{Written: 1, Beside: 1}) {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	storageResumeTestRequire(t, merge.destination, map[string]string{
		"trip/day.txt": "the store's", "trip (Pixel)": "the phone's", "z-last.txt": "the phone's",
	})
}

// The same in one repo that both sides went on with since their fork: the source's new file goes beside the directory
// that the destination's people made of its name.
func TestStorageMigrateReplayFileBesideADirectory(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"a.txt": "at the fork"})
	test.write(test.source, "trip", []byte("the phone's"))
	test.write(test.destination, "trip/day.txt", []byte("the store's"))
	test.destination.server.know("trip (Pixel)")
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the merge: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, test.destination, map[string]string{
		"a.txt": "at the fork", "trip/day.txt": "the store's", "trip (Pixel)": "the phone's",
	})
}

// The other way round no file of the source's directory can go where the destination has a file. That refuses the merge
// and asks again without it, the source in use as before. It ended as failed, and at each resume again, for good: a
// source that takes no writes and a move that offers no other answer.
func TestStorageMigrateMergeBelowAFileAsksAgain(t *testing.T) {
	merge := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)
	merge.write(merge.source, "docs/day.txt", []byte("the phone's"))
	merge.write(merge.destination, "docs", []byte("the store's"))
	test := storageResumeTestClash(t, merge)
	engine := test.engine()
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	asked, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || asked.State != SidecarMigrationClashed {
		t.Fatalf("the merge below a file: %+v, %v", asked, err)
	}
	again := storageClashTestClashOf(t, asked, test.repos[0])
	if again.Choice != "" || again.Error == "" || slices.Contains(again.Choices, SidecarMigrationMerge) || !slices.Contains(again.Choices, SidecarMigrationSkip) ||
		asked.Repos[0].Step != SidecarMigrationStepInventoried {
		t.Fatalf("the clash asked again: %+v at %s", again, asked.Repos[0].Step)
	}
	done, err := engine.ResolveClash(t.Context(), *again.ClashId, string(SidecarMigrationSkip), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone {
		t.Fatalf("the skip: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, merge.destination, map[string]string{"docs": "the store's"})
}

// A repo that extends the destination's runs out of room half-way. The retry goes on from what arrived. It took what the
// move itself had written for a change of the destination's, and asked about a clash nobody has.
func TestStorageMigrateReplayRetriedForRoomAsksNothing(t *testing.T) {
	test := newStorageSameIdTest(t, map[string]string{"a.txt": "at the fork"})
	test.write(test.source, "a.txt", []byte("the phone's"))
	test.write(test.source, "z-last.txt", []byte("the phone's"))
	engine := test.engine()
	test.propose(engine)
	test.destinationClient.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		if slices.ContainsFunc(plan.Paths, func(planned *EvsPlannedPath) bool { return planned.Path == "z-last.txt" }) {
			return &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT}
		}
		return nil
	})
	full, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || full.State != SidecarMigrationClashed || len(full.Clashes) != 1 || full.Clashes[0].Reason != SidecarMigrationClashNoRoom {
		t.Fatalf("the move with no room left: %+v, %v", full, err)
	}
	storageSameIdRequire(t, test.destination, "a.txt", "the phone's")
	test.destinationClient.SetWritePlanHook(nil)
	done, err := engine.Resolve(t.Context(), test.migrationId, test.repos[0].RepoId, SidecarMigrationRetry, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || len(done.Clashes) != 0 {
		t.Fatalf("the retry: %+v, %v", done, err)
	}
	storageResumeTestRequire(t, test.destination, map[string]string{"a.txt": "the phone's", "z-last.txt": "the phone's"})
}

// Two saved passwords and the forwarding address that a paused mail merge had created, removed in the destination before
// the resume, one of the passwords erased, stay removed, and so does one removed there before the merge began: nothing is
// created where a file ever stood.
func TestStorageMigrateMergeMailResumeLeavesRemovedFiles(t *testing.T) {
	const saved, before, erased = "vault/aa/entry-one", "vault/bb/entry-two", "vault/cc/entry-three"
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	test.destination.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	test.write(test.destination, before, []byte("the source's"))
	test.write(test.destination, before, nil)
	test.destination.test.clock.advance(time.Second)
	test.destination.server.know(saved, erased, MailForwardPath)
	test.args.BeganMillis = test.args.Destination.Client().clock.Now().UnixMilli()
	destination := &mailMergeEvsDestination{
		repo: test.destination.repo, store: newMailEvsStore(test.destination.repo, nil, nil), settings: DefaultMailStoreSettings(),
	}
	for _, path := range []string{saved, erased, MailForwardPath} {
		if created, err := destination.Create(t.Context(), path, bytes.NewReader([]byte("the source's"))); err != nil || !created {
			t.Fatalf("%s in the first run: %t, %v", path, created, err)
		}
		if path == erased {
			history, err := test.destination.repo.History(t.Context(), &EvsReadArgs{Path: path})
			if err != nil || len(history.Versions) != 1 || len(history.Versions[0].SlotIds) != 1 {
				t.Fatalf("%s before its erasure: %+v, %v", path, history, err)
			}
			evsTestEraseJudged(t, EvsErasedKey{SlotId: history.Versions[0].SlotIds[0]})
			test.destination.world.eraseSlotKey(t, history.Versions[0].SlotIds[0])
		}
		test.write(test.destination, path, nil)
	}
	for path, want := range map[string]bool{saved: false, erased: false, MailForwardPath: false, before: false} {
		if created, err := destination.Create(t.Context(), path, bytes.NewReader([]byte("the source's"))); err != nil || created != want {
			t.Errorf("%s in the resume: %t, %v", path, created, err)
		}
		// by the mailbox's own device: any other's read needs a receipt first (§16.8)
		content := &bytes.Buffer{}
		_, err := test.destination.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path, Fresh: true}, content)
		if want && (err != nil || content.String() != "the source's") || !want && !errors.Is(err, ErrEvsPathAbsent) {
			t.Errorf("%s after the resume reads %q, %v", path, content, err)
		}
	}
}
