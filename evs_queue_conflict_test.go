//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The choice between two versions of a file changed on both sides (evs_queue_conflict.go, storage_conflicts.go and the
// daemon's methods), on evs_queue_test.go's writer D, its holder and another device P.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// D's change of path, made while the holder was away, meets P's: the row the person chooses on.
func (self *evsQueueTestWriter) unsettled(t *testing.T, phone *evsTestWriter, path string, mine []byte, theirs []byte) *EvsUnsettledChange {
	t.Helper()
	self.commit(t, path, []byte("before"))
	self.holder.goAway()
	waiting := self.test.client.QueueCount()
	self.queue(t, path, mine, waiting+1, nil)
	if _, err := phone.write(t, path, theirs); err != nil {
		t.Fatal(err)
	}
	self.holder.comeBack()
	if err := self.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	return self.requireUnsettled(t, path)
}

// The row of path, which must be there with the store's version read.
func (self *evsQueueTestWriter) requireUnsettled(t *testing.T, path string) *EvsUnsettledChange {
	t.Helper()
	changes, err := self.test.client.UnsettledChanges(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if change.Path == path {
			if change.Theirs == nil || change.TheirsErr != nil {
				t.Fatalf("the store's version of %s: %v", path, change.TheirsErr)
			}
			return change
		}
	}
	t.Fatalf("%s isn't among the %d to choose on", path, len(changes))
	return nil
}

// Requires that count files wait for a choice, as the storage status counts them.
func (self *evsQueueTestWriter) requireConflicts(t *testing.T, count int) {
	t.Helper()
	state := &SidecarStorageState{}
	self.test.client.fillQueueStatus(state)
	if state.Conflicts != count {
		t.Fatalf("the storage status counts %d conflicts, not %d", state.Conflicts, count)
	}
}

// The content of one version of change.
func (self *evsQueueTestWriter) version(t *testing.T, change *EvsUnsettledChange, side string) string {
	t.Helper()
	out := &bytes.Buffer{}
	if err := self.test.client.ReadUnsettledChange(t.Context(), change.QueueId, side, change.Theirs.Version, 0, out); err != nil {
		t.Fatalf("%s of %s: %v", side, change.Path, err)
	}
	return out.String()
}

// Two changes made one on the other are one file to choose on, with the later content. Both versions read, past a restart
// and past QueueOutcomeKeep, and mine lands over theirs, which stays in the history; then nothing is left here.
func TestEvsConflictKeepsBothVersionsAndTakesMine(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	writer.commit(t, "notes.txt", []byte("before"))
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("mine, first"), 1, nil)
	laterId := writer.queue(t, "notes.txt", []byte("mine, later"), 2, nil)
	if _, err := phone.write(t, "notes.txt", []byte("theirs")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireConflicts(t, 1)
	writer.restart(t)
	writer.requireConflicts(t, 1)
	change := writer.requireUnsettled(t, "notes.txt")
	if change.Reason != EvsUnsettledReasonChanged || !slices.Equal(change.Choices, []string{EvsConflictMine, EvsConflictTheirs, EvsConflictBoth}) {
		t.Fatalf("why it is here, and the choices: %s, %v", change.Reason, change.Choices)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictDelete, nil); !errors.Is(err, ErrEvsUnsettledChoice) {
		t.Fatalf("a file with two versions deleted: %v", err)
	}
	if change.QueueId != laterId || change.Size != int64(len("mine, later")) || change.Removed || change.Theirs.Removed ||
		change.Theirs.SignerSidecarId == (Id{}) || change.Theirs.Version == 0 {
		t.Fatalf("the row: %+v, %+v", change, change.Theirs)
	}
	if mine, theirs := writer.version(t, change, EvsConflictMine), writer.version(t, change, EvsConflictTheirs); mine != "mine, later" || theirs != "theirs" {
		t.Fatalf("mine reads %q, theirs %q", mine, theirs)
	}

	settled, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictMine, &change.Theirs.Version)
	if err != nil || settled.Path != "notes.txt" || settled.Queued != nil {
		t.Fatalf("mine: %+v, %v", settled, err)
	}
	info := writer.requireRead(t, "notes.txt", []byte("mine, later"))
	if info.Version <= change.Theirs.Version {
		t.Fatalf("mine landed at version %d, theirs was %d", info.Version, change.Theirs.Version)
	}
	writer.requireConflicts(t, 0)
	if usage, err := writer.test.client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("content kept after the choice: %+v, %v", usage, err)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictTheirs, nil); !errors.Is(err, ErrEvsUnsettledGone) {
		t.Fatalf("a second choice: %v", err)
	}
}

// What was written here outlives the time an outcome is kept, and a choice that a kill cut short is finished at the next
// start.
func TestEvsConflictOutlivesTheOutcomesTime(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	change := writer.unsettled(t, phone, "week.txt", []byte("mine"), []byte("theirs"))
	writer.test.clock.advance(writer.test.client.settings.QueueOutcomeKeep + time.Hour)
	writer.restart(t)
	writer.requireConflicts(t, 1)
	if mine := writer.version(t, change, EvsConflictMine); mine != "mine" {
		t.Fatalf("after its week mine reads %q", mine)
	}

	// killed once the choice was written and before the content went
	queue := writer.test.client.writeQueue()
	record, err := queue.unsettledRecord(change.QueueId)
	if err != nil {
		t.Fatal(err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	record.Settled = true
	if err := queue.writeRecord(store, record); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	writer.requireConflicts(t, 0)
	writer.requireContentGone(t, "a settled change", change.QueueId, record.Writes[0].Content)
}

// A choice is made on the version the person was shown: once the file moved past it, neither mine nor theirs is done, and
// nothing here is lost.
func TestEvsConflictRefusesAChoiceOnAnOlderVersion(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	shown := writer.unsettled(t, phone, "moved.txt", []byte("mine"), []byte("theirs"))
	if _, err := phone.write(t, "moved.txt", []byte("theirs, later")); err != nil {
		t.Fatal(err)
	}
	for _, take := range []string{EvsConflictMine, EvsConflictTheirs} {
		if _, err := writer.test.client.SettleChange(t.Context(), shown.QueueId, take, &shown.Theirs.Version); !errors.Is(err, ErrEvsUnsettledMoved) {
			t.Fatalf("%s on an older version: %v", take, err)
		}
	}
	if _, err := writer.test.client.SettleChange(t.Context(), shown.QueueId, EvsConflictMine, nil); !errors.Is(err, ErrEvsUnsettledChoice) {
		t.Fatalf("mine over a version nobody saw: %v", err)
	}
	writer.requireRead(t, "moved.txt", []byte("theirs, later"))
	change := writer.requireUnsettled(t, "moved.txt")
	if mine, theirs := writer.version(t, change, EvsConflictMine), writer.version(t, change, EvsConflictTheirs); mine != "mine" || theirs != "theirs, later" {
		t.Fatalf("mine reads %q, theirs %q", mine, theirs)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictTheirs, &change.Theirs.Version); err != nil {
		t.Fatal(err)
	}
	writer.requireConflicts(t, 0)
	writer.requireRead(t, "moved.txt", []byte("theirs, later"))
}

// Both keeps theirs where it is and writes mine beside it, under a name no file has.
func TestEvsConflictKeepsBothAsACopy(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	for _, path := range []string{"docs/plan (copy).md", "docs/plan (copy 2).md"} {
		writer.server.know(path)
	}
	writer.commit(t, "docs/plan (copy).md", []byte("another file"))
	change := writer.unsettled(t, phone, "docs/plan.md", []byte("mine"), []byte("theirs"))
	settled, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictBoth, &change.Theirs.Version)
	if err != nil || settled.Path != "docs/plan (copy 2).md" {
		t.Fatalf("both: %+v, %v", settled, err)
	}
	writer.requireRead(t, "docs/plan.md", []byte("theirs"))
	writer.requireRead(t, "docs/plan (copy).md", []byte("another file"))
	writer.requireRead(t, "docs/plan (copy 2).md", []byte("mine"))
	writer.requireConflicts(t, 0)
}

// With the holder away the row says so, mine and a look at the other version wait, and dropping mine unseen is the one
// choice left.
func TestEvsConflictWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	shown := writer.unsettled(t, phone, "away.txt", []byte("mine"), []byte("theirs"))
	writer.holder.goAway()
	changes, err := writer.test.client.UnsettledChanges(t.Context())
	if err != nil || len(changes) != 1 || changes[0].Theirs != nil {
		t.Fatalf("with the holder away: %+v, %v", changes, err)
	}
	if choices := changes[0].Choices; !slices.Equal(choices, []string{EvsConflictTheirs, EvsConflictBoth}) {
		t.Fatalf("the choices over a version nobody saw: %v", choices)
	}
	if _, away := EvsHolderOfflineOf(changes[0].TheirsErr); !away {
		t.Fatalf("why the other version isn't there: %v", changes[0].TheirsErr)
	}
	if mine := writer.version(t, shown, EvsConflictMine); mine != "mine" {
		t.Fatalf("mine reads %q", mine)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), shown.QueueId, EvsConflictTheirs, &shown.Theirs.Version); err == nil {
		t.Fatal("theirs taken by a version nobody could check")
	}
	writer.requireConflicts(t, 1)
	if _, err := writer.test.client.SettleChange(t.Context(), shown.QueueId, EvsConflictTheirs, nil); err != nil {
		t.Fatal(err)
	}
	writer.requireConflicts(t, 0)
}

// A file deleted here and changed there is a choice; deleted on both sides it is none.
func TestEvsConflictOfADeletedFile(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	change := writer.unsettled(t, phone, "deleted.txt", nil, []byte("theirs"))
	if !change.Removed || !slices.Equal(change.Choices, []string{EvsConflictMine, EvsConflictTheirs}) {
		t.Fatalf("the row: %+v", change)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictBoth, &change.Theirs.Version); !errors.Is(err, ErrEvsUnsettledRemoved) {
		t.Fatalf("a copy of a deletion: %v", err)
	}
	if _, err := writer.test.client.SettleChange(t.Context(), change.QueueId, EvsConflictMine, &change.Theirs.Version); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.read(t, "deleted.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("after the deletion was taken: %v", err)
	}

	writer.commit(t, "both.txt", []byte("before"))
	writer.holder.goAway()
	writer.queue(t, "both.txt", nil, 1, nil)
	if _, err := phone.repo.Write(t.Context(), &EvsWriteArgs{Path: "both.txt", Remove: true}); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if changes, err := writer.test.client.UnsettledChanges(t.Context()); err != nil || len(changes) != 0 {
		t.Fatalf("deleted on both sides: %+v, %v", changes, err)
	}
	writer.requireConflicts(t, 0)
}

// D writes path twice with the holder away, the later on the earlier, and the store refuses the earlier for good with code:
// one row stands for both.
func (self *evsQueueTestWriter) refused(t *testing.T, path string, status int, code protocol.EvsRefusalCode) *EvsUnsettledChange {
	t.Helper()
	self.commit(t, "seed "+path, []byte("seed"))
	self.holder.goAway()
	self.queue(t, path, []byte("first"), 1, nil)
	laterId := self.queue(t, path, []byte("mine"), 2, nil)
	self.holder.comeBack()
	func() {
		self.server.stateLock.Lock()
		defer self.server.stateLock.Unlock()
		self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: code}})
	}()
	if err := self.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	changes, err := self.test.client.UnsettledChanges(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if change.Path == path {
			if change.QueueId != laterId {
				t.Fatalf("%s's row is of the earlier change", path)
			}
			return change
		}
	}
	t.Fatalf("%s isn't among the %d to decide on", path, len(changes))
	return nil
}

// A change the store refuses for good stays, with why, past a restart and the time an outcome is kept, also once the
// repository is gone from this device's settings. It can be read, sent again and deleted and nothing else.
func TestEvsRefusedChangeStaysUntilDeleted(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	change := writer.refused(t, "share/plan.md", http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED)
	if change.Reason != EvsUnsettledReasonRepositoryGone || change.Code != "REPO_DELETED" || change.Theirs != nil || change.TheirsErr != nil ||
		change.Size != int64(len("mine")) || !slices.Equal(change.Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
		t.Fatalf("the row: %+v", change)
	}
	writer.requireConflicts(t, 1)
	writer.test.clock.advance(writer.test.client.settings.QueueOutcomeKeep + time.Hour)
	writer.restart(t)
	writer.requireConflicts(t, 1)
	client := writer.test.client

	func() {
		repo := writer.world.config.repo
		writer.world.config.repo = nil
		defer func() { writer.world.config.repo = repo }()
		changes, err := client.UnsettledChanges(t.Context())
		if err != nil || len(changes) != 1 || changes[0].Reason != EvsUnsettledReasonRepositoryGone {
			t.Fatalf("with the share ended: %+v, %v", changes, err)
		}
		out := &bytes.Buffer{}
		if err := client.ReadUnsettledChange(t.Context(), change.QueueId, EvsConflictMine, 0, 0, out); err != nil || out.String() != "mine" {
			t.Fatalf("with the share ended it reads %q, %v", out.String(), err)
		}
	}()
	version := uint64(0)
	for _, take := range []string{EvsConflictMine, EvsConflictTheirs, EvsConflictBoth} {
		if _, err := client.SettleChange(t.Context(), change.QueueId, take, &version); !errors.Is(err, ErrEvsUnsettledChoice) {
			t.Fatalf("%s for a refused change: %v", take, err)
		}
	}
	if err := client.ReadUnsettledChange(t.Context(), change.QueueId, EvsConflictTheirs, 1, 0, &bytes.Buffer{}); !errors.Is(err, ErrEvsUnsettledChoice) {
		t.Fatalf("the other version of a refused change: %v", err)
	}
	posted := writer.holder.pushCount()
	if _, err := client.SettleChange(t.Context(), change.QueueId, EvsConflictDelete, nil); err != nil {
		t.Fatal(err)
	}
	writer.requireConflicts(t, 0)
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("content kept after the deletion: %+v, %v", usage, err)
	}
	if writer.holder.pushCount() != posted {
		t.Fatal("a deletion here was sent to the store")
	}
	if status, err := client.QueueStatus(); err != nil || status.Refused != 0 || status.Conflicts != 0 {
		t.Fatalf("the queue's status: %+v, %v", status, err)
	}
}

// A kill between a refusal's outcome and the removal of the waiting change: the next start finishes it, and what was written
// is still there to decide on.
func TestEvsRefusedChangeStaysPastAKillAsItEnds(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	queueId := writer.queue(t, "share/plan.md", []byte("mine"), 1, nil)
	queue := writer.test.client.writeQueue()
	record, err := queue.oldest(nil)
	if err != nil || record == nil || record.QueueId != queueId {
		t.Fatalf("the change: %+v, %v", record, err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	record.State, record.Code, record.EndedMs = EvsQueueRefused, "SCOPE", writer.test.clock.Now().UnixMilli()
	record.Kept = evsQueueKeepsFile(writer.repo, record)
	if err := queue.writeRecord(store, record); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	client := writer.test.client
	changes, err := client.UnsettledChanges(t.Context())
	if err != nil || len(changes) != 1 || changes[0].QueueId != queueId || client.QueueCount() != 0 {
		t.Fatalf("after the kill: %+v, %d waiting, %v", changes, client.QueueCount(), err)
	}
	writer.requireConflicts(t, 1)
	out := &bytes.Buffer{}
	if err := client.ReadUnsettledChange(t.Context(), queueId, EvsConflictMine, 0, 0, out); err != nil || out.String() != "mine" {
		t.Fatalf("after the kill it reads %q, %v", out.String(), err)
	}
}

// Why a change was refused, by the store's code, and by this device's settings where they say that it may not write there.
func TestEvsRefusedChangeSaysWhy(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	reasonOf := func(code string) string {
		return writer.test.client.unsettledReason(&evsQueueRecord{State: EvsQueueRefused, Code: code, RepoId: writer.world.repoId})
	}
	for code, reason := range map[string]string{
		"SCOPE": EvsUnsettledReasonNotAllowed, "REPO_DELETED": EvsUnsettledReasonRepositoryGone, "QUOTA_LIMIT": EvsUnsettledReasonNoRoom,
		EvsQueueCodeInvalid: EvsUnsettledReasonNotStorable, EvsQueueCodeFailed: EvsUnsettledReasonFailed, "VERSIONING": EvsUnsettledReasonRefused,
	} {
		if got := reasonOf(code); got != reason {
			t.Errorf("%s: %s, not %s", code, got, reason)
		}
	}
	writers := writer.world.config.writers
	writer.world.config.writers = nil
	defer func() { writer.world.config.writers = writers }()
	if got := reasonOf(EvsQueueCodeFailed); got != EvsUnsettledReasonNotAllowed {
		t.Errorf("a device that may not write there any more: %s", got)
	}
}

// Sidecar's own writers read their conflicts themselves: nothing of theirs waits for a person.
func TestEvsConflictIsKeptForPeoplesFilesAlone(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	record := func(path string) *evsQueueRecord {
		return &evsQueueRecord{Kind: EvsQueueKindFile, Writes: []*evsQueueWrite{{Path: path}}}
	}
	if !evsQueueKeepsFile(writer.repo, record("a.txt")) {
		t.Fatal("a person's file isn't kept")
	}
	if evsQueueKeepsFile(writer.repo, record(string(evsReservedIndexDirectory)+"/a")) {
		t.Fatal("an index file is kept")
	}
	if evsQueueKeepsFile(writer.repo, &evsQueueRecord{Kind: EvsQueueKindDeposit}) {
		t.Fatal("a deposit is kept")
	}
	kind := writer.world.config.repo.Kind
	defer func() { writer.world.config.repo.Kind = kind }()
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	if evsQueueKeepsFile(writer.repo, record("a.txt")) {
		t.Fatal("a mailbox's file is kept")
	}
}

// Two versions as files for a page that has no folder: a name for each, and what it says. The first that fails ends it.
func TestCopyStorageConflict(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	change := writer.unsettled(t, phone, "docs/plan.md", []byte("mine"), []byte("theirs"))
	instance, enrollment := newTestEnrolledInstance(t)
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	if _, err := running.AddComponent(newEvsTestComponent(writer.test.client)); err != nil {
		t.Fatal(err)
	}
	copied := []string{}
	err := running.CopyStorageConflict(t.Context(), change.QueueId, func(name string, content func(out io.Writer) error) error {
		if !strings.HasPrefix(name, "plan (") || !strings.HasSuffix(name, ").md") {
			t.Errorf("a version is called %q", name)
		}
		out := &bytes.Buffer{}
		err := content(out)
		copied = append(copied, out.String())
		return err
	})
	if err != nil || !slices.Equal(copied, []string{"mine", "theirs"}) {
		t.Fatalf("copied %q, %v", copied, err)
	}
	if count, unread := running.UnsavedChangeCount(); count != 1 || unread {
		t.Fatalf("a sign-out would lose %d changes, unread %v", count, unread)
	}
	full, count := errors.New("the page has no room"), 0
	err = running.CopyStorageConflict(t.Context(), change.QueueId, func(name string, content func(out io.Writer) error) error {
		count += 1
		return full
	})
	if !errors.Is(err, full) || count != 1 {
		t.Fatalf("after %d copies: %v", count, err)
	}
	var refused *StorageRefusalError
	if err := running.CopyStorageConflict(t.Context(), NewId(), nil); !errors.As(err, &refused) || refused.Code != StorageRefusalConflictSettled {
		t.Fatalf("a copy of nothing: %v", err)
	}
}

// The daemon's three methods on a running Sidecar whose evs client met the conflict: the row, both versions as files that
// replace none, and the choice, which only a confirmed call makes.
func TestDaemonStorageConflicts(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	change := writer.unsettled(t, phone, "docs/plan.md", []byte("mine"), []byte("theirs"))

	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Storage = DefaultSidecarStorageSettings()
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	writer.test.client.args.RegisterStatus = running.RegisterStorageStatusSource
	if _, err := running.AddComponent(newEvsTestComponent(writer.test.client)); err != nil {
		t.Fatal(err)
	}
	if state := NewDaemonStorageState(running.StorageStatus()); state.Conflicts != 1 {
		t.Fatalf("storage.status counts %d conflicts", state.Conflicts)
	}

	methods := daemonStorageMethodsByName(newDispatchTestDaemon(t))
	call := func(name string, params *DaemonStorageConflictParams, confirmed bool) (*DaemonStorageConflictsReply, error) {
		t.Helper()
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		result, err := methods[name].Handler(context.Background(), &DaemonCall{
			Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: running, Confirmed: confirmed,
		})
		if err != nil {
			return nil, err
		}
		return result.(*DaemonStorageConflictsReply), nil
	}
	for name, confirm := range map[string]bool{
		DaemonMethodStorageConflicts: false, DaemonMethodStorageConflictsSave: false, DaemonMethodStorageConflictsTake: true,
	} {
		if method := methods[name]; method == nil || method.Confirm != confirm || !method.Network {
			t.Errorf("%s: %+v", name, method)
		}
	}

	reply, err := call(DaemonMethodStorageConflicts, &DaemonStorageConflictParams{}, false)
	if err != nil || len(reply.Conflicts) != 1 {
		t.Fatalf("the list: %+v, %v", reply, err)
	}
	row := reply.Conflicts[0]
	if row.QueueId != change.QueueId || row.Path != "docs/plan.md" || row.ByteCount != 4 || row.Theirs == nil || row.Theirs.Version != change.Theirs.Version ||
		row.Theirs.SignerSidecarId == nil || row.Theirs.TimeMs == 0 {
		t.Fatalf("the row: %+v, %+v", row, row.Theirs)
	}

	directory := t.TempDir()
	for round := range 2 {
		reply, err = call(DaemonMethodStorageConflictsSave, &DaemonStorageConflictParams{QueueId: row.QueueId, Dir: directory}, false)
		if err != nil || reply.Refusal != nil || len(reply.Files) != 2 {
			t.Fatalf("save %d: %+v, %v", round, reply, err)
		}
		for index, want := range []string{"mine", "theirs"} {
			name := filepath.Base(reply.Files[index])
			if content, err := os.ReadFile(reply.Files[index]); err != nil || string(content) != want ||
				!strings.HasPrefix(name, "plan (") || !strings.HasSuffix(name, ").md") || filepath.Dir(reply.Files[index]) != directory {
				t.Fatalf("%s holds %q, %v", name, content, err)
			}
		}
	}
	if files, err := os.ReadDir(directory); err != nil || len(files) != 4 {
		t.Fatalf("a second save replaced a file: %d, %v", len(files), err)
	}
	if row.Reason != EvsUnsettledReasonChanged || len(row.Choices) != 3 {
		t.Fatalf("why it is here, and the choices: %s, %v", row.Reason, row.Choices)
	}
	reply, err = call(DaemonMethodStorageConflictsSave, &DaemonStorageConflictParams{QueueId: row.QueueId, Dir: filepath.Join(directory, "none")}, false)
	if err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalFolder {
		t.Fatalf("no folder: %+v, %v", reply, err)
	}
	if _, err := call(DaemonMethodStorageConflictsSave, &DaemonStorageConflictParams{QueueId: row.QueueId, Dir: "here"}, false); !errors.Is(err, errDaemonStorageParams) {
		t.Fatalf("a relative folder: %v", err)
	}

	take := &DaemonStorageConflictParams{QueueId: row.QueueId, Take: EvsConflictTheirs, Version: &row.Theirs.Version}
	if _, err := call(DaemonMethodStorageConflictsTake, take, false); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("an unconfirmed choice: %v", err)
	}
	older := row.Theirs.Version - 1
	reply, err = call(DaemonMethodStorageConflictsTake, &DaemonStorageConflictParams{QueueId: row.QueueId, Take: EvsConflictTheirs, Version: &older}, true)
	if err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalConflictMoved {
		t.Fatalf("a choice on another version: %+v, %v", reply, err)
	}
	if reply, err = call(DaemonMethodStorageConflictsTake, take, true); err != nil || reply.Refusal != nil || reply.Path != "" {
		t.Fatalf("theirs: %+v, %v", reply, err)
	}
	if reply, err = call(DaemonMethodStorageConflictsTake, take, true); err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalConflictSettled {
		t.Fatalf("theirs again: %+v, %v", reply, err)
	}
	if state := running.StorageStatus(); state.Conflicts != 0 {
		t.Fatalf("after the choice the status counts %d", state.Conflicts)
	}
	writer.requireRead(t, "docs/plan.md", []byte("theirs"))

	// a refused change has one version to save, and goes by a confirmed deletion alone
	refused := writer.refused(t, "docs/late.md", http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	reply, err = call(DaemonMethodStorageConflicts, &DaemonStorageConflictParams{}, false)
	if err != nil || len(reply.Conflicts) != 1 || reply.Conflicts[0].Reason != EvsUnsettledReasonNotAllowed || reply.Conflicts[0].Code != "SCOPE" ||
		reply.Conflicts[0].Theirs != nil || reply.Conflicts[0].HolderOffline || reply.Conflicts[0].Kind != EvsUnsettledKindFile || !reply.Conflicts[0].Readable ||
		!slices.Equal(reply.Conflicts[0].Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
		t.Fatalf("the refused row: %+v, %v", reply, err)
	}
	if reply, err = call(DaemonMethodStorageConflictsSave, &DaemonStorageConflictParams{QueueId: refused.QueueId, Dir: directory}, false); err != nil || len(reply.Files) != 1 {
		t.Fatalf("the refused change saved: %+v, %v", reply, err)
	}
	if content, err := os.ReadFile(reply.Files[0]); err != nil || string(content) != "mine" {
		t.Fatalf("the refused change's file holds %q, %v", content, err)
	}
	remove := &DaemonStorageConflictParams{QueueId: refused.QueueId, Take: EvsConflictDelete}
	if _, err := call(DaemonMethodStorageConflictsTake, remove, false); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("an unconfirmed deletion: %v", err)
	}
	if reply, err = call(DaemonMethodStorageConflictsTake, remove, true); err != nil || reply.Refusal != nil {
		t.Fatalf("the deletion: %+v, %v", reply, err)
	}
	if state := running.StorageStatus(); state.Conflicts != 0 {
		t.Fatalf("after the deletion the status counts %d", state.Conflicts)
	}
}
