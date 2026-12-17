//go:build !ios_extension && !sidecar_http

// THR-13's record (INTEGRATION.md §11.3.24; DESIGN-COMPUTE §36.5, §36.18): a thread is record kind 61 in the member's
// own vault stream, its versions each naming the one before and the newest holding on every device; it is sealed on
// the device, so the stream holds no title, why or path in the clear; it never spools; and a device that is no member's
// consented one writes none.

package sidecar_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func testThreadStore(t *testing.T, record *sidecar.SidecarRecord) *sidecar.ThreadStore {
	t.Helper()
	store, err := sidecar.NewThreadStore(record, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestThreadRecordIsKind61SealedInTheMembersVault(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	firstRecord, secondRecord := first.open(), second.open()
	firstStore, secondStore := testThreadStore(t, firstRecord), testThreadStore(t, secondRecord)
	oid := sidecar.EvsGitOid{7}
	marker := "fix-login-secret-marker-title"
	thread := &sidecar.Thread{
		Kind: sidecar.ThreadKindWork, What: sidecar.ThreadWhatUnmerged, Title: marker + ": 3 commits not in main",
		Why: "why-marker-text", Next: "merge fix-login into main",
		Where:  sidecar.ThreadWhere{Repository: "/example/path-marker", Branch: "fix-login", Paths: []string{"path-marker.go"}, Oid: &oid, Count: 3},
		Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceFolder, Folder: "/example"},
	}
	filed, err := firstStore.File(t.Context(), &sidecar.ThreadFileArgs{Thread: thread})
	if err != nil || !filed.Opened {
		t.Fatalf("%+v, %v", filed, err)
	}
	if err := firstRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	// the other device reads it, and its change is the newest version on both
	held, err := secondStore.Get(t.Context(), filed.Version.Thread.Id)
	if err != nil || held.Thread.Title != thread.Title || held.Pending {
		t.Fatalf("the second device's read: %+v, %v", held, err)
	}
	changed, err := secondStore.Change(t.Context(), held.Thread.Id, sidecar.RecordSourceObserved, func(thread *sidecar.Thread) error {
		thread.Where.Count = 4
		return nil
	})
	if err != nil || changed.Replaces == nil || *changed.Replaces != held.EntryId {
		t.Fatalf("the change: %+v, %v", changed, err)
	}
	if err := secondRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	newest, err := firstStore.Get(t.Context(), filed.Version.Thread.Id)
	if err != nil || newest.Thread.Where.Count != 4 || newest.EntryId != changed.EntryId {
		t.Fatalf("the newest version on the first device: %+v, %v", newest, err)
	}
	// kind 61, sealed: the stored entries hold no word of it in the clear, and their bodies open to ThreadBody
	for _, device := range []*testRecordDevice{first, second} {
		stored := world.storedEntries(device.sidecarId)
		if len(stored) == 0 {
			t.Fatal("no entry stored")
		}
		for _, item := range stored {
			if sidecar.RecordKind(item.header.GetKind()) != sidecar.RecordKindThread {
				continue
			}
			encoded, err := proto.Marshal(item.entry)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{marker, "why-marker-text", "path-marker", "fix-login"} {
				if bytes.Contains(encoded, []byte(word)) {
					t.Fatalf("the stored entry holds %q in the clear", word)
				}
			}
			body := &protocol.ThreadBody{}
			if err := proto.Unmarshal(item.body, body); err != nil || !bytes.Equal(body.GetThreadId(), filed.Version.Thread.Id[:]) {
				t.Fatalf("the opened body: %v", err)
			}
		}
	}
}

func TestThreadRecordRefusesADeviceThatIsNoConsentedMembers(t *testing.T) {
	world := newTestRecordWorld(t)
	store := testThreadStore(t, world.device(false).open())
	thread := &sidecar.Thread{Kind: sidecar.ThreadKindQuestion, What: sidecar.ThreadWhatProse, Title: "Should I merge it?"}
	if _, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Thread: thread}); !errors.Is(err, sidecar.ErrThreadVaultUnavailable) {
		t.Fatalf("a device that deposits wrote a thread: %v", err)
	}
	if _, err := sidecar.NewThreadStore(nil, nil, nil); !errors.Is(err, sidecar.ErrThreadVaultUnavailable) {
		t.Fatalf("no record: %v", err)
	}
}

func TestThreadRecordNeverSpools(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	store := testThreadStore(t, device.open())
	device.setLocked(true)
	thread := &sidecar.Thread{Kind: sidecar.ThreadKindQuestion, What: sidecar.ThreadWhatProse, Title: "Should I merge it?"}
	if filed, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Thread: thread}); filed != nil || !errors.Is(err, sidecar.ErrThreadVaultUnavailable) {
		t.Fatalf("a locked device's thread: %+v, %v", filed, err)
	}
}

// The values kind 61's uint32 fields carry, as QD-1922 numbered them and QD-1929 added evidence 12 (cleared): a sealed
// version keeps them, so none may move.
func TestThreadBodyValuesKeepTheirNumbers(t *testing.T) {
	type pin struct {
		name  string
		value uint32
		want  uint32
	}
	for _, each := range []pin{
		{"kind question", uint32(sidecar.ThreadKindQuestion), 1}, {"kind work", uint32(sidecar.ThreadKindWork), 2},
		{"kind problem", uint32(sidecar.ThreadKindProblem), 3}, {"kind draft", uint32(sidecar.ThreadKindDraft), 4},
		{"what asked", uint32(sidecar.ThreadWhatAsked), 1}, {"what prose", uint32(sidecar.ThreadWhatProse), 2},
		{"what ask", uint32(sidecar.ThreadWhatAsk), 3}, {"what redacted", uint32(sidecar.ThreadWhatRedacted), 4},
		{"what uncommitted", uint32(sidecar.ThreadWhatUncommitted), 10},
		{"what unpushed", uint32(sidecar.ThreadWhatUnpushed), 11},
		{"what unmerged", uint32(sidecar.ThreadWhatUnmerged), 12},
		{"what worktree", uint32(sidecar.ThreadWhatWorktree), 13}, {"what stash", uint32(sidecar.ThreadWhatStash), 14},
		{"what pull request", uint32(sidecar.ThreadWhatPullRequest), 15},
		{"what unreadable", uint32(sidecar.ThreadWhatUnreadable), 16},
		{"what later list", uint32(sidecar.ThreadWhatLaterList), 20},
		{"what parked call", uint32(sidecar.ThreadWhatParkedCall), 21},
		{"what job result", uint32(sidecar.ThreadWhatJobResult), 22},
		{"what checkpoint", uint32(sidecar.ThreadWhatCheckpoint), 23},
		{"what child branch", uint32(sidecar.ThreadWhatChildBranch), 24},
		{"what workspace", uint32(sidecar.ThreadWhatWorkspace), 25},
		{"source run", uint32(sidecar.ThreadSourceRun), 1}, {"source session", uint32(sidecar.ThreadSourceSession), 2},
		{"source folder", uint32(sidecar.ThreadSourceFolder), 3},
		{"state open", uint32(sidecar.ThreadStateOpen), 1}, {"state finishing", uint32(sidecar.ThreadStateFinishing), 2},
		{"state finished", uint32(sidecar.ThreadStateFinished), 3}, {"state dropped", uint32(sidecar.ThreadStateDropped), 4},
		{"state gone unmerged", uint32(sidecar.ThreadStateGoneUnmerged), 5},
		{"by person", uint32(sidecar.ThreadCloserPerson), 1}, {"by agent", uint32(sidecar.ThreadCloserAgent), 2},
		{"by evidence", uint32(sidecar.ThreadCloserEvidence), 3},
		{"by someone else", uint32(sidecar.ThreadCloserSomeoneElse), 4}, {"by bot", uint32(sidecar.ThreadCloserBot), 5},
		{"by unknown", uint32(sidecar.ThreadCloserUnknown), 6},
		{"evidence answer", uint32(sidecar.ThreadEvidenceAnswer), 1},
		{"evidence withdrawn", uint32(sidecar.ThreadEvidenceWithdrawn), 2},
		{"evidence next message", uint32(sidecar.ThreadEvidenceNextMessage), 3},
		{"evidence reachable", uint32(sidecar.ThreadEvidenceReachable), 4},
		{"evidence merged pull request", uint32(sidecar.ThreadEvidenceMergedPullRequest), 5},
		{"evidence patch ids", uint32(sidecar.ThreadEvidencePatchIds), 6},
		{"evidence diff patch id", uint32(sidecar.ThreadEvidenceDiffPatchId), 7},
		{"evidence pushed", uint32(sidecar.ThreadEvidencePushed), 8},
		{"evidence settled", uint32(sidecar.ThreadEvidenceSettled), 9},
		{"evidence dropped", uint32(sidecar.ThreadEvidenceDropped), 10},
		{"evidence finished", uint32(sidecar.ThreadEvidenceFinished), 11},
		{"evidence cleared", uint32(sidecar.ThreadEvidenceCleared), 12},
		{"waits on person", uint32(sidecar.ThreadWaitsOnPerson), 1},
		{"waits on reviewer", uint32(sidecar.ThreadWaitsOnReviewer), 2},
		{"waits on ci", uint32(sidecar.ThreadWaitsOnCi), 3}, {"waits on upstream", uint32(sidecar.ThreadWaitsOnUpstream), 4},
	} {
		if each.value != each.want {
			t.Errorf("%s is %d, want %d", each.name, each.value, each.want)
		}
	}
}
