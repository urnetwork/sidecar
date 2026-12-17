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
