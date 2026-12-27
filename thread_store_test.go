//go:build !ios_extension && !sidecar_http

// THR-16's record (INTEGRATION.md §11.3.24; DESIGN-COMPUTE §36.5, §36.18): a thread is record kind 61 in the member's
// own vault stream, its versions each naming the one before and the newest holding on every device; it is sealed on
// the device, so the stream holds no title, why or path in the clear; it never spools; and a device that is no member's
// consented one writes none.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Open the device's store over its actual record log.
func testThreadStore(t *testing.T, record *sidecar.SidecarRecord) *sidecar.ThreadStore {
	t.Helper()
	store, err := sidecar.NewThreadStore(record, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Verify membership, sealed storage and cross-device reads of kind 61.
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

// Two of the person's devices may hold different work at the same path. A scan there speaks for its own device alone: it
// closes no thread of the other's, and what it finds is a thread of its own.
func TestThreadsOfTwoDevicesAtOnePath(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true).open(), world.device(true).open()
	laptop, studio := testThreadStore(t, first), testThreadStore(t, second)
	const repository = "/example/app"
	reconcile := func(store *sidecar.ThreadStore, record *sidecar.SidecarRecord, changed bool) *sidecar.ThreadReconcileResult {
		t.Helper()
		scan := &sidecar.ThreadScanResult{Repository: repository, DefaultBranch: "main", Worktrees: map[string]bool{repository: !changed}}
		if changed {
			scan.Findings = []*sidecar.Thread{{Kind: sidecar.ThreadKindWork, What: sidecar.ThreadWhatUncommitted, State: sidecar.ThreadStateOpen, Title: "app: 1 file not committed",
				Where: sidecar.ThreadWhere{Repository: repository, Worktree: repository, Paths: []string{"notes.txt"}, Count: 1}}}
		}
		result, err := sidecar.ThreadReconcile(t.Context(), &sidecar.ThreadReconcileArgs{Store: store, Scan: scan,
			Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceFolder, Folder: "/example"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		return result
	}
	filed := reconcile(laptop, first, true)
	if len(filed.Filed) != 1 || !filed.Filed[0].Opened {
		t.Fatalf("the laptop filed %+v", filed)
	}
	if clean := reconcile(studio, second, false); len(clean.Closed)+len(clean.Gone) != 0 {
		t.Fatalf("the studio's clean folder closed the laptop's thread: %+v", clean)
	}
	own := reconcile(studio, second, true)
	if len(own.Filed) != 1 || !own.Filed[0].Opened || own.Filed[0].Version.Thread.Id == filed.Filed[0].Version.Thread.Id {
		t.Fatalf("the studio's own changes met the laptop's thread: %+v", own)
	}
	if clean := reconcile(laptop, first, false); len(clean.Closed) != 1 || clean.Closed[0].Thread.Id != filed.Filed[0].Version.Thread.Id {
		t.Fatalf("the laptop's clean folder closed %+v, not its own thread", clean)
	}
	if held, err := laptop.Get(t.Context(), own.Filed[0].Version.Thread.Id); err != nil || held.Thread.State != sidecar.ThreadStateOpen {
		t.Fatalf("the studio's thread is %+v, %v", held, err)
	}
}

// A run's end and the person's next message wait for a vault that does not answer once, for RunSyncTimeout, and then
// go by the threads this device holds, filing beside them (D-PAR-10).
func TestThreadRunReadsWhileStoreSlow(t *testing.T) {
	device := newTestRecordWorld(t).device(true)
	record := device.open()
	settings := sidecar.DefaultThreadSettings()
	settings.RunSyncTimeout = time.Millisecond
	store, err := sidecar.NewThreadStore(record, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	question := func(title string) *sidecar.ThreadFileArgs {
		return &sidecar.ThreadFileArgs{Thread: &sidecar.Thread{Kind: sidecar.ThreadKindQuestion, What: sidecar.ThreadWhatProse, Title: title,
			Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceFolder, Folder: "/example"}}}
	}
	if _, err := store.File(t.Context(), question("Should I add the index?")); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the reader takes it from the vault, so the device holds it past this store's own writes
	if held, err := store.List(t.Context()); err != nil || len(held) != 1 {
		t.Fatalf("with the store there: %d threads, %v", len(held), err)
	}
	device.tap.setStalled(true)
	ctx := sidecar.ThreadRunContextForTest(t.Context(), settings)
	if held, err := store.List(ctx); !errors.Is(err, context.DeadlineExceeded) || len(held) != 1 {
		t.Fatalf("with the store slow: %d threads, %v", len(held), err)
	}
	if filed, err := store.File(ctx, question("Should I sort the cards?")); err != nil || !filed.Opened {
		t.Fatalf("a question filed with the store slow: %+v, %v", filed, err)
	}
	if held, _ := store.List(ctx); len(held) != 2 {
		t.Fatalf("the device shows %d threads with the store slow, want both", len(held))
	}
	ended, end := context.WithCancel(ctx)
	end()
	if held, err := store.List(ended); !errors.Is(err, context.Canceled) || held != nil {
		t.Fatalf("a read whose run ended: %d threads, %v", len(held), err)
	}
	device.tap.setStalled(false)
	if held, err := store.List(t.Context()); err != nil || len(held) != 2 {
		t.Fatalf("with the store back: %d threads, %v", len(held), err)
	}
}

// Refuse filing without member consent or a backing record.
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

// A locked device cannot defer a thread write for later delivery.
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
		{name: "kind question", value: uint32(sidecar.ThreadKindQuestion), want: 1}, {name: "kind work", value: uint32(sidecar.ThreadKindWork), want: 2},
		{name: "kind problem", value: uint32(sidecar.ThreadKindProblem), want: 3}, {name: "kind draft reserved", value: uint32(sidecar.ThreadKindDraft), want: 4},
		{name: "what asked", value: uint32(sidecar.ThreadWhatAsked), want: 1}, {name: "what prose", value: uint32(sidecar.ThreadWhatProse), want: 2},
		{name: "what ask", value: uint32(sidecar.ThreadWhatAsk), want: 3}, {name: "what redacted", value: uint32(sidecar.ThreadWhatRedacted), want: 4},
		{name: "what uncommitted", value: uint32(sidecar.ThreadWhatUncommitted), want: 10},
		{name: "what unpushed", value: uint32(sidecar.ThreadWhatUnpushed), want: 11},
		{name: "what unmerged", value: uint32(sidecar.ThreadWhatUnmerged), want: 12},
		{name: "what worktree", value: uint32(sidecar.ThreadWhatWorktree), want: 13}, {name: "what stash", value: uint32(sidecar.ThreadWhatStash), want: 14},
		{name: "what pull request", value: uint32(sidecar.ThreadWhatPullRequest), want: 15},
		{name: "what unreadable", value: uint32(sidecar.ThreadWhatUnreadable), want: 16},
		{name: "what change", value: uint32(sidecar.ThreadWhatChange), want: 17},
		{name: "what later list", value: uint32(sidecar.ThreadWhatLaterList), want: 20},
		{name: "what parked call", value: uint32(sidecar.ThreadWhatParkedCall), want: 21},
		{name: "what job result", value: uint32(sidecar.ThreadWhatJobResult), want: 22},
		{name: "what checkpoint", value: uint32(sidecar.ThreadWhatCheckpoint), want: 23},
		{name: "what child branch", value: uint32(sidecar.ThreadWhatChildBranch), want: 24},
		{name: "what workspace", value: uint32(sidecar.ThreadWhatWorkspace), want: 25},
		{name: "what editor draft", value: uint32(sidecar.ThreadWhatEditorDraft), want: 26},
		{name: "source run", value: uint32(sidecar.ThreadSourceRun), want: 1}, {name: "source session", value: uint32(sidecar.ThreadSourceSession), want: 2},
		{name: "source folder", value: uint32(sidecar.ThreadSourceFolder), want: 3},
		{name: "state open", value: uint32(sidecar.ThreadStateOpen), want: 1}, {name: "state finishing", value: uint32(sidecar.ThreadStateFinishing), want: 2},
		{name: "state finished", value: uint32(sidecar.ThreadStateFinished), want: 3}, {name: "state dropped", value: uint32(sidecar.ThreadStateDropped), want: 4},
		{name: "state gone unmerged", value: uint32(sidecar.ThreadStateGoneUnmerged), want: 5},
		{name: "by person", value: uint32(sidecar.ThreadCloserPerson), want: 1}, {name: "by agent", value: uint32(sidecar.ThreadCloserAgent), want: 2},
		{name: "by evidence", value: uint32(sidecar.ThreadCloserEvidence), want: 3},
		{name: "by someone else", value: uint32(sidecar.ThreadCloserSomeoneElse), want: 4}, {name: "by bot", value: uint32(sidecar.ThreadCloserBot), want: 5},
		{name: "by unknown", value: uint32(sidecar.ThreadCloserUnknown), want: 6},
		{name: "evidence answer", value: uint32(sidecar.ThreadEvidenceAnswer), want: 1},
		{name: "evidence withdrawn", value: uint32(sidecar.ThreadEvidenceWithdrawn), want: 2},
		{name: "evidence next message", value: uint32(sidecar.ThreadEvidenceNextMessage), want: 3},
		{name: "evidence reachable", value: uint32(sidecar.ThreadEvidenceReachable), want: 4},
		{name: "evidence merged pull request", value: uint32(sidecar.ThreadEvidenceMergedPullRequest), want: 5},
		{name: "evidence patch ids", value: uint32(sidecar.ThreadEvidencePatchIds), want: 6},
		{name: "evidence diff patch id", value: uint32(sidecar.ThreadEvidenceDiffPatchId), want: 7},
		{name: "evidence pushed", value: uint32(sidecar.ThreadEvidencePushed), want: 8},
		{name: "evidence settled", value: uint32(sidecar.ThreadEvidenceSettled), want: 9},
		{name: "evidence dropped", value: uint32(sidecar.ThreadEvidenceDropped), want: 10},
		{name: "evidence finished", value: uint32(sidecar.ThreadEvidenceFinished), want: 11},
		{name: "evidence cleared", value: uint32(sidecar.ThreadEvidenceCleared), want: 12},
		{name: "evidence not open", value: uint32(sidecar.ThreadEvidenceNotOpen), want: 13},
		{name: "waits on person", value: uint32(sidecar.ThreadWaitsOnPerson), want: 1},
		{name: "waits on reviewer", value: uint32(sidecar.ThreadWaitsOnReviewer), want: 2},
		{name: "waits on ci", value: uint32(sidecar.ThreadWaitsOnCi), want: 3}, {name: "waits on upstream", value: uint32(sidecar.ThreadWaitsOnUpstream), want: 4},
	} {
		if each.value != each.want {
			t.Errorf("%s is %d, want %d", each.name, each.value, each.want)
		}
	}
}

// A synthetic ur credential in an ask is already marked in the pending version and in
// the thread event. Matching it again keeps its id. A later answer passes the same check.
func TestThreadRecordRedactsBeforeMatchingAndNotifying(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	record := first.open()
	store, reader := testThreadStore(t, record), testThreadStore(t, second.open())
	secret := "ur_sk_0123456789abcdef0123456789abcdef"
	ask := &sidecar.Thread{
		Kind: sidecar.ThreadKindQuestion, What: sidecar.ThreadWhatAsk,
		Title: "Check " + secret, Why: "because " + secret, Next: "rotate " + secret,
		DefaultChoice: "disable " + secret, Where: sidecar.ThreadWhere{Message: "Check " + secret},
	}
	check := func(thread *sidecar.Thread) {
		t.Helper()
		words := []string{thread.Title, thread.Why, thread.Next, thread.DefaultChoice, thread.Where.Message}
		if thread.Close != nil {
			words = append(words, thread.Close.Text)
		}
		for _, word := range words {
			if strings.Contains(word, secret) || !strings.Contains(word, "[REDACTED:") {
				t.Fatal("a thread word reached a reader without its marker")
			}
		}
	}
	observed := 0
	unlisten := store.AddListener(func(version *sidecar.ThreadVersion) {
		observed++
		check(version.Thread)
	})
	defer unlisten()
	filed, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Thread: ask, Agent: true})
	if err != nil {
		t.Fatal(err)
	}
	check(filed.Version.Thread)
	if !strings.Contains(ask.Title, secret) {
		t.Fatal("mutated the caller's words")
	}
	id := filed.Version.Thread.Id
	again, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Thread: ask, Agent: true})
	if err != nil || again.Opened || again.Version.Thread.Id != id {
		t.Fatalf("repeat: %v", err)
	}
	evidence := &sidecar.ThreadClose{By: sidecar.ThreadCloserPerson, AtMillis: world.clock.Now().UnixMilli(), Evidence: sidecar.ThreadEvidenceNextMessage, Text: "rotate " + secret}
	if _, err := store.Close(t.Context(), id, sidecar.ThreadStateFinished, evidence, sidecar.RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if observed != 2 {
		t.Fatalf("events: %d", observed)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	held, err := reader.Get(t.Context(), id)
	if err != nil || held.Thread.Close == nil {
		t.Fatalf("read answer: %v", err)
	}
	check(held.Thread)
}

// The device an action waits on hears of its Drop with the sync that brings it: of one that another device wrote for it,
// and of no other thread, none it wrote itself and none of another device's action.
func TestThreadStoreHearsADropOfAnotherDevice(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	firstRecord, secondRecord := first.open(), second.open()
	firstStore, secondStore := testThreadStore(t, firstRecord), testThreadStore(t, secondRecord)
	heard := 0
	stop := firstStore.WatchDrops(func() { heard += 1 })
	defer stop()
	secondHeard := 0
	defer secondStore.WatchDrops(func() { secondHeard += 1 })()
	if firstStore.Writer() != first.sidecarId || secondStore.Writer() != second.sidecarId {
		t.Fatal("a store writes as another device")
	}
	file := func(record *sidecar.SidecarRecord, store *sidecar.ThreadStore) sidecar.Id {
		t.Helper()
		runId, agentId := sidecar.NewId(), sidecar.NewId()
		filed, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Thread: &sidecar.Thread{
			Kind: sidecar.ThreadKindWork, What: sidecar.ThreadWhatParkedCall, Title: "Action waiting for your decision",
			Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &runId, AgentId: &agentId},
			Where:  sidecar.ThreadWhere{Message: sidecar.NewId().String(), ApprovalIds: []sidecar.Id{sidecar.NewId()}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		return filed.Version.Thread.Id
	}
	drop := func(record *sidecar.SidecarRecord, store *sidecar.ThreadStore, id sidecar.Id, holder sidecar.Id) {
		t.Helper()
		if _, err := store.Change(t.Context(), id, sidecar.RecordSourceApprover, func(thread *sidecar.Thread) error {
			thread.Source.SidecarId = &holder
			thread.State = sidecar.ThreadStateDropped
			thread.Close = &sidecar.ThreadClose{By: sidecar.ThreadCloserPerson, AtMillis: world.clock.Now().UnixMilli(), Evidence: sidecar.ThreadEvidenceDropped}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		for _, read := range []*sidecar.ThreadStore{firstStore, secondStore} {
			if _, err := read.List(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	own, others, elsewhere := file(firstRecord, firstStore), file(firstRecord, firstStore), file(secondRecord, secondStore)
	drop(firstRecord, firstStore, own, first.sidecarId)
	drop(secondRecord, secondStore, elsewhere, second.sidecarId)
	if heard != 0 || secondHeard != 0 {
		t.Fatalf("a device heard %d and %d Drops of its own", heard, secondHeard)
	}
	drop(secondRecord, secondStore, others, first.sidecarId)
	if heard != 1 || secondHeard != 0 {
		t.Fatalf("the Drop was heard %d times where the action waits and %d times where it was pressed", heard, secondHeard)
	}
	if _, err := firstStore.List(t.Context()); err != nil || heard != 1 {
		t.Fatalf("one Drop was heard %d times, %v", heard, err)
	}
}
