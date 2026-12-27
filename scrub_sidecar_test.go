//go:build !js && !ios_extension && !sidecar_http

package sidecar

// A shared write held to its person's redaction list (scrub_sidecar.go).

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A shared write goes by the person's list: a match they kept goes as written, one not decided or redacted refuses the
// write, and ur's own formats refuse it always (DESIGN-COMPUTE §37.7's keep row, §37.21's shared row; SCRUB-2, SCRUB-5).
func TestScanSharedWriteTakesOnlyAKeptValue(t *testing.T) {
	host, _, _ := testPinSession(t, Id{7})
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	kept, asked := testScrubToken("ghp_", testScrubAlnum, 36, 91), testScrubToken("ghp_", testScrubAlnum, 36, 92)
	urKey := testScrubToken("urn_", testScrubUpper, 52, 93)
	redacted := "blue-harbor-4417"
	if _, err := list.Redact([]byte(redacted)); err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redactor.SetList(list, host.RedactionsPersonal)
	redactor.Redact([]byte(kept + " " + asked + " " + urKey))
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range view.Entries {
		if entry.LastCharacters == kept[len(kept)-4:] {
			if _, err := list.Decide([]*RedactionDecision{{EntryId: entry.Id, Answer: RedactionAnswerKeep}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, step := range []struct {
		text    string
		refused bool
	}{
		{text: "plain words"},
		{text: "token " + kept},
		{text: "token " + asked, refused: true},
		{text: "token " + kept + " and " + asked, refused: true},
		{text: "the word is " + redacted, refused: true},
		{text: "key " + urKey, refused: true},
	} {
		matches, err := host.ScanSharedWrite([]byte(step.text))
		if err != nil {
			t.Fatal(err)
		}
		if refused := len(matches) != 0; refused != step.refused {
			t.Errorf("a shared write of %d bytes is refused %v, want %v", len(step.text), refused, step.refused)
		}
	}
	after, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Entries) != len(view.Entries) {
		t.Errorf("the scan grew the list from %d entries to %d", len(view.Entries), len(after.Entries))
	}
}

// A list that cannot be asked refuses the shared write: without it a value only the person named would pass, since no rule
// finds one (DESIGN-COMPUTE §37.21's shared row).
func TestScanSharedWriteRefusesWithoutTheList(t *testing.T) {
	host, _, _ := testPinSession(t, Id{7})
	host.networkId = nil
	if matches, err := host.ScanSharedWrite([]byte("plain words")); !errors.Is(err, ErrSidecarStoreLocked) || matches != nil {
		t.Fatalf("a shared write with no list to ask answered %d matches and %v", len(matches), err)
	}
}

// One that does not read is an error too and no match, which a person may confirm: their message to support would go out
// with a value nothing looked for.
func TestScanSharedWriteAnswersNoMatchOfAListThatDoesNotRead(t *testing.T) {
	host, _, _ := testPinSession(t, Id{7})
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	func() {
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		list.store, list.loaded = &testRedactionListStore{data: []byte("no list")}, false
	}()
	if matches, err := host.ScanSharedWrite([]byte("plain words")); !errors.Is(err, ErrRedactionListUnavailable) || matches != nil {
		t.Fatalf("a shared write with a list that does not read answered %d matches and %v", len(matches), err)
	}
}

// An attached harness's words are read with the person's list before a part of them shows, and without the list nothing of
// them does (§37.8's cut row).
func TestAttachedRedactReadsTheList(t *testing.T) {
	host, _, _ := testPinSession(t, Id{7})
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	hidden := "blue-harbor-4417"
	if _, err := list.Redact([]byte(hidden)); err != nil {
		t.Fatal(err)
	}
	if text := host.attachedRedact("it stops at " + hidden + " again"); strings.Contains(text, hidden) || !strings.HasPrefix(text, "it stops at [") {
		t.Errorf("the words read %q", text)
	}
	host.networkId = nil
	if text := host.attachedRedact("it stops at " + hidden); text != "[REDACTED:list-unavailable]" {
		t.Errorf("with no list to ask the words read %q", text)
	}
}

// The list names its runs by their agents, and a name the list redacts or a terminal acts on not at all
// (DESIGN-COMPUTE §37.7's card and again rows; SCRUB-3).
func TestRedactionsViewNamesItsRuns(t *testing.T) {
	host, _, _ := testPinSession(t, Id{8})
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	runs, err := host.Runs()
	if err != nil {
		t.Fatal(err)
	}
	secret := "blue-harbor-4417"
	if _, err := list.Redact([]byte(secret)); err != nil {
		t.Fatal(err)
	}
	value := []byte("token " + testScrubToken("ghp_", testScrubAlnum, 36, 94))
	want := map[string]string{}
	for _, name := range []string{"fix-login", "tests-2", "at " + secret, "bell\a", ""} {
		runId := NewId()
		if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: HarnessRunHarnessName, AgentName: name}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := list.redactText(value, false, &RedactWhere{RunId: &runId, Place: sessionRedactPlace}, false, nil, nil); err != nil {
			t.Fatal(err)
		}
		want[runId.String()] = runId.String()
		if name == "fix-login" || name == "tests-2" {
			want[runId.String()] = name
		}
	}
	view, err := host.RedactionsView()
	if err != nil {
		t.Fatal(err)
	}
	for id, name := range want {
		runId, err := ParseId(id)
		if err != nil {
			t.Fatal(err)
		}
		if got := view.RunName(runId); got != name {
			t.Errorf("run %s reads as %q, want %q", id, got, name)
		}
	}
	if len(view.RunNames) != 2 {
		t.Errorf("the view names %d runs, want 2", len(view.RunNames))
	}
}

// What this device has not read yet, its own runs' entries among it, is read
// before a person is told how many places hold a value (HUMAN-2, SCRUB-10).
// A vault that does not answer never makes the count look complete.
func TestPreviewRedactionReadsTheNewestEntries(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	streams := &testInlineStreams{world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)},
		slot: RecordSlot{SlotId: NewEvsSlotId()}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, text := range []string{"a violet echo", "nothing"} {
		note, err := RecordSeal(env, testRecordNoteArgs(logId, text))
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, note)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.writer.identityPublicKey = world.auth.publicKey
	for _, step := range []struct {
		streams RecordStreams
		counted bool
		places  int
	}{
		{streams: RecordStreamsUnavailable{}},
		{streams: streams, counted: true, places: 1},
		// the vault is away again: what was read stays counted
		{streams: RecordStreamsUnavailable{}, places: 1},
	} {
		record.Bind(step.streams, func() RecordAuthView { return world.auth })
		preview, err := host.PreviewRedaction(t.Context(), []byte("violet"))
		if err != nil {
			t.Fatal(err)
		}
		if preview.PlacesCounted != step.counted || preview.PlaceCount != step.places || preview.RunCount != step.places {
			t.Fatalf("with %T the person is shown %+v; reading the vault: %v", step.streams, preview,
				record.readNewest(t.Context(), logId))
		}
	}
}

// That a string never left is claimed only where the vault was read to its newest entry, which may name where it went
// (§37.10). What the device holds already is read whole both times.
func TestPreviewRedactionClaimsNeverLeftOfAVaultReadToItsEnd(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	streams := &testInlineStreams{world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)},
		slot: RecordSlot{SlotId: NewEvsSlotId()}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, prompt := range []string{"a violet echo", "nothing"} {
		// what the person asked ur's own Harness, whose model calls the record names one by one
		args := testRecordNoteArgs(logId, "")
		args.Kind, args.Body = RecordKindContext, &protocol.ContextBody{Stage: 2, Harness: HarnessRunHarnessName, Prompts: []string{prompt}}
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.writer.identityPublicKey = world.auth.publicKey
	for _, step := range []struct {
		streams   RecordStreams
		neverLeft bool
	}{
		{streams: streams, neverLeft: true},
		{streams: RecordStreamsUnavailable{}},
	} {
		record.Bind(step.streams, func() RecordAuthView { return world.auth })
		preview, err := host.PreviewRedaction(t.Context(), []byte("violet"))
		if err != nil {
			t.Fatal(err)
		}
		if preview.PlaceCount != 1 || preview.PlacesCounted != step.neverLeft || preview.NeverLeft != step.neverLeft {
			t.Fatalf("with %T the person is shown %+v", step.streams, preview)
		}
	}
}

// What an agent read and said is filed apart from its entry's header, and a device holds those bodies only for the runs
// it opened. The count reads them all the same, keeps none, and is not complete where the vault withholds one
// (HUMAN-2, SCRUB-10).
func TestPreviewRedactionReadsSessionBodies(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		host, record, streams := testPinFetch(t, mode)
		record.writer.identityPublicKey = streams.world.auth.publicKey
		for _, step := range []struct {
			onBody  func(index int, data []byte) (*Blob, error)
			counted bool
		}{
			{counted: true},
			// the newest body is read before the one that fails
			{onBody: func(index int, data []byte) (*Blob, error) {
				if index == 0 {
					return nil, ErrRecordStreamsUnavailable
				}
				return BlobOf(data), nil
			}},
		} {
			streams.onBody = step.onBody
			read := len(streams.bodies)
			preview, err := host.PreviewRedaction(t.Context(), []byte("second session"))
			if err != nil {
				t.Fatal(err)
			}
			if preview.PlacesCounted != step.counted || preview.PlaceCount != 1 || preview.RunCount != 1 || len(streams.bodies) != read+2 {
				t.Fatalf("%s: after %d body reads the person is shown %+v", mode, len(streams.bodies)-read, preview)
			}
			testPinFetchRows(t, record.Reader(), streams, 0, true)
		}
	}
}

// A redaction's result says where the value had already gone, as the preview before it does (§37.10).
func TestRedactValueSaysWhereItWent(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeHosted)
	record.writer.identityPublicKey = streams.world.auth.publicKey
	value := []byte("second session")
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{0, 1} {
		decided, err := host.RedactValue(t.Context(), value)
		if err != nil {
			t.Fatal(err)
		}
		if len(decided.Caveats) != want {
			t.Fatalf("the result names %d places the value went, want %d", len(decided.Caveats), want)
		}
		for _, caveat := range decided.Caveats {
			if caveat.Sent.Provider != "synthetic" || caveat.Sent.Label != "AP" || caveat.Notice == "" {
				t.Fatalf("the result says %+v", caveat)
			}
		}
		func() {
			list.stateLock.Lock()
			defer list.stateLock.Unlock()
			list.noteSentWithLock([]*RedactionEntry{list.lookupWithLock(value)}, &RedactionSentTo{Kind: "model", Provider: "synthetic", Model: "model", Label: "AP"})
		}()
	}

	// a history that does not read takes nothing from what the list itself knows
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := host.PreviewRedaction(ctx, value); err == nil {
		t.Fatal("the history read under a context that ended")
	}
	decided, err := host.RedactValue(ctx, value)
	if err != nil {
		t.Fatal(err)
	}
	if len(decided.Caveats) != 1 || decided.Caveats[0].Sent.Provider != "synthetic" || decided.NeverLeft {
		t.Fatalf("without the history the result says %+v, never left: %t", decided.Caveats, decided.NeverLeft)
	}
}

// The person's memory is counted too, wherever this device has a vault client: one that does not read leaves the count
// incomplete (SCRUB-9).
func TestPreviewRedactionCountsTheMemoryOnAConnectedSidecar(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeHosted)
	record.writer.identityPublicKey = streams.world.auth.publicKey
	for _, connected := range []bool{false, true} {
		if connected {
			host.leg = &sidecarConnectLeg{sidecar: host, components: []SidecarComponent{&EvsComponent{client: &EvsClient{args: &EvsClientArgs{}}}}}
		}
		preview, err := host.PreviewRedaction(t.Context(), []byte("second session"))
		if err != nil {
			t.Fatal(err)
		}
		if preview.PlaceCount != 1 || preview.PlacesCounted == connected || preview.MemoryCount != 0 {
			t.Fatalf("connected %t, with a memory that does not read, the person is shown %+v", connected, preview)
		}
	}
}

// A Sidecar's pass over its history rewrites the memory of its own person: it has one to open, and opening it asks this
// Sidecar's own configuration (SCRUB-4).
func TestASidecarsSharePassHasItsMemoryToRewrite(t *testing.T) {
	host, _, _ := testPinSession(t, evsTestId("vault"))
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	share, ok := record.sharing.(*scrubShare)
	if !ok || share.memory == nil {
		t.Fatalf("the pass of a Sidecar's record is %T with no memory to rewrite", record.sharing)
	}
	_, want := host.memoryStore()
	if _, err := share.memory.open(); want == nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("the pass opens a memory of its own: %v, not %v", err, want)
	}
}

// What support does before it sends what waited asks the pass that takes the vault's decisions: it is told so only of a
// read that this Sidecar's own list took.
func TestSupportTakesDecisionsFromTheSidecarsOwnPass(t *testing.T) {
	host, _, _ := testPinSession(t, evsTestId("vault"))
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	if host.supportTakeDecisions(t.Context()) {
		t.Fatal("decisions that no pass read are taken")
	}
	share := record.sharing.(*scrubShare)
	share.taken.Set(scrubShareTaken{of: list, at: record.writer.clock.Now()})
	if !host.supportTakeDecisions(t.Context()) {
		t.Fatal("the decisions the pass has just taken are not")
	}
}
