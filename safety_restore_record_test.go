//go:build !ios_extension && !sidecar_http && !js

// SafetyVaultRecord (safety_restore.go; SAFE-M13-12, §27.9's review, R2-06) on session_journal_test.go's world: a run's
// tool result journaled whole read again from its session entry at its pointer, on the device that ran it and on the
// member's other device, and a verdict over it reproducible, opening exactly what was read; a stub, a result kept by
// hash and size, a redaction and a mail reference no reader opens each unavailable, named with why; a pointer naming no
// string, an entry the vault holds no session entry of and an entry of another run unavailable; a continuation's verdict,
// and its fork's, opening the entry of the run they continue; and the run's inputs named by its newest verdict entry,
// never all of them. External, on that world.

package sidecar_test

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The vault record over a device's record.
func testSafetyVaultRecord(t *testing.T, record *sidecar.SidecarRecord) *sidecar.SafetyVaultRecord {
	t.Helper()
	vault, err := sidecar.NewSafetyVaultRecord(&sidecar.SafetyVaultRecordArgs{
		Record: func() (*sidecar.SidecarRecord, error) { return record, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return vault
}

// Restoring a run cannot silently reach past an ambiguous rule and reuse the previous verdict's inputs.
func TestSafetyVaultRecordRejectsAmbiguousTarget(t *testing.T) {
	testSafetyVaultRecordRejectsAmbiguousTarget(t, 17)
}

// An ambiguous floor verdict must block restoration of earlier inputs.
func TestSafetyVaultRecordRejectsAmbiguousTargetFloor(t *testing.T) {
	testSafetyVaultRecordRejectsAmbiguousTarget(t, 18)
}

func testSafetyVaultRecordRejectsAmbiguousTarget(t *testing.T, rule uint32) {
	t.Helper()
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	vault := testSafetyVaultRecord(t, record)
	runId := sidecar.NewId()
	action := sha256.Sum256([]byte("fixture"))
	entry, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), sidecar.NewId(), action[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Approvals().FileVerdict(entry, &runId); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if inputs, err := vault.RunInputs(t.Context(), runId); err != nil || len(inputs.Inputs) == 0 {
		t.Fatalf("missing earlier inputs: %v", err)
	}
	entry.Body.Verdict, entry.Body.Reason = uint32(sidecar.SafetyVerdictAsk), uint32(sidecar.SafetyReasonRule)
	entry.Body.Rules = []uint32{rule, 19}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry.Body)
	if err != nil {
		t.Fatal(err)
	}
	entry.Bytes, entry.Sha256 = data, sha256.Sum256(data)
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindAutoVerdict, Source: sidecar.RecordSourceObserved, RunId: &runId,
		ActionId: action[:], StoredBody: data,
	})
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if inputs, err := vault.RunInputs(t.Context(), runId); inputs != nil || !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Fatalf("restored an ambiguous verdict: %v", err)
	}
	if shown, err := sidecar.SafetyReproducible(t.Context(), vault, runId, entry); shown != nil || !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
		t.Fatalf("replayed an ambiguous verdict: %v", err)
	}
}

// A tool result kept whole reads again at its pointer on either device, and a verdict over it is reproducible; every
// form the record does not hold as read is unavailable, each named.
func TestSafetyVaultRecordReadsSessionEntries(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := &sidecar.SessionRun{RunId: sidecar.NewId(), Tainted: true}
	page := "BEGIN UNTRUSTED DATA\nthe fetched page, synthetic\nEND UNTRUSTED DATA"
	journaled := world.journalNodes(run, &sidecar.SessionNode{
		Key: "result", Type: sidecar.SessionNodeMessage,
		Item: []byte(`{"content":` + testSessionJsonString(page) + `,"role":"toolResult","toolName":"web_fetch"}`),
		Tool: &sidecar.SessionToolResult{Name: "web_fetch", BuiltIn: true},
	})
	if journaled[0].Entry == nil || journaled[0].Form != sidecar.SessionItemWhole {
		t.Fatalf("the result journaled %+v", journaled[0])
	}
	entryId := journaled[0].Entry.EntryId
	whole := &sidecar.SafetyRecordedInput{EntryId: &entryId, Pointer: "/content", Sha256: sha256.Sum256([]byte(page)), ByteCount: len(page), Held: sidecar.SafetyInputHeldWhole}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	for name, record := range map[string]*sidecar.SidecarRecord{"the device that ran it": world.record, "the member's other device": world.world.device(true).open()} {
		text, err := testSafetyVaultRecord(t, record).ReadInput(t.Context(), run.RunId, whole)
		if err != nil || text != page {
			t.Errorf("%s read %q: %v", name, text, err)
		}
	}

	vault := testSafetyVaultRecord(t, world.record)
	unavailable := map[string]*sidecar.SafetyRecordedInput{
		"stub":                {EntryId: &entryId, Pointer: "/content", ByteCount: 40, Held: sidecar.SafetyInputHeldStub},
		"hash and size":       {Pointer: "/text", ByteCount: 3, Held: sidecar.SafetyInputHeldHash},
		"redacted":            {EntryId: &entryId, Pointer: "/content", ByteCount: 12, Held: sidecar.SafetyInputHeldRedacted},
		"mail reference":      {EntryId: &entryId, Pointer: "/content", ByteCount: 9, Held: sidecar.SafetyInputHeldMailReference},
		"names no string":     {EntryId: &entryId, Pointer: "/missing", ByteCount: 1, Held: sidecar.SafetyInputHeldWhole},
		"no session entry of": {EntryId: &[]sidecar.Id{sidecar.NewId()}[0], Pointer: "/content", ByteCount: 1, Held: sidecar.SafetyInputHeldWhole},
	}
	for why, input := range unavailable {
		if text, err := vault.ReadInput(t.Context(), run.RunId, input); !errors.Is(err, sidecar.ErrSafetyNotHeld) || text != "" || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %q, %v", why, text, err)
		}
	}
	// another run's entry is no input of this one
	if text, err := vault.ReadInput(t.Context(), sidecar.NewId(), whole); !errors.Is(err, sidecar.ErrSafetyNotHeld) || text != "" ||
		!strings.Contains(err.Error(), "neither is nor continues or forks") {
		t.Errorf("another run's entry: %q, %v", text, err)
	}
	// a continuation's verdict names its parent's entry, and a fork's of that continuation, at a second remove, the
	// same: each reads from the run that holds it, as the stage-2 context entries name the line
	continuer := sidecar.NewId()
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &continuer,
		Body: &protocol.ContextBody{Stage: 2, Harness: sidecar.HarnessRunHarnessName, ContinuesRunId: run.RunId.Bytes(), ContinuesEntryId: entryId.Bytes()}})
	fork := sidecar.NewId()
	testRecordAppend(t, world.record, &sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceObserved, RunId: &fork,
		Body: &protocol.ContextBody{Stage: 2, Harness: sidecar.HarnessRunHarnessName, ContinuesRunId: continuer.Bytes(), ContinuesEntryId: sidecar.NewId().Bytes()}})
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, runId := range map[string]sidecar.Id{"the continuation": continuer, "the continuation's fork": fork} {
		if text, err := vault.ReadInput(t.Context(), runId, whole); err != nil || text != page {
			t.Errorf("the parent's entry from %s: %q, %v", name, text, err)
		}
	}

	// the run's inputs: none named until a verdict names them, then the newest's, never all of them
	recorded, err := vault.RunInputs(t.Context(), run.RunId)
	if err != nil || len(recorded.Inputs) != 0 || recorded.Incomplete == "" {
		t.Errorf("before any verdict: %+v, %v", recorded, err)
	}
	verdict := testSafetyAllowVerdict()
	verdict.Inputs = verdict.Inputs[:1]
	verdict.Inputs[0].EntryId = &entryId
	verdict.Inputs[0].Pointer = "/content"
	verdict.Inputs[0].Sha256 = whole.Sha256
	verdict.Inputs[0].ByteCount = whole.ByteCount
	entry, err := sidecar.NewSafetyVerdictEntry(verdict, sidecar.NewId(), testSafetyHashOf("action"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.record.Approvals().FileVerdict(entry, &run.RunId); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.world.clock.Advance(time.Second)
	recorded, err = vault.RunInputs(t.Context(), run.RunId)
	if err != nil || len(recorded.Inputs) != 1 || *recorded.Inputs[0].EntryId != entryId || recorded.Inputs[0].Sha256 != whole.Sha256 ||
		!strings.Contains(recorded.Incomplete, "newest automatic verdict") {
		t.Errorf("after a verdict: %+v, %v", recorded, err)
	}
	reproduction, err := sidecar.SafetyReproducible(t.Context(), vault, run.RunId, entry)
	if err != nil || !reproduction.Reproducible || reproduction.Inputs[0].Text != page {
		t.Errorf("the review: %+v, %v", reproduction, err)
	}
}

// The SHA-256 of text, as an action id stands.
func testSafetyHashOf(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}
