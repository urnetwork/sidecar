//go:build !js && !ios_extension && !sidecar_http

// A person's memory and a value of theirs that nobody has answered for (DESIGN-COMPUTE §31.12, §37.7's marker row): the
// record of the run holds it as written until they answer, and the memory never does.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// The memory file of a device whose redactor has the person's list, as the device itself opens it, and the file's bytes.
func newTestUnansweredMemory(t *testing.T, redactor *Redactor) (*harnessMemoryStore, func() string) {
	t.Helper()
	world := newTestMemberConfigWorld(t)
	place, _, err := world.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	place.vault = &harnessMemoryVault{data: world.vault}
	store := &harnessMemoryStore{store: world.store, place: place, redactor: redactor,
		write: func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, change, nil)
		},
	}
	return store, func() string {
		t.Helper()
		raw, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw.Bytes())
	}
}

// A run's checked work, a repair and a preference each name a token that the person was asked about. The record keeps it
// as written; the memory's file holds its marker in every text of each, and so it does where the person's own edit names
// it. Once they keep it, a new note holds it as written.
func TestHarnessMemoryHoldsNoUnansweredValue(t *testing.T) {
	redactor, list := newTestUnansweredRedactor(t, 311)
	store, file := newTestUnansweredMemory(t, redactor)
	settings, vaultId := DefaultHarnessSettings(), store.place.vaultId
	token := testScrubToken("ghp_", testScrubAlnum, 36, 311)
	text := "read the mirror with " + token + " first"
	if sealed, _ := redactor.RedactKind(RecordKindSessionEntry, []byte(text)); string(sealed) != text {
		t.Fatalf("before an answer the record seals %q", sealed)
	}

	entry := func(kind string) HarnessMemoryEntry {
		run := NewId()
		return HarnessMemoryEntry{Id: NewId(), Run: run, Source: "said " + text, Kind: kind, Text: text, Why: text, How: text, PassedCheck: text,
			RepairSources: []HarnessRepairSource{{Run: run, Source: "said " + text}}}
	}
	work, err := store.checkedEntry(entry(harnessMemorySuccess), settings.MemoryEvidenceByteCount)
	if err != nil {
		t.Fatal(err)
	}
	preference := entry(harnessMemoryPreference)
	if err := store.append(t.Context(), vaultId, []HarnessMemoryEntry{preference, work, entry(harnessMemoryRepair)}, settings); err != nil {
		t.Fatal(err)
	}
	const marker = "[REDACTED:github-pat:"
	// four texts of a note and its two sources, in each of the three
	if held := file(); strings.Contains(held, token) || strings.Count(held, marker) != 18 {
		t.Fatalf("the memory's file holds a token nobody answered for, or not each text: %s", held)
	}

	read, err := store.store.readFileAt(t.Context(), store.place, harnessMemoryPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := "write it with " + token
	if _, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: vaultId, Version: read.Version, Entry: preference.Id, Text: &edited}, settings); err != nil {
		t.Fatal(err)
	}
	if held := file(); strings.Contains(held, token) || !strings.Contains(held, "write it with "+marker) {
		t.Fatalf("after the person's edit the memory's file holds %s", held)
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateAsked {
		t.Fatalf("the one question: %+v, %v", view, err)
	}

	testAnswerAll(t, list, RedactionAnswerKeep)
	kept := entry(harnessMemorySuccess)
	if err := store.append(t.Context(), vaultId, []HarnessMemoryEntry{kept}, settings); err != nil {
		t.Fatal(err)
	}
	if read, err = store.store.readFileAt(t.Context(), store.place, harnessMemoryPath); err != nil {
		t.Fatal(err)
	}
	memory, err := store.read(read)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(memory.Entries, func(entry HarnessMemoryEntry) bool { return entry.Id == kept.Id })
	if at < 0 || memory.Entries[at].Text != text || !strings.Contains(file(), token) {
		t.Fatalf("a value the person kept is not remembered as written: %+v", memory.Entries)
	}
}
