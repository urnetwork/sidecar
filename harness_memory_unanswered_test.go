//go:build !js && !ios_extension && !sidecar_http

// What a run leaves in the person's memory where a token of theirs is in its words (DESIGN-COMPUTE §31.12, §37.7's marker
// row), and what a cut leaves of a note.
package sidecar

import (
	"context"
	"strings"
	"testing"
)

// The memory file of a device with redactor, as the device itself opens it, and the file's bytes as they are sealed.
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
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, nil, change, nil)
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

// HIMP-9, SCRUB-16. A run's checked work and its repair quote a token the person was asked about: in the task, the failed
// check, the lesson, the check that passed and what names their source. The record keeps it as written, and the sealed
// file, not only the view of it, has its marker in each. TestMemoryHoldsTheMarkerUntilThePersonAnswers has a preference's.
func TestHarnessMemoryMarksAnUnansweredValueInEveryText(t *testing.T) {
	redactor, list := newTestUnansweredRedactor(t, 311)
	store, file := newTestUnansweredMemory(t, redactor)
	settings := DefaultHarnessSettings()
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
	if err := store.append(t.Context(), store.place.vaultId, []HarnessMemoryEntry{work, entry(harnessMemoryRepair)}, settings); err != nil {
		t.Fatal(err)
	}
	// the four texts and the two sources of each
	if held := file(); strings.Contains(held, token) || strings.Count(held, "[REDACTED:github-pat:") != 12 {
		t.Fatalf("the memory's file holds a token nobody answered for, or not each text: %s", held)
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateAsked {
		t.Fatalf("the one question: %+v, %v", view, err)
	}
}

// A repair whose task is blank as far as the memory keeps it still leaves a memory that opens. A note without a text would
// close all of it, the notes before it too, to every later read and edit.
func TestHarnessMemoryOpensAfterACutThatLeavesNoText(t *testing.T) {
	store, _ := newTestUnansweredMemory(t, newTestRedactor(t))
	store.project = func(text []byte) ([]byte, int, error) { return text, 0, nil }
	settings := DefaultHarnessSettings()
	run, earlier := NewId(), HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "cafefeed", Kind: harnessMemoryPreference, Text: "short answers", Why: "asked", How: "always"}
	repair := HarnessMemoryEntry{Id: NewId(), Run: run, Source: "cafefeed", Kind: harnessMemoryRepair, Why: "tests failed", How: "changed one file", PassedCheck: "tests pass",
		Text: strings.Repeat("\n", settings.MemoryEvidenceByteCount) + "Total the crates.", RepairSources: []HarnessRepairSource{{Run: run, Source: "cafefeed"}}}
	for _, note := range []HarnessMemoryEntry{earlier, repair} {
		if err := store.append(t.Context(), store.place.vaultId, []HarnessMemoryEntry{note}, settings); err != nil {
			t.Fatalf("keep the note of a %s: %v", note.Kind, err)
		}
	}
	raw, err := store.store.readFileAt(t.Context(), store.place, harnessMemoryPath)
	if err != nil {
		t.Fatal(err)
	}
	memory, err := store.read(raw)
	if err != nil || len(memory.Entries) != 2 || memory.Entries[0].Why != repair.Why || memory.Entries[1].Text != earlier.Text {
		t.Fatalf("the memory opens with %+v: %v", memory, err)
	}
	disabled := true
	if _, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: store.place.vaultId, Version: raw.Version, Disable: &disabled}, settings); err != nil {
		t.Fatalf("the person's next edit: %v", err)
	}
}
