//go:build !ios_extension && !sidecar_http && !js

// SCRUB-16. Exercise detached views of an earlier vault version, its
// ranking, and the compare-and-swap used by the next authorized edit.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// Both callers see the same projected version. A read does not rewrite
// a signed source, and loss of the projection denies reads and writes.
func TestHarnessMemoryPrivateRead(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	place, _, err := world.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	place.vault = &harnessMemoryVault{data: world.vault}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current, locked := false, false
	const held = "orchard"
	const source = "cafefeed"
	const marker = "[REDACTED:redact:01234567]"
	storage := &harnessMemoryStore{
		store: world.store, place: place, redactor: redactor,
		write: func(ctx context.Context, store *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return store.store.updateFileAt(ctx, store.place, harnessMemoryPath, nil, change, nil)
		},
		project: func(data []byte) ([]byte, int, error) {
			if locked || string(data) == source {
				return nil, 0, ErrHarnessConfigUnavailable
			}
			if !current {
				return data, 0, nil
			}
			n := bytes.Count(data, []byte(held))
			return bytes.ReplaceAll(data, []byte(held), []byte(marker)), n, nil
		},
	}
	first := HarnessMemoryEntry{
		Id: NewId(), Run: NewId(), Source: "check orchard", Kind: harnessMemoryRepair,
		Text: "checked orchard", Why: "evidence orchard", How: "step orchard",
		PassedCheck:   "passed orchard",
		RepairSources: []HarnessRepairSource{{Run: NewId(), Source: "legacy orchard"}, {Run: NewId(), Source: source}},
	}
	preference := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: source, Kind: harnessMemoryPreference, Text: "prefer orchard"}
	settings := DefaultHarnessSettings()
	if err := storage.append(t.Context(), place.vaultId, []HarnessMemoryEntry{first, preference}, settings); err != nil {
		t.Fatal(err)
	}
	read := func() *MemberHarnessConfigRead {
		t.Helper()
		raw, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := read()
	original := bytes.Clone(raw.Bytes())
	if !bytes.Contains(original, []byte(held)) {
		t.Fatal("no prior version")
	}
	current = true
	view, err := storage.read(raw)
	if err != nil || len(view.Entries) != 2 || view.Vault != place.vaultId || view.Version != raw.Version {
		t.Fatal("wrong projected version")
	}
	recall := harnessMemoryContext(view, "checked", settings, 4096, true)
	if strings.Contains(recall, held) || strings.Count(recall, marker) < 4 {
		t.Fatal("missing mask in a recalled note or preference")
	}
	if len(harnessRankMemory(view.Entries, held, false)) != 0 {
		t.Fatal("ranked by an earlier private word")
	}
	for _, note := range view.Entries {
		if strings.Contains(note.Text+note.Why+note.How+note.Source, held) {
			t.Fatal("unmasked settings row")
		}
	}
	if view.Entries[1].Source != source || !strings.Contains(view.Entries[0].Source, marker) {
		t.Fatal("lost the Pi id or failed to project an earlier source description")
	}
	repair := view.Entries[0]
	if !strings.Contains(repair.PassedCheck, marker) || len(repair.RepairSources) != 2 ||
		!strings.Contains(repair.RepairSources[0].Source, marker) || repair.RepairSources[1].Source != source {
		t.Fatal("lost a repair reference or exposed private check text")
	}
	if !bytes.Equal(raw.Bytes(), original) || !bytes.Equal(read().Bytes(), original) {
		t.Fatal("read changed an original")
	}
	text := "new preference"
	edit := &HarnessMemoryEdit{Vault: view.Vault, Version: view.Version, Entry: preference.Id, Text: &text}
	locked = true
	if next, err := storage.read(raw); err == nil || next != nil {
		t.Fatal("read while locked")
	}
	if next, err := storage.edit(t.Context(), edit, settings); err == nil || next != nil || !bytes.Equal(read().Bytes(), original) {
		t.Fatal("edit crossed a failed projection")
	}
	locked = false
	updated, err := storage.edit(t.Context(), edit, settings)
	if err != nil || updated.Version == raw.Version || bytes.Contains(read().Bytes(), []byte(held)) {
		t.Fatal("carried old words into the next version")
	}
	if _, err := storage.edit(t.Context(), edit, settings); !errors.Is(err, errHarnessMemoryInvalid) {
		t.Fatal("accepted a stale edit")
	}
}
