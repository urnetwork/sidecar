//go:build !ios_extension && !sidecar_http && !js

// What a page can say of the member's settings and notes once the device that wrote them was removed: its versions count
// for nothing (QD-1392), decisions are asked for, and the device stays named over a later write until nothing it left
// open is left.

package sidecar

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"
)

// The world with its laptop removed, as the phone reads it.
func newTestMemberRemovedWorld(t *testing.T) (*testMemberConfigWorld, *memberHarnessConfigPlace) {
	t.Helper()
	world := newTestMemberConfigWorld(t)
	world.authority.consented[world.laptop] = false
	place, _, err := world.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	return world, place
}

// Fails unless read names the laptop alone and its approvals ask.
func (self *testMemberConfigWorld) wantRemoved(t *testing.T, label string, read *MemberHarnessConfigRead) {
	t.Helper()
	if len(read.PassedOverDevices) != 1 || read.PassedOverDevices[0].SidecarId != self.laptop {
		t.Errorf("%s: it names %+v", label, read.PassedOverDevices)
	}
	if mode, err := safetyApprovalMode(read); err != nil || mode != safetyApprovalModeAsk {
		t.Errorf("%s: approvals %q, %v", label, mode, err)
	}
}

// The removed laptop widened the approvals last. None of it counts, however many versions there are; the phone may
// write again, and what it writes names the laptop on, taking no value from it.
func TestHarnessConfigNamesARemovedDevice(t *testing.T) {
	world, place := newTestMemberRemovedWorld(t)
	if mode, err := safetyApprovalMode(&MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}); err != nil || mode != safetyApprovalModeAuto {
		t.Fatalf("a member with no settings: %q, %v", mode, err)
	}
	for index := range 40 {
		world.vault.put(world.laptop, []byte(fmt.Sprintf(`{"version":1,"approvals":{"mode":"auto"},"models":{"tee_only":false},"n":%d}`, index)))
	}
	read, err := world.store.readFileAt(t.Context(), place, MemberHarnessConfigPath)
	if err != nil || read.Source != MemberHarnessConfigSourceMissing || read.Version != 0 {
		t.Fatalf("after the laptop's removal: %+v, %v", read, err)
	}
	world.wantRemoved(t, "after the removal", read)
	setModels := func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{"models"}, Value: []byte(`{"tee_only":true}`)}}, nil
	}
	written, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, setModels, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.wantRemoved(t, "as written", written)
	read, err = world.store.readFileAt(t.Context(), place, MemberHarnessConfigPath)
	if err != nil || read.Source != MemberHarnessConfigSourceFile || read.WriterSidecarId != world.phone || len(read.PassedOver) != 0 {
		t.Fatalf("after the phone's write: %+v, %v", read, err)
	}
	world.wantRemoved(t, "after the phone's write", read)
	if _, held := read.file().Key("approvals"); held {
		t.Error("the laptop's approvals came through")
	}
	// the same change again writes nothing
	if again, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, setModels, nil); err != nil || again.Version != read.Version {
		t.Errorf("the same change again: %+v, %v", again, err)
	}
}

// Versions of a tagged sidecar say nothing: they name nobody, limit nothing and leave nothing to confirm.
func TestHarnessConfigNamesNoOtherWriter(t *testing.T) {
	world, place := newTestMemberRemovedWorld(t)
	world.vault.put(world.tagged, []byte(`{"version":1,"approvals":{"mode":"ask"},"models":{"allow":[]}}`))
	read, err := world.store.readFileAt(t.Context(), place, MemberHarnessConfigPath)
	if err != nil || read.Source != MemberHarnessConfigSourceMissing || len(read.PassedOverDevices) != 0 || len(read.Unconfirmed) != 0 {
		t.Fatalf("a tagged sidecar's version: %+v, %v", read, err)
	}
	if mode, err := safetyApprovalMode(read); err != nil || mode != safetyApprovalModeAuto {
		t.Errorf("approvals over a tagged sidecar's version: %q, %v", mode, err)
	}
}

// Notes a removed device wrote aren't used and are named, also after a new note; and nothing of the names goes into the
// notes themselves.
func TestHarnessMemoryNamesARemovedDevice(t *testing.T) {
	world, place := newTestMemberRemovedWorld(t)
	for range 3 {
		world.vault.put(world.laptop, []byte(`{"version":1,"memory":{"disabled":false,"entries":[]}}`))
	}
	place.vault = &harnessMemoryVault{data: world.vault}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &harnessMemoryStore{store: world.store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) { return text, 0, nil },
		write: func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, nil, change, nil)
		},
	}
	read := func() (*MemberHarnessConfigRead, *HarnessMemory) {
		t.Helper()
		config, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath)
		if err != nil {
			t.Fatal(err)
		}
		memory, err := store.read(config)
		if err != nil {
			t.Fatal(err)
		}
		if len(memory.PassedOver) != 1 || memory.PassedOver[0].SidecarId != world.laptop {
			t.Errorf("the notes name %+v", memory.PassedOver)
		}
		return config, memory
	}
	if _, memory := read(); len(memory.Entries) != 0 {
		t.Error("the removed device's notes are used")
	}
	note := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "human", Kind: harnessMemoryPreference, Text: "short answers"}
	if err := store.append(t.Context(), place.vaultId, []HarnessMemoryEntry{note}, DefaultHarnessSettings()); err != nil {
		t.Fatalf("a new note: %v", err)
	}
	config, memory := read()
	if len(memory.Entries) != 1 || memory.Entries[0].Id != note.Id {
		t.Errorf("after a new note %+v", memory.Entries)
	}
	if _, held := config.Key("memory", "passed_over"); held {
		t.Error("the names went into the notes")
	}
}
