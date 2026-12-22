//go:build !ios_extension && !sidecar_http

// Exercise the actual device seals against in-memory signed ReaderKeys
// and repos. No system keychain, daemon or account participates.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// A saved value stays masked, owner-bound, destination-bound and absent
// from the metadata. A stale erase must leave the standing record intact.
func TestHumanInputSavedOwnerAndBinding(t *testing.T) {
	world, _, definitions, device := newTestConnectionWorld(t)
	ctx := context.Background()
	listStore := &testRedactionListStore{}
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, listStore, 10)}
	field := HumanInputField{Label: "demo input", Kind: "password"}
	value := []byte("synthetic-private-input-one")
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	if err := store.Save(ctx, destination, field, value); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, destination, field, value); err == nil || len(device.repos.created) != 1 {
		t.Fatal("a repeated name allocated another repo")
	}
	id := device.repos.created[0]
	content := world.file(id, humanSecretFile)
	if len(content) == 0 || bytes.Contains(content, value) || bytes.Contains(listStore.data, value) {
		t.Fatal("no encrypted record or an exposed input")
	}
	if _, err := parseHumanSecret(append(bytes.Clone(content[:len(content)-1]), []byte(`,"new":true}`)...)); err == nil {
		t.Fatal("an unknown field would be lost on keeper write")
	}
	first, err := store.listSaved(ctx)
	if err != nil || len(first) != 1 || first[0].Destination != destination || first[0].Name != field.Label || first[0].LastUsedAtMs != 0 {
		t.Fatal("missing or inaccurate metadata")
	}
	other := NewId()
	peer := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &other, consented: true}, definitions, nil)
	remote := &humanSecretStore{store: peer.store, list: newTestRedactionList(t, &testRedactionListStore{}, 11)}
	if saved, err := remote.listSaved(ctx); err != nil || len(saved) != 0 {
		t.Fatal("another member listed this input")
	}
	if got, err := remote.Open(ctx, destination, field.Label); err == nil || got != nil {
		t.Fatal("another member opened this input")
	}
	if bound, err := remote.Binding(ctx, field.Label); err == nil || bound != nil {
		t.Fatal("another member read where this input goes")
	}
	if bound, err := store.Binding(ctx, field.Label); err != nil || *bound != first[0] {
		t.Fatal("the binding is not the saved one, or reading it counted as a use")
	}
	swapped := destination
	swapped.ConnectionId = NewId()
	if got, err := store.Open(ctx, swapped, field.Label); err == nil || got != nil {
		t.Fatal("reused a value on a different connection")
	}
	// Even rewriting both the public destination and the derived purpose
	// cannot move the authenticated ciphertext to that connection.
	record, err := parseHumanSecret(content)
	if err != nil {
		t.Fatal(err)
	}
	record.Info.Destination = swapped
	record.Value.Purpose = record.Info.purpose()
	forged, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.put(id, humanSecretFile, forged)
	if got, err := store.Open(ctx, swapped, field.Label); err == nil || got != nil {
		t.Fatal("a substituted destination opened the old entry")
	}
	world.put(id, humanSecretFile, content)
	got, err := store.Open(ctx, destination, field.Label)
	defer clear(got)
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("the originating member could not recover the saved input")
	}
	last, err := store.listSaved(ctx)
	if err != nil || len(last) != 1 || last[0].LastUsedAtMs < first[0].SavedAtMs {
		t.Fatal("the last use was lost")
	}
	if store.erase(ctx, first[0]) == nil || store.erase(ctx, last[0]) != nil {
		t.Fatal("erase was not tied to the displayed entry")
	}
	if saved, err := store.listSaved(ctx); err != nil || len(saved) != 0 {
		t.Fatal("erase did not remove the repo")
	}
	view, err := store.list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateRedact {
		t.Fatal("permanent masking was lost after erase")
	}
}

// No one-time code, unbound destination, list failure or lost write can
// leave a saved value. Errors never include the attempted contents.
func TestHumanInputSavedRefusals(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	ctx := context.Background()
	listStore := &testRedactionListStore{fail: errors.New("synthetic list failure")}
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, listStore, 12)}
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	field := HumanInputField{Label: "sample", Kind: "text"}
	value := []byte("synthetic-private-input-two")
	refuse := func(where HumanDestination, input HumanInputField) {
		t.Helper()
		if err := store.Save(ctx, where, input, value); err != ErrHumanInputUnavailable {
			t.Fatal("save failed to refuse safely")
		}
	}
	refuse(destination, field)
	store.list = newTestRedactionList(t, &testRedactionListStore{}, 13)
	refuse(destination, HumanInputField{Kind: "code", Label: "sample"})
	refuse(HumanDestination{}, field)
	if len(device.repos.created) != 0 {
		t.Fatal("a failed precondition created a repo")
	}
	device.repos.failWrites(errors.New("synthetic write failure"))
	refuse(destination, field)
	if len(device.repos.deleted) != 1 || device.repos.deleted[0] != device.repos.created[0] {
		t.Fatal("a failed save left a repo")
	}
}
