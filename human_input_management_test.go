//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
)

// A person saves a value for an address of a service they connected, and for no other: every host of the connection is
// offered once, and a choice with another label, account or address is refused before anything is written.
func TestSaveHumanInputForAChoice(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	entry, err := device.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("synthetic renewal")))
	if err != nil {
		t.Fatal(err)
	}
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, 10)}
	choices, err := store.choices(t.Context())
	if err != nil || len(choices) == 0 {
		t.Fatalf("%d choices, %v", len(choices), err)
	}
	seen := map[HumanSecretChoice]bool{}
	for _, choice := range choices {
		if choice.Label != "personal" || choice.Destination.ConnectionId != entry.RepoId || !choice.Destination.bound() || seen[choice] {
			t.Errorf("offered: %+v", choice)
		}
		seen[choice] = true
	}
	created := len(device.repos.created)
	value := []byte("synthetic-private-input")
	for _, change := range []func(choice *HumanSecretChoice){
		func(choice *HumanSecretChoice) { choice.Label = "work" },
		func(choice *HumanSecretChoice) { choice.Destination.ConnectionId = NewId() },
		func(choice *HumanSecretChoice) { choice.Destination.Origin = "https://demo.example:443" },
	} {
		other := choices[0]
		change(&other)
		if err := store.saveChosen(t.Context(), "registry", other, value); err == nil || len(device.repos.created) != created {
			t.Errorf("saved for a place that isn't offered: %+v", other)
		}
	}
	connect.AssertEqual(t, nil, store.saveChosen(t.Context(), "registry", choices[0], value))
	saved, err := store.listSaved(t.Context())
	if err != nil || len(saved) != 1 || saved[0].Name != "registry" || saved[0].Kind != "text" || saved[0].Destination != choices[0].Destination {
		t.Fatalf("saved: %+v, %v", saved, err)
	}
	view, err := store.list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateRedact {
		t.Fatal("the saved value isn't redacted here")
	}
}

// What an app checks before it asks for a save is what the save takes.
func TestHumanSecretNameAndValue(t *testing.T) {
	for name, valid := range map[string]bool{"registry": true, "Registry key-2_b.c": true, "": false, " ": false, "a:b": false, "a\u202eb": false, strings.Repeat("n", 49): false} {
		connect.AssertEqual(t, valid, HumanSecretNameValid(name))
	}
	longest := bytes.Repeat([]byte("v"), DefaultDeviceSealSettings().ValueMaxByteCount)
	for _, c := range []struct {
		value []byte
		valid bool
	}{{value: nil}, {value: []byte{0xff}}, {value: []byte("v"), valid: true}, {value: longest, valid: true}, {value: append(bytes.Clone(longest), 'v')}} {
		connect.AssertEqual(t, c.valid, HumanSecretValueValid(c.value))
	}
}
