//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A private value that a browser saves takes the person's presence key.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// In a browser the person's presence key confirms which service gets the value, at which address and under which name.
// The value is in nothing that they sign, and nothing is kept without them.
func TestSaveHumanInputInABrowserTakesPresence(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	if _, err := device.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("synthetic renewal"))); err != nil {
		t.Fatal(err)
	}
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, 10), gate: browser.core.openHarnessSave}
	choices, err := store.choices(t.Context())
	if err != nil || len(choices) == 0 {
		t.Fatalf("%d choices, %v", len(choices), err)
	}
	created := len(device.repos.created)
	value := []byte("synthetic-private-input")

	saver.answer = func(message []byte) (*bridge.WebAuthnEvidence, error) {
		return nil, errors.New("the person closed the prompt")
	}
	if err := store.saveChosen(t.Context(), "registry", choices[0], value); !errors.Is(err, ErrSidecarActPresence) || len(device.repos.created) != created {
		t.Fatalf("saved without the person: %v", err)
	}
	saver.answer, saver.facts, saver.seen = nil, nil, nil
	connect.AssertEqual(t, nil, store.saveChosen(t.Context(), "registry", choices[0], value))
	want := []string{"act: private_value", "service: personal", "url: " + choices[0].Destination.Origin, "private_name: registry"}
	asked := [][]string{}
	for _, facts := range saver.facts {
		asked = append(asked, testFactTexts(facts))
	}
	if len(asked) != 1 || !slices.Equal(asked[0], want) {
		t.Fatalf("the person was asked %q, not %q", asked, want)
	}
	for _, message := range saver.seen {
		if bytes.Contains(message, value) {
			t.Error("the value is in what is signed")
		}
	}

	// nobody is asked for a name that the store would refuse
	if err := store.saveChosen(t.Context(), "registry", choices[0], value); err == nil || len(saver.facts) != 1 {
		t.Errorf("a name in use: %v, %d questions", err, len(saver.facts))
	}
}
