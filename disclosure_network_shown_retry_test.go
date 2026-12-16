//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A lost BASE reply leaves a signed config head. Only a new confirmation of the same
// acknowledgment can publish it unchanged, and the current signer must still authorize it.
func TestNetworkDisclosurePendingConfirmation(t *testing.T) {
	for _, phase := range []string{"same document", "signer refused", "sign-in retired", "policy changed", "new version"} {
		testNetworkDisclosurePendingConfirmationPhase(t, phase)
	}
}

// One phase of a reconfirmation after a lost BASE reply.
func testNetworkDisclosurePendingConfirmationPhase(t *testing.T, phase string) {
	world := newTestNetworkDisclosureReview(t, true)
	answer := world.transport.answer
	world.transport.answer = func(*http.Request, []byte) (*http.Response, error) {
		return nil, errors.New("lost base response")
	}
	first, shown := world.open("inference:directtest", "en")
	if pin, err := first.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); pin != nil ||
		!errors.Is(err, ErrNetworkDisclosureUnconfirmed) {
		t.Fatalf("%s: first publication returned %v, %v", phase, pin, err)
	}
	original := world.ref.committed
	if original == nil || world.ref.prepared != 1 || world.transport.requestCount() != 1 {
		t.Fatalf("%s: the first confirmed action did not leave one pending push", phase)
	}
	world.transport.answer = answer
	if phase == "new version" {
		world.showVersionFour()
		// Stop the fresh push at EVS admission, before this single-push ref would
		// need to publish a second committed version.
		world.ref.beforeSend = func() { world.core.instance.Lock() }
	}
	second, current := world.open(shown.Id, "en")
	if (current.Version != shown.Version) != (phase == "new version") {
		t.Fatalf("%s: unexpected displayed version for the reopened review", phase)
	}
	sign := second.actor.sign
	active := true
	signed := 0
	second.actor.sign = func(body []byte) (*bridge.Signed, error) {
		signed++
		if phase == "signer refused" {
			return nil, ErrSidecarSignRefused
		}
		statement, err := sign(body)
		if err == nil {
			switch phase {
			case "sign-in retired":
				active = false
			case "policy changed":
				world.showVersionFour()
			}
		}
		return statement, err
	}
	pin, err := second.AckShown(t.Context(), current, SidecarActConfirmed, func() bool { return active })
	if signed != 1 || world.ref.committed != original {
		t.Fatalf("%s: the reopened review signed %d times or replaced the pending push", phase, signed)
	}
	if phase == "same document" {
		if err != nil || pin == nil || world.ref.prepared != 1 || world.transport.requestCount() != 2 {
			t.Fatalf("%s: the exact retry prepared %d pushes and returned %v, %v", phase, world.ref.prepared, pin, err)
		}
		world.assertRecorded(current, true)
		return
	}
	want := ErrNetworkDisclosureRefused
	prepared := 1
	switch phase {
	case "signer refused":
		want = ErrSidecarSignRefused
	case "policy changed":
		want = ErrDisclosureChanged
	case "new version":
		prepared = 2
	}
	if pin != nil || !errors.Is(err, want) || world.ref.prepared != prepared || world.transport.requestCount() != 1 {
		t.Fatalf("%s: a changed retry prepared %d pushes and returned %v, %v", phase, world.ref.prepared, pin, err)
	}
}
