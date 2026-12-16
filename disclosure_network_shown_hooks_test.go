//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"net/http"
	"testing"
)

// A replacement after the base request has selected its bearer still prevents the HTTP send.
func TestNetworkDisclosureReviewRechecksBaseAtHttpAdmission(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	replaced := false
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "api.send.before" && key == "config_projection_publish" {
			replaced = true
			world.core.generationRefused(world.core.Identity().Generation)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrNetworkDisclosureUnconfirmed) {
		t.Fatalf("the acknowledgment with a pending ref returned %v", err)
	}
	if !replaced || world.ref.committed == nil || world.transport.requestCount() != 0 {
		t.Fatal("the base was sent after its enrolled signer was replaced")
	}
}

// A 409 repeats the base's admission check after the writer re-signs the same committed head.
func TestNetworkDisclosureReviewRechecksRetriedBaseAtHttpAdmission(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	world.transport.answer = func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.Header.Get("Authorization") != "Bearer "+world.api.currentByJwt() {
			t.Fatal("the API did not send its enrolled device credential")
		}
		return syntheticResponse(request, http.StatusConflict, "{}", nil), nil
	}
	attempts := 0
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "api.send.before" && key == "config_projection_publish" {
			attempts++
			if attempts == 2 {
				if _, err := world.policies.Offer(world.attest.policy(t, 4)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	_, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true })
	if !errors.Is(err, ErrNetworkDisclosureUnconfirmed) || errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the changed policy after a committed ref returned %v", err)
	}
	if attempts != 2 || world.ref.prepared != 1 || world.ref.committed == nil || world.transport.requestCount() != 1 {
		t.Fatalf("the writer prepared %d pushes, reached %d API admissions, and sent %d",
			world.ref.prepared, attempts, world.transport.requestCount())
	}
}
