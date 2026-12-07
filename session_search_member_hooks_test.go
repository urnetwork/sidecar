//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
)

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterSameNetworkPairing(t *testing.T) {
	testSessionMemberSearchDiscard(t, func(world *testSessionMemberSearch) {
		world.bind(2, true)
	})
}

func TestSessionSearchForMemberDiscardsAnEncodedReplyAfterAdmissionLoss(t *testing.T) {
	testSessionMemberSearchDiscard(t, func(world *testSessionMemberSearch) {
		world.core.records.record.writer.authFunc = nil
	})
}

// Retires the scope after the held scan and encoding but before the native caller receives the reply.
func testSessionMemberSearchDiscard(t *testing.T, retire func(*testSessionMemberSearch)) {
	t.Helper()
	world := newTestSessionMemberSearch(t)
	if answer, err := world.search(world.net.ownerMemberId); answer == "" || err != nil {
		t.Fatalf("the control search returned %q, %v", answer, err)
	}
	reachedDelivery := false
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "session.search.member.delivery.before" {
			reachedDelivery = true
			retire(world)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	if answer, err := world.search(world.net.ownerMemberId); !reachedDelivery || answer != "" || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a retired search scope returned %q, %v at delivery=%v", answer, err, reachedDelivery)
	}
}
