//go:build ios_extension || sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// Where nobody can be asked no removal is signed, not even one that a call says was confirmed.
func TestNoMemberRevokeIsSignedWhereNobodyIsAsked(t *testing.T) {
	net, member, _, _ := newTestConfigMemberRemoveNet(t)
	sidecar, _, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	if _, err := sidecar.SignMemberRevoke(t.Context(), member, testMemberRevokePlanId(t, sidecar, member), SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a removal that nobody was asked about: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}
