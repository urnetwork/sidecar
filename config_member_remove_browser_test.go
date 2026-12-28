//go:build !ios_extension && !sidecar_http

// What a browser is told of the removals that nobody signed yet (config_member_remove_browser.go), on
// config_member_remove_test.go's network.

package sidecar

import (
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A browser is told of the removals that somebody else began by the page's list, and of none that waits for other admins
// already. A list that names nobody says nothing.
func TestMemberRemovalsLeftForABrowser(t *testing.T) {
	net, member, _, _ := newTestConfigMemberRemoveNet(t)
	other, _ := net.consentedMember("staying")
	core, _, _, _ := newTestMemberRemoveSidecar(t, net)
	listed := []Id{net.ownerMemberId, other}
	if left, err := core.MemberRemovalsLeft(listed); err != nil || !slices.Equal(left, []Id{member}) {
		t.Errorf("left: %v, %v", left, err)
	}
	if left, err := core.MemberRemovalsLeft(append(listed, member)); err != nil || len(left) != 0 {
		t.Errorf("left of a whole list: %v, %v", left, err)
	}
	if left, err := core.MemberRemovalsLeft(nil); err != nil || len(left) != 0 {
		t.Errorf("left of no list: %v, %v", left, err)
	}
	state := net.log.State()
	state.proposals[[sha256.Size]byte{1}] = &configProposal{
		row: &bridge.ProposalRow{NotAfterMs: state.timeMs + 1}, statement: &configStatement{body: &bridge.MemberRevoke{MemberId: member.Bytes()}},
	}
	if left, err := core.MemberRemovalsLeft(listed); err != nil || len(left) != 0 {
		t.Errorf("left while it is proposed: %v, %v", left, err)
	}
}
