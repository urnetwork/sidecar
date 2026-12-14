//go:build !ios_extension && !sidecar_http && !js

// An agents' enclave's own view goes to its sponsor's consented devices (LSTN-M14-01; DESIGN-COMPUTE §26.8, §11.4's bit
// 3): its incarnation's admission names the member beside its two tags, with no sponsor row.

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An agents' enclave answers its own view, its container's sockets among it, to a consented device of the member its
// admission names, and to no other member's device; a bit-3 row whose member the network no longer holds, and a tagged
// sidecar with no sponsor and no bit, give it to no one.
func TestListenersAskGivesAnEnclavesOwnViewToItsSponsor(t *testing.T) {
	cast := &testListenersAskCast{aclStatementCast: newAclStatementCast()}
	fixture := cast.fixture
	enclaveTag := fixture.tag(cast.member)
	enclave := fixture.agent(cast.member, enclaveTag)
	delete(fixture.view.sponsors, enclave)
	fixture.admission(enclave).Row.Sponsor = nil
	fixture.admission(enclave).Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	fixture.admission(enclave).Row.MemberId = cast.member.Bytes()
	orphaned := fixture.agent(cast.member, enclaveTag)
	delete(fixture.view.sponsors, orphaned)
	fixture.admission(orphaned).Row.Sponsor = nil
	fixture.admission(orphaned).Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	fixture.admission(orphaned).Row.MemberId = NewId().Bytes()
	unsponsored := fixture.agent(cast.member, enclaveTag)
	delete(fixture.view.sponsors, unsponsored)
	fixture.admission(unsponsored).Row.Sponsor = nil
	cast.state = fixture.state(t)
	authority := cast.authority()
	for _, c := range []struct {
		name    string
		host    Id
		asker   Id
		ownView bool
	}{
		{name: "the sponsor's laptop", host: enclave, asker: cast.laptop, ownView: true},
		{name: "the sponsor's phone", host: enclave, asker: cast.phone, ownView: true},
		{name: "another member's device", host: enclave, asker: cast.stranger},
		{name: "a member's tagged agent", host: enclave, asker: cast.agent},
		{name: "an enclave whose member is gone", host: orphaned, asker: cast.laptop},
		{name: "a tagged sidecar with no sponsor and no bit", host: unsponsored, asker: cast.laptop},
	} {
		if ownView := authority.SeesOwnView(c.asker, c.host); ownView != c.ownView {
			t.Errorf("%s sees the own view %t, want %t", c.name, ownView, c.ownView)
		}
	}
	if stands, err := authority.Stands(cast.laptop, time.UnixMilli(1)); err != nil || !stands {
		t.Fatalf("the sponsor's laptop stands %t, %v", stands, err)
	}
}
