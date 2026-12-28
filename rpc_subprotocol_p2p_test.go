//go:build !sidecar_http && !js

package sidecar

// PROTO-M6-02's lane choice (D-PROTO-10): an initiated send asks connect for its stream lane, which a P2P route may
// carry, only while EnablePeerP2p is on, from a sidecar's dispatcher, to a peer whose Hello verified; a reply keeps
// its request's lane only where such a send takes it; and an edge, the control id and an unverified peer get none.

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestPeerLaneOnlyForVerifiedSidecarsWhileEnabled(t *testing.T) {
	pair := newTestRpcPair(t)
	enable := func(settings *SidecarProtocolSettings) {
		settings.EnablePeerP2p = true
	}
	a := pair.add(newTestRpcIdentity(), enable)
	b := pair.add(newTestRpcIdentity(), func(settings *SidecarProtocolSettings) {
		settings.EnablePeerP2p = false
	})
	edge := pair.addEdge(enable)

	if opts := a.subprotocol.peerLaneOpts(b.clientId); len(opts) != 0 {
		t.Errorf("a lane before the Hello: %v", opts)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := a.subprotocol.EnsureHello(ctx, Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if opts := a.subprotocol.peerLaneOpts(b.clientId); len(opts) != 1 {
		t.Errorf("no stream lane to a verified sidecar with P2P on: %v", opts)
	}
	if opts := b.subprotocol.peerLaneOpts(a.clientId); len(opts) != 0 {
		t.Errorf("a stream lane with P2P off: %v", opts)
	}
	for name, opts := range map[string][]any{
		"the control id": a.subprotocol.peerLaneOpts(connect.ControlId),
		"an edge's":      edge.subprotocol.peerLaneOpts(a.clientId),
		"to an edge":     a.subprotocol.peerLaneOpts(edge.clientId),
	} {
		if len(opts) != 0 {
			t.Errorf("%s: %v", name, opts)
		}
	}

	key := connect.TransferKey{ForceStream: true, CompanionContract: true, LogicalLane: 3}
	if reply := a.subprotocol.replyLane(b.clientId, key); !reply.ForceStream || reply.CompanionContract || reply.LogicalLane != 3 {
		t.Errorf("P2P on: the reply rides %+v", reply)
	}
	for name, reply := range map[string]connect.TransferKey{
		"P2P off":                 b.subprotocol.replyLane(a.clientId, key),
		"to a peer without Hello": a.subprotocol.replyLane(connect.NewId(), key),
		"to an edge":              a.subprotocol.replyLane(edge.clientId, key),
		"an edge's":               edge.subprotocol.replyLane(a.clientId, key),
	} {
		if reply.ForceStream || reply.CompanionContract || reply.LogicalLane != 3 {
			t.Errorf("%s: the reply rides %+v", name, reply)
		}
	}
	if reply := a.subprotocol.replyLane(b.clientId, connect.TransferKey{LogicalLane: 3}); reply.ForceStream {
		t.Errorf("a request on the relay is answered on %+v", reply)
	}
}

// Shows the network's direct_links beside the admissions, as ConfigAuthority does.
type testDirectLinksAuthority struct {
	*testAdmissionAuthority
	on bool
}

func (self *testDirectLinksAuthority) DirectLinksOn() bool { return self.on }

type testDirectLinksAdmissions struct{ authority SidecarAuthority }

func (self *testDirectLinksAdmissions) Authority() SidecarAuthority { return self.authority }
func (self *testDirectLinksAdmissions) Admitted() bool              { return true }

// A verified peer is reached directly while the network lets its devices, and never one paired from another network,
// suspended, or on a restricted session.
func TestPeerMayGoDirect(t *testing.T) {
	peerId := NewId()
	peer := func(edit func(peer *SubprotocolPeerIdentity)) *SubprotocolPeerIdentity {
		peer := &SubprotocolPeerIdentity{SidecarId: peerId, Admission: &AclSidecar{Row: &bridge.SidecarRow{}}}
		if edit != nil {
			edit(peer)
		}
		return peer
	}
	admissions := newTestAdmissionAuthority()
	authority := &testDirectLinksAuthority{testAdmissionAuthority: admissions, on: true}
	subprotocol := &Subprotocol{admissions: &testDirectLinksAdmissions{authority: authority}}
	if !subprotocol.peerMayGoDirect(peer(nil)) {
		t.Error("a standing device of the network is not reached directly")
	}
	for name, edit := range map[string]func(peer *SubprotocolPeerIdentity){
		"restricted": func(peer *SubprotocolPeerIdentity) { peer.Restricted, peer.Admission = true, nil },
		"paired":     func(peer *SubprotocolPeerIdentity) { peer.Admission.Row.Capabilities = configCapabilityPaired },
	} {
		if subprotocol.peerMayGoDirect(peer(edit)) {
			t.Errorf("a peer that is %s is reached directly", name)
		}
	}
	authority.on = false
	if subprotocol.peerMayGoDirect(peer(nil)) || subprotocol.directLinksOn() {
		t.Error("the network turned direct links off, and one is made")
	}
	authority.on = true
	admissions.suspend(peerId, true)
	if subprotocol.peerMayGoDirect(peer(nil)) {
		t.Error("a suspended peer is reached directly")
	}
	subprotocol.admissions = &testDirectLinksAdmissions{authority: admissions}
	if subprotocol.peerMayGoDirect(peer(nil)) {
		t.Error("an authority that shows no setting allows a direct link")
	}
}
