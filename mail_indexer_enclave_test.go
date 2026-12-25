//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A Team's indexer enclave among the receivers of a block set (mail_indexer_enclave.go).

import (
	"slices"
	"testing"
	"time"
)

// A Team's indexer enclave is designated by its enclave, never by the device an incarnation is, so the devices'
// designations do not name it. It counts as a receiver from the end of the Team's notice: the block set goes to it, so
// it takes no mail of a sender the member blocked, and her app asks for no other indexer.
func TestIndexerEnclaveCountsAmongTheReceivers(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, true)
	designation, ok := net.log.State().EnclaveIndexer(net.timeMs, gate.Settings.IndexerTeamReceptionDelay, nil)
	if !ok {
		t.Fatal("missing Team designation")
	}
	net.grantMailListen(testConfigDevice{sidecarId: gate.SidecarId})
	client := &MailClient{clock: world.clock, sidecarId: net.owner.sidecarId}
	check := func(when string, services MailIndexerServices, want ...Id) {
		t.Helper()
		config := net.log.State()
		acl, err := config.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if ids := client.enclaveReceivers(config, services); !slices.Equal(ids, want) {
			t.Errorf("%s: the enclave's receivers are %v, not %v", when, ids, want)
		}
		if ids, err := client.blockReceivers(&MailBinding{Config: gate.State, IndexerServices: services}, acl, net.owner.memberId); err != nil || !slices.Equal(ids, want) {
			t.Errorf("%s: a block set goes to %v, not %v: %v", when, ids, want, err)
		}
	}
	begins := time.UnixMilli(designation.TimeMs).Add(gate.Settings.IndexerTeamReceptionDelay)
	world.clock.Advance(begins.Sub(world.clock.Now()) - time.Millisecond)
	check("before the notice has run", gate.Services)
	world.clock.Advance(time.Millisecond)
	check("once it receives", gate.Services, gate.SidecarId)
	check("designated for search alone", testConfigSearchServices)
}
