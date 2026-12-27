//go:build !ios_extension && !sidecar_http

// The person's agents' enclave among the devices that hold their connections (DESIGN-COMPUTE §8.5, §11.4, §25.6; IC-20,
// CO-43), judged by the verified state a real network's log folds to.

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the member's devices seal to one another, their agents' enclave holds too, until its admission expires. An
// indexer's enclave holds nothing of any member's, and an agents' enclave nothing of another member's.
func TestDeviceSealHolderTakesTheMembersAgentsEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("agents enclave that holds connections")
	admit := net.enclaveAdmission(incarnation, net.member, testConfigId("enclave that holds connections"))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	indexer := net.incarnation("indexer enclave that holds none")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.indexerEnclaveAdmission(indexer, testConfigId("indexer that holds none")))

	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(phase.state.TimeMs())
		for name, want := range map[string]struct {
			device Id
			member Id
			now    time.Time
			holds  bool
		}{
			"the sponsor's own device":             {device: net.sponsorDevice.sidecarId, member: net.member, now: now, holds: true},
			"the sponsor's agents' enclave":        {device: incarnation.sidecarId, member: net.member, now: now, holds: true},
			"that enclave once it expired":         {device: incarnation.sidecarId, member: net.member, now: time.UnixMilli(admit.GetNotAfter())},
			"that enclave for another member":      {device: incarnation.sidecarId, member: net.ownerMemberId, now: now},
			"the network's indexer, for a member":  {device: indexer.sidecarId, member: net.member, now: now},
			"the network's indexer, for its owner": {device: indexer.sidecarId, member: net.ownerMemberId, now: now},
		} {
			if held := deviceSealHolder(acl, want.device, want.member, want.now); held != want.holds {
				t.Errorf("%s: %s holds the member's connections: %t", phase.name, name, held)
			}
		}
	}
}
