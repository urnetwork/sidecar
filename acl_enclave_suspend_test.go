//go:build !ios_extension

// A sponsor's Suspend of their own agents' enclave, through signed admission and restoration (§8.6's one switch;
// DESIGN-COMPUTE §11.4).

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person whose vault an agents' enclave opens stops it as they stop any other agent of theirs, though they are no
// admin: it reads nothing from the entry on, neither it nor another member lifts that, and the sponsor does.
func TestAgentsEnclaveSponsorSuspendsIt(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, anotherDevice := net.consentedMember("another member")
	vaultId, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId
	check := func(when string, reads bool) {
		t.Helper()
		for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
			acl, err := phase.state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			access := acl.EvsAccess(AclSidecarSubject(id), vaultId, AclTokenAudienceEvs, time.UnixMilli(phase.state.TimeMs()))
			if access.Rights.Has(AclEvsRead) != reads || !reads && access.Reason != AclReasonSuspended {
				t.Errorf("%s, %s: %+v", when, phase.name, access)
			}
		}
	}
	check("admitted", true)
	suspendId := aclTestSuspendId("the sponsor's stop")
	suspend := func() *bridge.Suspend {
		return &bridge.Suspend{Header: net.header(), Subject: id.Bytes(), SuspendId: suspendId}
	}
	unsuspend := func() *bridge.Unsuspend {
		return &bridge.Unsuspend{Header: net.header(), Subject: id.Bytes(), SuspendId: suspendId}
	}
	net.mustRefuse(anotherDevice, bridge.SignedType_SIGNED_SUSPEND, suspend(), ErrConfigAuthority)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SUSPEND, suspend())
	check("suspended", false)
	net.mustRefuse(anotherDevice, bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(), ErrConfigAuthority)
	net.mustRefuse(runner, bridge.SignedType_SIGNED_UNSUSPEND, unsuspend(), ErrConfigAuthority)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_UNSUSPEND, unsuspend())
	check("lifted", true)
}
