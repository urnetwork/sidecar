//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A send into the member's own agents' enclave names it from its settings and its admission (§7.8, §27.7), so a person's
// approval makes that enclave known; an enclave those do not both hold is named by nothing.
func TestSponsorCrossingViewNamesTheMembersEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("build enclave")
	guest := net.incarnation("build incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, enclaveId))
	owner, state := &Sidecar{}, net.log.State()
	read := func(mutate func(read *EnclaveSettingsRead)) *EnclaveSettingsRead {
		settings := &EnclaveSettingsRead{EnclaveId: enclaveId, Version: 2, base: 2, File: &EnclaveSettingsFile{
			Version: 1, EnclaveId: enclaveId, Name: "build1", Shape: "cpu-4", Role: "agents", Provider: "reference", Label: "AP", Egress: "auto",
			Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, SidecarId: &guest.sidecarId}},
		}}
		if mutate != nil {
			mutate(settings)
		}
		return settings
	}
	for egress, mode := range map[string]uint32{"auto": 1, "exits": 2, "none": 3, "direct": approvalComputeEgressModeDirect} {
		view, err := sponsorCrossingView(owner, read(func(read *EnclaveSettingsRead) { read.File.Egress = egress }), net.member, state, time.UnixMilli(net.timeMs))
		if err != nil {
			t.Fatalf("egress %s: %v", egress, err)
		}
		reach, err := view.agentsReach()
		if err != nil || view.guest != guest.sidecarId || !bytes.Equal(reach.Fields.GetEnclaveId(), enclaveId.Bytes()) || reach.Fields.GetName() != "build1" ||
			reach.Fields.GetIncarnation() != 1 || reach.Fields.GetLabel() != "AP" || reach.EgressMode != mode || reach.Egress != egress {
			t.Fatalf("egress %s reads as %+v, %v", egress, reach, err)
		}
	}
	other := testConfigId("another sidecar")
	for name, mutate := range map[string]func(read *EnclaveSettingsRead){
		"no file":                    func(read *EnclaveSettingsRead) { read.File = nil },
		"a version passed over":      func(read *EnclaveSettingsRead) { read.PassedOver = []uint64{3} },
		"a version above it":         func(read *EnclaveSettingsRead) { read.base = 3 },
		"the indexer's":              func(read *EnclaveSettingsRead) { read.File.Role = "indexer" },
		"another enclave's":          func(read *EnclaveSettingsRead) { read.File.EnclaveId = other },
		"an incarnation not running": func(read *EnclaveSettingsRead) { read.File.Incarnations[0].Step = EnclaveStepRunning - 1 },
		"an incarnation not ours":    func(read *EnclaveSettingsRead) { read.File.Incarnations[0].SidecarId = &other },
		"an egress not known":        func(read *EnclaveSettingsRead) { read.File.Egress = "wide" },
	} {
		if view, err := sponsorCrossingView(owner, read(mutate), net.member, state, time.UnixMilli(net.timeMs)); err == nil {
			t.Errorf("%s: %+v", name, view)
		}
	}
	if view, err := sponsorCrossingView(owner, read(nil), other, state, time.UnixMilli(net.timeMs)); err == nil {
		t.Errorf("another member's: %+v", view)
	}
	// the product's own tools carry it, a person's agent and the daemon's sends alike
	if tools, err := owner.AgentsTools(); err != nil || tools.args.EnclaveReach == nil {
		t.Fatalf("the Sidecar's tools name no enclave: %+v, %v", tools, err)
	}
}

// An enclave's own daemon takes its admission as it stands, from its entry to its end, whatever the ordinary subject
// check says of a row with a sponsor and tags (IMP-10): refused, it would answer no file to its container.
func TestAgentsEnclaveSponsorStandsInsideItsAdmission(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("build enclave")
	guest := net.incarnation("build incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, enclaveId))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		row := phase.state.SidecarRow(guest.sidecarId)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, check := range []struct {
			name           string
			guest, enclave Id
			at             time.Time
			stands         bool
		}{
			{name: "from its entry", guest: guest.sidecarId, enclave: enclaveId, at: start, stands: true},
			{name: "until its end", guest: guest.sidecarId, enclave: enclaveId, at: end.Add(-time.Millisecond), stands: true},
			{name: "before its entry", guest: guest.sidecarId, enclave: enclaveId, at: start.Add(-time.Millisecond)},
			{name: "at its end", guest: guest.sidecarId, enclave: enclaveId, at: end},
			{name: "as another enclave", guest: guest.sidecarId, enclave: testConfigId("another enclave"), at: start},
			{name: "its sponsor's own device", guest: net.sponsorDevice.sidecarId, enclave: enclaveId, at: start},
			{name: "a sidecar nobody admitted", guest: testConfigId("another sidecar"), enclave: enclaveId, at: start},
		} {
			sponsor, stands := acl.agentsEnclaveSponsor(check.guest, check.enclave, check.at)
			if stands != check.stands || stands != (sponsor == net.member) {
				t.Errorf("%s, %s: stands %t for %v", phase.name, check.name, stands, sponsor)
			}
		}
	}
}

// An enclave with no internet still reaches out where a rule for its tag dials another device or the services one lists
// (§7.8, §26.7), and nowhere by a rule for others.
func TestEnclaveDialsReadsDialAndListenerRules(t *testing.T) {
	everyHost := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
	for name, test := range map[string]struct {
		targets func(server Id) []*protocol.AclTarget
		other   bool
		dials   bool
	}{
		"no rule":                        {},
		"a dial to a device":             {targets: func(server Id) []*protocol.AclTarget { return []*protocol.AclTarget{aclSidecarTarget(server)} }, dials: true},
		"a dial to listed services":      {targets: func(server Id) []*protocol.AclTarget { return testListenerTarget(everyHost) }, dials: true},
		"another tag's dial to a device": {targets: func(server Id) []*protocol.AclTarget { return []*protocol.AclTarget{aclSidecarTarget(server)} }, other: true},
		"another tag's listed services":  {targets: func(server Id) []*protocol.AclTarget { return testListenerTarget(everyHost) }, other: true},
	} {
		fixture := newAclTestFixture()
		owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
		server, enclaveTag := fixture.device(owner), fixture.tag(owner)
		enclave, source := fixture.agent(owner, enclaveTag), enclaveTag
		if test.other {
			source = fixture.tag(owner)
		}
		if test.targets != nil {
			fixture.rule([]Id{source}, test.targets(server), protocol.AclAction_ACL_ACTION_DIAL)
		}
		dials := fixture.state(t).enclaveDials(AclSidecarSubject(enclave), aclTestNow)
		if view := (&harnessCrossingView{mode: EnclaveEgressNone, dials: dials}); dials != test.dials || view.reaches() != test.dials {
			t.Errorf("%s: dials %t, reaches out %t", name, dials, view.reaches())
		}
	}
}
