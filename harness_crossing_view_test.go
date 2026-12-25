//go:build !ios_extension && !sidecar_http

package sidecar

// What a crossing's approval shows of the enclave it goes to (harness_crossing_view.go).

import (
	"bytes"
	"errors"
	"strings"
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
	// a rule before the settings decides: the enclave its sponsor chose none for reaches out under the network's exits,
	// so a tainted run's send to it asks (§7.8), and one held at none by the network does not
	for _, row := range []struct {
		signer  testConfigDevice
		subject Id
		mode    bridge.BridgeEgressMode
		body    *bridge.BridgeEgressBody
		want    map[string]EnclaveEgressMode
	}{
		{signer: net.owner, subject: EnclaveTagAtom(), mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, body: &bridge.BridgeEgressBody{ExitSidecarIds: [][]byte{net.owner.sidecarId.Bytes()}},
			want: map[string]EnclaveEgressMode{"none": EnclaveEgressExits, "auto": EnclaveEgressExits, "direct": EnclaveEgressDirect}},
		{signer: net.owner, subject: EnclaveTagAtom(), mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE,
			want: map[string]EnclaveEgressMode{"none": EnclaveEgressNone, "auto": EnclaveEgressNone, "direct": EnclaveEgressNone}},
	} {
		net.mustPost(row.signer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(row.subject, row.mode, row.body))
		for egress, want := range row.want {
			view, err := sponsorCrossingView(owner, read(func(read *EnclaveSettingsRead) { read.File.Egress = egress }), net.member, net.log.State(), time.UnixMilli(net.timeMs))
			if err != nil || view.mode != want || view.reaches() != (want != EnclaveEgressNone) {
				t.Errorf("%s under the network's %s: %+v, %v", egress, row.mode, view, err)
			}
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(EnclaveTagAtom(), bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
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

// The enclave's own view of what it reaches, on the row its admission gives it, which names its sponsor beside its tags. An
// admission that ended, another enclave's settings and an egress not in force give none.
func TestCrossingViewOnTheEnclaveItself(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId, guest := testConfigId("build enclave"), net.incarnation("build incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, enclaveId))
	device, acts, _ := newActTestSidecar(t)
	t.Cleanup(device.InstallAuthority(&testEnclaveAdmitAuthority{testActAuthority: acts, state: net.log.State()}))
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		device.identity.SidecarId = guest.sidecarId
	}()
	components := newSidecarComputeComponents(device, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, newFetchEnclaveComponent, nil),
	})
	device.compute.Store(components)
	t.Cleanup(components.close)
	plan, _, _, _, _ := newTestEnclaveEgressPlan(t)
	if err := plan.Apply(t.Context(), &EnclaveEgressState{Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	remove, err := device.InstallWebFetchEnclaveEgress(plan)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	admitted := time.UnixMilli(net.timeMs)
	for _, test := range []struct {
		name      string
		enclaveId Id
		egress    EnclaveEgressMode
		now       time.Time
		cause     string
	}{
		{name: "its own", enclaveId: enclaveId, egress: EnclaveEgressNone, now: admitted},
		{name: "ended", enclaveId: enclaveId, egress: EnclaveEgressNone, now: admitted.Add(24 * time.Hour), cause: "the enclave's admission does not hold"},
		{name: "another enclave", enclaveId: testConfigId("another enclave"), egress: EnclaveEgressNone, now: admitted, cause: "the enclave's admission does not hold"},
		{name: "another egress", enclaveId: enclaveId, egress: EnclaveEgressAuto, now: admitted, cause: "the egress in force is not the settings'"},
	} {
		device.clock = &testEnclaveAdmitClock{Clock: device.clock, now: test.now}
		view, err := device.crossingView(t.Context(), &EnclaveSettingsFile{
			Version: 1, EnclaveId: test.enclaveId, Name: "build1", Shape: "cpu-4", Role: "agents", Provider: "reference", Label: "AP", Egress: string(test.egress),
			Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, SidecarId: &guest.sidecarId}},
		}, guest.sidecarId)
		if test.cause != "" {
			if err == nil || !errors.Is(err, ErrConnectionPrivateContainer) || !strings.Contains(err.Error(), test.cause) {
				t.Errorf("%s: %+v, %v", test.name, view, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
		} else if !view.valid() || view.guest != guest.sidecarId || view.sponsor != net.member || view.mode != EnclaveEgressNone || view.reaches() {
			t.Errorf("%s: %+v", test.name, view)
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

// ENC-2. An agent started in an enclave makes its own repo with its first message, which moves the configuration's pin and
// nothing the person's device started it under. Another setting, incarnation or reach ends it.
func TestStartedChildKeepsItsReachPastAnotherPin(t *testing.T) {
	enclaveId, writer := NewId(), NewId()
	view := func(mutate func(view *harnessCrossingView)) *harnessCrossingView {
		view := &harnessCrossingView{read: &EnclaveSettingsRead{Version: 3}, mode: EnclaveEgressAuto,
			pin: &bridge.AuthPin{Version: 40}, enclave: &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(), Name: "build1", Incarnation: 1}}
		view.read.WriterSidecarId = writer
		if mutate != nil {
			mutate(view)
		}
		return view
	}
	started := view(nil)
	if !view(func(view *harnessCrossingView) { view.pin = &bridge.AuthPin{Version: 41} }).sameReach(started) {
		t.Error("another statement in the network's log changed the reach")
	}
	for what, mutate := range map[string]func(view *harnessCrossingView){
		"settings":    func(view *harnessCrossingView) { view.read.Version = 4 },
		"writer":      func(view *harnessCrossingView) { view.read.WriterSidecarId = NewId() },
		"egress":      func(view *harnessCrossingView) { view.mode = EnclaveEgressDirect },
		"dials":       func(view *harnessCrossingView) { view.dials = true },
		"incarnation": func(view *harnessCrossingView) { view.enclave.Incarnation = 2 },
		"no settings": func(view *harnessCrossingView) { view.read = nil },
	} {
		if view(mutate).sameReach(started) {
			t.Errorf("another %s kept the reach", what)
		}
	}
}
