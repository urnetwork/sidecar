// The deployment's own launch authority: which device, approval and terms it takes, and what it refuses. Every
// identity, key and approval is synthetic.
package computeservice

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A member's two devices in a verified projection, only the first of which approves, and a launch the first prepared.
type testEnclaveAuthorityWorld struct {
	t         *testing.T
	authority *ComputeEnclaveAuthority
	snapshot  *sidecar.AclGateSnapshot
	ref       EnclaveIncarnation
	member    sidecar.Id
	device    sidecar.Id
	reader    sidecar.Id
	role      protocol.EnclaveRole
}

func newTestEnclaveAuthorityWorld(t *testing.T) *testEnclaveAuthorityWorld {
	t.Helper()
	return newTestEnclaveAuthorityWorldOf(t, sidecar.NewId())
}

func newTestEnclaveAuthorityWorldOf(t *testing.T, networkId sidecar.Id) *testEnclaveAuthorityWorld {
	t.Helper()
	view := sidecartest.NewFakeAclView()
	self := &testEnclaveAuthorityWorld{t: t, member: view.AddMember(bridge.MemberRole_MEMBER_ROLE_OWNER),
		role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS}
	self.device, self.reader = view.AddDevice(self.member), view.AddDevice(self.member)
	invited := view.Sidecar(self.device).Row
	invited.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
	invited.AdmissionSigners = [][]byte{testComputeId("admitting-device").Bytes()}
	self.ref = EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	gate := newTestComputeGate()
	gate.install(t, self.ref.NetworkId, &protocol.AclRows{}, view)
	self.snapshot = gate.snapshots[self.ref.NetworkId]
	authority, err := NewComputeEnclaveAuthority(func(context.Context, sidecar.Id) (string, error) { return "pro", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.authority = authority
	return self
}

func (self *testEnclaveAuthorityWorld) caller(device sidecar.Id) *ComputeCaller {
	return &ComputeCaller{NetworkId: self.ref.NetworkId, SidecarId: device, MemberId: self.member, Consented: true, Snapshot: self.snapshot}
}

// The launch of incarnation, by the device, under an approval change edits first.
func (self *testEnclaveAuthorityWorld) approved(incarnation uint64, change func(*protocol.EnclaveFields)) EnclaveBrokerCheck {
	self.t.Helper()
	ref, role := self.ref, self.role
	ref.Incarnation = incarnation
	spec := testEnclaveLaunchSpec(self.t, ref, self.device, role, sidecar.DefaultEnclaveFormatSettings())
	fields := &protocol.EnclaveFields{EnclaveId: ref.EnclaveId.Bytes(), Incarnation: incarnation,
		Provider: sidecar.EnclaveProviderCathedral, Shape: "cpu-2", PricePerHour: 24_000_000}
	if change != nil {
		change(fields)
	}
	action, err := sidecartest.EnclaveLaunchApproval(ref.NetworkId, fields, role)
	if err != nil {
		self.t.Fatal(err)
	}
	return EnclaveBrokerCheck{Route: ComputeRouteEnclaveCreate, Launch: &protocol.EnclaveCreateRequest{
		Role: role, Shape: "cpu-2", Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256,
		Action: action.Bytes, Decisions: [][]byte{[]byte("a decision the route verifies")},
	}}
}

// The start after the current incarnation that mode's own effect key names, with no approval.
func (self *testEnclaveAuthorityWorld) start(mode uint32) EnclaveBrokerCheck {
	self.t.Helper()
	check := self.approved(2, nil)
	check.Route = ComputeRouteEnclaveStart
	check.Launch.Action, check.Launch.Decisions, check.Launch.StartAuthority = nil, nil, mode
	key, err := sidecar.EnclaveStartEffectKey(mode, check.Launch.Bootstrap)
	if err != nil {
		self.t.Fatal(err)
	}
	check.EffectKey = key
	check.Current = &EnclaveRecord{Ref: self.ref, SponsorSidecarId: self.device, ShapeId: "cpu-2", Role: check.Launch.Role,
		Provider: ComputeProviderIdCathedral, Egress: sidecar.EnclaveEgressExits, State: enclaveStopped, VmGone: true}
	return check
}

func (self *testEnclaveAuthorityWorld) refuses(label string, caller *ComputeCaller, check EnclaveBrokerCheck) {
	self.t.Helper()
	if err := self.authority.AuthorizeEnclave(self.t.Context(), caller, check); !errors.Is(err, ErrEnclaveUnauthorized) {
		self.t.Fatalf("%s: %v", label, err)
	}
}

// An approved launch passes from the device that approves for its member, and from no other: a device that approves
// nothing, a tagged one, a Community network's and one no verified configuration names are refused.
func TestEnclaveAuthorityTakesAnApprovingDevicesLaunch(t *testing.T) {
	world := newTestEnclaveAuthorityWorld(t)
	check := world.approved(1, nil)
	if err := world.authority.AuthorizeEnclave(t.Context(), world.caller(world.device), check); err != nil {
		t.Fatalf("the approving device's launch: %v", err)
	}
	world.refuses("a device that approves nothing", world.caller(world.reader), check)
	world.refuses("no caller", nil, check)
	tagged := world.caller(world.device)
	tagged.TagIds = []sidecar.Id{testComputeId("tag-ci")}
	if !tagged.Tagged() {
		t.Fatal("the synthetic agent is not tagged")
	}
	world.refuses("a tagged sidecar", tagged, check)
	community := world.caller(world.device)
	community.Community = true
	world.refuses("a Community network's", community, check)
	unverified := world.caller(world.device)
	unverified.Snapshot = nil
	world.refuses("no verified configuration", unverified, check)
}

// An approval opens exactly its own enclave, incarnation, provider and shape, and nothing without a decision on it.
func TestEnclaveAuthorityHoldsAnApprovalToItsLaunch(t *testing.T) {
	world := newTestEnclaveAuthorityWorld(t)
	caller := world.caller(world.device)
	world.refuses("another enclave", caller, world.approved(1, func(fields *protocol.EnclaveFields) { fields.EnclaveId = sidecar.NewEnclaveId().Bytes() }))
	world.refuses("another incarnation", caller, world.approved(1, func(fields *protocol.EnclaveFields) { fields.Incarnation = 2 }))
	world.refuses("another shape", caller, world.approved(1, func(fields *protocol.EnclaveFields) { fields.Shape = "cpu-4" }))
	world.refuses("another provider", caller, world.approved(1, func(fields *protocol.EnclaveFields) {
		fields.Provider, fields.Label = "engy", string(sidecar.ComputeLabelNone)
	}))
	world.refuses("an attested machine", caller, world.approved(1, func(fields *protocol.EnclaveFields) { fields.Label = "AP" }))
	undecided := world.approved(1, nil)
	undecided.Launch.Decisions = nil
	world.refuses("no decision", caller, undecided)
	unread := world.approved(1, nil)
	unread.Launch.Action = []byte("not an action")
	world.refuses("no action", caller, unread)
	other := world.approved(1, nil)
	other.Launch.Bootstrap = []byte("not a bootstrap")
	world.refuses("no bootstrap", caller, other)
}

// A person's own start needs its key over exactly its B and the terms its enclave ran on. An agents' enclave's keeper is
// refused: no verified record names one here.
func TestEnclaveAuthorityTakesAPersonsStartAndNoKeepers(t *testing.T) {
	world := newTestEnclaveAuthorityWorld(t)
	caller := world.caller(world.device)
	check := world.start(sidecar.EnclaveStartPerson)
	if err := world.authority.AuthorizeEnclave(t.Context(), caller, check); err != nil {
		t.Fatalf("a person's start: %v", err)
	}
	egress, err := enclaveLaunchEgress(check)
	if err != nil || egress != sidecar.EnclaveEgressExits {
		t.Fatalf("a start changed its enclave's egress: %s, %v", egress, err)
	}
	world.refuses("a device that approves nothing", world.caller(world.reader), check)
	rekeyed := check
	rekeyed.EffectKey[0] ^= 1
	world.refuses("another effect", caller, rekeyed)
	reshaped := world.start(sidecar.EnclaveStartPerson)
	reshaped.Current.ShapeId = "cpu-4"
	world.refuses("another shape than its enclave's", caller, reshaped)
	first := world.start(sidecar.EnclaveStartPerson)
	first.Route, first.Current = ComputeRouteEnclaveCreate, nil
	world.refuses("a first incarnation with no approval", caller, first)
	world.refuses("a keeper's start", caller, world.start(sidecar.EnclaveStartKeeper))
	unknown := world.start(sidecar.EnclaveStartPerson)
	unknown.Launch.StartAuthority = 99
	world.refuses("an unknown start", caller, unknown)
}

// The other routes act on the caller's own network's room alone, and only the sponsor's device refuses the evidence of
// the room it is verifying.
func TestEnclaveAuthorityKeepsRoomsToTheirNetwork(t *testing.T) {
	world := newTestEnclaveAuthorityWorld(t)
	caller := world.caller(world.device)
	row := &EnclaveRecord{Ref: world.ref, SponsorSidecarId: world.device, State: enclaveAttesting}
	if err := world.authority.AuthorizeEnclave(t.Context(), caller, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop, Current: row}); err != nil {
		t.Fatalf("a stop of the network's own room: %v", err)
	}
	elsewhere := *row
	elsewhere.Ref.NetworkId = sidecar.NewId()
	world.refuses("another network's room", caller, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop, Current: &elsewhere})
	// what ends a room outlasts the network's plan and its configuration here
	community := *caller
	community.Community, community.Snapshot = true, nil
	if err := world.authority.AuthorizeEnclave(t.Context(), &community, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop, Current: row}); err != nil {
		t.Fatalf("a stop of the own room by a network that keeps its own storage now: %v", err)
	}
	world.refuses("no room", caller, EnclaveBrokerCheck{Route: ComputeRouteEnclaveStop})
	if !world.authority.RefusedEnclaveEvidence(t.Context(), caller, row) {
		t.Fatal("the sponsor's stop while it verified the room did not refuse its evidence")
	}
	if world.authority.RefusedEnclaveEvidence(t.Context(), world.caller(world.reader), row) {
		t.Fatal("another device's stop refused the sponsor's evidence")
	}
	running := *row
	running.State = enclaveRunning
	if world.authority.RefusedEnclaveEvidence(t.Context(), caller, &running) {
		t.Fatal("an ordinary stop refused evidence")
	}
	// a keeper's start is given up by its device's stop until it runs, and no other device's stop does that
	for _, test := range []struct {
		state  protocol.EnclaveState
		keeper bool
		ran    bool
		fails  bool
	}{
		{state: enclaveCreating, keeper: true, fails: true}, {state: enclaveJoining, keeper: true, fails: true},
		{state: enclaveFailed, keeper: true, fails: true}, {state: enclaveFailed, keeper: true, ran: true},
		{state: enclaveRunning, keeper: true, ran: true}, {state: enclaveStopped, keeper: true},
		{state: enclaveCreating}, {state: enclaveJoining}, {state: enclaveFailed},
	} {
		started := *row
		started.State, started.KeeperStart = test.state, test.keeper
		if test.ran {
			started.LastSeenTime = time.Now()
		}
		if world.authority.RefusedEnclaveEvidence(t.Context(), caller, &started) != test.fails ||
			world.authority.RefusedEnclaveEvidence(t.Context(), world.caller(world.reader), &started) {
			t.Fatalf("the stop of a start: %+v", test)
		}
	}
}

// Outside an installed broker the authority offers nothing, and no authority is built without a tier to read.
func TestEnclaveAuthorityOffersNothingUninstalled(t *testing.T) {
	world := newTestEnclaveAuthorityWorld(t)
	if offer, err := world.authority.EnclaveOffer(t.Context(), world.caller(world.device), world.approved(1, nil)); err == nil || offer != nil {
		t.Fatalf("an offer with no seller: %+v", offer)
	}
	if _, err := NewComputeEnclaveAuthority(nil, nil); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("an authority with no tier source: %v", err)
	}
}

// The configuration names a whole Cathedral deployment or none: absent, blank and empty files install nothing, and a
// partial, malformed or unknown one is refused.
func TestEnclaveConfigIsWholeOrNothing(t *testing.T) {
	whole := "cathedral:\n  api_base_url: https://rooms.example\n  dedicated_host: " + testCathedralHost + "\n  chip_id: \"" + testCathedralChipId +
		"\"\n  room_images:\n    \"" + testCathedralImageVersion + "\": " + testCathedralImage + "\n"
	for _, blank := range []string{"", "# nothing sold here\n", "cathedral:\n", "cathedral:\n  api_base_url: \"\"\n  dedicated_host: \"\"\n  chip_id: \"\"\n  room_images: {}\n"} {
		if settings, err := ParseComputeEnclaveConfig([]byte(blank), nil); err != nil || settings != nil {
			t.Fatalf("%q sold enclaves: %+v, %v", blank, settings, err)
		}
	}
	settings, err := ParseComputeEnclaveConfig([]byte(whole), nil)
	if err != nil || settings == nil || settings.ApiBaseUrl != "https://rooms.example" || settings.DedicatedHotel != testCathedralHost ||
		settings.ChipId != testCathedralChipId || settings.RoomImages[testCathedralImageVersion] != testCathedralImage || len(settings.Templates) == 0 {
		t.Fatalf("a whole file: %+v, %v", settings, err)
	}
	for label, text := range map[string]string{
		"no host":           strings.Replace(whole, "  dedicated_host: "+testCathedralHost+"\n", "", 1),
		"plain http":        strings.Replace(whole, "https://", "http://", 1),
		"an address's user": strings.Replace(whole, "https://rooms.example", "https://user@rooms.example", 1),
		"an image's tag":    strings.Replace(whole, testCathedralImage, "registry.example/ur-enclave:latest", 1),
		"an unknown field":  whole + "  api_key: synthetic\n",
		"a second document": whole + "---\ncathedral:\n",
		"another form":      "- cathedral\n",
		"past its size":     whole + "#" + strings.Repeat("x", DefaultComputeEnclaveConfigSettings().MaxByteCount),
	} {
		if settings, err := ParseComputeEnclaveConfig([]byte(text), nil); !errors.Is(err, ErrComputeEnclaveConfig) || settings != nil {
			t.Fatalf("%s: %+v, %v", label, settings, err)
		}
	}
}

// A launch passes the deployment only while the policy in force pins its host, chip and room build and carries the
// disclosure of command access, and never for a Community network.
func TestEnclaveDeploymentFollowsThePolicysPins(t *testing.T) {
	settings := DefaultCathedralEnclaveProviderSettings()
	settings.ApiBaseUrl, settings.DedicatedHotel, settings.ChipId = "https://rooms.example", testCathedralHost, testCathedralChipId
	settings.RoomImages[testCathedralImageVersion] = testCathedralImage
	spec := testCathedralSpec(t, sidecar.NewEnclaveId(), 1, "cpu-2")
	check := EnclaveBrokerCheck{Launch: &protocol.EnclaveCreateRequest{Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Shape: "cpu-2",
		Bootstrap: spec.Bootstrap, BootstrapSha256: spec.BootstrapSha256}}
	caller := &ComputeCaller{NetworkId: sidecar.NewId()}
	disclosed := func(change func(*sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine) *sidecar.ComputePolicy {
		policy := testCathedralPolicy(t, change)
		policy.Disclosures = []*sidecar.ComputePolicyDisclosure{{Id: McpEnclaveCathedralDisclosureId, Version: 2}}
		return policy
	}
	policy := disclosed(nil)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	deployment, err := NewCathedralDeploymentCheck(func() *sidecar.ComputePolicy { return policy }, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := deployment(t.Context(), caller, check, settings); err != nil {
		t.Fatalf("a launch the policy pins: %v", err)
	}
	refuses := func(label string, caller *ComputeCaller) {
		t.Helper()
		if deployment(t.Context(), caller, check, settings) == nil {
			t.Fatal(label)
		}
	}
	refuses("a Community network's launch", &ComputeCaller{NetworkId: caller.NetworkId, Community: true})
	policy = nil
	refuses("a launch with no policy", caller)
	policy = testCathedralPolicy(t, nil)
	refuses("a launch whose policy carries no disclosure", caller)
	policy = disclosed(func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
		line.Cathedral.DedicatedHost = "hotel-synthetic-2"
		return line
	})
	refuses("a launch on another host than the policy's", caller)
	policy = disclosed(func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
		line.Cathedral.RoomImages[0].Version = "2026.12.1-test"
		return line
	})
	refuses("a launch of a build the policy does not pin", caller)
	// a pin that says its payload root holds B to it, until the image's end
	pinned := func(payloadRoot string, end time.Time) *sidecar.ComputePolicy {
		return disclosed(func(line *sidecar.EnclavePolicyLine) *sidecar.EnclavePolicyLine {
			image := line.Cathedral.RoomImages[0]
			image.PayloadRootSha256, image.ExpiresMs = payloadRoot, end.UnixMilli()
			return line
		})
	}
	const root = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	policy = pinned(root, clock.Now().Add(time.Hour))
	refuses("a launch whose bundle names another payload root", caller)
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: spec.EnclaveId, Incarnation: 1, NetworkId: caller.NetworkId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion: testCathedralImageVersion, PayloadRootSha256: bytes.Repeat([]byte{0x5a}, 32), BrokerUrl: "https://compute.example",
		SidecarId: sidecar.NewId(),
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	check.Launch.Bootstrap = bootstrap
	if err := deployment(t.Context(), caller, check, settings); err != nil {
		t.Fatalf("a launch of the pinned payload root: %v", err)
	}
	policy = pinned(root, clock.Now())
	refuses("a launch of an image that has ended", caller)
	policy = disclosed(nil)
	policy.NotAfterMs = clock.Now().Add(-time.Millisecond).UnixMilli()
	refuses("a launch under a policy past its not_after", caller)
	if _, err := NewCathedralDeploymentCheck(nil, nil); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("a check with no policy to read: %v", err)
	}
}

// A broker takes no launch whose charge terms are not whole.
func TestEnclaveLaunchChargeTermsAreWhole(t *testing.T) {
	member := sidecar.NewId()
	for label, terms := range map[string]EnclaveChargeTerms{
		"no member":         {CatalogVersion: 3, PriceRead: 7, CostPerHourNanoUsd: 1},
		"no read":           {MemberId: member, CatalogVersion: 3, CostPerHourNanoUsd: 1},
		"no cost":           {MemberId: member, CatalogVersion: 3, PriceRead: 7},
		"a version below 0": {MemberId: member, CatalogVersion: -1, PriceRead: 7, CostPerHourNanoUsd: 1},
	} {
		rooms, store, _, _, _, request := newTestEnclaveLifecycle(t)
		request.Charge = &terms
		if _, err := rooms.Create(t.Context(), request); !errors.Is(err, ErrEnclaveInvalid) || store.record != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	rooms, _, _, _, _, request := newTestEnclaveLifecycle(t)
	request.Charge = &EnclaveChargeTerms{MemberId: member, PriceRead: 7, CostPerHourNanoUsd: 1}
	if _, err := rooms.Create(t.Context(), request); err != nil {
		t.Fatalf("whole terms before any catalog was published: %v", err)
	}
}
