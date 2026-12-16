//go:build !ios_extension && !sidecar_http && !js

package sidecar

// PROG-M13-14 through the daemon: a device standing on its network (testModelEgressStandingDevice's follower), each
// head's block-alone record compiled as the device's follower compiles it (CompileAcl for the signed rows every reader
// holds, CompileAclLocal for the device's own policy), signed in a base under compute_policy and installed at that
// base's pin. Sidecar.ProgramsShare and ProgramShareAudience read the mode at the verified pin, Authorize refuses kind
// 28 before any gate under off and while the policy is unread, and off holds from exactly the head that sets it.
// Synthetic values only.

import (
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The standing device, and the gate kind 28 reaches when its policy lets it.
type testProgramsShareDevice struct {
	t     *testing.T
	world *testBridgeFileWorld
	gate  *testRecordingGate
}

func newTestProgramsShareDevice(t *testing.T) *testProgramsShareDevice {
	t.Helper()
	world, _ := testModelEgressStandingDevice(t)
	gate := &testRecordingGate{}
	t.Cleanup(world.sidecar.InstallGate(gate))
	return &testProgramsShareDevice{t: t, world: world, gate: gate}
}

// Signs a base whose head holds record as its block-alone compute record ("" for none), compute_policy on, and installs
// it on the device as its follower would; answers the rows' compute part every reader holds.
func (self *testProgramsShareDevice) set(record string) *protocol.AclComputeRows {
	self.t.Helper()
	net := self.world.net
	state := net.log.State()
	configVersion := state.Base().GetConfigVersion() + 1
	settings := &protocol.ServiceSettings{}
	if before := net.source.settings[[sha256.Size]byte(testConfigHeadSha256(state.Base().GetConfigVersion()))]; before != nil {
		settings = proto.Clone(before).(*protocol.ServiceSettings)
	}
	settings.AuthFeatures |= uint32(state.AuthFeatures() | AuthFeatureComputePolicy)
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = settings
	acl, local, err := testProgramsShareCompile(self.t, net, record, AuthFeature(settings.AuthFeatures))
	if err != nil {
		self.t.Fatal(err)
	}
	rows := state.Rows()
	rows.Acl = testConfigMarshal(self.t, acl)
	if verdict := net.pushBase(net.owner, rows, net.n, configVersion, state.threshold); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
	self.installAt(local)
	return acl.GetComputeRows()
}

// Installs local with the log's current state, as the follower does after compiling its head.
func (self *testProgramsShareDevice) installAt(local *AclLocalPolicy) {
	self.t.Helper()
	installed, err := self.world.net.log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := self.world.engine.Install(installed, local); err != nil {
		self.t.Fatal(err)
	}
}

// Kind 28 as the device asks it, and whether it reached the gate.
func (self *testProgramsShareDevice) authorize() (bool, error) {
	self.t.Helper()
	before := len(self.gate.actions)
	err := self.world.sidecar.Authorize(self.t.Context(), testSidecarAction(self.t, SidecarActionProgramShare), nil)
	return len(self.gate.actions) != before, err
}

// Under off, kind 28 is refused on the device with programs_share_off before any gate sees it; under anyone and team
// it goes on to the gate; while the device has compiled no head at its verified pin it is refused as unread, never
// read as anyone; and kind 29 and the other kinds never read the setting.
func TestProgramsShareOffRefusesKind28(t *testing.T) {
	device := newTestProgramsShareDevice(t)

	// the follower stands at a pin the engine has not installed: unread, never the default
	if _, err := device.world.sidecar.ProgramsShare(); !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("an unread policy: %v", err)
	}
	if reached, err := device.authorize(); !errors.Is(err, ErrSidecarActionPolicy) || !errors.Is(err, ErrComputePolicyUnread) || reached {
		t.Fatalf("kind 28 on an unread policy: %v, reached the gate %t", err, reached)
	}

	for _, c := range []struct {
		record string
		mode   protocol.ProgramsShareMode
	}{
		{record: "", mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE},
		{record: `{"compute": {"programs": {"share": "team"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM},
		{record: `{"compute": {"programs": {"share": "off"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF},
		{record: `{"compute": {"programs": {"share": "anyone"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE},
	} {
		rows := device.set(c.record)
		mode, err := device.world.sidecar.ProgramsShare()
		if err != nil || mode != c.mode || ProgramsShareOfRows(rows) != c.mode {
			t.Fatalf("%q: the device reads %s (%v), the rows %s", c.record, mode, err, ProgramsShareOfRows(rows))
		}
		reached, err := device.authorize()
		if c.mode == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF {
			if !errors.Is(err, ErrProgramsShareOff) || !errors.Is(err, ErrSidecarActionPolicy) || reached {
				t.Errorf("%q: kind 28 under off: %v, reached the gate %t", c.record, err, reached)
			}
		} else if err != nil || !reached {
			t.Errorf("%q: kind 28 under %s: %v, reached the gate %t", c.record, c.mode, err, reached)
		}
		for _, kind := range []SidecarActionKind{SidecarActionProgramSchedule, SidecarActionPublish} {
			before := len(device.gate.actions)
			if err := device.world.sidecar.Authorize(t.Context(), testSidecarAction(t, kind), nil); err != nil || len(device.gate.actions) == before {
				t.Errorf("%q: kind %d read the programs setting: %v", c.record, kind, err)
			}
		}
	}
}

// off stops every active share at the head that sets it, never earlier and never later: at each head the device's
// audience for a share standing from before is what that head says, a share approved under anyone is refused at the
// gate's door once off lands, and a later head that sets anyone again serves it again. A head that sets nothing
// changes nothing.
func TestProgramsShareOffStopsActiveShares(t *testing.T) {
	device := newTestProgramsShareDevice(t)
	accounts := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS
	members := protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	steps := []struct {
		record  string
		anyone  protocol.AclAudience
		team    protocol.AclAudience
		stopped bool
		comment string
	}{
		{record: "", anyone: accounts, team: members, comment: "the feature on, no block"},
		{record: `{"compute": {"search": {"enabled": false}}}`, anyone: accounts, team: members, comment: "a block naming no programs key"},
		{record: `{"compute": {"programs": {"share": "team"}}}`, anyone: members, team: members, comment: "team"},
		{record: `{"compute": {"programs": {"share": "off"}}}`, stopped: true, comment: "off"},
		{record: `{"compute": {"programs": {"share": "off"}, "search": {"enabled": true}}}`, stopped: true, comment: "off kept"},
		{record: `{"compute": {"programs": {"share": "anyone"}}}`, anyone: accounts, team: members, comment: "anyone again"},
	}
	for _, step := range steps {
		// the head before this one still answers as it did until this base is installed
		before := device.world.net.log.State().Pin().GetVersion()
		device.set(step.record)
		if after := device.world.net.log.State().Pin().GetVersion(); after != before+1 {
			t.Fatalf("%s: the base landed at %d after %d", step.comment, after, before)
		}
		for asked, want := range map[uint32]protocol.AclAudience{ProgramShareAudienceAnyone: step.anyone, ProgramShareAudienceTeam: step.team} {
			audience, err := device.world.sidecar.ProgramShareAudience(asked)
			switch {
			case step.stopped && (!errors.Is(err, ErrProgramsShareOff) || audience != protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED):
				t.Errorf("%s: a share asking %d is served under %s (%v)", step.comment, asked, audience, err)
			case !step.stopped && (err != nil || audience != want):
				t.Errorf("%s: a share asking %d is served under %s (%v), want %s", step.comment, asked, audience, err, want)
			}
		}
		reached, err := device.authorize()
		if step.stopped != errors.Is(err, ErrProgramsShareOff) || step.stopped == reached {
			t.Errorf("%s: kind 28: %v, reached the gate %t", step.comment, err, reached)
		}
	}

	// a signed base the device has not installed yet leaves it unread, not at the old head's answer and not at the new
	device.set(`{"compute": {"programs": {"share": "off"}}}`)
	net := device.world.net
	state := net.log.State()
	rows := state.Rows()
	configVersion := state.Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = net.source.settings[[sha256.Size]byte(testConfigHeadSha256(state.Base().GetConfigVersion()))]
	acl, local, err := testProgramsShareCompile(t, net, `{"compute": {"programs": {"share": "anyone"}}}`, state.AuthFeatures())
	if err != nil {
		t.Fatal(err)
	}
	rows.Acl = testConfigMarshal(t, acl)
	if verdict := net.pushBase(net.owner, rows, net.n, configVersion, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if _, err := device.world.sidecar.ProgramShareAudience(ProgramShareAudienceAnyone); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("a share between the signed base and its install: %v", err)
	}
	if reached, err := device.authorize(); !errors.Is(err, ErrComputePolicyUnread) || reached {
		t.Errorf("kind 28 between the signed base and its install: %v, reached the gate %t", err, reached)
	}
	device.installAt(local)
	if audience, err := device.world.sidecar.ProgramShareAudience(ProgramShareAudienceAnyone); err != nil || audience != accounts {
		t.Errorf("a share once anyone is installed: %s, %v", audience, err)
	}
}
