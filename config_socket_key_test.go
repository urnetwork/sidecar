//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A file whose key a rotation at the log's position coveredN drew, its overlap over, or 0 for a repo's first one.
func testSocketKeyCovering(t *testing.T, coveredN uint64) *protocol.SocketKeyFile {
	t.Helper()
	file := NewSocketKeyFile()
	if coveredN == 0 {
		return file
	}
	settings := DefaultSocketKeyRingSettings()
	rotated, err := RotateSocketKeyFile(file, coveredN, 1)
	if err != nil {
		t.Fatal(err)
	}
	settled, changed, err := SettleSocketKeyFile(rotated, 1+settings.Overlap.Milliseconds(), settings)
	if err != nil || !changed || len(settled.GetPreviousKey()) != 0 {
		t.Fatalf("the overlap did not end: %v", err)
	}
	return settled
}

// A head of net's that holds file.
func testSocketKeyHead(t *testing.T, net *testConfigNet, file *protocol.SocketKeyFile) *ConfigHead {
	t.Helper()
	head, err := socketKeyWithFile(testConfigHead(t, net), file)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// head as device's writer leaves its K_sock at net's newest state, at now by its clock: the plan's step, and the
// settling that a head saved for anything else does (ConfigWriter.plan).
func testSocketKeyStep(net *testConfigNet, device testConfigDevice, head *ConfigHead, now time.Time) (*ConfigHead, error) {
	client, state, settings := &ConfigClient{}, net.log.State(), DefaultSocketKeyRingSettings()
	client.configLog.Store(net.log)
	rotation, err := client.socketKeyRotation(state, head, now, settings)
	if err != nil {
		return nil, err
	}
	next, settles, err := rotation.step(state, device.sidecarId, head, now)
	if err != nil || !settles {
		return next, err
	}
	return rotation.settle(next, now, settings)
}

// The file device's writer leaves in head at the net's newest state, at nowMs by its clock.
func testSocketKeyNext(t *testing.T, net *testConfigNet, device testConfigDevice, head *ConfigHead, nowMs int64) *protocol.SocketKeyFile {
	t.Helper()
	next, err := testSocketKeyStep(net, device, head, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatal(err)
	}
	file, err := ParseSocketKeyFile(next.File(ConfigHeadSocketKeyPath))
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// Whether next is file rotated: another key, with file's kept beside it.
func testSocketKeyRotated(file *protocol.SocketKeyFile, next *protocol.SocketKeyFile) bool {
	return !bytes.Equal(next.GetCurrentKey(), file.GetCurrentKey()) && bytes.Equal(next.GetPreviousKey(), file.GetCurrentKey()) && 0 < next.GetRotatedAtMs()
}

// An agent of the owner's that no Delegation covers, admitted at the tip until notAfter.
func (self *testConfigNet) admitUncoveredAgent(label string, notAfter int64) testConfigDevice {
	self.t.Helper()
	agent := self.device(label, self.ownerMemberId)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission(agent, nil, true, notAfter, 0))
	return agent
}

const testSocketKeyDayMs = int64(24 * time.Hour / time.Millisecond)

// A network whose head holds no key gets one in its writer's next head, which then stays; and with nobody gone, a
// file changes for nothing.
func TestAWritersNextHeadMakesTheSocketKeyOnce(t *testing.T) {
	net := newTestConfigNet(t)
	now := time.UnixMilli(net.timeMs)
	made, err := testSocketKeyStep(net, net.owner, testConfigHead(t, net), now)
	if err != nil {
		t.Fatal(err)
	}
	file, err := ParseSocketKeyFile(made.File(ConfigHeadSocketKeyPath))
	if err != nil || len(file.GetPreviousKey()) != 0 {
		t.Fatalf("the network's first key: %v, with a previous one %t", err, len(file.GetPreviousKey()) != 0)
	}
	if again, err := testSocketKeyStep(net, net.owner, made, now.Add(48*time.Hour)); err != nil || again != made {
		t.Fatalf("a head that holds a key nobody left was changed: %v", err)
	}
}

// A member device's removal rotates at once, by the log's time where the writer's clock runs behind it, and only for a
// key drawn before it: one that a rotation at or past the removal drew covers it, also in the head that settled it.
func TestAMemberDevicesRemovalRotatesTheSocketKeyAtOnce(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.admitMemberDevice("phone")
	admittedAt := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	revokedAt := net.n

	for name, c := range map[string]struct {
		coveredN uint64
		rotates  bool
	}{
		"the first head's key":              {rotates: true},
		"a key rotated before the removal":  {coveredN: admittedAt, rotates: true},
		"a key rotated at the removal":      {coveredN: revokedAt},
		"a key rotated after the removal's": {coveredN: revokedAt + 1},
	} {
		file := testSocketKeyCovering(t, c.coveredN)
		next := testSocketKeyNext(t, net, net.owner, testSocketKeyHead(t, net, file), net.timeMs-int64(time.Hour/time.Millisecond))
		if testSocketKeyRotated(file, next) != c.rotates {
			t.Errorf("%s: rotated %t, want %t", name, !c.rotates, c.rotates)
		}
		if c.rotates && next.GetRotatedAtMs() < net.log.State().TimeMs() {
			t.Errorf("%s: rotated at %d, before the removal it covers", name, next.GetRotatedAtMs())
		}
	}

	// the rotating head itself, read back before a base names it, is not rotated again, and its overlap ends in time
	rotated, err := RotateSocketKeyFile(NewSocketKeyFile(), revokedAt, net.timeMs)
	if err != nil {
		t.Fatal(err)
	}
	head := testSocketKeyHead(t, net, rotated)
	overlapEndMs := net.timeMs + DefaultSocketKeyRingSettings().Overlap.Milliseconds()
	if next := testSocketKeyNext(t, net, net.owner, head, overlapEndMs-1); !bytes.Equal(next.GetCurrentKey(), rotated.GetCurrentKey()) || len(next.GetPreviousKey()) == 0 {
		t.Error("the overlap did not last its 10 min")
	}
	if next := testSocketKeyNext(t, net, net.owner, head, overlapEndMs); !bytes.Equal(next.GetCurrentKey(), rotated.GetCurrentKey()) || len(next.GetPreviousKey()) != 0 {
		t.Error("the previous key was not cleared after 10 min")
	}
}

// A member's removal rotates at once.
func TestAMembersRemovalRotatesTheSocketKeyAtOnce(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.admitMemberDevice("colleague")
	coveredN := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: device.memberId.Bytes()})
	file := testSocketKeyCovering(t, coveredN)
	if next := testSocketKeyNext(t, net, net.owner, testSocketKeyHead(t, net, file), net.timeMs); !testSocketKeyRotated(file, next) {
		t.Fatal("a member's removal left the key they held")
	}
}

// An uncovered agent's departure and its expiry wait 24 h from the first, also with the key of an earlier rotation, so
// many of them rotate once a day.
func TestAnAgentsDepartureRotatesTheSocketKeyWithinADay(t *testing.T) {
	net := newTestConfigNet(t)
	weekMs := net.timeMs + 7*testSocketKeyDayMs
	first, second := net.admitUncoveredAgent("first agent", weekMs), net.admitUncoveredAgent("second agent", weekMs)
	keyedAt := net.n
	net.wait(int64(time.Hour / time.Millisecond))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	firstMs := net.entryTimeMs(net.n)
	net.wait(int64(time.Hour / time.Millisecond))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	for name, coveredN := range map[string]uint64{
		"the first head's key": 0,
		"a rotated key":        keyedAt,
	} {
		file := testSocketKeyCovering(t, coveredN)
		head := testSocketKeyHead(t, net, file)
		if next := testSocketKeyNext(t, net, net.owner, head, firstMs+testSocketKeyDayMs-1); !bytes.Equal(next.GetCurrentKey(), file.GetCurrentKey()) {
			t.Errorf("%s: rotated before the day was over", name)
		}
		if next := testSocketKeyNext(t, net, net.owner, head, firstMs+testSocketKeyDayMs); !testSocketKeyRotated(file, next) {
			t.Errorf("%s: not rotated 24 h after the first departure", name)
		}
	}

	expiring := newTestConfigNet(t)
	endsMs := expiring.timeMs + int64(2*time.Hour/time.Millisecond)
	expiring.admitUncoveredAgent("an agent for two hours", endsMs)
	file := testSocketKeyCovering(t, expiring.n)
	head := testSocketKeyHead(t, expiring, file)
	if next := testSocketKeyNext(t, expiring, expiring.owner, head, endsMs+testSocketKeyDayMs/2); !bytes.Equal(next.GetCurrentKey(), file.GetCurrentKey()) {
		t.Error("an expiry rotated before the day was over")
	}
	if next := testSocketKeyNext(t, expiring, expiring.owner, head, endsMs+testSocketKeyDayMs); !testSocketKeyRotated(file, next) {
		t.Error("an expiry did not rotate 24 h after it")
	}
}

// Past what the log keeps, the rows judge: a member device's removal rotates at once however many bases landed on it,
// as where only an IT admin's device, which may not change the file, was online.
func TestARemovalTheLogNoLongerKeepsStillRotatesTheSocketKey(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.admitMemberDevice("phone")
	coveredN := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	revokedAt := net.n
	for version := uint64(2); version < 5; version += 1 {
		if verdict := net.fold(net.owner, net.n, version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	if net.log.State().keptEntryAt(revokedAt) != nil {
		t.Fatal("the log still keeps the removal, which this test is without")
	}
	file := testSocketKeyCovering(t, coveredN)
	if next := testSocketKeyNext(t, net, net.owner, testSocketKeyHead(t, net, file), net.timeMs); !testSocketKeyRotated(file, next) {
		t.Error("a removal past the log's window left the key")
	}
	file = testSocketKeyCovering(t, revokedAt)
	if next := testSocketKeyNext(t, net, net.owner, testSocketKeyHead(t, net, file), net.timeMs); !bytes.Equal(next.GetCurrentKey(), file.GetCurrentKey()) {
		t.Error("a key drawn after the removal was rotated again")
	}
}

// A Team with its roles on, and an IT admin's laptop, which writes config heads and may not change the policy's files.
func testSocketKeyItTeam(t *testing.T) (*testConfigTeam, testConfigDevice) {
	t.Helper()
	team := newTestConfigTeam(t)
	itAdmin := testConfigId("it admin")
	team.admitMember(team.owner, itAdmin, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := team.device("it laptop", itAdmin)
	team.admitDevice(team.owner, laptop, 0)
	roles := team.adminSet(0)
	roles.ItAdmins = [][]byte{itAdmin.Bytes()}
	_, setId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, roles)
	if verdict := team.cosign(team.adminB, setId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	team.turnTeamRolesOn()
	if state := team.log.State(); !state.IsConfigWriter(laptop.sidecarId) || !state.AuthFeatureOn(AuthFeatureTeamRoles) {
		t.Fatal("the IT admin's device writes no config head, or the network has no roles")
	}
	return team, laptop
}

// A writer whose member may not change the access policy leaves the file as it is, made, rotated or settled by none.
func TestAnItAdminsWriterLeavesTheSocketKey(t *testing.T) {
	team, laptop := testSocketKeyItTeam(t)
	blank := testConfigHead(t, team.testConfigNet)
	if head, err := testSocketKeyStep(team.testConfigNet, laptop, blank, time.UnixMilli(team.timeMs)); err != nil || head != blank {
		t.Fatalf("an IT admin's writer made a key that readers would refuse: %v", err)
	}
	if head, err := testSocketKeyStep(team.testConfigNet, team.owner, blank, time.UnixMilli(team.timeMs)); err != nil || !head.HasFile(ConfigHeadSocketKeyPath) {
		t.Fatalf("the owner's writer made no key: %v", err)
	}
}

// An IT admin's laptop removes a colleague's device. No head of the laptop's may draw the key again, not even with a base
// of its own past the removal; the next head of an owner's device does. Until then the old key opens nothing for the
// removed device: from the removal's own entry on, every device's check of who may reach it refuses the device by the
// log, whatever name token it holds, and the bridge is told to end what it had open.
func TestARemovalByAnItAdminRotatesTheSocketKeyInTheNextHeadThatMay(t *testing.T) {
	team, laptop := testSocketKeyItTeam(t)
	colleague := team.admitMemberDevice("colleague")
	file := testSocketKeyCovering(t, team.n)
	head := testSocketKeyHead(t, team.testConfigNet, file)
	token := []byte("a name token under the key the colleague held")
	reasons := func() []AclReason {
		t.Helper()
		acl, err := team.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		removed, now := AclSidecarSubject(colleague.sidecarId), time.UnixMilli(team.timeMs)
		return []AclReason{
			acl.MayDial(removed, AclSidecarSubject(team.owner.sidecarId), now).Reason,
			acl.Reach(removed, AclSidecarSubject(team.owner.sidecarId), now).Reason,
			acl.MayDialSocket(removed, token, now).Reason,
		}
	}
	if slices.Contains(reasons(), AclReasonRevoked) {
		t.Fatal("the colleague's device was refused before its removal")
	}

	removal := &bridge.SidecarRevoke{
		Header: team.header(), SidecarId: colleague.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	}
	team.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, removal)
	owed := func(label string) {
		t.Helper()
		if left := testSocketKeyNext(t, team.testConfigNet, laptop, head, team.timeMs); !bytes.Equal(left.GetCurrentKey(), file.GetCurrentKey()) {
			t.Fatalf("%s: the IT admin's head changed the key", label)
		}
		if refused := reasons(); slices.ContainsFunc(refused, func(reason AclReason) bool { return reason != AclReasonRevoked }) {
			t.Fatalf("%s: the removed device is refused as %v, want revoked at each check", label, refused)
		}
		if next := testSocketKeyNext(t, team.testConfigNet, team.owner, head, team.timeMs); !testSocketKeyRotated(file, next) {
			t.Fatalf("%s: the next head that may change the key left the one the removed device held", label)
		}
	}
	owed("right after the removal")

	configVersion := team.log.State().Base().GetConfigVersion() + 1
	team.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureTeamRoles)}
	if verdict := team.fold(laptop, team.n, configVersion); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	owed("past a base of the IT admin's own")
}
