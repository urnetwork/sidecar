// The log's rules for Go apps on the test network (DESIGN-COMPUTE.md §58.6; CO-200, CO-201): what a member's own device
// may sign, what the Delegation then admits, what its sidecar may do, and what ends both. Every reader, a new device and
// a rows-only gate among them, holds the same.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testGoAppDay = int64(24 * 60 * 60 * 1000)

// A Go app's Delegation for member, as its device signs one: thirty days, and starts admissions.
func (self *testConfigNet) goAppStatement(label string, memberId Id, starts uint32) (*protocol.Delegation, *testConfigDelegation) {
	goApp := sha256.Sum256([]byte("go app " + label))
	statement, delegation := self.delegationStatement(label, []Id{GoAppTagAtom(memberId, goApp[:16])}, starts, self.timeMs+30*testGoAppDay)
	statement.GoApp = goApp[:16]
	return statement, delegation
}

func (self *testConfigNet) allowGoApp(signer testConfigDevice, label string, memberId Id, starts uint32) *testConfigDelegation {
	self.t.Helper()
	statement, delegation := self.goAppStatement(label, memberId, starts)
	verdict := self.mustPost(signer, bridge.SignedType_SIGNED_DELEGATION, statement)
	delegation.id = bytes.Clone(verdict.StatementId[:])
	return delegation
}

// Starts the Go app: its sidecar, for an hour.
func (self *testConfigNet) startGoApp(delegation *testConfigDelegation, label string) testConfigDevice {
	self.t.Helper()
	process := self.device(label, Id{})
	admit := self.agentAdmission(delegation, process, true, self.timeMs+testGoAppDay/24)
	if verdict := self.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); !verdict.Accepted() {
		self.t.Fatalf("%s: %v", label, verdict.Refusal)
	}
	return process
}

func (self *testConfigNet) goAppRights(process testConfigDevice, repoId Id) AclEvsRights {
	self.t.Helper()
	acl, err := self.log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return acl.EvsAccess(AclSidecarSubject(process.sidecarId), repoId, AclTokenAudienceEvs, time.UnixMilli(self.timeMs)).Rights
}

func (self *testConfigNet) goAppRefused(label string, delegation *testConfigDelegation, want error) {
	self.t.Helper()
	admit := self.agentAdmission(delegation, self.device(label, Id{}), true, self.timeMs+testGoAppDay/24)
	if verdict := self.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() || !errors.Is(verdict.Refusal, want) {
		self.t.Errorf("%s: %v, want %v", label, verdict.Refusal, want)
	}
}

// Any member's own device signs one for its own member, and nothing else does; its shape is one tag, the atom over the
// member and the 16 bytes.
func TestAGoAppsDelegationIsAMembersOwn(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	member, laptop := net.consentedMember("m")
	otherMember, _ := net.consentedMember("other")

	cases := []struct {
		name string
		edit func(delegation *protocol.Delegation)
		want error
	}{
		{name: "another member's tag", edit: func(delegation *protocol.Delegation) {
			delegation.TagIds = [][]byte{GoAppTagAtom(otherMember, delegation.GoApp).Bytes()}
		}, want: ErrConfigRule},
		{name: "another tag beside it", edit: func(delegation *protocol.Delegation) { delegation.TagIds = append(delegation.TagIds, ci.Bytes()) }, want: ErrConfigRule},
		{name: "an ordinary tag", edit: func(delegation *protocol.Delegation) { delegation.TagIds = [][]byte{ci.Bytes()} }, want: ErrConfigRule},
		{name: "a short id", edit: func(delegation *protocol.Delegation) { delegation.GoApp = delegation.GoApp[:15] }, want: ErrConfigRule},
		{name: "no bound of starts", edit: func(delegation *protocol.Delegation) { delegation.MaxAdmits = 0 }, want: ErrConfigRule},
		{name: "too many starts", edit: func(delegation *protocol.Delegation) { delegation.MaxAdmits = goAppDelegationMaxAdmits + 1 }, want: ErrConfigRule},
		{name: "past 90 days", edit: func(delegation *protocol.Delegation) { delegation.NotAfter = net.timeMs + 91*testGoAppDay }, want: ErrConfigRule},
		{name: "half a signing key", edit: func(delegation *protocol.Delegation) { delegation.Pubkey = delegation.Pubkey[:32] }, want: ErrConfigRule},
		{name: "a short reader key", edit: func(delegation *protocol.Delegation) {
			delegation.ReaderXwingPublicKey = delegation.ReaderXwingPublicKey[:32]
		}, want: ErrConfigRule},
		{name: "without its id", edit: func(delegation *protocol.Delegation) { delegation.GoApp = nil }, want: ErrConfigAuthority},
	}
	for _, c := range cases {
		statement, _ := net.goAppStatement(c.name, member, 4)
		c.edit(statement)
		if verdict := net.post(laptop, bridge.SignedType_SIGNED_DELEGATION, statement); verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v, want %v", c.name, verdict.Refusal, c.want)
		}
	}

	delegation := net.allowGoApp(laptop, "notes", member, 4)
	row := net.log.State().Delegation(delegation.id)
	if row == nil || !bytes.Equal(row.GetSigner(), laptop.sidecarId.Bytes()) || len(row.GetGoApp()) != 16 || row.GetMaxAdmits() != 4 {
		t.Fatalf("the Delegation's row: %v", row)
	}
	// what it admitted signs none
	process := net.startGoApp(delegation, "notes 1")
	again, _ := net.goAppStatement("by a Go app", member, 1)
	if verdict := net.post(process, bridge.SignedType_SIGNED_DELEGATION, again); verdict.Accepted() {
		t.Error("a Go app's sidecar signed a Delegation")
	}
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	if again := net.startGoApp(delegation, "notes 2"); net.log.State().Delegation(delegation.id).GetAdmissions() != 2 || !net.log.State().GoAppAdmitted(again.sidecarId) {
		t.Error("the Delegation is another one after a base")
	}
	net.everyReaderAgrees()
}

// It admits an ephemeral sidecar with its tag and no capability, for no longer than it stands itself.
func TestAGoAppsDelegationAdmitsNoLastingDevice(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "notes", member, 3)
	hour := testGoAppDay / 24
	refused := []struct {
		name  string
		admit *protocol.SidecarAdmit
	}{
		{name: "not ephemeral", admit: net.agentAdmission(delegation, net.device("lasting", Id{}), false, delegation.notAfter)},
		{name: "past its end", admit: net.agentAdmission(delegation, net.device("late", Id{}), true, delegation.notAfter+1)},
		{name: "a capability", admit: net.admission(net.device("capable", Id{}), delegation.tagIds, true, net.timeMs+hour, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))},
		{name: "another tag", admit: net.admission(net.device("other tag", Id{}), []Id{testConfigId("tag ci")}, true, net.timeMs+hour, 0)},
		{name: "untagged", admit: net.admission(net.device("untagged", member), nil, true, net.timeMs+hour, 0)},
	}
	for _, c := range refused {
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, c.admit); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("%s: %v", c.name, verdict.Refusal)
		}
	}
	for _, label := range []string{"first", "second", "third"} {
		net.startGoApp(delegation, label)
	}
	net.goAppRefused("a fourth of three", delegation, ErrConfigAuthority)
	net.everyReaderAgrees()
}

// A Go app's sidecar has what the person's grants to its tag give, and nothing by its kind: no read of the config, no
// autogroup's rule, and no right in a repo of another kind.
func TestAGoAppHoldsItsGrantsAlone(t *testing.T) {
	net := newTestConfigNet(t)
	repoId, otherId := net.createGeneralRepo("the app's"), net.createGeneralRepo("another")
	delegation := net.allowGoApp(net.owner, "notes", net.ownerMemberId, 4)
	process := net.startGoApp(delegation, "notes 1")
	for name, id := range map[string]Id{"the config": net.configRepoId(), "its repo before a grant": repoId, "another repo": otherId} {
		if rights := net.goAppRights(process, id); rights != 0 {
			t.Errorf("%s: rights %b", name, rights)
		}
	}
	grant := func(role protocol.RepoGrantRole) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: net.header(), RepoId: repoId.Bytes(), Subject: delegation.tagIds[0].Bytes(), Role: role})
	}
	grant(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER)
	if rights := net.goAppRights(process, repoId); !rights.Has(AclEvsRead) || rights.Has(AclEvsWrite) {
		t.Errorf("allowed to read: rights %b", rights)
	}
	grant(protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER)
	if rights := net.goAppRights(process, repoId); !rights.Has(AclEvsWrite) || rights.Has(AclEvsAdmin) {
		t.Errorf("allowed to write: rights %b", rights)
	}

	// each start is covered by the Delegation, so a start and an end move no key of the repo or of the config
	at := time.UnixMilli(net.timeMs)
	for _, id := range []Id{repoId, net.configRepoId()} {
		before, err := KeyHolders(net.log.State(), id, at)
		if err != nil || before.Contains(GkmHolderAgent, process.sidecarId.Bytes()) {
			t.Fatalf("holders: %v, %v", before, err)
		}
		if holds := before.Contains(GkmHolderDelegation, delegation.id); holds != (id == repoId) {
			t.Errorf("the Delegation among the holders of %s: %v", id, holds)
		}
	}
	shrunk := net.log.State().ShrunkAt(repoId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(process, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if net.log.State().ShrunkAt(repoId) != shrunk || net.goAppRights(process, repoId) != 0 {
		t.Error("a Go app's end shrank its repo, or left it a right")
	}

	// taken back
	second := net.startGoApp(delegation, "notes 2")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: delegation.tagIds[0].Bytes()})
	if rights := net.goAppRights(second, repoId); rights != 0 {
		t.Errorf("after the grant was taken back: rights %b", rights)
	}
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if deviceId, ok := acl.GoAppDevice(second.sidecarId); !ok || deviceId != net.owner.sidecarId || !acl.IsGoAppSidecar(second.sidecarId) || acl.IsGoAppSidecar(net.owner.sidecarId) {
		t.Errorf("the device it runs on: %s, %v", deviceId, ok)
	}
	net.everyReaderAgrees()
}

// A person who loses a repo loses it for their Go apps, though the grant to the Go app's tag stands; and while the device
// is suspended, or Go apps are off, no new key is sealed to the Delegation either.
func TestAGoAppLosesWhatItsPersonLoses(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := net.createGeneralRepo("shared")
	member, laptop := net.consentedMember("m")
	give := func(subject Id) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: net.header(), RepoId: repoId.Bytes(), Subject: subject.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER})
	}
	delegation := net.allowGoApp(laptop, "notes", member, 4)
	process := net.startGoApp(delegation, "notes 1")
	expect := func(label string, reads bool) {
		t.Helper()
		if rights := net.goAppRights(process, repoId); (rights != 0) != reads {
			t.Errorf("%s: rights %b", label, rights)
		}
		holders, err := KeyHolders(net.log.State(), repoId, time.UnixMilli(net.timeMs))
		if err != nil || holders.Contains(GkmHolderDelegation, delegation.id) != reads || holders.Contains(GkmHolderAgent, process.sidecarId.Bytes()) {
			t.Errorf("%s: the holders %v, %v", label, holders, err)
		}
	}
	give(delegation.tagIds[0])
	expect("the Go app's grant alone", false)
	give(member)
	expect("the person's too", true)

	suspendId := aclTestSuspendId("go app's device")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: laptop.sidecarId.Bytes(), SuspendId: suspendId})
	expect("suspended", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: laptop.sidecarId.Bytes(), SuspendId: suspendId})
	expect("not suspended any more", true)
	for _, mode := range []protocol.GoAppsMode{protocol.GoAppsMode_GO_APPS_MODE_OFF, protocol.GoAppsMode_GO_APPS_MODE_ON} {
		version := net.log.State().Base().GetConfigVersion() + 1
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version))] = &protocol.ServiceSettings{GoApps: mode}
		net.fold(net.owner, net.n, version)
		expect(mode.String(), mode == protocol.GoAppsMode_GO_APPS_MODE_ON)
	}

	revoked := net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: member.Bytes()})
	expect("taken from the person", false)
	if shrunk := net.log.State().ShrunkAt(repoId); shrunk != revoked.Pin.GetVersion() {
		t.Errorf("the repo shrank at %d, and the person lost it at %d", shrunk, revoked.Pin.GetVersion())
	}
	net.everyReaderAgrees()
}

// What a policy gives every tagged device, or the whole network, a Go app doesn't have.
func TestARuleForTaggedDevicesGivesAGoAppNothing(t *testing.T) {
	net := newTestConfigNet(t)
	delegation := net.allowGoApp(net.owner, "notes", net.ownerMemberId, 4)
	process := net.startGoApp(delegation, "notes 1")
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	state := acl.sidecarState(process.sidecarId)
	if state == nil || !state.valid || !state.goApp || state.autogroups != 0 || len(state.atoms) != 0 || state.class != AclSubjectClassEphemeral {
		t.Fatalf("the Go app's sidecar as a subject: %+v", state)
	}
	for word, bits := range map[string]aclBits{"src": state.srcRules, "dial": state.dialRules, "via": state.viaRules, "listen": state.listenRules, "ceiling": state.ceilingRules} {
		for _, bit := range bits {
			if bit != 0 {
				t.Errorf("a rule names it as %s", word)
			}
		}
	}
}

// The person takes it back; their device is removed, or suspended; the person leaves: each ends what runs, and no copy
// of the Delegation's key starts it again.
func TestAGoAppEndsWithWhatAllowedIt(t *testing.T) {
	net := newTestConfigNet(t)
	type run struct {
		member     Id
		device     testConfigDevice
		delegation *testConfigDelegation
		process    testConfigDevice
	}
	begin := func(label string) *run {
		member, laptop := net.consentedMember(label)
		phone := net.device(label+" phone", member)
		net.admitDevice(laptop, phone, 0)
		delegation := net.allowGoApp(phone, label, member, 4)
		return &run{member: member, device: phone, delegation: delegation, process: net.startGoApp(delegation, label+" app")}
	}
	ended := func(label string, ended *run) {
		t.Helper()
		state := net.log.State()
		if at, over := state.DelegationEnded(ended.delegation.id); !over || at != net.n {
			t.Errorf("%s: the Delegation ended at %d (%v), now is %d", label, at, over, net.n)
		}
		if state.SidecarRow(ended.process.sidecarId).GetRevokedAt() != net.n {
			t.Errorf("%s: the Go app's sidecar stands", label)
		}
		net.goAppRefused(label+", started again", ended.delegation, ErrConfigAuthority)
	}

	taken := begin("taken back")
	net.mustPost(taken.device, bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{Header: net.header(), DelegationId: taken.delegation.id})
	ended("taken back", taken)

	removed := begin("device removed")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(removed.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	ended("device removed", removed)

	left := begin("member gone")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: left.member.Bytes()})
	ended("member gone", left)

	// a suspended device's Go app stands still, and starts nothing until the device does
	suspended := begin("device suspended")
	suspendId := aclTestSuspendId("go app")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: suspended.device.sidecarId.Bytes(), SuspendId: suspendId})
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if state := acl.sidecarState(suspended.process.sidecarId); !state.suspended {
		t.Error("the Go app of a suspended device isn't")
	}
	net.goAppRefused("device suspended", suspended.delegation, ErrConfigAuthority)
	net.everyReaderAgrees()
}

// Switched off, no Delegation is made, one from before admits nothing, and what runs holds no right; on again, it does.
func TestAnAdminSwitchesGoAppsOff(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := net.createGeneralRepo("the app's")
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "notes", member, 4)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: net.header(), RepoId: repoId.Bytes(), Subject: delegation.tagIds[0].Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER})
	process := net.startGoApp(delegation, "notes 1")

	turn := func(mode protocol.GoAppsMode) {
		version := net.log.State().Base().GetConfigVersion() + 1
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version))] = &protocol.ServiceSettings{GoApps: mode}
		net.fold(net.owner, net.n, version)
	}
	turn(protocol.GoAppsMode_GO_APPS_MODE_OFF)
	if net.log.State().GoAppsOn() || net.goAppRights(process, repoId) != 0 {
		t.Error("switched off, a Go app that runs keeps its rights")
	}
	net.goAppRefused("switched off", delegation, ErrConfigAuthority)
	statement, _ := net.goAppStatement("another", member, 1)
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_DELEGATION, statement, ErrConfigAuthority)

	turn(protocol.GoAppsMode_GO_APPS_MODE_ON)
	if !net.log.State().GoAppsOn() || !net.goAppRights(process, repoId).Has(AclEvsWrite) {
		t.Error("switched on again, the Go app has no rights")
	}
	net.startGoApp(delegation, "notes 2")
	net.everyReaderAgrees()
}

// Bridge's list has the devices alone: a running Go app is a line under the one it runs on (Q-WASM-14).
func TestAGoAppsSidecarIsNoDeviceOfTheList(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	delegation := net.allowGoApp(laptop, "notes", member, 2)
	process := net.startGoApp(delegation, "notes 1")

	devices := func(viewerId Id) map[Id]bool {
		config, err := ListenersViewConfigOf(&ListenersViewSource{State: net.log.State()}, viewerId)
		if err != nil {
			t.Fatal(err)
		}
		devices := map[Id]bool{}
		for _, device := range config.Devices {
			devices[device.SidecarId] = true
		}
		return devices
	}
	if listed := devices(laptop.sidecarId); listed[process.sidecarId] || !listed[laptop.sidecarId] || !listed[net.owner.sidecarId] {
		t.Errorf("the list of the device that runs it: %v", listed)
	}
	if listed := devices(process.sidecarId); !listed[process.sidecarId] {
		t.Errorf("a Go app's own list leaves itself out: %v", listed)
	}
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if deviceId, ok := acl.GoAppDevice(process.sidecarId); !ok || deviceId != laptop.sidecarId {
		t.Errorf("it runs on %s, %t", deviceId, ok)
	}
}
