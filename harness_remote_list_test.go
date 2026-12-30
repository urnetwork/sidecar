//go:build !ios_extension && !sidecar_http && !js

// Remote device discovery over synthetic signed admissions, key registrations and revocations.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A committed local identity with the signed fixture log as its standing member replica.
func newTestRemoteHarnessRoster(t *testing.T) (*Sidecar, *testEnclaveNet) {
	t.Helper()
	net := newTestEnclaveNet(t)
	return newTestRemoteHarnessRosterOn(t, net), net
}

// The roster of the sponsor's device on net.
func newTestRemoteHarnessRosterOn(t *testing.T, net *testEnclaveNet) *Sidecar {
	t.Helper()
	return newTestRemoteHarnessCore(t, net, net.sponsorDevice)
}

// newTestRemoteHarnessRosterOn's, at another device of the member.
func newTestRemoteHarnessCore(t *testing.T, net *testEnclaveNet, device testConfigDevice) *Sidecar {
	t.Helper()
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net.testConfigNet, net.member, device)
	core.clock = fixedClock{at: time.UnixMilli(net.timeMs)}
	follower := replica.follower
	follower.client.clock = core.clock
	follower.client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	follower.client.ctx, follower.client.cancel = context.WithCancel(follower.ctx)
	return core
}

// Adds another device of the local member.
func (self *testEnclaveNet) admitRemoteHarnessDevice(label string) testConfigDevice {
	self.t.Helper()
	device := self.device(label, self.member)
	self.admitDevice(self.sponsorDevice, device, 0)
	return device
}

// The device signs its own registration under the member named by its admission.
func (self *testEnclaveNet) registerRemoteHarnessKey(device testConfigDevice, label string, purpose bridge.KeyPurpose) *protocol.KeyRegister {
	self.t.Helper()
	key := &protocol.KeyRegister{
		Header:    self.header(),
		MemberId:  self.log.State().SidecarRow(device.sidecarId).GetMemberId(),
		KeyId:     testConfigId(label).Bytes(),
		Alg:       bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		PublicKey: testConfigDeviceKey(label).Public().(ed25519.PublicKey),
		Purpose:   purpose,
		NotAfter:  self.timeMs + time.Hour.Milliseconds(),
	}
	self.mustPost(device, bridge.SignedType_SIGNED_KEY_REGISTER, key)
	return key
}

// Two live keys yield one device. Even a tagged incarnation with this member as sponsor stays out.
func TestRemoteHarnessDevicesMatchMemberAndSigner(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop first key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(desktop, "desktop second key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(net.sponsorDevice, "local key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(net.owner, "other member key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.admitRemoteHarnessDevice("no registered key")
	net.registerRemoteHarnessKey(net.admitRemoteHarnessDevice("signing only"), "signing key", bridge.KeyPurpose_KEY_PURPOSE_SSHSIG)
	tagged := net.incarnation("tagged")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(tagged, net.member, testConfigId("enclave")))
	net.registerRemoteHarnessKey(tagged, "tagged key", bridge.KeyPurpose_KEY_PURPOSE_SSH)

	rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member)
	want := remoteHarnessDevice{Id: "device:" + desktop.sidecarId.String(), Kind: "device", State: "unknown"}
	if err != nil || len(rows) != 1 || rows[0] != want {
		t.Fatalf("device candidates = %+v, %v, want %+v", rows, err, want)
	}
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.ownerMemberId); rows != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another member's roster = %+v, %v", rows, err)
	}
}

// A key ceases to qualify at its exact deadline without waiting for a new config entry.
func TestRemoteHarnessDevicesExpireOffline(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	key := net.registerRemoteHarnessKey(net.admitRemoteHarnessDevice("expiring"), "short lived", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	core.clock = fixedClock{at: time.UnixMilli(key.NotAfter - 1)}
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 1 {
		t.Fatalf("just before expiry = %+v, %v", rows, err)
	}
	core.clock = fixedClock{at: time.UnixMilli(key.NotAfter)}
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || rows == nil || len(rows) != 0 {
		t.Fatalf("at expiry = %+v, %v", rows, err)
	}
	// A slow local clock cannot revive a key the signed log has already outlived.
	core.clock = fixedClock{at: time.UnixMilli(key.NotAfter - 1)}
	net.timeMs = key.NotAfter
	net.admitRemoteHarnessDevice("later admission")
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 0 {
		t.Fatalf("after signed advance = %+v, %v", rows, err)
	}
}

// A formerly valid row is withdrawn with its key, admission or standing.
func TestRemoteHarnessDevicesLoseRevokedAndSuspendedSigners(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	first := net.admitRemoteHarnessDevice("revoked key")
	second := net.admitRemoteHarnessDevice("revoked device")
	third := net.admitRemoteHarnessDevice("suspended device")
	key := net.registerRemoteHarnessKey(first, "first key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(second, "second key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(third, "third key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 3 {
		t.Fatalf("before withdrawal = %+v, %v", rows, err)
	}
	net.mustPost(first, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: third.sidecarId.Bytes(), SuspendId: aclTestSuspendId("remote device"),
	})
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || rows == nil || len(rows) != 0 {
		t.Fatalf("after withdrawal = %+v, %v", rows, err)
	}
}

// Confirming an admission after a compromise does not revive a registration made during it.
func TestRemoteHarnessDevicesRequireFreshKeyAfterCascade(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	phone := net.admitRemoteHarnessDevice("lost phone")
	desktop := net.device("desktop admitted by phone", net.member)
	since := net.n + 1
	net.admitDevice(phone, desktop, 0)
	net.registerRemoteHarnessKey(desktop, "void key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(phone, since))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{
		Header: net.header(), SidecarId: desktop.sidecarId.Bytes(),
	})
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 0 {
		t.Fatalf("void registration = %+v, %v", rows, err)
	}
	net.registerRemoteHarnessKey(desktop, "replacement key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 1 {
		t.Fatalf("fresh registration = %+v, %v", rows, err)
	}
}

// Posts a base whose head carries the names, and has the client hold that head. Answers the held one.
func (self *testEnclaveNet) holdConfigNames(client *ConfigClient, names *protocol.ConfigNameTable) *configClientLocalHead {
	self.t.Helper()
	t, net := self.t, self
	settings := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves)}
	head, err := NewConfigHead(map[string][]byte{
		ConfigHeadGenesisPath:         net.signedGenesis,
		ConfigHeadNamesPath:           testConfigMarshal(t, names),
		ConfigHeadServiceSettingsPath: net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings),
	})
	if err != nil {
		t.Fatal(err)
	}
	var records []ConfigFoldRecord
	for n := uint64(1); n <= net.n; n++ {
		records = append(records, testConfigRecordAt(net.entries, n))
	}
	head, err = head.WithFold(records, net.n)
	if err != nil {
		t.Fatal(err)
	}
	version := net.log.State().Base().GetConfigVersion() + 1
	world := &testConnectionServiceWorld{net: net.testConfigNet}
	digest, err := world.headDigest(version, head)
	if err != nil {
		t.Fatal(err)
	}
	header := net.baseHeader(net.makeBase(net.owner, net.log.State().Rows(), net.n, version, 0))
	header.ConfigHeadSha256 = digest[:]
	net.source.settings[digest] = settings
	entry := net.makeEntry(bridge.AuthEntryKindBase, net.sign(net.owner, bridge.SignedType_SIGNED_PROJECTION_HEADER, header))
	if verdict := net.push(entry); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	held := &configClientLocalHead{version: version, chain: digest, head: head}
	client.localHead.Store(held)
	return held
}

// Duplicate names take config's normal suffixes. Ids and order survive loss of the cached names.
func TestRemoteHarnessDevicesKeepDistinctIdsForDuplicateNames(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	first := net.admitRemoteHarnessDevice("first desktop")
	second := net.admitRemoteHarnessDevice("second desktop")
	net.registerRemoteHarnessKey(second, "second desktop key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(first, "first desktop key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	names := &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: second.sidecarId.Bytes(), Name: "desk"},
		{SidecarId: first.sidecarId.Bytes(), Name: "desk"},
	}}
	client := core.MemberReplica().Config()
	held := net.holdConfigNames(client, names)
	want := []remoteHarnessDevice{
		{Id: "device:" + first.sidecarId.String(), Name: "desk", Kind: "device", State: "unknown"},
		{Id: "device:" + second.sidecarId.String(), Name: "desk-2", Kind: "device", State: "unknown"},
	}
	if second.sidecarId.Cmp(first.sidecarId) < 0 {
		slices.Reverse(want)
	}
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || !slices.Equal(rows, want) {
		t.Fatalf("named devices = %+v, %v, want %+v", rows, err, want)
	}
	// the member's own device list, which `ur devices` and the app show, gives the same names
	core.lifecycle.state = SidecarStateOffline
	listed := func() map[Id]string {
		t.Helper()
		devices, err := core.Devices()
		if err != nil || len(devices) != 3 {
			t.Fatalf("the member's devices = %+v, %v", devices, err)
		}
		names := map[Id]string{}
		for _, device := range devices {
			names[device.SidecarId] = device.Name
		}
		return names
	}
	if names := listed(); names[first.sidecarId] != "desk" || names[second.sidecarId] != "desk-2" || names[net.sponsorDevice.sidecarId] != "" {
		t.Fatalf("the device list's names = %v", names)
	}
	other := *held
	other.chain[0] ^= 1
	client.localHead.Store(&other)
	want[0].Name, want[1].Name = "", ""
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || !slices.Equal(rows, want) {
		t.Fatalf("unverified names = %+v, %v, want %+v", rows, err, want)
	}
	if names := listed(); names[first.sidecarId] != "" || names[second.sidecarId] != "" {
		t.Fatalf("the device list names devices from another head: %v", names)
	}
}

// Advances the signed log while the captured roster is checking expiry.
type testRemoteHarnessClock struct {
	fixedClock
	advance func()
}

// Run the change once, after capture and before publication.
func (self *testRemoteHarnessClock) Now() time.Time {
	if change := self.advance; change != nil {
		self.advance = nil
		change()
	}
	return self.fixedClock.Now()
}

// A concurrent signed revoke must discard even rows of the unchanged devices.
func TestRemoteHarnessDevicesRefuseChangedSnapshot(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	desktop := net.admitRemoteHarnessDevice("desktop")
	key := net.registerRemoteHarnessKey(desktop, "desktop key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(net.admitRemoteHarnessDevice("unchanged"), "unchanged key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	clock := &testRemoteHarnessClock{fixedClock: fixedClock{at: time.UnixMilli(net.timeMs)}, advance: func() {
		net.mustPost(desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	}}
	core.clock = clock
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); clock.advance != nil || rows != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("stale snapshot = %+v, %v", rows, err)
	}
	if rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member); err != nil || len(rows) != 1 {
		t.Fatalf("fresh snapshot = %+v, %v", rows, err)
	}
}

// HSTR-17. Other work takes a lock the read's last check needs, as a key's write does. The read says it was busy, and the
// list, which can wait, answers once that work lets go.
func TestRemoteHarnessListWaitsOutOtherWork(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	lock := &core.instance.operationLock
	clock := &testRemoteHarnessClock{fixedClock: fixedClock{at: time.UnixMilli(net.timeMs)}, advance: lock.Lock}
	core.clock = clock
	rows, err := core.remoteHarnessDevices(t.Context(), core.CaptureMemberTeamScope, net.member)
	lock.Unlock()
	var busy *memberTeamScopeBusy
	if rows != nil || !errors.As(err, &busy) || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a read under a held lock = %+v, %v", rows, err)
	}

	held := make(chan struct{})
	clock.advance = func() {
		lock.Lock()
		close(held)
	}
	go func() {
		<-held
		lock.Unlock()
	}()
	list, err := core.RemoteHarnessList(t.Context())
	if err != nil || len(list.Harnesses) != 1 || list.Harnesses[0].Id != "device:"+desktop.sidecarId.String() {
		t.Fatalf("the list after other work let go = %+v, %v", list, err)
	}
}

// The sdk's rows: each device's id, name, kind and probe state, reach unknown, under fixed JSON names; another member
// is refused, and a member with no other device answers an empty list rather than nil.
func TestRemoteHarnessesForMemberViewsTheRoster(t *testing.T) {
	core, net := newTestRemoteHarnessRoster(t)
	if views, err := core.RemoteHarnessesForMember(t.Context(), net.member); err != nil || views == nil || len(views) != 0 {
		t.Fatalf("no other device = %+v, %v", views, err)
	}
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop key", bridge.KeyPurpose_KEY_PURPOSE_SSH)

	views, err := core.RemoteHarnessesForMember(t.Context(), net.member)
	want := RemoteHarnessView{
		Id: "device:" + desktop.sidecarId.String(), Kind: "device", State: "unknown", Reach: RemoteHarnessReachUnknown,
	}
	if err != nil || len(views) != 1 || *views[0] != want {
		t.Fatalf("views = %+v, %v, want %+v", views, err, want)
	}
	encoded, err := json.Marshal(views[0])
	wantJson := `{"id":"device:` + desktop.sidecarId.String() + `","name":"","kind":"device","state":"unknown","reach":"unknown"}`
	if err != nil || string(encoded) != wantJson {
		t.Fatalf("json = %s, %v, want %s", encoded, err, wantJson)
	}
	if views, err := core.RemoteHarnessesForMember(t.Context(), net.ownerMemberId); views != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another member's views = %+v, %v", views, err)
	}
}
