//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testMemberDeviceScope(t *testing.T) (*Sidecar, *MemberReplica, *testConfigNet, *MemberDeviceScope) {
	t.Helper()
	net := newTestConfigNet(t)
	core, replica, scope := testMemberDeviceScopeFor(t, net, net.owner)
	return core, replica, net, scope
}

func testMemberDeviceScopeFor(t *testing.T, net *testConfigNet, acting testConfigDevice) (*Sidecar, *MemberReplica, *MemberDeviceScope) {
	t.Helper()
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, acting.memberId, acting)
	follower := replica.follower
	client := follower.client
	client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	client.ctx, client.cancel = context.WithCancel(follower.ctx)
	core.lifecycle.state = SidecarStateOffline
	testMemberDeviceCover(client)
	scope, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, acting.memberId, acting.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	return core, replica, scope
}

// Mints the client's coverage at its log's current tip through the terminal-page path, as a follow does whose last
// page confirms that tip. The fixture's log takes entries straight from the net, with no follow to read them.
func testMemberDeviceCover(client *ConfigClient) {
	client.cover(&ConfigProjection{Tip: client.configLog.Load().Pin()})
}

func TestMemberDeviceScopeListsTheSignedMember(t *testing.T) {
	core, replica, net, scope := testMemberDeviceScope(t)
	empty, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	devices := empty.Devices()
	if len(devices) != 1 || !devices[0].This || devices[0].SidecarId != net.owner.sidecarId ||
		// it founded the network
		devices[0].AdmittedAt.UnixMilli() != testConfigStartMs {
		t.Fatalf("the authorized inventory with no other devices was %+v", devices)
	}
	otherMember, other := net.consentedMember("outside the opening member")
	target := net.device("same member's spare", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	if empty.Current() || scope.Retired() {
		t.Fatal("ordinary config advance kept the stale list or ended the actor")
	}
	testMemberDeviceCover(replica.follower.client)
	for _, ids := range [][3]Id{
		{testConfigId("another network"), net.ownerMemberId, net.owner.sidecarId},
		{net.networkId, otherMember, net.owner.sidecarId},
		{net.networkId, net.ownerMemberId, target.sidecarId},
	} {
		if result, err := core.CaptureMemberDeviceScope(t.Context(), ids[0], ids[1], ids[2]); result != nil ||
			!errors.Is(err, ErrMemberDeviceScopeUnavailable) {
			t.Fatal("another network, member or sidecar acquired this enrollment")
		}
	}
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	devices = inventory.Devices()
	if len(devices) != 2 || !devices[0].This || devices[1].SidecarId != target.sidecarId || devices[1].This {
		t.Fatalf("the refreshed member inventory was %+v", devices)
	}
	for _, test := range []struct {
		list *MemberDeviceInventory
		id   Id
		code string
	}{
		{list: empty, id: target.sidecarId, code: DeviceRevokeCodeNotOwn},
		{list: inventory, id: other.sidecarId, code: DeviceRevokeCodeNotOwn},
		{list: inventory, id: net.owner.sidecarId, code: DeviceRevokeCodeSelf},
	} {
		review, err := test.list.PreviewRevoke(t.Context(), test.id, DeviceRevokeLost, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if plan, refusal := review.Plan(); plan != nil || revokeCode(refusal) != test.code {
			t.Fatalf("the refused offer %s gave %v, %v", test.id, plan, refusal)
		}
	}
}

func TestMemberDeviceScopeRetainsTheExactReview(t *testing.T) {
	core, replica, net, scope := testMemberDeviceScope(t)
	client := replica.follower.client
	target := net.device("lost device with keys", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	offered := newTestPresenceKey(t, "key before loss", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	voided := newTestPresenceKey(t, "key after loss", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	offeredAt := net.registerPresenceKey(target, offered).Pin.GetVersion()
	testMemberDeviceCover(client)
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lostAt := time.UnixMilli(net.timeMs + 1000)
	since := net.registerPresenceKey(target, voided).Pin.GetVersion()
	core.clock = fixedClock{at: lostAt.Add(time.Minute)}
	testMemberDeviceCover(client)
	review, err := inventory.PreviewRevoke(t.Context(), target.sidecarId, DeviceRevokeCompromise, lostAt, since)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := review.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if plan.SidecarId != target.sidecarId || plan.SinceN != since || !plan.SinceTime.Equal(lostAt) ||
		plan.Reason != DeviceRevokeCompromise || plan.Signatures != 1 || plan.Presence ||
		len(plan.Items) != 2 || plan.Items[0].Effect != DeviceRevokeEffectVoid || plan.Items[0].Position != since ||
		!bytes.Equal(plan.Items[0].Id, voided.keyId) || plan.Items[1].Effect != DeviceRevokeEffectKey ||
		plan.Items[1].Position != offeredAt || !bytes.Equal(plan.Items[1].Id, offered.keyId) {
		t.Fatalf("the preview did not preserve the exact offered key and ordered cascade: %+v", plan)
	}
	planId := plan.PlanId
	plan.Items[0].Id[0] ^= 0xff
	plan.Items[1].Id[0] ^= 0xff
	plan.SidecarId = Id{}
	copied, err := review.Plan()
	if err != nil || copied.SidecarId != target.sidecarId || !bytes.Equal(copied.Items[0].Id, voided.keyId) ||
		!bytes.Equal(copied.Items[1].Id, offered.keyId) || core.revokePreview(planId) != nil {
		t.Fatal("a mutable projection changed the native review or the preview entered the legacy signing cache")
	}
	joined := newTestPresenceKey(t, "key registered after the first review", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	net.registerPresenceKey(target, joined)
	if review.Current() || scope.Retired() {
		t.Fatal("an old preview remained publishable or its actor retired after a verified append")
	}
	testMemberDeviceCover(client)
	next, err := inventory.PreviewRevoke(t.Context(), target.sidecarId, DeviceRevokeCompromise, lostAt, since)
	if err != nil {
		t.Fatal(err)
	}
	laterPlan, err := next.Plan()
	if err != nil || laterPlan.PlanId != planId || len(laterPlan.Items) != 3 || len(review.derivation.plan.Items) != 2 {
		t.Fatal("the same plan ID did not preserve each preview's distinct effects")
	}
}

func TestMemberDeviceScopeRefusesAWrongChain(t *testing.T) {
	_, replica, net, scope := testMemberDeviceScope(t)
	net.consentedMember("the branch the member read")
	client := replica.follower.client
	testMemberDeviceCover(client)
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	client.configLog.Store(net.newReader())
	if scope.Retired() || inventory.Current() {
		t.Fatal("an equivalent verified replacement ended the actor or retained its exact read")
	}
	if _, err := scope.Devices(t.Context()); !errors.Is(err, ErrMemberDeviceScopeUnavailable) || scope.Retired() {
		t.Fatal("the replacement log was read before a terminal page covered it")
	}
	testMemberDeviceCover(client)
	if _, err := scope.Devices(t.Context()); err != nil {
		t.Fatalf("the same-chain replacement could not be read: %v", err)
	}
	other := newTestConfigNet(t)
	other.consentedMember("another branch at the same position")
	client.configLog.Store(other.log)
	if !scope.Retired() {
		t.Fatal("another verified branch inherited the opening actor")
	}
	client.configLog.Store(net.log)
	testMemberDeviceCover(client)
	if latest, err := scope.Devices(t.Context()); latest != nil || !errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatal("the retired reader revived when its original config returned")
	}
}

func TestMemberDeviceScopeWithholdsIncompleteSourceWithoutRetiring(t *testing.T) {
	_, replica, net, scope := testMemberDeviceScope(t)
	client := replica.follower.client
	client.hinted = net.n + 2
	if inventory, err := scope.Devices(t.Context()); inventory != nil || !errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatal("an incomplete config read returned an inventory")
	}
	if scope.Retired() {
		t.Fatal("a verified actor retired during an ordinary sync")
	}
	net.consentedMember("the hinted entries")
	testMemberDeviceCover(client)
	if _, err := scope.Devices(t.Context()); err != nil || scope.Retired() {
		t.Fatalf("the original actor could not read after sync: %v", err)
	}
}

func TestMemberDeviceScopeRefusesAuthorityABA(t *testing.T) {
	core, _, _, scope := testMemberDeviceScope(t)
	core.authorities.stateLock.Lock()
	original := core.authorities.authority
	core.authorities.authority = nil
	core.authorities.changes++
	core.authorities.authority = original
	core.authorities.changes++
	core.authorities.stateLock.Unlock()
	if !scope.Retired() {
		t.Fatal("the authority changed away and back under the original reader")
	}
	if inventory, err := scope.Devices(t.Context()); inventory != nil || !errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatal("the ended enrollment published an inventory")
	}
}

func TestMemberDeviceScopeRefusesAnUnavailableLifecycle(t *testing.T) {
	core, _, net, scope := testMemberDeviceScope(t)
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	core.stateLock.Lock()
	core.lifecycle.state = SidecarStateLocked
	core.stateLock.Unlock()
	if !scope.Retired() || inventory.Current() {
		t.Fatal("a locked Core retained a usable inventory")
	}
	if fresh, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, net.ownerMemberId, net.owner.sidecarId); fresh != nil ||
		!errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatal("a locked Core opened a new reader")
	}
}

func TestMemberDeviceScopeSurvivesVerifiedCompaction(t *testing.T) {
	_, replica, net, scope := testMemberDeviceScope(t)
	client := replica.follower.client
	target := net.device("a spare offered before compaction", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	testMemberDeviceCover(client)
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	net.fold(net.owner, net.n, 2)
	net.fold(net.owner, net.n, 3)
	if net.log.State().OnChain(inventory.source.state.Pin()) {
		t.Fatal("the fixture did not compact the non-base read pin")
	}
	if inventory.Current() || scope.Retired() {
		t.Fatal("ordinary same-log compaction retained a stale result or retired the enrollment")
	}
	testMemberDeviceCover(client)
	review, err := inventory.PreviewRevoke(t.Context(), target.sidecarId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := review.Plan(); err != nil || plan.SidecarId != target.sidecarId {
		t.Fatalf("the original offered admission could not be reviewed after compaction: %v, %v", plan, err)
	}
}

func TestMemberDeviceScopeRefusesAnUnobservedParkAndLift(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, stolen := net.consentedMember("member of the parked actor")
	spare := net.device("member's unaffected device", memberId)
	acting := net.device("member's temporarily parked device", memberId)
	net.admitDevice(stolen, spare, 0)
	since := net.n + 1
	net.admitDevice(stolen, acting, 0)
	core, replica, scope := testMemberDeviceScopeFor(t, net, acting)
	oldAdmission := scope.admission

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(stolen, since))
	if !net.log.State().Parked(acting.sidecarId) {
		t.Fatal("the fixture did not park the acting device")
	}
	net.mustPost(spare, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(acting))
	state := net.log.State()
	acl, err := state.Acl()
	admission, found := memberDeviceAdmissionOf(state, acting.sidecarId, memberId)
	if err != nil || !acl.ConsentedFor(acting.sidecarId, memberId) || !found || admission != oldAdmission {
		t.Fatal("the fixture did not restore the original consented admission")
	}
	if !scope.Retired() {
		t.Fatal("the original reader missed a park and lift within one follow")
	}
	testMemberDeviceCover(replica.follower.client)
	if fresh, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, memberId, acting.sidecarId); err != nil || fresh.Retired() {
		t.Fatalf("a new opening could not read after the lift: %v", err)
	}
}
