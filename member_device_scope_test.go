//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testMemberDeviceScope(t *testing.T) (*Sidecar, *MemberReplica, *testConfigNet, *MemberDeviceScope) {
	t.Helper()
	core, replica, net, _ := newTestMemberTeamScope(t)
	core.lifecycle.state = SidecarStateOffline
	scope, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, net.ownerMemberId, net.owner.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	return core, replica, net, scope
}

func TestMemberDeviceScopeListsTheSignedMember(t *testing.T) {
	core, _, net, scope := testMemberDeviceScope(t)
	empty, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	devices := empty.Devices()
	if len(devices) != 1 || !devices[0].This || devices[0].SidecarId != net.owner.sidecarId {
		t.Fatalf("the authorized inventory with no other devices was %+v", devices)
	}
	otherMember, other := net.consentedMember("outside the opening member")
	target := net.device("same member's spare", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	if empty.Current() || scope.Retired() {
		t.Fatal("ordinary config advance kept the stale list or ended the actor")
	}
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
		{empty, target.sidecarId, DeviceRevokeCodeNotOwn},
		{inventory, other.sidecarId, DeviceRevokeCodeNotOwn},
		{inventory, net.owner.sidecarId, DeviceRevokeCodeSelf},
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
	core, _, net, scope := testMemberDeviceScope(t)
	target := net.device("lost device with keys", net.ownerMemberId)
	net.admitDevice(net.owner, target, 0)
	offered := newTestPresenceKey(t, "key before loss", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	voided := newTestPresenceKey(t, "key after loss", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	offeredAt := net.registerPresenceKey(target, offered).Pin.GetVersion()
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lostAt := time.UnixMilli(net.timeMs + 1000)
	since := net.registerPresenceKey(target, voided).Pin.GetVersion()
	core.clock = fixedClock{at: lostAt.Add(time.Minute)}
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
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	client := replica.follower.client
	client.configLog.Store(net.newReader())
	if scope.Retired() || inventory.Current() {
		t.Fatal("an equivalent verified replacement ended the actor or retained its exact read")
	}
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
