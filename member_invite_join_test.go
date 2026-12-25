//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A member's invite link, from its making to the invitee's first device (member_invite_join.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Team Owner's device that issued an invite, and an invitee's first device api names for a member the log does not
// hold.
type testInviteJoin struct {
	*testDeviceAdmission
	link      string
	invite    *MemberInvite
	inviteeId Id
}

// An invitation to role, redeemed by a device its owner has not admitted yet.
func newTestInviteJoin(t *testing.T, role bridge.MemberRole) *testInviteJoin {
	t.Helper()
	world := &testInviteJoin{testDeviceAdmission: newTestDeviceAdmission(t), inviteeId: NewId()}
	world.consentSelf()
	world.setRoles(map[Id]bridge.MemberRole{world.memberId: bridge.MemberRole_MEMBER_ROLE_OWNER})
	bearer, _ := testMemberInviteBearer(t)
	link, err := world.sidecar.IssueMemberInvite(&MemberInviteIssue{Bearer: bearer, Role: role, ExpireTime: world.clock.Now().Add(7 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	world.link = link
	world.invite, err = ParseMemberInvite(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// The members the verified state holds.
func (self *testInviteJoin) setRoles(roles map[Id]bridge.MemberRole) {
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.roles = roles
}

// The join the invitee's device makes from the link, as api answers it beside the device's binding.
func (self *testInviteJoin) join(t *testing.T, memberId Id) *SidecarInviteJoin {
	t.Helper()
	mac, err := self.invite.Fragment().JoinMac(&MemberInviteJoin{
		NetworkId:         self.sidecar.currentIdentity().NetworkId,
		InviteId:          self.invite.InviteId(),
		SidecarId:         self.api.target,
		IdentityPublicKey: self.key,
		MemberId:          memberId,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &SidecarInviteJoin{InviteId: self.invite.InviteId(), Mac: mac}
}

// Has the Owner's device look at the invitee's device as api names it.
func (self *testInviteJoin) lookInvited(t *testing.T) {
	t.Helper()
	inviteId := self.invite.InviteId()
	self.sidecar.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: self.api.target, MemberId: self.inviteeId, InviteId: &inviteId}})
	if err := self.sidecar.openWaitingDevicesPass(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The link vouches for this device's genesis, pin and key, and is no invite but an Owner's or Admin's device to make.
func TestIssueMemberInviteMakesTheWholeLink(t *testing.T) {
	world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	fragment := world.invite.Fragment()
	anchor, err := world.sidecar.LogAnchor()
	if err != nil {
		t.Fatal(err)
	}
	identity := world.sidecar.currentIdentity()
	if fragment == nil || !bytes.Equal(fragment.GenesisSha256, anchor.GenesisSha256) || !proto.Equal(fragment.Pin(), world.authority.Pin()) ||
		fragment.InviterSidecarId != identity.SidecarId || !bytes.Equal(fragment.InviterIdentityKeySha256, testSigningKeyHash(identity.IdentityPublicKey)) {
		t.Fatalf("the link's client-only part vouches for another device or network")
	}
	// the invite's link is made once, so nothing changes the role it admits at or the device that joins by it
	if link, err := world.sidecar.IssueMemberInvite(&MemberInviteIssue{Bearer: world.invite.Bearer(), Role: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN,
		ExpireTime: world.clock.Now().Add(time.Hour)}); link != "" || !errors.Is(err, ErrMemberInviteIssued) {
		t.Errorf("a second link of one invite: %v", err)
	}
	if kept := world.kept(t); kept == nil || kept.role != bridge.MemberRole_MEMBER_ROLE_MEMBER || !bytes.Equal(kept.joinSecret, fragment.JoinSecret) {
		t.Errorf("a second link changed the invite: %+v", kept)
	}
	bearer, _ := testMemberInviteBearer(t)
	issue := &MemberInviteIssue{Bearer: bearer, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, ExpireTime: world.clock.Now().Add(time.Hour)}
	for name, roles := range map[string]map[Id]bridge.MemberRole{
		"a plain member's":    {world.memberId: bridge.MemberRole_MEMBER_ROLE_MEMBER},
		"an it_admin's":       {world.memberId: bridge.MemberRole_MEMBER_ROLE_IT_ADMIN},
		"no member's, by log": {},
	} {
		world.setRoles(roles)
		if link, err := world.sidecar.IssueMemberInvite(issue); link != "" || !errors.Is(err, ErrMemberInviteIssuer) {
			t.Errorf("%s device made an invite link: %v", name, err)
		}
	}
}

// The invitee's first device is asked about though each member lets in their own, with the number of its own key; the
// person's approval signs the member at the invite's role and then the device, invited, and uses the invite up.
func TestInviteesFirstDeviceIsApprovedByTheInviter(t *testing.T) {
	for _, check := range []struct {
		role   bridge.MemberRole
		signed bridge.MemberRole
		shown  string
	}{
		{role: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, signed: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, shown: "billing_admin"},
		// one of the AdminSet's is signed apart by it
		{role: bridge.MemberRole_MEMBER_ROLE_ADMIN, signed: bridge.MemberRole_MEMBER_ROLE_MEMBER, shown: "member"},
	} {
		world := newTestInviteJoin(t, check.role)
		world.api.record.InviteJoin = world.join(t, world.inviteeId)
		world.lookInvited(t)
		items := world.pending(t)
		if len(items) != 1 || *items[0].SidecarId != world.api.target || *items[0].MemberId != world.inviteeId || items[0].SafetyNumber != world.number ||
			!slices.Contains(items[0].Decisions, SidecarDecisionApprove) {
			t.Fatalf("%s: %d items: %+v", check.role, len(items), items)
		}
		if items[0].JoinsAs != check.shown {
			t.Errorf("%s: the person is asked about one who joins as %q", check.role, items[0].JoinsAs)
		}
		if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
			t.Fatalf("%s: %d statements were signed with nobody asked", check.role, len(posts))
		}
		if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
			t.Fatalf("%s: %v", check.role, err)
		}
		posts := world.api.delta.postsSoFar()
		var types []bridge.SignedType
		member, device := &protocol.MemberAdmit{}, &protocol.SidecarAdmit{}
		for _, post := range posts {
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(post, signed); err != nil {
				t.Fatal(err)
			}
			signedType := bridge.SignedType(signed.GetType())
			types = append(types, signedType)
			body := proto.Message(device)
			if signedType == bridge.SignedType_SIGNED_MEMBER_ADMIT {
				body = member
			}
			if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_SIDECAR_ADMIT}) {
			t.Fatalf("%s: signed %v", check.role, types)
		}
		if !bytes.Equal(member.GetMemberId(), world.inviteeId.Bytes()) || member.GetRole() != check.signed {
			t.Errorf("%s: the member's admission %+v", check.role, member)
		}
		if !bytes.Equal(device.GetSidecarId(), world.api.target.Bytes()) || !bytes.Equal(device.GetMemberId(), world.inviteeId.Bytes()) ||
			!bytes.Equal(device.GetIdentityPublicKey(), world.key) ||
			device.GetCapabilities() != uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) {
			t.Errorf("%s: the device's admission %+v", check.role, device)
		}
		if kept, err := world.sidecar.keepsMemberInvite(world.invite.InviteId()); err != nil || kept {
			t.Errorf("%s: a used invite's join secret is kept: %t %v", check.role, kept, err)
		}
	}
}

// Reads the invite this device keeps.
func (self *testInviteJoin) kept(t *testing.T) *keptMemberInvite {
	t.Helper()
	kept, err := self.sidecar.keptMemberInvite(self.invite.InviteId())
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

// A person removed after their device was asked about is not admitted by the item that is still open: the log holds no
// member to remove, so the approval reads the device from api again, and signs nothing.
func TestInvitedDeviceIsReadAgainAtItsApproval(t *testing.T) {
	world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.api.record.InviteJoin = world.join(t, world.inviteeId)
	world.lookInvited(t)
	items := world.pending(t)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	world.api.record.Status = "revoked"
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrDeviceAdmissionTarget) {
		t.Errorf("the approval of a removed person's device: %v", err)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements were signed for a removed person", len(posts))
	}
	if kept := world.kept(t); kept == nil || kept.admitting != (Id{}) {
		t.Errorf("the refused approval used the invite: %+v", kept)
	}
	world.api.record.Status = "active"
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Errorf("the approval of a standing person's device: %v", err)
	}
}

// An approval whose answer was lost leaves the invite to its one device: no other joins by it meanwhile, and its join
// secret is erased once the log shows the device in.
func TestLostApprovalKeepsTheInviteForItsOneDevice(t *testing.T) {
	world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.api.record.InviteJoin = world.join(t, world.inviteeId)
	world.lookInvited(t)
	items := world.pending(t)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	world.api.delta.answers = []string{"ok", "lost"}
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a lost answer: %v", err)
	}
	first := world.api.target
	if kept := world.kept(t); kept == nil || kept.admitting != first {
		t.Fatalf("the invite is not kept as the device's: %+v", kept)
	}

	// another device with the same link, while the first one's admission is on its way
	second := NewId()
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{NetworkId: world.sidecar.currentIdentity().NetworkId, SidecarId: second,
		ClientId: world.api.clientId, Generation: 1, IssuedAt: world.clock.Now()}, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	world.api.target, world.key = second, binding.IdentityPublicKey
	world.api.record = &sidecarIdentityReply{SidecarId: &second, Status: "active", IdentityAlg: configIdentityAlgDouble,
		IdentityPublicKey: binding.IdentityPublicKey, Binding: signed}
	world.api.record.InviteJoin = world.join(t, world.inviteeId)
	inviteId := world.invite.InviteId()
	world.sidecar.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: second, MemberId: world.inviteeId, InviteId: &inviteId}})
	if err := world.sidecar.openWaitingDevicesPass(t.Context()); !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Errorf("the second device's look: %v", err)
	}
	if items := world.pending(t); len(items) != 0 {
		t.Errorf("one invite asks about a second device: %+v", items[0])
	}

	// the first one's admission landed
	world.sidecar.waitingDevices.set(nil)
	world.api.target = first
	world.stand(func(row *bridge.SidecarRow) { row.MemberId = world.inviteeId.Bytes() })
	if err := world.sidecar.openWaitingDevicesPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept := world.kept(t); kept != nil {
		t.Error("a used invite's join secret is still kept once the log shows its device")
	}
}

// A crash between keeping the invite as the device's and signing leaves the item open, and the same device goes in.
func TestApprovalGoesOnAfterACrashBeforeItsSignature(t *testing.T) {
	world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.api.record.InviteJoin = world.join(t, world.inviteeId)
	world.lookInvited(t)
	items := world.pending(t)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	kept := world.kept(t)
	kept.admitting = world.api.target
	if err := kept.put(world.sidecar.currentCoreSecrets()); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 2 || world.kept(t) != nil {
		t.Errorf("%d statements, the invite kept %t", len(posts), world.kept(t) != nil)
	}
}

// Nothing is asked for a join the link did not make: another member's, one with a changed MAC, one api names with no
// join beside the binding, or one for an invite another device issued; and the invite stays unspent.
func TestInviteJoinThatDoesNotVerifyAsksNobody(t *testing.T) {
	for name, join := range map[string]func(t *testing.T, world *testInviteJoin) *SidecarInviteJoin{
		"another member's": func(t *testing.T, world *testInviteJoin) *SidecarInviteJoin { return world.join(t, NewId()) },
		"a changed MAC": func(t *testing.T, world *testInviteJoin) *SidecarInviteJoin {
			join := world.join(t, world.inviteeId)
			join.Mac[0] ^= 1
			return join
		},
		"none posted": func(t *testing.T, world *testInviteJoin) *SidecarInviteJoin { return nil },
		"another device's invite": func(t *testing.T, world *testInviteJoin) *SidecarInviteJoin {
			join := world.join(t, world.inviteeId)
			join.InviteId = NewId()
			return join
		},
	} {
		world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.api.record.InviteJoin = join(t, world)
		inviteId := world.invite.InviteId()
		world.sidecar.waitingDevices.set([]SidecarSyncCoreDevice{{SidecarId: world.api.target, MemberId: world.inviteeId, InviteId: &inviteId}})
		if err := world.sidecar.openWaitingDevicesPass(t.Context()); !errors.Is(err, ErrSidecarApprovalAuthority) {
			t.Errorf("%s: %v", name, err)
		}
		if items := world.pending(t); len(items) != 0 {
			t.Errorf("%s: asked about %+v", name, items[0])
		}
		if kept, err := world.sidecar.keepsMemberInvite(inviteId); err != nil || !kept {
			t.Errorf("%s: the invite was spent: %v", name, err)
		}
	}
}

// An invite's join secret goes, when the next one is issued, as long past the invite's end as the settings say.
func TestEndedMemberInvitesAreDropped(t *testing.T) {
	world := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if age := world.sidecar.settings.memberInviteJoinAge(); age != 30*24*time.Hour || (&SidecarSettings{}).memberInviteJoinAge() != age {
		t.Fatalf("by default an invite's join secret is kept %s", age)
	}
	world.sidecar.settings.MemberInviteJoinAge = 48 * time.Hour
	first := world.invite.InviteId()
	issue := func() {
		t.Helper()
		bearer, _ := testMemberInviteBearer(t)
		if _, err := world.sidecar.IssueMemberInvite(&MemberInviteIssue{Bearer: bearer, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, ExpireTime: world.clock.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	keeps := func(want bool) {
		t.Helper()
		if kept, err := world.sidecar.keepsMemberInvite(first); err != nil || kept != want {
			t.Fatalf("the first invite is kept %t, not %t: %v", kept, want, err)
		}
	}
	world.clock.advance(7*24*time.Hour + world.sidecar.settings.MemberInviteJoinAge - time.Minute)
	issue()
	keeps(true)
	world.clock.advance(2 * time.Minute)
	issue()
	keeps(false)
}

// A member's token names its membership and a personal network's none.
func TestSidecarJwtMemberReadsTheMembership(t *testing.T) {
	memberId := NewId()
	if read, ok := sidecarJwtMember(testMemberTokenOf(NewId(), NewId(), &memberId)); !ok || read != memberId {
		t.Errorf("read %s, %t", read, ok)
	}
	for _, token := range []string{testMemberTokenOf(NewId(), NewId(), nil), "", "not.a.token"} {
		if read, ok := sidecarJwtMember(token); ok {
			t.Errorf("a token with no membership names %s", read)
		}
	}
}

// The device enrolled as memberId's by inviter's link: its first binding carried the join, which verifies under the link's
// secret, nothing of the link was sent but the invite's id, and the device's anchor is the link's.
func requireTestJoined(t *testing.T, world *testEnrollWorld, inviter *testInviteJoin, memberId Id) {
	t.Helper()
	fragment := inviter.invite.Fragment()
	identity := world.sidecar.currentIdentity()
	bind := &sidecarBindWire{}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		for index, path := range world.api.paths {
			if path == "/sidecar/bind" {
				if err := json.Unmarshal(world.api.bodies[index], bind); err != nil {
					t.Fatal(err)
				}
			}
		}
	}()
	if bind.InviteJoin == nil || bind.InviteJoin.InviteId != inviter.invite.InviteId() {
		t.Fatalf("the binding went with join %+v", bind.InviteJoin)
	}
	if err := VerifyMemberInviteJoin(fragment, &MemberInviteJoin{
		NetworkId: world.api.networkId, InviteId: inviter.invite.InviteId(), SidecarId: identity.SidecarId, IdentityPublicKey: identity.IdentityPublicKey, MemberId: memberId,
	}, bind.InviteJoin.Mac); err != nil {
		t.Errorf("the join as posted: %v", err)
	}
	sent := world.api.everythingSent()
	_, secretText, _ := strings.Cut(inviter.link, memberInviteFragmentSeparator)
	for name, secret := range map[string]string{"the bearer": inviter.invite.Bearer(), "the link's client-only part": secretText, "the join secret": string(fragment.JoinSecret)} {
		if strings.Contains(sent, secret) {
			t.Errorf("%s was sent", name)
		}
	}
	anchor, err := world.sidecar.Anchor()
	if err != nil || !bytes.Equal(anchor.GenesisSha256, fragment.GenesisSha256) {
		t.Errorf("the device's anchor is not the link's: %v", err)
	}
}

// An app's device joins by its invite as a child of its own client, and a paired daemon by the one its app brings: the
// same join, anchor and secrets as with an auth key. A bind that got no answer goes again with the same join.
func TestChildAndPairedDevicesJoinByAnInvite(t *testing.T) {
	inviter := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	memberId, parentId := NewId(), NewId()
	childToken := func(world *testEnrollWorld, clientId Id, member bool) string {
		marks := `"strict_exp":true,"admin_refused":true`
		if member {
			marks += fmt.Sprintf(`,"member_id":%q`, memberId)
		}
		return testPairChildTokenMarked(world.api.networkId, clientId, marks)
	}
	credential := func(world *testEnrollWorld, clientId Id, member bool) *SidecarEnrollCredential {
		return &SidecarEnrollCredential{Invite: inviter.link, ParentClientId: parentId,
			MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
				return &SidecarAuthClientResult{ByClientJwt: childToken(world, clientId, member), ClientId: clientId, AdminRefused: true, StrictExp: true}, nil
			}}
	}

	world := newTestEnrollWorld(t)
	if err := world.sidecar.Enroll(t.Context(), credential(world, NewId(), false)); !errors.Is(err, ErrMemberInviteJoinRefused) {
		t.Errorf("an app signed in to no Team: %v", err)
	}
	if paths := world.api.requestedPaths(); slices.Contains(paths, "/sidecar/bind") {
		t.Fatalf("a device that joined nothing was bound: %v", paths)
	}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.loseBindReply = true
	}()
	clientId := NewId()
	if err := world.sidecar.Enroll(t.Context(), credential(world, clientId, true)); err == nil {
		t.Fatal("an enrollment whose bind got no answer succeeded")
	}
	if err := world.sidecar.Enroll(t.Context(), credential(world, clientId, true)); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	requireTestJoined(t, world, inviter, memberId)
	joins := map[string]bool{}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		for index, path := range world.api.paths {
			if path == "/sidecar/bind" {
				joins[string(world.api.bodies[index])] = true
			}
		}
	}()
	if len(joins) != 1 {
		t.Errorf("the binding went again as %d different requests", len(joins))
	}
	if err := world.sidecar.Enroll(t.Context(), credential(world, NewId(), true)); !errors.Is(err, ErrMemberInviteEnrollment) {
		t.Errorf("an enrolled device joins again: %v", err)
	}

	paired := newTestEnrollWorld(t)
	if err := paired.sidecar.PairJoining(t.Context(), childToken(paired, NewId(), true), inviter.link); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, paired.sidecar, atStatus(SidecarStateOffline, 1))
	requireTestJoined(t, paired, inviter, memberId)
	// a sidecar that holds the network keeps its admission, whatever its app brings
	if err := paired.sidecar.PairJoining(t.Context(), childToken(paired, NewId(), true), inviter.link); err != nil {
		t.Errorf("a paired device pairs again: %v", err)
	}
}

// The enrollment sends the join beside the binding and neither the bearer nor the join secret, records the link's
// genesis as its anchor, and refuses, before anything is sent, a link cut short or a credential an invite does not go
// with.
func TestEnrollJoinsByItsInvite(t *testing.T) {
	inviter := newTestInviteJoin(t, bridge.MemberRole_MEMBER_ROLE_MEMBER)

	world := newTestEnrollWorld(t)
	setMember := func(memberId *Id) {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.memberId = memberId
	}
	refuse := func(name string, want error, credential *SidecarEnrollCredential) {
		t.Helper()
		credential.AuthKey = testAuthKeyBearer()
		if err := world.sidecar.Enroll(t.Context(), credential); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
		if credential.Invite != "" {
			t.Errorf("%s: the invite is still held", name)
		}
	}
	refuse("a link cut at its #", ErrMemberInviteNoFragment, &SidecarEnrollCredential{Invite: inviter.invite.Bearer()})
	refuse("no invite", ErrMemberInviteMalformed, &SidecarEnrollCredential{Invite: "https://invite.example/"})
	refuse("an ephemeral device", ErrMemberInviteJoinEphemeral, &SidecarEnrollCredential{Invite: inviter.link, Ephemeral: true})
	refuse("a re-enrollment", ErrMemberInviteEnrollment, &SidecarEnrollCredential{Invite: inviter.link, Replace: true})
	if paths := world.api.requestedPaths(); len(paths) != 0 {
		t.Fatalf("a refused invite asked api for %v", paths)
	}

	// a sign-in to a network of the person's own names no membership: nothing is bound
	refuse("no member's sign-in", ErrMemberInviteJoinRefused, &SidecarEnrollCredential{Invite: inviter.link})
	if paths := world.api.requestedPaths(); slices.Contains(paths, "/sidecar/bind") {
		t.Fatalf("a device that joined nothing was bound: %v", paths)
	}

	memberId := NewId()
	setMember(&memberId)
	// an ephemeral key's client, which api marks by its close capability, joins by no invite
	setClose := func(closeCapability string) {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.closeCapability = closeCapability
	}
	setClose("synthetic-close")
	refuse("an ephemeral key's client", ErrMemberInviteJoinEphemeral, &SidecarEnrollCredential{Invite: inviter.link})
	if paths := world.api.requestedPaths(); slices.Contains(paths, "/sidecar/bind") {
		t.Fatalf("an ephemeral client was bound by an invite: %v", paths)
	}
	setClose("")
	if err := world.sidecar.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Invite: inviter.link}); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	requireTestJoined(t, world, inviter, memberId)
}

// Api's answer of a join is read whole or not at all.
func TestIdentityReadsTheJoinWhole(t *testing.T) {
	world := newTestDeviceAdmission(t)
	mac := bytes.Repeat([]byte{7}, 32)
	inviteId := NewId()
	for name, check := range map[string]struct {
		join *SidecarInviteJoin
		want bool
	}{
		"whole":     {join: &SidecarInviteJoin{InviteId: inviteId, Mac: mac}, want: true},
		"no MAC":    {join: &SidecarInviteJoin{InviteId: inviteId}},
		"no invite": {join: &SidecarInviteJoin{Mac: mac}},
		"none":      {},
	} {
		world.api.record.InviteJoin = check.join
		record, err := world.sidecar.sidecarApi.GetIdentity(t.Context(), world.api.target, 0)
		if err != nil || (record.InviteJoin != nil) != check.want {
			t.Errorf("%s: %+v %v", name, record, err)
		}
	}
	api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		return syntheticResponse(request, http.StatusOK, `{"version":"8","gates":[],"min_secure_version":0,"revoked":false,"member_devices":[{"sidecar_id":"`+
			world.api.target.String()+`","member_id":"`+world.memberId.String()+`","invite_id":"`+inviteId.String()+`"}]}`, nil), nil
	}})
	core, err := api.SyncCore(t.Context())
	if err != nil || len(core.MemberDevices) != 1 || core.MemberDevices[0].InviteId == nil || *core.MemberDevices[0].InviteId != inviteId {
		t.Errorf("a core answer's invited device: %+v %v", core, err)
	}
}
