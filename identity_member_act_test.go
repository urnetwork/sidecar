//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The statement that api asks for before it ends a person's access, gives it back or removes other people's clients
// (identity_member_act.go): what a verifier with the log takes, and that a sign-in alone makes none that it takes.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A statement by device as SignMemberAct writes one, for a removal of memberId; edit changes it before it is signed.
func (self *testConfigNet) memberAct(device testConfigDevice, memberId Id, edit func(act *protocol.MemberAct)) *testPresenceActStatement {
	self.t.Helper()
	act := &protocol.MemberAct{
		NetworkId: self.networkId.Bytes(), SidecarId: device.sidecarId.Bytes(), Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE,
		MemberId: memberId.Bytes(), Nonce: bytes.Repeat([]byte{7}, memberActNonceByteCount), NotAfterMs: self.timeMs + memberActLifetime.Milliseconds(),
	}
	if edit != nil {
		edit(act)
	}
	body := testConfigMarshal(self.t, act)
	return &testPresenceActStatement{purpose: MemberActPurpose, signed: &bridge.Signed{
		Body: body, SignerId: device.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_MEMBER_ACT),
		Signature: device.signingKey().Sign(MemberActPurpose, bridge.SignedType_SIGNED_MEMBER_ACT, body),
	}}
}

// What api asks of a removal of memberId that device's person sends now.
func (self *testConfigNet) memberActExpected(device testConfigDevice, memberId Id) *MemberActExpectation {
	return &MemberActExpectation{
		NetworkId: self.networkId, SignerMemberId: device.memberId, Now: time.UnixMilli(self.timeMs),
		Subject: &MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, MemberId: memberId},
	}
}

func (self *testConfigNet) verifyMemberAct(device testConfigDevice, statement *testPresenceActStatement, expected *MemberActExpectation) error {
	self.t.Helper()
	_, err := self.log.State().VerifyMemberAct(testConfigMarshal(self.t, statement.signed), device.publicKey(), expected)
	return err
}

// It holds for one person, one act and one network, for some minutes, by a device of the person who sends it that stands
// in the log, and by nobody whom the log gives no right. A device that the server enrolled and nobody let in, which is
// all that a stolen sign-in can make, signs nothing that counts.
func TestAMemberActIsTakenForItselfAlone(t *testing.T) {
	net := newTestConfigNet(t)
	// an Admin's device that they agreed to, and one that the Owner let in for them and they never confirmed
	adminId, admin := net.consentedMember("an Admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes()},
	})
	loaner := net.device("the Admin's loaner", adminId)
	net.admitDevice(net.owner, loaner, 0)
	member, first := net.consentedMember("somebody")
	other, _ := net.consentedMember("somebody else")
	helper, helpers := net.consentedMember("a helper with the devices right")
	net.turnTeamRolesOn()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("devices"), MemberRightRead|MemberRightDevices, helper))
	gone := net.device("the owner's lost laptop", net.ownerMemberId)
	net.admitDevice(net.owner, gone, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(gone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	enrolled := net.device("a device nobody let in", net.ownerMemberId)
	clientIds := []Id{testConfigId("client b"), testConfigId("client a")}
	clients := &MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS, ClientIds: clientIds}
	aboutClients := func(clientIds ...Id) func(act *protocol.MemberAct) {
		return func(act *protocol.MemberAct) {
			act.Kind, act.MemberId = protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS, nil
			act.ClientsSha256, act.ClientCount = (&MemberActSubject{ClientIds: clientIds}).Clients()
		}
	}
	kind := func(kind protocol.MemberActKind) func(act *protocol.MemberAct) {
		return func(act *protocol.MemberAct) { act.Kind = kind }
	}
	suspend, restore := protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE
	for _, test := range []struct {
		name   string
		signer testConfigDevice
		about  Id
		says   func(act *protocol.MemberAct)
		asked  func(expected *MemberActExpectation)
		want   error
	}{
		{name: "an Owner's", signer: net.owner, about: member},
		{name: "an Admin's", signer: admin, about: member},
		{name: "an end of access", signer: net.owner, about: member, says: kind(suspend), asked: func(expected *MemberActExpectation) { expected.Subject.Kind = suspend }},
		{name: "an Admin's return of the only Owner", signer: admin, about: net.ownerMemberId, says: kind(restore), asked: func(expected *MemberActExpectation) { expected.Subject.Kind = restore }},
		{name: "clients, in another order and one named twice", signer: helpers, says: aboutClients(clientIds[1], clientIds[0], clientIds[1]),
			asked: func(expected *MemberActExpectation) { expected.Subject = clients }},

		{name: "another person", signer: net.owner, about: other, asked: func(expected *MemberActExpectation) { expected.Subject.MemberId = member }, want: ErrMemberActMismatch},
		{name: "another act", signer: net.owner, about: member, says: kind(suspend), want: ErrMemberActMismatch},
		{name: "a return for an end", signer: net.owner, about: member, says: kind(restore), asked: func(expected *MemberActExpectation) { expected.Subject.Kind = suspend }, want: ErrMemberActMismatch},
		{name: "another network", signer: net.owner, about: member, says: func(act *protocol.MemberAct) { act.NetworkId = testConfigId("elsewhere").Bytes() }, want: ErrMemberActMismatch},
		{name: "one client of two", signer: net.owner, says: aboutClients(clientIds[0]), asked: func(expected *MemberActExpectation) { expected.Subject = clients }, want: ErrMemberActMismatch},

		{name: "too late", signer: net.owner, about: member, asked: func(expected *MemberActExpectation) { expected.Now = expected.Now.Add(memberActLifetime) }, want: ErrMemberActTime},
		{name: "for longer than any device may", signer: net.owner, about: member, says: func(act *protocol.MemberAct) {
			act.NotAfterMs = net.timeMs + (MemberActMaxLifetime + time.Second).Milliseconds()
		}, want: ErrMemberActTime},

		{name: "a device nobody let in", signer: enrolled, about: member, want: ErrMemberActDevice},
		{name: "a removed device", signer: gone, about: member, want: ErrMemberActDevice},
		{name: "another person's sign-in", signer: net.owner, about: member, asked: func(expected *MemberActExpectation) { expected.SignerMemberId = admin.memberId }, want: ErrMemberActDevice},

		{name: "a Member's", signer: first, about: other, want: ErrMemberActRight},
		{name: "one's own", signer: net.owner, about: net.ownerMemberId, want: ErrMemberActRight},
		{name: "an Admin's of the only Owner", signer: admin, about: net.ownerMemberId, want: ErrMemberActRight},
		{name: "an Admin's, on a device that they never confirmed", signer: loaner, about: member, want: ErrMemberActRight},
		{name: "a person, by the devices right", signer: helpers, about: member, want: ErrMemberActRight},
		{name: "clients, by a Member", signer: first, says: aboutClients(clientIds...), asked: func(expected *MemberActExpectation) { expected.Subject = clients }, want: ErrMemberActRight},

		{name: "a short nonce", signer: net.owner, about: member, says: func(act *protocol.MemberAct) { act.Nonce = act.Nonce[1:] }, want: ErrMemberActMalformed},
		{name: "another device named inside", signer: net.owner, about: member, says: func(act *protocol.MemberAct) { act.SidecarId = admin.sidecarId.Bytes() }, want: ErrMemberActMalformed},
	} {
		expected := net.memberActExpected(test.signer, test.about)
		if test.asked != nil {
			test.asked(expected)
		}
		if err := net.verifyMemberAct(test.signer, net.memberAct(test.signer, test.about, test.says), expected); !errors.Is(err, test.want) || (err == nil) != (test.want == nil) {
			t.Errorf("%s: %v, want %v", test.name, err, test.want)
		}
	}

	// the key is the one that the log has for the device, and the bytes are a member act's
	own := net.memberAct(net.owner, member, nil)
	if err := net.verifyMemberAct(admin, own, net.memberActExpected(net.owner, member)); !errors.Is(err, ErrMemberActMalformed) {
		t.Errorf("under another key: %v", err)
	}
	stolen := net.device("the owner's name with another key", net.ownerMemberId)
	stolen.sidecarId = net.owner.sidecarId
	if err := net.verifyMemberAct(stolen, net.memberAct(stolen, member, nil), net.memberActExpected(net.owner, member)); !errors.Is(err, ErrMemberActDevice) {
		t.Errorf("another key in the device's name: %v", err)
	}
	filed := net.sign(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
	for name, statement := range map[string][]byte{"the log's own statement": filed, "nothing": nil, "no message": []byte("no message")} {
		if _, err := net.log.State().VerifyMemberAct(statement, net.owner.publicKey(), net.memberActExpected(net.owner, member)); !errors.Is(err, ErrMemberActMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Two statements about the same have an id each, and one has the same whoever sends it, so that api takes it once.
func TestAMemberActHasOneId(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("somebody")
	idOf := func(statement *testPresenceActStatement) [32]byte {
		id, err := net.log.State().VerifyMemberAct(testConfigMarshal(t, statement.signed), net.owner.publicKey(), net.memberActExpected(net.owner, member))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	one := net.memberAct(net.owner, member, nil)
	again := net.memberAct(net.owner, member, func(act *protocol.MemberAct) { act.Nonce[0] += 1 })
	if idOf(one) != idOf(one) || idOf(one) == idOf(again) {
		t.Error("one statement has two ids, or two have one")
	}
	// an envelope that carries more is the same statement
	more := proto.Clone(one.signed).(*bridge.Signed)
	more.PublicKey = net.owner.publicKey()
	if id, err := net.log.State().VerifyMemberAct(testConfigMarshal(t, more), net.owner.publicKey(), net.memberActExpected(net.owner, member)); err == nil && id != idOf(one) {
		t.Error("the same statement in another envelope has another id")
	}
}

// A device with a presence key confirms with it, and a browser always: with none it signs nothing that counts, and its
// passkey counts only where ur.io's key origin asked for it. One question confirms the log's own statement with it.
func TestAMemberActNeedsItsDevicesPresenceKey(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("somebody")
	browser := net.device("the owner's browser", net.ownerMemberId)
	net.admitDevice(net.owner, browser, configCapabilityBrowser)
	expected := net.memberActExpected(browser, member)
	if err := net.verifyMemberAct(browser, net.memberAct(browser, member, nil), expected); !errors.Is(err, ErrMemberActPresence) {
		t.Errorf("a browser with no passkey: %v", err)
	}

	key := newTestPresenceKey(t, "the owner's passkey", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	register := net.presenceRegisterBodyAsked(testKeyOriginAssertion(), net.ownerMemberId, key, key, net.timeMs+testConfigHourMs, nil)
	if verdict := net.pushSigned(testConfigActStatement(t, net.signRaw(browser, bridge.SignedType_SIGNED_KEY_REGISTER, register)).signed); !verdict.Accepted() {
		t.Fatalf("the passkey: %v", verdict.Refusal)
	}
	laptop := net.device("the owner's laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	laptopKey := newTestPresenceKey(t, "the laptop's key", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	net.registerPresenceKey(laptop, laptopKey)
	for _, test := range []struct {
		name     string
		device   testConfigDevice
		confirms func(statement *testPresenceActStatement)
		want     error
	}{
		{name: "the browser's passkey", device: browser, confirms: func(statement *testPresenceActStatement) {
			key.countersign(t, testKeyOriginAssertion(), browser.sidecarId.Bytes(), []*testPresenceActStatement{statement})
		}},
		{name: "one yes for the log's statement too", device: browser, confirms: func(statement *testPresenceActStatement) {
			revoke := testConfigActStatement(t, net.sign(browser, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()}))
			key.countersign(t, testKeyOriginAssertion(), browser.sidecarId.Bytes(), []*testPresenceActStatement{revoke, statement})
		}},
		{name: "the laptop's key", device: laptop, confirms: func(statement *testPresenceActStatement) {
			laptopKey.countersign(t, nil, laptop.sidecarId.Bytes(), []*testPresenceActStatement{statement})
		}},
		{name: "a browser's with none", device: browser, confirms: func(statement *testPresenceActStatement) {}, want: ErrMemberActPresence},
		{name: "a laptop's with none", device: laptop, confirms: func(statement *testPresenceActStatement) {}, want: ErrMemberActPresence},
		{name: "a passkey that the page itself asked for", device: browser, confirms: func(statement *testPresenceActStatement) {
			key.countersign(t, testGoodPresenceAssertion(), browser.sidecarId.Bytes(), []*testPresenceActStatement{statement})
		}, want: ErrMemberActPresence},
		{name: "another device's key", device: laptop, confirms: func(statement *testPresenceActStatement) {
			key.countersign(t, testKeyOriginAssertion(), laptop.sidecarId.Bytes(), []*testPresenceActStatement{statement})
		}, want: ErrMemberActPresence},
		{name: "a yes to another statement", device: browser, confirms: func(statement *testPresenceActStatement) {
			other := net.memberAct(browser, member, func(act *protocol.MemberAct) { act.Nonce[0] += 1 })
			key.countersign(t, testKeyOriginAssertion(), browser.sidecarId.Bytes(), []*testPresenceActStatement{other})
			statement.signed.Webauthn = other.signed.Webauthn
		}, want: ErrMemberActPresence},
	} {
		statement := net.memberAct(test.device, member, nil)
		test.confirms(statement)
		if err := net.verifyMemberAct(test.device, statement, net.memberActExpected(test.device, member)); !errors.Is(err, test.want) || (err == nil) != (test.want == nil) {
			t.Errorf("%s: %v, want %v", test.name, err, test.want)
		}
	}
}

// A browser with no passkey in the log signs none, whoever calls it, and neither does anybody but a person's own
// confirmed call.
func TestWhoSignsNoMemberAct(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("somebody")
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	subject := &MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, MemberId: member}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := sidecar.SignMemberAct(t.Context(), subject, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
		if _, err := sidecar.HoldMemberRemoval(t.Context(), &MemberRemoveArgs{MemberId: member, Origin: origin}); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("a removal by origin %d: %v", origin, err)
		}
	}
	for name, wrong := range map[string]*MemberActSubject{
		"nobody": {Kind: subject.Kind}, "a person and clients": {Kind: subject.Kind, MemberId: member, ClientIds: []Id{member}},
		"no clients": {Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS}, "no act": {MemberId: member},
	} {
		if _, err := sidecar.SignMemberAct(t.Context(), wrong, SidecarActConfirmed, nil); !errors.Is(err, ErrMemberActMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	own := net.owner.sidecarId
	authority.sidecars[own] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: own.Bytes()}}
	authority.markBrowser(own)
	if _, err := sidecar.SignMemberAct(t.Context(), subject, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a browser with no passkey: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements went to the log", len(posts))
	}
}

// A removal that api is asked for is held as the log's own is: the person's plan and what it takes along come before
// anything is signed. Both statements come of one yes, and nothing goes to the log until it is filed.
func TestAHeldRemovalLosesNoKeysUnasked(t *testing.T) {
	net, member, first, _ := newTestConfigMemberRemoveNet(t)
	groupId := net.inbox(first, "the leaving member's group", protocol.RepoInbox_REPO_INBOX_GROUP)
	sidecar, _, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	shown := testMemberRevokePlanId(t, sidecar, member)
	lost := &InboxKeysError{}
	if held, err := sidecar.HoldMemberRemoval(t.Context(), &MemberRemoveArgs{MemberId: member, PlanId: shown, Origin: SidecarActConfirmed}); held != nil ||
		!errors.As(err, &lost) || len(lost.Inboxes) != 1 || lost.Inboxes[0].RepoId != groupId {
		t.Fatalf("a removal that takes a group's keys along: %v", err)
	}
	for name, args := range map[string]*MemberRemoveArgs{
		"no plan": {MemberId: member}, "another plan": {MemberId: member, PlanId: shown[1:] + shown[:1], LoseInboxes: true}, "a plan for nobody": {MemberId: NewId(), PlanId: shown},
	} {
		args.Origin = SidecarActConfirmed
		if held, err := sidecar.HoldMemberRemoval(t.Context(), args); held != nil || err == nil {
			t.Errorf("%s was signed: %v", name, err)
		}
	}
	held, err := sidecar.HoldMemberRemoval(t.Context(), &MemberRemoveArgs{MemberId: member, PlanId: shown, Origin: SidecarActConfirmed, LoseInboxes: true})
	if err != nil || len(held.Statement) == 0 || !held.Files() {
		t.Fatalf("a person who read what is lost: %+v, %v", held, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements went to the log before api was asked", len(posts))
	}
	if revocation, err := held.File(t.Context()); err != nil || revocation == nil || len(deltaApi.postsSoFar()) != 1 {
		t.Errorf("filed: %+v, %v, %d statements", revocation, err, len(deltaApi.postsSoFar()))
	}
	// whom the log doesn't hold has nothing to file
	if held, err := sidecar.HoldMemberRemoval(t.Context(), &MemberRemoveArgs{MemberId: NewId(), Origin: SidecarActConfirmed}); err != nil || len(held.Statement) == 0 || held.Files() {
		t.Errorf("a person nobody let in: %+v, %v", held, err)
	}
}
