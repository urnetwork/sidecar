// Asking for a recovery code (config_recovery_ask.go; owner decisions 1406 and 1411) on the test network: who may ask and
// for what, what counts until the k have signed, and what closes a code that waits, at every kind of reader and across
// bases.

package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A RecoveryRebind of key for its member at the tip.
func (self *testConfigNet) recoveryRebind(key testConfigRecoveryKey) *protocol.RecoveryRebind {
	bind := self.recoveryBind(key)
	return &protocol.RecoveryRebind{
		Header: bind.Header, MemberId: bind.MemberId, PrevSha256: bind.PrevSha256, SigningKeySha256: bind.SigningKeySha256,
		Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE, SealedBody: bind.SealedBody,
	}
}

// Has device's person ask for the code, which takes no effect by that.
func (self *testRoleRights) ask(device testConfigDevice, key testConfigRecoveryKey) []byte {
	self.t.Helper()
	verdict, proposalId := self.propose(device, bridge.SignedType_SIGNED_RECOVERY_BIND, self.recoveryBind(key))
	if !verdict.Accepted() || verdict.Completed() {
		self.t.Fatalf("asking for a code: completed %t, %v", verdict.Completed(), verdict.Refusal)
	}
	return proposalId
}

// Whether the member's code in effect is counts, and the one that waits is waits; nil for none.
func (self *testRoleRights) codes(what string, memberId Id, counts []byte, waits []byte) {
	self.t.Helper()
	state := self.log.State()
	if current := state.Member(memberId).GetRecoveryKeySha256(); !bytes.Equal(current, counts) {
		self.t.Errorf("%s: the code in effect is %x, not %x", what, current, counts)
	}
	if waiting := state.WaitingRecoveryKey(memberId); !bytes.Equal(waiting, waits) {
		self.t.Errorf("%s: the code that waits is %x, not %x", what, waiting, waits)
	}
}

// Somebody with an own role's right asks for their first code and for another one, and each counts once the k of the Owners
// and Admins have signed it. Until then nothing they have changes, across a base too.
func TestSomebodyWithAnOwnRolesRightAsksForTheirCode(t *testing.T) {
	net := newTestRoleRights(t)
	net.give(net.roleId, MemberRightRead|MemberRightPolicy, net.holder.memberId)
	net.asksTwice()
}

// Has the holder, who doesn't count, ask for a first code and for another one, and checks each step.
func (self *testRoleRights) asksTwice() {
	net, t := self, self.t
	t.Helper()
	memberId := net.holder.memberId
	first, second := testConfigRecovery(memberId, "first"), testConfigRecovery(memberId, "second")

	net.mustRefuse(net.holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(first), ErrConfigAuthority)
	proposalId := net.ask(net.holder, first)
	net.codes("asked", memberId, nil, first.sha256())
	if verdict := net.cosign(net.holder, proposalId); verdict.Accepted() {
		t.Error("the person signs their own code twice")
	}
	if verdict := net.cosign(net.adminB, proposalId); !verdict.Accepted() || verdict.Completed() {
		t.Fatalf("one of two signatures: completed %t, %v", verdict.Completed(), verdict.Refusal)
	}
	net.codes("one of two signed", memberId, nil, first.sha256())
	net.foldAll()
	net.codes("across a base", memberId, nil, first.sha256())
	if verdict := net.cosign(net.adminC, proposalId); !verdict.Completed() {
		t.Fatalf("the second signature: %v", verdict.Refusal)
	}
	net.codes("both signed", memberId, first.sha256(), nil)

	net.mustRefuse(net.holder, bridge.SignedType_SIGNED_RECOVERY_REBIND, net.recoveryRebind(second), ErrConfigAuthority)
	verdict, proposalId := net.propose(net.holder, bridge.SignedType_SIGNED_RECOVERY_REBIND, net.recoveryRebind(second))
	if !verdict.Accepted() || verdict.Completed() {
		t.Fatalf("asking for another code: completed %t, %v", verdict.Completed(), verdict.Refusal)
	}
	net.codes("asked for another", memberId, first.sha256(), second.sha256())
	// the code that waits begins no recovery, and the old one still does
	recovers := func(key testConfigRecoveryKey, label string) ConfigVerdict {
		return net.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label, memberId), nil, false, 0, 0)))
	}
	if verdict := recovers(second, "by the new code"); verdict.Accepted() {
		t.Error("a code that waits begins a recovery")
	}
	if verdict := recovers(first, "by the old code"); !verdict.Accepted() || verdict.Completed() {
		t.Errorf("the code in effect while another waits: completed %t, %v", verdict.Completed(), verdict.Refusal)
	}
	net.cosign(net.owner, proposalId)
	if verdict := net.cosign(net.adminB, proposalId); !verdict.Completed() {
		t.Fatalf("another code, both signed: %v", verdict.Refusal)
	}
	net.codes("another, both signed", memberId, second.sha256(), nil)
	net.foldAll()
}

// Where one signature is enough, the Owner's is that one and never the person's own.
func TestOneOwnersSignatureGivesTheCode(t *testing.T) {
	net := newTestConfigNet(t)
	net.turnTeamRolesOn()
	memberId, device := net.consentedMember("holder")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("own role"), MemberRightRead, memberId))
	key := testConfigRecovery(memberId, "holder")
	verdict, proposalId := net.propose(device, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	if !verdict.Accepted() || verdict.Completed() || net.log.State().CurrentBinding(memberId) != nil {
		t.Fatalf("asked: completed %t, %v", verdict.Completed(), verdict.Refusal)
	}
	if verdict := net.cosign(net.owner, proposalId); !verdict.Completed() || !bytes.Equal(net.log.State().Member(memberId).GetRecoveryKeySha256(), key.sha256()) {
		t.Fatalf("the Owner signed: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// Whoever doesn't count proposes their own code alone, from their own consented device, as the binding's rule has it.
func TestNobodyWhoDoesNotCountProposesAnythingElse(t *testing.T) {
	net := newTestRoleRights(t)
	memberId := net.holder.memberId
	letIn := net.device("holder's, let in by the Owner", memberId)
	net.admitDevice(net.owner, letIn, 0)
	plainId, plain := net.person("plain")
	otherId, other := net.person("other")
	net.give(net.roleId, MemberRightsKnown&^MemberRightBilling, memberId, otherId)
	key := testConfigRecovery(memberId, "holder")
	otherKey := testConfigRecovery(otherId, "other")
	net.signedAsk(other, otherKey)

	stale, short, taken := net.recoveryBind(key), net.recoveryBind(key), net.recoveryBind(key)
	stale.PrevSha256, short.SigningKeySha256, taken.SigningKeySha256 = otherKey.sha256(), []byte("short"), otherKey.sha256()
	for _, test := range []struct {
		name       string
		signer     testConfigDevice
		signedType bridge.SignedType
		body       proto.Message
		want       error
	}{
		{name: "somebody else's code", signer: other, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(key), want: ErrConfigAuthority},
		{name: "the code of somebody without rights", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(testConfigRecovery(plainId, "plain")), want: ErrConfigAuthority},
		{name: "their own, without rights", signer: plain, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(testConfigRecovery(plainId, "plain")), want: ErrConfigAuthority},
		{name: "on a device that they never agreed to", signer: letIn, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(key), want: ErrConfigAuthority},
		{name: "in the place of a code they don't have", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: stale, want: ErrConfigRule},
		{name: "a rebind of no code", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND, body: net.recoveryRebind(key), want: ErrConfigRule},
		{name: "no whole hash", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: short, want: ErrConfigRule},
		{name: "another person's key", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: taken, want: ErrConfigRule},
		{name: "the admins", signer: net.holder, signedType: bridge.SignedType_SIGNED_ADMIN_SET, body: net.adminSet(0, memberId), want: ErrConfigAuthority},
		{name: "more rights", signer: net.holder, signedType: bridge.SignedType_SIGNED_ROLE_RIGHTS, body: net.roleRights(testConfigId("second role"), MemberRightRead, plainId), want: ErrConfigAuthority},
		{name: "a person's removal", signer: net.holder, signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, body: &bridge.MemberRevoke{Header: net.header(), MemberId: otherId.Bytes()}, want: ErrConfigAuthority},
		{name: "a suspension", signer: net.holder, signedType: bridge.SignedType_SIGNED_SUSPEND, body: net.suspension(otherId, "other"), want: ErrConfigAuthority},
		{name: "a device of their own", signer: net.holder, signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, body: net.revocation(letIn, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST), want: nil},
	} {
		verdict, _ := net.propose(test.signer, test.signedType, test.body)
		// a device's own person counts toward its removal where they are protected, as before
		if verdict.Accepted() != (test.want == nil) || test.want != nil && testConfigRefusalClass(verdict.Refusal) != testConfigRefusalClass(test.want) {
			t.Errorf("%s: %v, want %v", test.name, verdict.Refusal, test.want)
		}
	}
	// nor does their own recovery key ask for another
	if verdict := net.postByRecovery(otherKey, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_RECOVERY_REBIND, net.recoveryRebind(testConfigRecovery(otherId, "other's next")))); verdict.Accepted() {
		t.Error("a recovery key asks for the next one")
	}
	net.signed(bridge.SignedType_SIGNED_SUSPEND, net.suspension(memberId, "holder"), net.owner, net.adminB)
	if verdict, _ := net.propose(net.holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key)); verdict.Accepted() {
		t.Error("somebody who is suspended asks for a code")
	}
	net.codes("nothing of it", memberId, nil, nil)
	net.foldAll()
}

// Asks for a code and has two Admins sign it.
func (self *testRoleRights) signedAsk(device testConfigDevice, key testConfigRecoveryKey) {
	self.t.Helper()
	proposalId := self.ask(device, key)
	self.cosign(self.adminB, proposalId)
	if verdict := self.cosign(self.adminC, proposalId); !verdict.Completed() {
		self.t.Fatalf("the code of %s: %v", device.memberId, verdict.Refusal)
	}
}

// Something that happens while the holder's code waits.
type testWaitingCode struct {
	name string
	// what makes the holder somebody who asks, nil for a right by an own role
	begin func(net *testRoleRights)
	// the holder counts then: their code takes one more signature
	counts bool
	act    func(net *testRoleRights, next testConfigRecoveryKey)
	stays  bool
	// the person can ask again at once
	again bool
}

// What a code that waits closes by, and what it doesn't: at every reader, with the proposal and what closes it folded
// together, apart, or both in a base's tail. A closed one is signed no more, and what counted before still does.
func TestACodeThatWaitsCloses(t *testing.T) {
	for _, test := range []testWaitingCode{
		{name: "their rights go", act: func(net *testRoleRights, _ testConfigRecoveryKey) { net.give(net.roleId, 0) }},
		{name: "they leave the role", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.give(net.roleId, MemberRightRead, testConfigId("bystander"))
		}},
		{name: "they get more", again: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.give(net.roleId, MemberRightRead|MemberRightKeys, net.holder.memberId, testConfigId("bystander"))
		}},
		{name: "another built-in role", again: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
				Header: net.header(), MemberId: net.holder.memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_AUDITOR,
			}, net.owner, net.adminB)
		}},
		{name: "they become an Admin", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, net.holder.memberId), net.owner, net.adminB)
		}},
		{name: "they are suspended", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_SUSPEND, net.suspension(net.holder.memberId, "holder"), net.owner, net.adminB)
		}},
		{name: "their device is suspended", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_SUSPEND, net.suspension(net.holder.sidecarId, "device"), net.owner, net.adminB)
		}},
		{name: "their device is removed", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST), net.owner, net.adminB)
		}},
		{name: "they are removed", act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.holder.memberId.Bytes()}, net.owner, net.adminB)
		}},
		{name: "a newer one", again: true, act: func(net *testRoleRights, next testConfigRecoveryKey) { net.ask(net.holder, next) }},
		{name: "somebody else's rights", stays: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.give(testConfigId("second role"), MemberRightRead|MemberRightKeys, testConfigId("bystander"))
		}},
		{name: "a role without the person's right in it", stays: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.give(net.roleId, MemberRightRead, net.holder.memberId, testConfigId("bystander"))
		}},
		{name: "somebody else's removal", stays: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: testConfigId("bystander").Bytes()}, net.owner, net.adminB)
		}},
	} {
		test.run(t)
	}
}

func (self testWaitingCode) run(t *testing.T) {
	t.Helper()
	for _, folds := range []string{"between", "after", "tail"} {
		net := newTestRoleRights(t)
		memberId := net.holder.memberId
		net.person("bystander")
		if self.begin == nil {
			net.give(net.roleId, MemberRightRead, memberId)
		} else {
			self.begin(net)
		}
		old, asked, next := testConfigRecovery(memberId, "old"), testConfigRecovery(memberId, "asked"), testConfigRecovery(memberId, "next")
		if self.counts {
			net.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(old), net.holder, net.adminB)
		} else {
			net.signedAsk(net.holder, old)
		}
		before := net.n
		proposalId := net.ask(net.holder, asked)
		if folds == "between" {
			net.foldAll()
		}
		self.act(net, next)
		switch folds {
		case "after":
			net.foldAll()
		case "tail":
			if verdict := net.fold(net.adminB, before, net.log.State().Base().GetConfigVersion()); !verdict.Accepted() {
				t.Fatalf("%s: the base over the tail: %v", self.name, verdict.Refusal)
			}
		}
		net.everyReaderAgrees()
		what := self.name + ", folds " + folds
		state := net.log.State()
		waiting := state.WaitingRecoveryKey(memberId)
		if held := bytes.Equal(waiting, asked.sha256()); held != self.stays {
			t.Errorf("%s: the code still waits: %t", what, held)
		}
		if member := state.Member(memberId); member != nil && !bytes.Equal(member.GetRecoveryKeySha256(), old.sha256()) {
			t.Errorf("%s: the code that counted is gone", what)
		}
		if verdict := net.cosign(net.adminB, proposalId); verdict.Accepted() != self.stays {
			t.Errorf("%s: signed: %v", what, verdict.Refusal)
		}
		if self.again {
			net.signedAsk(net.holder, testConfigRecovery(memberId, "again"))
		}
		net.foldAll()
	}
}

// However many a person asks for, one waits, the last: it is what an admin signs. Another person's stays beside it.
func TestOneCodeWaitsForAPerson(t *testing.T) {
	net := newTestRoleRights(t)
	otherId, other := net.person("other")
	net.give(net.roleId, MemberRightRead, net.holder.memberId, otherId)
	otherKey := testConfigRecovery(otherId, "other")
	otherProposalId := net.ask(other, otherKey)
	labels := []string{"one", "two", "three", "four"}
	proposalIds := [][]byte{}
	for _, label := range labels {
		proposalIds = append(proposalIds, net.ask(net.holder, testConfigRecovery(net.holder.memberId, label)))
		if open := net.log.State().OpenProposalIds(); len(open) != 2 {
			t.Fatalf("%s: %d proposals are open", label, len(open))
		}
	}
	for i, proposalId := range proposalIds[:len(proposalIds)-1] {
		if verdict := net.cosign(net.adminB, proposalId); verdict.Accepted() {
			t.Errorf("%s, which a newer one took the place of, is signed", labels[i])
		}
	}
	last := testConfigRecovery(net.holder.memberId, "four")
	net.codes("the last", net.holder.memberId, nil, last.sha256())
	net.codes("the other person's", otherId, nil, otherKey.sha256())
	for _, waiting := range [][]byte{proposalIds[len(proposalIds)-1], otherProposalId} {
		net.cosign(net.adminB, waiting)
		if verdict := net.cosign(net.adminC, waiting); !verdict.Completed() {
			t.Errorf("a code that waits, signed: %v", verdict.Refusal)
		}
	}
	net.codes("the last, signed", net.holder.memberId, last.sha256(), nil)
	net.foldAll()
}

// An Admin with no right by an own role proposes their code as they always did: two of theirs wait side by side, and a
// Team's own roles change nothing about them.
func TestAnAdminsCodesWaitAsBefore(t *testing.T) {
	net := newTestRoleRights(t)
	net.give(net.roleId, MemberRightRead, net.holder.memberId)
	first, second := testConfigRecovery(net.adminB.memberId, "first"), testConfigRecovery(net.adminB.memberId, "second")
	firstId, secondId := net.ask(net.adminB, first), net.ask(net.adminB, second)
	net.give(net.roleId, MemberRightRead|MemberRightKeys, net.holder.memberId)
	net.foldAll()
	net.codes("both wait, the newer named", net.adminB.memberId, nil, second.sha256())
	if verdict := net.cosign(net.adminC, firstId); !verdict.Completed() {
		t.Fatalf("the older one: %v", verdict.Refusal)
	}
	// the other names a code that counts no more
	net.codes("the older signed", net.adminB.memberId, first.sha256(), nil)
	if verdict := net.cosign(net.adminC, secondId); verdict.Accepted() {
		t.Error("a code against one that was replaced takes effect")
	}
	net.foldAll()
}
