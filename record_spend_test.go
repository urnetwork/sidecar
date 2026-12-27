//go:build !ios_extension

// MCP-M3-03's tests. On TEAM's real log: §22.7's decisions row (another requester's decision, an auth_pin off the
// chain, an approver revoked after signing, k = 2), §8.6's admin clause and owner decision 471's count (only the
// approvers a rule names make its k, an Owner's or Admin's decision it does not name meeting the clause alone, as the
// log's quorum counts them: under autogroup:self, under the directory's rule for a member's device, a sponsored worker
// and one whose sponsor is gone, and at a gate's own check on a public publish), AD3, FS-29's unit form, a self-signed
// device decision, the harness and presence channels, the document's evidenceDefault as each base's rows carry it at
// the daemon, a gate and a reader (QD-727), and the spend check installed as AclSpendCheck activating a GrantActivate.
// Then the gate's field comparison and clock, AD4 by reflection over the gate's inputs, every refusal's code on a
// fixture state, and testdata/record/spend/vectors.json. Pure, on every leg but the ios_extension legs.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/record/spend
var testSpendFiles embed.FS

var updateSpendVectors = flag.Bool("update-spend-vectors", false, "rewrite testdata/record/spend/vectors.json")

const testSpendVectorsPath = "testdata/record/spend/vectors.json"

// A spend test network: the owner O, an admin by its role, and its genesis device; member M's laptop, the requester s,
// and phone; and member N's device, each consented and approval-capable.
type testSpendNet struct {
	*testConfigNet
	member      Id
	laptop      testConfigDevice
	phone       testConfigDevice
	other       Id
	otherDevice testConfigDevice
}

// The network, each device checked approval-capable for its member.
func newTestSpendNet(t *testing.T) *testSpendNet {
	t.Helper()
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("spend member")
	// the phone is M's second device, consented by the scoped clause: M's consented laptop signs its admission
	phone := net.device("spend member phone", member)
	net.admitDevice(laptop, phone, 0)
	other, otherDevice := net.consentedMember("spend other")
	self := &testSpendNet{
		testConfigNet: net,
		member:        member,
		laptop:        laptop,
		phone:         phone,
		other:         other,
		otherDevice:   otherDevice,
	}
	acl := self.acl()
	for _, device := range []testConfigDevice{net.owner, laptop, phone, otherDevice} {
		if !acl.ApprovalCapable(device.sidecarId) || !acl.ConsentedFor(device.sidecarId, device.memberId) {
			t.Fatalf("device %s is not approval-capable for its member", device.sidecarId)
		}
	}
	return self
}

// The tip's acl state.
func (self *testSpendNet) acl() *AclState {
	self.t.Helper()
	acl, err := self.log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return acl
}

// The tip's spend state.
func (self *testSpendNet) spendState(forked bool) *ConfigSpendState {
	self.t.Helper()
	state, err := NewConfigSpendState(self.log.State(), forked)
	if err != nil {
		self.t.Fatal(err)
	}
	return state
}

// A spend of action by spender at the tip's time.
func (self *testSpendNet) input(action *StoredCanonicalAction, spender Id) *SpendInput {
	return &SpendInput{Action: action, Spender: spender, Now: time.UnixMilli(self.timeMs)}
}

// A requests rule taking a dial grant to the requester's own devices, approved by approverAtoms, k approvers, and
// any atoms the rule names, by a base at the tip.
func (self *testSpendNet) withDialRule(ruleId []byte, approverAtoms []Id, k uint32, atoms ...*protocol.AclAtom) {
	self.t.Helper()
	self.withDialRuleTo(ruleId, protocol.AclAutogroup_ACL_AUTOGROUP_SELF, approverAtoms, k, atoms...)
}

// withDialRule to the devices an autogroup target names.
func (self *testSpendNet) withDialRuleTo(ruleId []byte, target protocol.AclAutogroup, approverAtoms []Id, k uint32, atoms ...*protocol.AclAtom) {
	self.t.Helper()
	rule := &protocol.AclRequestRule{
		RuleId:    ruleId,
		SrcAtoms:  [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:   []*protocol.AclTarget{aclAutogroupTarget(target)},
		Actions:   []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		Approvers: k,
	}
	for _, atom := range approverAtoms {
		rule.ApproverAtoms = append(rule.ApproverAtoms, atom.Bytes())
	}
	self.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = slices.DeleteFunc(rows.Requests, func(existing *protocol.AclRequestRule) bool {
			return bytes.Equal(existing.GetRuleId(), ruleId)
		})
		rows.Requests = append(rows.Requests, rule)
		for _, atom := range atoms {
			rows.Atoms = slices.DeleteFunc(rows.Atoms, func(existing *protocol.AclAtom) bool {
				return bytes.Equal(existing.GetAtom(), atom.GetAtom())
			})
			rows.Atoms = append(rows.Atoms, atom)
		}
	})
}

// A dns_set action as the daemon builds it: no requests rule names it.
func testSpendDnsAction(t testing.TB, value string) *StoredCanonicalAction {
	t.Helper()
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind:     uint32(SidecarActionDnsSet),
		DnsName:  "www",
		DnsType:  "A",
		DnsValue: value,
		DnsTtl:   300,
	})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// A bridge_forward grant to dst for subject under the requests rule, as a daemon builds it: version 4, the target's
// port and a port dst names sealed in its detail, its clear grant_dst the target alone (QD-740).
func testSpendGrantAction(t testing.TB, ruleId []byte, subject Id, dst string) *StoredCanonicalAction {
	t.Helper()
	filled := aclTestGrantAction(ruleId, subject, []string{dst}, []string{"dial"}, 0)
	filled.Version = 0
	action, err := NewCanonicalAction(filled)
	if err != nil {
		t.Fatal(err)
	}
	if action.Action.GetVersion() != canonicalActionVersionSealedGrant || bytes.Contains(action.Bytes, []byte(":tcp:")) {
		t.Fatalf("a forward at version %d", action.Action.GetVersion())
	}
	return action
}

// A decision body: approver approves action on channel for requester under approval, at pin, expiring at notAfterMs.
func testSpendDecisionBody(action *StoredCanonicalAction, approvalId Id, approver Id, channel protocol.ApprovalChannel, requester Id,
	pin *bridge.AuthPin, notAfterMs int64) *protocol.ApprovalDecision {
	payload := action.PayloadSha256()
	requestSha256 := sha256.Sum256(append([]byte("spend test request "), approvalId[:]...))
	body := &protocol.ApprovalDecision{
		ApprovalId:         approvalId.Bytes(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payload[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     notAfterMs,
		ApproverMemberId:   approver.Bytes(),
		Channel:            uint32(channel),
		RequesterSidecarId: requester.Bytes(),
		AuthPin:            pin,
		Version:            1,
	}
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		evidence := sha256.Sum256(append([]byte("spend test hook event "), approvalId[:]...))
		body.EvidenceSha256 = evidence[:]
	case ApprovalChannelUnlock:
		body.Version = approvalDecisionVersionUnlock
	}
	return body
}

// body as a Signed by a sidecar's identity key, signer_id its sidecar_id.
func testSpendSignedBy(t testing.TB, sidecarId Id, key ed25519.PrivateKey, body *protocol.ApprovalDecision) *bridge.Signed {
	bodyBytes := testConfigMarshal(t, body)
	return &bridge.Signed{
		Body:      bodyBytes,
		SignerId:  sidecarId.Bytes(),
		Signature: testRecordSigningKey(key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, bodyBytes),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	}
}

// body as a presence decision (D-MCP-43): the deciding device's double signature, signer_id its sidecar_id, with key's
// countersignature over the act of that one decision beside it.
func testSpendSignedByPresence(t testing.TB, device testConfigDevice, key *testPresenceKey, body *protocol.ApprovalDecision) *bridge.Signed {
	return testSpendSignedByPresenceAsked(t, testGoodPresenceAssertion(), device, key, body)
}

// testSpendSignedByPresence with the passkey asked for as assertion says.
func testSpendSignedByPresenceAsked(t testing.TB, assertion *testPresenceAssertion, device testConfigDevice, key *testPresenceKey, body *protocol.ApprovalDecision) *bridge.Signed {
	signed := testSpendSignedBy(t, device.sidecarId, device.key, body)
	key.countersign(t, assertion, device.sidecarId.Bytes(), []*testPresenceActStatement{{purpose: ApprovalPurpose, signed: signed}})
	return signed
}

// body as a Signed by a presence key alone, key_id its KeyRegister's: what no verifier takes as a decision.
func testSpendSignedByPresenceAlone(t testing.TB, key *testPresenceKey, body *protocol.ApprovalDecision) *bridge.Signed {
	return key.sign(t, testGoodPresenceAssertion(), ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, testConfigMarshal(t, body))
}

// A Signed decision parsed as the spender and every gate parse it.
func testSpendParse(t testing.TB, signed *bridge.Signed) *StoredApprovalDecision {
	t.Helper()
	decision, err := ParseSignedApprovalDecision(signed)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

// A device's decision at the tip's pin, an hour from the tip's time.
func (self *testSpendNet) deviceDecision(device testConfigDevice, action *StoredCanonicalAction, approvalId Id, approver Id, requester Id) *StoredApprovalDecision {
	self.t.Helper()
	body := testSpendDecisionBody(action, approvalId, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, requester,
		self.log.State().Pin(), self.timeMs+testConfigHourMs)
	return testSpendParse(self.t, testSpendSignedBy(self.t, device.sidecarId, device.key, body))
}

// A dial from the laptop to the phone that a requests rule asks approval for and the member approves on the phone, as
// the laptop's signed activation, not posted yet; the network's log judges decisions from here on.
func (self *testSpendNet) approvedDial(label string) []byte {
	self.t.Helper()
	self.log.settings.AclSpendCheck = NewSpendCheck(nil)
	ruleId := testConfigId(label).Bytes()
	self.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	grant := testSpendGrantAction(self.t, ruleId, self.laptop.sidecarId, aclTestDst(self.phone.sidecarId))
	approvalId := NewId()
	decision := self.deviceDecision(self.phone, grant, approvalId, self.member, self.laptop.sidecarId)
	grantId := AclGrantId(approvalId, grant.PayloadSha256())
	return self.sign(self.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, &protocol.GrantActivate{
		Header: self.header(), GrantId: grantId[:], CanonicalAction: grant.Bytes, Decisions: []*bridge.Signed{decision.Signed},
	})
}

// Whether the approved dial is in force in acl.
func (self *testSpendNet) dials(acl *AclState) bool {
	return acl.Reach(AclSidecarSubject(self.laptop.sidecarId), AclSidecarSubject(self.phone.sidecarId), time.UnixMilli(self.timeMs)).Allowed
}

// Fails the test unless err is a refusal with want, or nil for an empty want.
func testSpendExpect(t testing.TB, name string, err error, want SpendRefusalCode) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return
	}
	if !errors.Is(err, ErrSpendRefused) || SpendRefusalCodeOf(err) != want {
		t.Errorf("%s: %v, want %s", name, err, want)
	}
}

// §22.7's decisions row: S2 presenting S1's unspent decision for one sponsor and one action is refused by the daemon
// and the gate (AD1), while S1 spends it.
func TestSpendRefusesAnotherRequestersDecision(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.10")
	decision := net.deviceDecision(net.phone, action, NewId(), net.member, net.laptop.sidecarId)
	state := net.spendState(false)

	testSpendExpect(t, "S1", Spendable(decision, net.input(action, net.laptop.sidecarId), state, nil), "")
	testSpendExpect(t, "S2 at the daemon", Spendable(decision, net.input(action, net.otherDevice.sidecarId), state, nil), SpendRefusalRequester)
	fields := &SpendGateFields{Kind: SidecarActionDnsSet, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.10", DnsTtl: 300}
	_, err := SpendableAtGate([]*StoredApprovalDecision{decision}, net.input(action, net.otherDevice.sidecarId), fields, state)
	testSpendExpect(t, "S2 at the gate", err, SpendRefusalRequester)
}

// §22.7's decisions row: a decision whose auth_pin digest differs from the spender's retained one is refused, and so
// is one ahead of P; one at a position P no longer retains checks its number alone.
func TestSpendRefusesAnAuthPinOffTheChain(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.11")
	state := net.spendState(false)
	pin := net.log.State().Pin()
	sign := func(decisionPin *bridge.AuthPin) *StoredApprovalDecision {
		body := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			net.laptop.sidecarId, decisionPin, net.timeMs+testConfigHourMs)
		return testSpendParse(t, testSpendSignedBy(t, net.phone.sidecarId, net.phone.key, body))
	}
	input := net.input(action, net.laptop.sidecarId)

	testSpendExpect(t, "at P", Spendable(sign(pin), input, state, nil), "")
	retainedChain, retained := state.ChainAt(pin.GetVersion() - 1)
	if !retained {
		t.Fatal("P does not retain the position before it")
	}
	testSpendExpect(t, "a retained position", Spendable(sign(&bridge.AuthPin{Version: pin.GetVersion() - 1, Chain: retainedChain[:]}), input, state, nil), "")
	offChain := sha256.Sum256([]byte("another chain"))
	testSpendExpect(t, "a digest off the chain", Spendable(sign(&bridge.AuthPin{Version: pin.GetVersion() - 1, Chain: offChain[:]}), input, state, nil), SpendRefusalPin)
	testSpendExpect(t, "ahead of P", Spendable(sign(&bridge.AuthPin{Version: pin.GetVersion() + 1, Chain: offChain[:]}), input, state, nil), SpendRefusalPin)
	testSpendExpect(t, "a short chain", Spendable(sign(&bridge.AuthPin{Version: pin.GetVersion(), Chain: offChain[:16]}), input, state, nil), SpendRefusalPin)

	// a base whose previous base is past the decision's position: P keeps no digest there, so only its number checks
	early := sign(pin)
	earlyOff := sign(&bridge.AuthPin{Version: 2, Chain: offChain[:]})
	net.fold(net.owner, net.n, 2)
	net.fold(net.owner, net.n, 3)
	later := net.spendState(false)
	if _, retained := later.ChainAt(2); retained {
		t.Fatal("the later state still retains position 2")
	}
	laterInput := net.input(action, net.laptop.sidecarId)
	testSpendExpect(t, "a pin P no longer retains", Spendable(early, laterInput, later, nil), "")
	testSpendExpect(t, "an unretained position checks its number alone", Spendable(earlyOff, laterInput, later, nil), "")
}

// §22.7's decisions row: an approver revoked after signing approves nothing, whether its device is revoked or the
// member removed.
func TestSpendApproverRevokedAfterSigningApprovesNothing(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.12")
	decision := net.deviceDecision(net.phone, action, NewId(), net.member, net.laptop.sidecarId)
	testSpendExpect(t, "before", Spendable(decision, net.input(action, net.laptop.sidecarId), net.spendState(false), nil), "")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	testSpendExpect(t, "its device revoked", Spendable(decision, net.input(action, net.laptop.sidecarId), net.spendState(false), nil), SpendRefusalSigner)

	// a grant member N approved through the rule's group, N removed after
	ruleId := testConfigId("spend group rule").Bytes()
	group := testConfigId("spend group")
	net.withDialRule(ruleId, []Id{group}, 1, &protocol.AclAtom{Atom: group.Bytes(), MemberIds: [][]byte{net.other.Bytes()}})
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.laptop.sidecarId)+":tcp:22")
	otherDecision := net.deviceDecision(net.otherDevice, grant, NewId(), net.other, net.laptop.sidecarId)
	testSpendExpect(t, "N's, before", Spendable(otherDecision, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil), "")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.other.Bytes()})
	testSpendExpect(t, "N removed", Spendable(otherDecision, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil), SpendRefusalSigner)
}

// §22.7's decisions row at k = 2: one approver's and one non-eligible signer's decisions are refused, two eligible
// approvers' pass, the budget the smaller uses and the earlier expiry; one approver twice and two requests refused.
func TestSpendNeedsTwoEligibleApproversAtTwo(t *testing.T) {
	net := newTestSpendNet(t)
	ruleId := testConfigId("spend k two rule").Bytes()
	group := testConfigId("spend k two group")
	net.withDialRule(ruleId, []Id{group}, 2, &protocol.AclAtom{Atom: group.Bytes(), MemberIds: [][]byte{net.ownerMemberId.Bytes(), net.other.Bytes()}})
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId)+":tcp:22")
	approvalId := NewId()
	state := net.spendState(false)
	input := net.input(grant, net.laptop.sidecarId)
	sign := func(device testConfigDevice, approver Id, uses uint32, notAfterMs int64) *StoredApprovalDecision {
		body := testSpendDecisionBody(grant, approvalId, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			net.laptop.sidecarId, net.log.State().Pin(), notAfterMs)
		body.Uses = uses
		return testSpendParse(t, testSpendSignedBy(t, device.sidecarId, device.key, body))
	}
	owner := sign(net.owner, net.ownerMemberId, 1, net.timeMs+2*testConfigHourMs)
	admin := sign(net.otherDevice, net.other, 1, net.timeMs+testConfigHourMs)
	notEligible := sign(net.phone, net.member, 1, net.timeMs+testConfigHourMs)

	_, err := SpendableSet([]*StoredApprovalDecision{owner}, input, state, nil)
	testSpendExpect(t, "one approver", err, SpendRefusalQuorum)
	_, err = SpendableSet([]*StoredApprovalDecision{owner, notEligible}, input, state, nil)
	testSpendExpect(t, "one approver and one non-eligible signer", err, SpendRefusalApprover)
	budget, err := SpendableSet([]*StoredApprovalDecision{owner, admin}, input, state, nil)
	testSpendExpect(t, "two eligible approvers", err, "")
	if budget == nil || budget.Uses != 1 || budget.NotAfterMillis != net.timeMs+testConfigHourMs || len(budget.ApproverMemberIds) != 2 ||
		budget.ApprovalId != approvalId {
		t.Errorf("the budget %+v", budget)
	}
	_, err = SpendableSet([]*StoredApprovalDecision{owner, sign(net.owner, net.ownerMemberId, 1, net.timeMs+testConfigHourMs)}, input, state, nil)
	testSpendExpect(t, "one approver twice", err, SpendRefusalSet)
	otherRequest := testSpendDecisionBody(grant, NewId(), net.other, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		net.laptop.sidecarId, net.log.State().Pin(), net.timeMs+testConfigHourMs)
	_, err = SpendableSet([]*StoredApprovalDecision{owner, testSpendParse(t, testSpendSignedBy(t, net.otherDevice.sidecarId, net.otherDevice.key, otherRequest))}, input, state, nil)
	testSpendExpect(t, "two requests", err, SpendRefusalSet)
	// one decision alone at k = 2 is refused by the set check, never by Spendable, which judges one decision
	testSpendExpect(t, "one decision judged alone", Spendable(owner, input, state, nil), "")
}

// §8.6's admin clause on the log: a grant reaching another member's device needs an admin's approval whatever the
// rule says, unless the touched member approves as autogroup:dst-owner for reach to its own device (owner decision
// 180). Under a rule naming only the requester's owner, autogroup:self, the Owner's decision meets the clause and is
// never one of the k (owner decisions 349 and 471): the requester's owner's decision alone and the Owner's alone do not
// spend as a set, the two together do, and the Owner's judged alone spends, as the log takes it for the clause; so
// with §16.6's check installed as AclSpendCheck the GrantActivate takes effect on the two, as
// TestAclGrantActivateAdminClause's autogroup:self case does on its fake check, and on neither alone.
func TestSpendAdminClauseOnTheLog(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	selfRule := testConfigId("spend admin clause rule").Bytes()
	net.withDialRuleTo(selfRule, protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	grant := testSpendGrantAction(t, selfRule, net.laptop.sidecarId, aclTestDst(net.otherDevice.sidecarId))
	approvalId := NewId()
	state := net.spendState(false)
	input := net.input(grant, net.laptop.sidecarId)
	own := net.deviceDecision(net.phone, grant, approvalId, net.member, net.laptop.sidecarId)
	owner := net.deviceDecision(net.owner, grant, approvalId, net.ownerMemberId, net.laptop.sidecarId)
	_, err := SpendableSet([]*StoredApprovalDecision{own}, input, state, nil)
	testSpendExpect(t, "the requester's owner alone", err, SpendRefusalQuorum)
	_, err = SpendableSet([]*StoredApprovalDecision{owner}, input, state, nil)
	testSpendExpect(t, "the Owner's alone, which the rule does not name", err, SpendRefusalQuorum)
	budget, err := SpendableSet([]*StoredApprovalDecision{own, owner}, input, state, nil)
	testSpendExpect(t, "with the Owner's", err, "")
	if budget == nil || len(budget.ApproverMemberIds) != 2 {
		t.Errorf("the budget %+v", budget)
	}
	testSpendExpect(t, "the Owner's judged alone, eligible by the clause", Spendable(owner, input, state, nil), "")

	// the log, its spend check §16.6's: the two activate the grant, neither does alone
	activate := func(decisions ...*StoredApprovalDecision) *protocol.GrantActivate {
		return testSpendGrantActivate(net.header(), grant, decisions...)
	}
	net.mustRefuse(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate(own), ErrConfigAuthority)
	net.mustRefuse(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate(owner), ErrConfigAuthority)
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate(own, owner))
	if !net.acl().Reach(AclSidecarSubject(net.laptop.sidecarId), AclSidecarSubject(net.otherDevice.sidecarId), time.UnixMilli(net.timeMs)).Allowed {
		t.Error("the activated grant does not reach")
	}

	dstOwnerRule := testConfigId("spend dst-owner rule").Bytes()
	net.withDialRuleTo(dstOwnerRule, protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)}, 1)
	reach := testSpendGrantAction(t, dstOwnerRule, net.laptop.sidecarId, aclTestDst(net.otherDevice.sidecarId))
	touched := net.deviceDecision(net.otherDevice, reach, NewId(), net.other, net.laptop.sidecarId)
	_, err = SpendableSet([]*StoredApprovalDecision{touched}, net.input(reach, net.laptop.sidecarId), net.spendState(false), nil)
	testSpendExpect(t, "the destination's owner as autogroup:dst-owner", err, "")
}

// A GrantActivate of action at header under its decisions, one approval's, and the grant_id that approval fixes.
func testSpendGrantActivate(header *bridge.StatementHeader, action *StoredCanonicalAction, decisions ...*StoredApprovalDecision) *protocol.GrantActivate {
	grantId := AclGrantId(recordIdOf(decisions[0].Decision.GetApprovalId()), action.PayloadSha256())
	activate := &protocol.GrantActivate{Header: header, GrantId: grantId[:], CanonicalAction: action.Bytes}
	for _, decision := range decisions {
		activate.Decisions = append(activate.Decisions, decision.Signed)
	}
	return activate
}

// A member and its consented first device, the member then made an Admin by an AdminSet the owner signs alone, as
// the threshold of 1 takes it while the set holds two.
func (self *testSpendNet) adminMember(label string) (Id, testConfigDevice) {
	self.t.Helper()
	admin, device := self.consentedMember(label)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: self.header(), Owners: [][]byte{self.ownerMemberId.Bytes()}, Admins: [][]byte{admin.Bytes()},
	})
	if role := self.log.State().Member(admin).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		self.t.Fatalf("the admin is %s", role)
	}
	acl := self.acl()
	if !acl.memberAdmin(admin) || !acl.ApprovalCapable(device.sidecarId) || !acl.ConsentedFor(device.sidecarId, admin) {
		self.t.Fatal("the admin's device is not an approval-capable device of an admin")
	}
	return admin, device
}

// A tagged worker the other member's device admits under a tag that member owns, so that member sponsors it.
func (self *testSpendNet) otherWorker(label string) testConfigDevice {
	self.t.Helper()
	tagId := testConfigId(label + " tag")
	self.withTagOwner(tagId, self.other)
	worker := self.device(label, Id{})
	self.mustPost(self.otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission(worker, []Id{tagId}, false, self.timeMs+24*testConfigHourMs, 0))
	if sponsor, ok := self.acl().destinationOwner([]*protocol.AclTarget{{SidecarId: worker.sidecarId.Bytes()}}, time.UnixMilli(self.timeMs)); !ok || sponsor != self.other {
		self.t.Fatal("the other member does not sponsor its worker")
	}
	return worker
}

// The team directory's reach rule as Team's starting document and the implicit document carry it (D-ACL-23): dial on
// members' devices and tagged sidecars, approved by autogroup:dst-owner, k = 1, on device or presence evidence, by a
// base at the tip.
func (self *testSpendNet) withDirectoryRule(ruleId []byte) {
	self.t.Helper()
	member := protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER
	tagged := protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED
	rule := &protocol.AclRequestRule{
		RuleId:        ruleId,
		SrcAtoms:      [][]byte{AclAutogroupAtom(member).Bytes(), AclAutogroupAtom(tagged).Bytes()},
		Targets:       []*protocol.AclTarget{aclAutogroupTarget(member), aclAutogroupTarget(tagged)},
		Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER).Bytes()},
		Evidence: []uint32{uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
			uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE)},
		MaxExpirySeconds: 30 * 24 * 60 * 60,
	}
	self.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = slices.DeleteFunc(rows.Requests, func(existing *protocol.AclRequestRule) bool {
			return bytes.Equal(existing.GetRuleId(), ruleId)
		})
		rows.Requests = append(rows.Requests, rule)
	})
}

// Owner decision 471 (QD-972) on TEAM's log: under the directory's rule, autogroup:dst-owner at k = 1, a set holding
// only an Admin's decision, or only the Owner's, on reach to another member's device or to a worker another member
// sponsors does not spend through SpendableSet, as the requesting daemon's gate and a server gate spending under a
// template run it, nor through SpendableAtGate, whose field check takes no forward; and the log refuses its
// GrantActivate. Each lone decision still spends judged alone, which is how the log takes it for §8.6's admin clause.
// The device's owner's or the worker's sponsor's decision spends, with the Admin's or without, and activates the grant.
func TestSpendAnAdminAloneUnderTheDirectoryRule(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	admin, adminDevice := net.adminMember("spend directory admin")
	worker := net.otherWorker("spend directory worker")
	ruleId := testConfigId("spend directory rule").Bytes()
	net.withDirectoryRule(ruleId)
	destinations := []struct {
		name   string
		device testConfigDevice
	}{
		{name: "another member's device", device: net.otherDevice},
		{name: "a worker another member sponsors", device: worker},
	}
	for _, destination := range destinations {
		// every decision at the tip's pin, before any activation moves the tip past the state judged
		grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(destination.device.sidecarId))
		state := net.spendState(false)
		input := net.input(grant, net.laptop.sidecarId)
		decide := func(device testConfigDevice, approver Id, approvalId Id) *StoredApprovalDecision {
			return net.deviceDecision(device, grant, approvalId, approver, net.laptop.sidecarId)
		}
		lones := []struct {
			name     string
			decision *StoredApprovalDecision
		}{
			{name: "an Admin's decision alone", decision: decide(adminDevice, admin, NewId())},
			{name: "the Owner's decision alone", decision: decide(net.owner, net.ownerMemberId, NewId())},
		}
		approvalId := NewId()
		sponsor := decide(net.otherDevice, net.other, approvalId)
		beside := decide(adminDevice, admin, approvalId)
		sponsorAlone := decide(net.otherDevice, net.other, NewId())

		for _, lone := range lones {
			name := lone.name + ", reaching " + destination.name
			_, err := SpendableSet([]*StoredApprovalDecision{lone.decision}, input, state, nil)
			testSpendExpect(t, name+", as a set", err, SpendRefusalQuorum)
			_, err = SpendableAtGate([]*StoredApprovalDecision{lone.decision}, input, &SpendGateFields{Kind: SidecarActionForward}, state)
			testSpendExpect(t, name+", at a gate", err, SpendRefusalGateField)
			testSpendExpect(t, name+", judged alone", Spendable(lone.decision, input, state, nil), "")
		}
		_, err := SpendableSet([]*StoredApprovalDecision{sponsorAlone}, input, state, nil)
		testSpendExpect(t, "the owner's or sponsor's decision, reaching "+destination.name, err, "")
		_, err = SpendableSet([]*StoredApprovalDecision{sponsor, beside}, input, state, nil)
		testSpendExpect(t, "the owner's or sponsor's decision with an Admin's, reaching "+destination.name, err, "")

		// the log, its spend check §16.6's, agrees on each set
		for _, lone := range lones {
			net.mustRefuse(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, lone.decision), ErrConfigAuthority)
		}
		net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, sponsor, beside))
		net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, sponsorAlone))
		if !net.acl().Reach(AclSidecarSubject(net.laptop.sidecarId), AclSidecarSubject(destination.device.sidecarId), time.UnixMilli(net.timeMs)).Allowed {
			t.Errorf("the activated grant does not reach %s", destination.name)
		}
	}
}

// D-ACL-23 under the directory's rule: where no sponsor stands, the worker's sponsor removed, autogroup:dst-owner
// resolves to autogroup:admin, so an Admin's lone decision is one of the k as well as meeting §8.6's admin clause:
// it spends as a set and activates the grant (owner decision 349).
func TestSpendDirectoryRuleCountsAnAdminWhereNoSponsorStands(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	admin, adminDevice := net.adminMember("spend orphan admin")
	worker := net.otherWorker("spend orphan worker")
	ruleId := testConfigId("spend orphan directory rule").Bytes()
	net.withDirectoryRule(ruleId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.other.Bytes()})
	if _, ok := net.acl().destinationOwner([]*protocol.AclTarget{{SidecarId: worker.sidecarId.Bytes()}}, time.UnixMilli(net.timeMs)); ok {
		t.Fatal("the worker's sponsor still stands")
	}
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(worker.sidecarId))
	decision := net.deviceDecision(adminDevice, grant, NewId(), admin, net.laptop.sidecarId)
	_, err := SpendableSet([]*StoredApprovalDecision{decision}, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil)
	testSpendExpect(t, "an Admin's decision where autogroup:dst-owner resolves to autogroup:admin", err, "")
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, decision))
}

// Owner decision 471 at a server gate's own check, SpendableAtGate, on a kind it compares: a publish whose audience is
// autogroup:public, which §8.6's admin clause holds to an admin's approval, under a rule naming only the requester's
// owner. An Admin's lone decision meets the clause and is no approver the rule names, so it does not spend; nor does
// the requester's owner's alone, the clause unmet; the two together spend. For an audience of members, where no clause
// applies, the requester's owner's decision spends alone and the Admin's is no approver at all.
func TestSpendAtGateCountsOnlyNamedApprovers(t *testing.T) {
	net := newTestSpendNet(t)
	admin, adminDevice := net.adminMember("spend gate admin")
	ruleId := testConfigId("spend publish rule").Bytes()
	host := "blog.example"
	socket := "tls/443/" + host
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = append(rows.Requests, &protocol.AclRequestRule{
			RuleId:        ruleId,
			SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:       []*protocol.AclTarget{{PublicName: host}, {PublicName: socket}},
			Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH), uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
			ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()},
		})
	})
	expiresMillis := net.timeMs + 2*testConfigHourMs
	state := net.spendState(false)
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_PUBLIC, protocol.AclAudience_ACL_AUDIENCE_MEMBERS} {
		publish, err := NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(SidecarActionPublish), Host: host, Port: 443, Audience: uint32(audience),
			AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP), ExpiresMillis: expiresMillis,
			RuleId: ruleId, Subject: net.laptop.sidecarId.Bytes(), GrantDst: []string{"dns:" + host, "sock:" + socket},
			GrantAllow: []string{"publish", "listen"},
		})
		if err != nil {
			t.Fatal(err)
		}
		fields := &SpendGateFields{Kind: SidecarActionPublish, Host: host, Port: 443, Audience: uint32(audience), ExpiresMillis: expiresMillis}
		input := net.input(publish, net.laptop.sidecarId)
		approvalId := NewId()
		own := net.deviceDecision(net.phone, publish, approvalId, net.member, net.laptop.sidecarId)
		adminDecision := net.deviceDecision(adminDevice, publish, approvalId, admin, net.laptop.sidecarId)
		spend := func(decisions ...*StoredApprovalDecision) error {
			_, err := SpendableAtGate(decisions, input, fields, state)
			return err
		}
		if audience == protocol.AclAudience_ACL_AUDIENCE_PUBLIC {
			testSpendExpect(t, "an Admin's decision alone, the audience public", spend(adminDecision), SpendRefusalQuorum)
			testSpendExpect(t, "the requester's owner's alone, the audience public", spend(own), SpendRefusalQuorum)
			testSpendExpect(t, "the two, the audience public", spend(own, adminDecision), "")
			continue
		}
		testSpendExpect(t, "the requester's owner's alone, the audience members", spend(own), "")
		testSpendExpect(t, "an Admin's decision alone, the audience members", spend(adminDecision), SpendRefusalApprover)
	}
}

// AD3: a decision evaluated on a projection the spender knows to be forked is refused, before anything else.
func TestSpendRefusesOnAForkedProjection(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.13")
	decision := net.deviceDecision(net.phone, action, NewId(), net.member, net.laptop.sidecarId)
	testSpendExpect(t, "unforked", Spendable(decision, net.input(action, net.laptop.sidecarId), net.spendState(false), nil), "")
	testSpendExpect(t, "forked", Spendable(decision, net.input(action, net.laptop.sidecarId), net.spendState(true), nil), SpendRefusalForked)
	other := net.deviceDecision(net.phone, action, NewId(), net.member, net.otherDevice.sidecarId)
	testSpendExpect(t, "forked before another requester", Spendable(other, net.input(action, net.laptop.sidecarId), net.spendState(true), nil), SpendRefusalForked)
	_, err := SpendableSet([]*StoredApprovalDecision{decision}, net.input(action, net.laptop.sidecarId), net.spendState(true), nil)
	testSpendExpect(t, "a forked set", err, SpendRefusalForked)
}

// FS-29's unit form: an approval evaluated under pin P; the pin moves to P', whose group no longer holds its
// approver: the approval authorizes nothing under P'.
func TestSpendApprovalUnderAPinThatDropsItsApprover(t *testing.T) {
	net := newTestSpendNet(t)
	ruleId := testConfigId("spend fs-29 rule").Bytes()
	group := testConfigId("spend fs-29 group")
	approvers := &protocol.AclAtom{Atom: group.Bytes(), MemberIds: [][]byte{net.ownerMemberId.Bytes(), net.other.Bytes()}}
	net.withDialRule(ruleId, []Id{group}, 1, approvers)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	decision := net.deviceDecision(net.otherDevice, grant, NewId(), net.other, net.laptop.sidecarId)
	testSpendExpect(t, "under P", Spendable(decision, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil), "")

	net.withDialRule(ruleId, []Id{group}, 1, &protocol.AclAtom{Atom: group.Bytes(), MemberIds: [][]byte{net.ownerMemberId.Bytes()}})
	testSpendExpect(t, "under P'", Spendable(decision, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil), SpendRefusalApprover)

	// and a P'' whose head deleted the rule: no rule governs the grant
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = nil
	})
	testSpendExpect(t, "the rule gone", Spendable(decision, net.input(grant, net.laptop.sidecarId), net.spendState(false), nil), SpendRefusalRule)
}

// A device decision the spender signed itself is refused, as is one by a device of another member or a harness
// decision another sidecar signed.
func TestSpendRefusesASelfSignedDeviceDecision(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.14")
	state := net.spendState(false)
	input := net.input(action, net.laptop.sidecarId)
	testSpendExpect(t, "self-signed", Spendable(net.deviceDecision(net.laptop, action, NewId(), net.member, net.laptop.sidecarId), input, state, nil), SpendRefusalSigner)
	testSpendExpect(t, "another member's device", Spendable(net.deviceDecision(net.otherDevice, action, NewId(), net.member, net.laptop.sidecarId), input, state, nil), SpendRefusalSigner)
	harness := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, net.laptop.sidecarId,
		net.log.State().Pin(), net.timeMs+testConfigHourMs)
	testSpendExpect(t, "harness by another sidecar", Spendable(testSpendParse(t, testSpendSignedBy(t, net.phone.sidecarId, net.phone.key, harness)), input, state, nil), SpendRefusalSigner)
}

// The harness channel: s itself signs for its own member, so a harness decision naming another member as approver is
// refused; and the presence channel (D-MCP-43): a presence key's signature alone decides nothing, and its
// countersignature beside a device's decision decides what that device may, an approval-capable device of the
// approver's, s included, under a key registered to the approver.
func TestSpendHarnessAndPresenceChannels(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.15")
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	key := newTestPresenceKey(t, "spend member presence", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	net.registerPresenceKey(net.phone, key)
	otherKey := newTestPresenceKey(t, "spend other presence", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	net.registerPresenceKey(net.otherDevice, otherKey)
	state := net.spendState(false)
	input := net.input(action, net.laptop.sidecarId)
	pin := net.log.State().Pin()
	notAfter := net.timeMs + testConfigHourMs

	ownHarness := testSpendDecisionBody(action, NewId(), net.member, harness, net.laptop.sidecarId, pin, notAfter)
	testSpendExpect(t, "harness", Spendable(testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, ownHarness)), input, state, nil), "")
	otherApprover := testSpendDecisionBody(action, NewId(), net.other, harness, net.laptop.sidecarId, pin, notAfter)
	testSpendExpect(t, "harness for another member", Spendable(testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, otherApprover)), input, state, nil), SpendRefusalSigner)

	ownPresence := testSpendDecisionBody(action, NewId(), net.member, presence, net.laptop.sidecarId, pin, notAfter)
	spend := func(signed *bridge.Signed) error {
		return Spendable(testSpendParse(t, signed), input, state, nil)
	}
	testSpendExpect(t, "presence by s", spend(testSpendSignedByPresence(t, net.laptop, key, ownPresence)), "")
	testSpendExpect(t, "presence again, no counter compared", spend(testSpendSignedByPresence(t, net.laptop, key, ownPresence)), "")
	testSpendExpect(t, "presence by the member's phone", spend(testSpendSignedByPresence(t, net.phone, key, ownPresence)), "")
	testSpendExpect(t, "another member's key", spend(testSpendSignedByPresence(t, net.laptop, otherKey, ownPresence)), SpendRefusalSigner)
	// beside another member's device the countersignature decides what that device may, which is nothing for M
	testSpendExpect(t, "beside another member's device", spend(testSpendSignedByPresence(t, net.otherDevice, key, ownPresence)), SpendRefusalSigner)
	// a presence key's signature alone decides nothing, whatever sidecar it names
	alone := testSpendSignedByPresenceAlone(t, key, ownPresence)
	testSpendExpect(t, "the key's signature alone", spend(alone), SpendRefusalSigner)
	alone.SignerId = net.laptop.sidecarId.Bytes()
	testSpendExpect(t, "the key's signature alone, naming s", spend(alone), SpendRefusalSigner)
	alone.KeyId = nil
	testSpendExpect(t, "the key's signature as s's", spend(alone), SpendRefusalSignature)
	// the identity signature with no countersignature, or with one where the identity signature belongs
	testSpendExpect(t, "no countersignature", spend(testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, ownPresence)), SpendRefusalSigner)
	swapped := testSpendSignedByPresence(t, net.laptop, key, ownPresence)
	swapped.Signature = bytes.Clone(swapped.GetWebauthn().GetSignature())
	testSpendExpect(t, "the countersignature as the identity signature", spend(swapped), SpendRefusalSignature)
	forgedPresence := testSpendSignedByPresence(t, net.laptop, key, ownPresence)
	forgedPresence.Body = testConfigMarshal(t, testSpendDecisionBody(action, NewId(), net.member, presence, net.laptop.sidecarId, pin, notAfter))
	testSpendExpect(t, "presence over other bytes", spend(forgedPresence), SpendRefusalSignature)
	// a countersignature of another decision's act, beside a true identity signature
	otherAct := testSpendSignedByPresence(t, net.laptop, key, ownPresence)
	otherAct.Webauthn = testSpendSignedByPresence(t, net.laptop, key, testSpendDecisionBody(action, NewId(), net.member, presence, net.laptop.sidecarId, pin, notAfter)).GetWebauthn()
	testSpendExpect(t, "a countersignature of another act", spend(otherAct), SpendRefusalSignature)
}

// A base whose head holds the policy source, as a writer publishes one: its rows are the compile of that head over the
// log's fold rows, which the compiling reader recompiles and holds the base to, byte for byte.
func (self *testSpendNet) foldDocument(compiling *testConfigCompilingReader, source string) {
	self.t.Helper()
	head, err := testConfigHead(self.t, self.testConfigNet).WithFile(ConfigHeadPolicyPath, []byte(source))
	if err != nil {
		self.t.Fatal(err)
	}
	compiling.source.head = head
	self.writerFold(self.owner, head, self.n)
	compiling.catchUp()
}

// A gate's rows-only log of the net (TEAM-M2-11), every entry so far applied, the spend check installed as api's is.
func (self *testSpendNet) gateState() *ConfigState {
	self.t.Helper()
	settings := testConfigLogSettings()
	settings.AclSpendCheck = NewSpendCheck(nil)
	gate, err := NewConfigLogRowsOnly(settings, self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entryBytes := range self.entries {
		if _, err := gate.Apply(entryBytes, self.rowsOnlySource()); err != nil {
			self.t.Fatal(err)
		}
	}
	return gate.State()
}

// The laptop's decisions for action at the tip, one a channel: its member's phone, its own harness prompt and its own
// signature with its member's presence key's countersignature beside it.
func (self *testSpendNet) channelDecisions(action *StoredCanonicalAction, presenceKey *testPresenceKey) map[protocol.ApprovalChannel]*StoredApprovalDecision {
	self.t.Helper()
	pin := self.log.State().Pin()
	notAfter := self.timeMs + testConfigHourMs
	harness := testSpendDecisionBody(action, NewId(), self.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, self.laptop.sidecarId, pin, notAfter)
	presence := testSpendDecisionBody(action, NewId(), self.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, self.laptop.sidecarId, pin, notAfter)
	return map[protocol.ApprovalChannel]*StoredApprovalDecision{
		protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:   self.deviceDecision(self.phone, action, NewId(), self.member, self.laptop.sidecarId),
		protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:  testSpendParse(self.t, testSpendSignedBy(self.t, self.laptop.sidecarId, self.laptop.key, harness)),
		protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE: testSpendParse(self.t, testSpendSignedByPresence(self.t, self.laptop, presenceKey, presence)),
	}
}

// QD-727 on TEAM's log, through the base compile: an action no requests rule names is held to the document's
// evidenceDefault as each base's rows carry it, so the daemon's state, a gate's rows-only state and a full reader that
// recompiled the base give one verdict (D-MCP-12). Under the default document every channel spends a dns write at
// POST /dns/records' check and approves a bridge_expose route at a reader; under one narrowed to device a harness and
// a presence decision are refused at each, with the evidence code, and a device decision still passes. A passkey and a
// key of the phone's own chip are one channel to the document, and every verifier's row says which of the two it is.
func TestSpendEvidenceDefaultIsTheRowsAtEveryVerifier(t *testing.T) {
	for _, alg := range []bridge.KeyAlg{bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256} {
		t.Log(alg.String())
		testSpendEvidenceDefaultIsTheRows(t, alg)
	}
}

func testSpendEvidenceDefaultIsTheRows(t *testing.T, alg bridge.KeyAlg) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	presenceKey := newTestPresenceKey(t, "spend default presence", alg)
	net.registerPresenceKey(net.phone, presenceKey)
	compiling := net.compilingReader(testConfigHead(t, net.testConfigNet))
	compiling.log.settings.AclSpendCheck = NewSpendCheck(nil)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	dnsFields := &SpendGateFields{Kind: SidecarActionDnsSet, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.16", DnsTtl: 300}

	// one document's verdicts at every verifier: want names the channels that spend
	check := func(name string, wantDefault []uint32, want ...protocol.ApprovalChannel) {
		t.Helper()
		verifiers := []struct {
			name  string
			state *ConfigState
		}{
			{name: "the daemon", state: net.log.State()},
			{name: "a gate", state: net.gateState()},
			{name: "a reader", state: compiling.log.State()},
		}
		pin := net.log.State().Pin()
		dns := testSpendDnsAction(t, "192.0.2.16")
		dnsDecisions := net.channelDecisions(dns, presenceKey)
		expose, err := ParseStoredCanonicalAction(testBridgeExposeUse(t, net.laptop.sidecarId, "192.168.0.0/16"))
		if err != nil {
			t.Fatal(err)
		}
		exposeDecisions := net.channelDecisions(expose, presenceKey)
		statement := &BridgeLogStatement{SignedType: bridge.SignedType_SIGNED_BRIDGE_ROUTE, N: net.n + 1, TimeMs: net.timeMs, Signer: net.laptop.sidecarId}
		routeBody := testBridgeSubnet(testBridgePrefix(192, 168, 7, 0, 24), "site")
		for _, verifier := range verifiers {
			if !bytes.Equal(verifier.state.Pin().GetChain(), pin.GetChain()) || verifier.state.Pin().GetVersion() != pin.GetVersion() {
				t.Fatalf("%s, %s: at pin %d, not the tip's", name, verifier.name, verifier.state.Pin().GetVersion())
			}
			if got := verifier.state.aclRows.GetEvidenceDefault(); !slices.Equal(got, wantDefault) {
				t.Errorf("%s, %s: evidence_default %v, want %v", name, verifier.name, got, wantDefault)
			}
			spendState, err := NewConfigSpendState(verifier.state, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := spendState.PresenceKey(presenceKey.keyId, net.member).GetAlg(); got != alg {
				t.Errorf("%s, %s: the presence key's row says %s, want %s", name, verifier.name, got, alg)
			}
			for _, channel := range spendAllChannels {
				refusal := SpendRefusalEvidence
				if slices.Contains(want, channel) {
					refusal = ""
				}
				label := name + ", " + verifier.name + ", " + channel.String()
				input := net.input(dns, net.laptop.sidecarId)
				testSpendExpect(t, label+": spendable", Spendable(dnsDecisions[channel], input, spendState, nil), refusal)
				_, err := SpendableAtGate([]*StoredApprovalDecision{dnsDecisions[channel]}, input, dnsFields, spendState)
				testSpendExpect(t, label+": the dns gate", err, refusal)
				approval := &bridge.BridgeApproval{CanonicalAction: expose.Bytes, Decisions: []*bridge.Signed{exposeDecisions[channel].Signed}}
				_, err = verifier.state.CheckBridgeApproval(statement, routeBody, approval)
				testSpendExpect(t, label+": a bridge_expose approval", err, refusal)
			}
		}
	}

	all := []uint32{uint32(device), uint32(presence), uint32(harness)}
	net.foldDocument(compiling, `{}`)
	check("the default document", all, device, presence, harness)
	net.foldDocument(compiling, `{"evidenceDefault": ["device"]}`)
	check("narrowed to device", []uint32{uint32(device)}, device)
	net.foldDocument(compiling, `{"evidenceDefault": ["presence", "device"]}`)
	check("device or presence", []uint32{uint32(device), uint32(presence)}, device, presence)
	// a statement folded past the base keeps the base's default
	net.tick(&bridge.ApiTick{})
	_, tablet := net.consentedMember("spend later member")
	if !net.acl().ApprovalCapable(tablet.sidecarId) {
		t.Fatal("the later member's device is not approval-capable")
	}
	compiling.catchUp()
	check("past the base", []uint32{uint32(device), uint32(presence)}, device, presence)
	net.foldDocument(compiling, `{"evidenceDefault": ["harness", "presence", "device"]}`)
	check("all three named", all, device, presence, harness)

	// another member is no approver of s's own action, whose approvers are its owner or sponsor (§8.6's default)
	dns := testSpendDnsAction(t, "192.0.2.16")
	otherBody := testSpendDecisionBody(dns, NewId(), net.other, device, net.laptop.sidecarId, net.log.State().Pin(), net.timeMs+testConfigHourMs)
	other := testSpendParse(t, testSpendSignedBy(t, net.otherDevice.sidecarId, net.otherDevice.key, otherBody))
	testSpendExpect(t, "another member approving", Spendable(other, net.input(dns, net.laptop.sidecarId), net.spendState(false), nil), SpendRefusalApprover)
}

// A grant names its requests rule, whose row carries its own effective list (QD-396): the rows' evidence_default
// never widens or narrows it. Rows that list no evidence_default, as a state before its first compiled base holds,
// take the format's three channels.
func TestSpendAGrantKeepsItsRulesEvidence(t *testing.T) {
	net := newTestSpendNet(t)
	device := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
	harness := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS)
	ruleId := testConfigId("spend evidence rule").Bytes()
	selfAtom := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)
	setRows := func(evidenceDefault []uint32, ruleEvidence []uint32) {
		net.withDialRule(ruleId, []Id{selfAtom}, 1)
		net.withAclRows(func(rows *protocol.AclRows) {
			rows.EvidenceDefault = evidenceDefault
			for _, request := range rows.Requests {
				if bytes.Equal(request.GetRuleId(), ruleId) {
					request.Evidence = ruleEvidence
				}
			}
		})
	}
	// the laptop's harness decision for its grant and for a dns write, at the tip
	spend := func(name string, wantGrant SpendRefusalCode, wantDns SpendRefusalCode) {
		t.Helper()
		pin := net.log.State().Pin()
		notAfter := net.timeMs + testConfigHourMs
		grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
		dns := testSpendDnsAction(t, "192.0.2.19")
		for _, attempt := range []struct {
			name   string
			action *StoredCanonicalAction
			want   SpendRefusalCode
		}{{name: "the grant", action: grant, want: wantGrant}, {name: "the dns write", action: dns, want: wantDns}} {
			body := testSpendDecisionBody(attempt.action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, net.laptop.sidecarId, pin, notAfter)
			decision := testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, body))
			err := Spendable(decision, net.input(attempt.action, net.laptop.sidecarId), net.spendState(false), nil)
			testSpendExpect(t, name+": "+attempt.name, err, attempt.want)
		}
	}

	setRows(nil, nil)
	spend("rows listing neither", "", "")
	setRows([]uint32{device}, []uint32{device, harness})
	spend("a device default, a rule naming harness", "", SpendRefusalEvidence)
	setRows([]uint32{device, harness}, []uint32{device})
	spend("a default naming harness, a device rule", SpendRefusalEvidence, "")
	setRows([]uint32{device}, []uint32{device})
	spend("device in both", SpendRefusalEvidence, SpendRefusalEvidence)
	// a channel value outside §16.6's three matches no decision
	setRows([]uint32{7}, []uint32{device, harness})
	spend("a default of an unknown channel", "", SpendRefusalEvidence)
}

// A use already reserved skips the expiry test (spend step 1), and the gate allows no skew past not_after while a
// client allows §8.6's 60 s.
func TestSpendExpiryReservedAndAtTheGate(t *testing.T) {
	net := newTestSpendNet(t)
	action := testSpendDnsAction(t, "192.0.2.17")
	state := net.spendState(false)
	body := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.laptop.sidecarId,
		net.log.State().Pin(), net.timeMs)
	decision := testSpendParse(t, testSpendSignedBy(t, net.phone.sidecarId, net.phone.key, body))
	within := &SpendInput{Action: action, Spender: net.laptop.sidecarId, Now: time.UnixMilli(net.timeMs + 30*1000)}
	past := &SpendInput{Action: action, Spender: net.laptop.sidecarId, Now: time.UnixMilli(net.timeMs + 61*1000)}
	reserved := &SpendInput{Action: action, Spender: net.laptop.sidecarId, Now: time.UnixMilli(net.timeMs + 11*60*1000), Reserved: true}

	testSpendExpect(t, "within the skew", Spendable(decision, within, state, nil), "")
	testSpendExpect(t, "past the skew", Spendable(decision, past, state, nil), SpendRefusalExpired)
	testSpendExpect(t, "reserved", Spendable(decision, reserved, state, nil), "")
	noSkew := DefaultSpendSettings()
	noSkew.DecisionSkew = 0
	testSpendExpect(t, "no skew", Spendable(decision, within, state, noSkew), SpendRefusalExpired)
	fields := &SpendGateFields{Kind: SidecarActionDnsSet, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.17", DnsTtl: 300}
	_, err := SpendableAtGate([]*StoredApprovalDecision{decision}, within, fields, state)
	testSpendExpect(t, "the gate within a client's skew", err, SpendRefusalExpired)
	_, err = SpendableAtGate([]*StoredApprovalDecision{decision}, &SpendInput{Action: action, Spender: net.laptop.sidecarId, Now: time.UnixMilli(net.timeMs)}, fields, state)
	testSpendExpect(t, "the gate at not_after", err, "")
}

// The spend check installed as ACL-M2-07's AclSpendCheck: a GrantActivate whose decision spends activates its grant
// through TEAM's log, and one carrying a self-signed device decision is refused there with the spend refusal.
func TestSpendCheckActivatesAGrant(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	ruleId := testConfigId("spend activate rule").Bytes()
	net.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	activate := func(device testConfigDevice) *protocol.GrantActivate {
		grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
		approvalId := NewId()
		decision := net.deviceDecision(device, grant, approvalId, net.member, net.laptop.sidecarId)
		grantId := AclGrantId(approvalId, grant.PayloadSha256())
		return &protocol.GrantActivate{
			Header: net.header(), GrantId: grantId[:], CanonicalAction: grant.Bytes, Decisions: []*bridge.Signed{decision.Signed},
		}
	}
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate(net.phone))
	if !net.acl().Reach(AclSidecarSubject(net.laptop.sidecarId), AclSidecarSubject(net.phone.sidecarId), time.UnixMilli(net.timeMs)).Allowed {
		t.Error("the activated grant does not reach")
	}
	verdict := net.post(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate(net.laptop))
	if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrSpendRefused) {
		t.Errorf("a self-signed decision's activation: %v", verdict.Refusal)
	}

	// a state over a view that holds no keys refuses, as does a pin other than the state's
	fixture := newAclStatementCast().fixture
	fakeState := fixture.state(t)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	decision := net.deviceDecision(net.phone, grant, NewId(), net.member, net.laptop.sidecarId)
	err := NewSpendCheck(nil).Spendable(fakeState, decision, grant, net.laptop.sidecarId, fakeState.Pin(), time.UnixMilli(net.timeMs))
	testSpendExpect(t, "a view that holds no keys", err, SpendRefusalState)
	err = NewSpendCheck(nil).Spendable(net.acl(), decision, grant, net.laptop.sidecarId, &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}, time.UnixMilli(net.timeMs))
	testSpendExpect(t, "a pin other than the state's", err, SpendRefusalState)
}

// The gate clause: every field a gate sees must equal its request's, the action may carry none its server column
// leaves out, and only a gated kind compares.
func TestGateFieldsMustEqualRequest(t *testing.T) {
	dns := testSpendDnsAction(t, "192.0.2.18")
	dnsFields := func() *SpendGateFields {
		return &SpendGateFields{Kind: SidecarActionDnsSet, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.18", DnsTtl: 300}
	}
	if err := CheckSpendGateFields(dns, dnsFields()); err != nil {
		t.Errorf("equal dns fields: %v", err)
	}
	for _, change := range []func(fields *SpendGateFields){
		func(fields *SpendGateFields) { fields.DnsName = "mail" },
		func(fields *SpendGateFields) { fields.DnsType = "AAAA" },
		func(fields *SpendGateFields) { fields.DnsValue = "192.0.2.19" },
		func(fields *SpendGateFields) { fields.DnsTtl = 60 },
		func(fields *SpendGateFields) { fields.Kind = SidecarActionDnsDelete },
	} {
		fields := dnsFields()
		change(fields)
		testSpendExpect(t, "a dns field changed", CheckSpendGateFields(dns, fields), SpendRefusalGateField)
	}
	deleteAction, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsDelete), DnsName: "www", DnsType: "A"})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSpendGateFields(deleteAction, &SpendGateFields{Kind: SidecarActionDnsDelete, DnsName: "www", DnsType: "A", DnsValue: "any", DnsTtl: 5}); err != nil {
		t.Errorf("a delete naming only its name and type: %v", err)
	}

	publish, err := ParseStoredCanonicalAction(testConfigMarshal(t, &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Version: 1, Host: "app.example", Port: 443,
		Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS), ExpiresMillis: 1_900_000_000_000, AppMode: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	publishFields := func() *SpendGateFields {
		return &SpendGateFields{Kind: SidecarActionPublish, Host: "app.example", Port: 443, ExpiresMillis: 1_900_000_000_000}
	}
	if err := CheckSpendGateFields(publish, publishFields()); err != nil {
		t.Errorf("equal publish fields, a request's audience 0 as members: %v", err)
	}
	for _, change := range []func(fields *SpendGateFields){
		func(fields *SpendGateFields) { fields.Host = "other.example" },
		func(fields *SpendGateFields) { fields.Port = 8443 },
		func(fields *SpendGateFields) { fields.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC) },
		func(fields *SpendGateFields) { fields.ExpiresMillis = 1_900_000_000_001 },
	} {
		fields := publishFields()
		change(fields)
		testSpendExpect(t, "a publish field changed", CheckSpendGateFields(publish, fields), SpendRefusalGateField)
	}

	// a field outside the kind's server column, and a kind no server path takes
	withPreview, err := ParseStoredCanonicalAction(testConfigMarshal(t, &protocol.CanonicalAction{
		Kind: uint32(SidecarActionDnsSet), Version: 1, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.18", DnsTtl: 300, Preview: "words",
	}))
	if err != nil {
		t.Fatal(err)
	}
	testSpendExpect(t, "a preview on a dns action", CheckSpendGateFields(withPreview, dnsFields()), SpendRefusalGateField)
	mail, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionMail), Recipients: []string{"someone@example.com"}, BodySha256: make([]byte, 32), Alias: "me",
	})
	if err != nil {
		t.Fatal(err)
	}
	testSpendExpect(t, "a mail action", CheckSpendGateFields(mail, &SpendGateFields{Kind: SidecarActionMail}), SpendRefusalGateField)
}

// AD4: a gate's inputs hold no run id, agent id, recipient or preview, so neither the gate's entry point, the spend
// check's input nor SpendState and SpendRule take one. CanonicalAction is the one message that names recipients and
// a preview, and its server column keeps every gated action from carrying them (TestGateFieldsMustEqualRequest).
func TestAd4NoRunOrAgentInInputs(t *testing.T) {
	forbidden := []string{"run", "agent", "recipient", "preview"}
	// names that hold one of the words and none of what AD4 keeps out, each with why
	allowed := map[string]string{
		// DESIGN-COMPUTE §27.9's count of a run's automatic approvals, a number and no run's id, on a version-3
		// decision, which no server gate takes
		"AutoVerdict.RunCount": "a count, never an id",
	}
	canonicalAction := reflect.TypeOf(protocol.CanonicalAction{})
	seen := map[reflect.Type]bool{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array || typ.Kind() == reflect.Map {
			if typ.Kind() == reflect.Map {
				walk(path+"[key]", typ.Key())
			}
			typ = typ.Elem()
		}
		if seen[typ] || typ == canonicalAction || !strings.HasPrefix(typ.PkgPath(), "github.com/urnetwork/sidecar") {
			return
		}
		seen[typ] = true
		check := func(name string) {
			if _, ok := allowed[typ.Name()+"."+name]; ok {
				return
			}
			for _, word := range forbidden {
				if strings.Contains(strings.ToLower(name), word) {
					t.Errorf("%s.%s names a %s", path, name, word)
				}
			}
		}
		check(typ.Name())
		if typ.Kind() == reflect.Interface {
			for i := 0; i < typ.NumMethod(); i += 1 {
				method := typ.Method(i)
				check(method.Name)
				for j := 0; j < method.Type.NumIn(); j += 1 {
					walk(path+"."+method.Name, method.Type.In(j))
				}
				for j := 0; j < method.Type.NumOut(); j += 1 {
					walk(path+"."+method.Name, method.Type.Out(j))
				}
			}
			return
		}
		if typ.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < typ.NumField(); i += 1 {
			field := typ.Field(i)
			if !field.IsExported() {
				continue
			}
			check(field.Name)
			walk(path+"."+field.Name, field.Type)
		}
	}
	gate := reflect.TypeOf(SpendableAtGate)
	for i := 0; i < gate.NumIn(); i += 1 {
		walk("SpendableAtGate", gate.In(i))
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(SpendInput{}), reflect.TypeOf((*SpendState)(nil)).Elem(), reflect.TypeOf((*SpendRule)(nil)).Elem()} {
		walk(typ.Name(), typ)
	}
	if !seen[reflect.TypeOf(protocol.ApprovalDecision{})] || !seen[reflect.TypeOf(SpendGateFields{})] {
		t.Error("the walk missed the decision or the gate's fields")
	}
	if err := CheckCanonicalActionForServer(testSpendMailAction(t)); err == nil {
		t.Error("a mail action, which carries recipients and a preview, passes a server path")
	}
}

// A mail_send action with recipients and a preview.
func testSpendMailAction(t testing.TB) *StoredCanonicalAction {
	t.Helper()
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionMail), Recipients: []string{"someone@example.com"}, BodySha256: make([]byte, 32), Alias: "me", Preview: "hello",
	})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

// A SpendState from fixed facts, for the vectors and every refusal's code.
type testSpendFixtureState struct {
	pin             *bridge.AuthPin
	chains          map[uint64][sha256.Size]byte
	forked          bool
	identityKeys    map[Id][]byte
	approvalCapable map[[2]Id]bool
	// the devices admitted for a member that may approve no more
	formerlyCapable map[[2]Id]bool
	presenceKeys    []*bridge.KeyRow
	browsers        []Id
	rule            *testSpendFixtureRule
}

// The fixture's governing rule: the members it names, who alone count toward k, and the admins whose decision meets
// the admin clause where it applies, named or not.
type testSpendFixtureRule struct {
	refused     bool
	evidence    []protocol.ApprovalChannel
	count       int
	named       []Id
	admins      []Id
	adminNeeded bool
}

// The fixture's pin.
func (self *testSpendFixtureState) Pin() *bridge.AuthPin {
	return self.pin
}

// The fixture's retained digest at version.
func (self *testSpendFixtureState) ChainAt(version uint64) ([sha256.Size]byte, bool) {
	chain, ok := self.chains[version]
	return chain, ok
}

// Whether the fixture says forked.
func (self *testSpendFixtureState) Forked() bool {
	return self.forked
}

// The fixture's key of the sidecar.
func (self *testSpendFixtureState) IdentityKey(sidecarId Id) []byte {
	return self.identityKeys[sidecarId]
}

// Whether the fixture lists the pair.
func (self *testSpendFixtureState) ApprovalCapable(sidecarId Id, memberId Id) bool {
	return self.approvalCapable[[2]Id{sidecarId, memberId}]
}

// The devices that the fixture says run in a browser.
func (self *testSpendFixtureState) Browser(sidecarId Id) bool {
	return slices.Contains(self.browsers, sidecarId)
}

// The fixture's row of key_id when it is the member's.
func (self *testSpendFixtureState) PresenceKey(keyId []byte, memberId Id) *bridge.KeyRow {
	for _, key := range self.presenceKeys {
		if bytes.Equal(key.GetKeyId(), keyId) && bytes.Equal(key.GetMemberId(), memberId.Bytes()) {
			return key
		}
	}
	return nil
}

// The fixture's rule, or a refusal where it says so.
func (self *testSpendFixtureState) Govern(action *StoredCanonicalAction, spender Id, now time.Time) (SpendRule, error) {
	if self.rule.refused {
		return nil, ErrAclRequestNoMatch
	}
	return self.rule, nil
}

// The fixture's list.
func (self *testSpendFixtureRule) Evidence() []protocol.ApprovalChannel {
	return self.evidence
}

// The fixture's k.
func (self *testSpendFixtureRule) ApproverCount() int {
	return self.count
}

// Listed named.
func (self *testSpendFixtureRule) Names(memberId Id) bool {
	return slices.Contains(self.named, memberId)
}

// An admin where the clause applies.
func (self *testSpendFixtureRule) ClauseAdmin(memberId Id) bool {
	return self.adminNeeded && slices.Contains(self.admins, memberId)
}

// An admin among them where the clause applies.
func (self *testSpendFixtureRule) AdminClauseMet(memberIds []Id) bool {
	return !self.adminNeeded || slices.ContainsFunc(memberIds, func(memberId Id) bool { return slices.Contains(self.admins, memberId) })
}

// One vector: a state, the decisions as Signeds, the action as stored, the spender, the time and the code it ends in.
type testSpendVectorCase struct {
	name      string
	state     *testSpendFixtureState
	decisions []*bridge.Signed
	action    []byte
	spender   Id
	nowMs     int64
	reserved  bool
	set       bool
	refusal   SpendRefusalCode
}

// The fixture world the vectors share: member M, its requester laptop s and phone d, member N with device e, an
// admin A with device f, a presence key of M's, a pin at 7 retaining 5 to 7, and a dns_set action.
type testSpendWorld struct {
	member, other, admin        Id
	laptop, phone, otherDevice  Id
	adminDevice                 Id
	keys                        map[Id]ed25519.PrivateKey
	presence                    *testPresenceKey
	pin                         *bridge.AuthPin
	chains                      map[uint64][sha256.Size]byte
	action                      *StoredCanonicalAction
	template                    *StoredCanonicalAction
	nowMs                       int64
	approvalId, otherApprovalId Id
}

// The world, its keys from fixed seeds.
func newTestSpendWorld(t testing.TB) *testSpendWorld {
	world := &testSpendWorld{
		member:          testConfigId("spend vector member"),
		other:           testConfigId("spend vector other"),
		admin:           testConfigId("spend vector admin"),
		laptop:          testConfigId("spend vector laptop"),
		phone:           testConfigId("spend vector phone"),
		otherDevice:     testConfigId("spend vector other device"),
		adminDevice:     testConfigId("spend vector admin device"),
		keys:            map[Id]ed25519.PrivateKey{},
		presence:        newTestPresenceKey(t, "spend vector presence", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256),
		chains:          map[uint64][sha256.Size]byte{},
		action:          testSpendDnsAction(t, "192.0.2.20"),
		nowMs:           testConfigStartMs + 100*1000,
		approvalId:      testConfigId("spend vector approval"),
		otherApprovalId: testConfigId("spend vector other approval"),
	}
	for _, sidecarId := range []Id{world.laptop, world.phone, world.otherDevice, world.adminDevice} {
		world.keys[sidecarId] = testConfigDeviceKey("spend vector " + sidecarId.String())
	}
	for version := uint64(5); version <= 7; version += 1 {
		world.chains[version] = sha256.Sum256([]byte{byte(version)})
	}
	chain := world.chains[7]
	world.pin = &bridge.AuthPin{Version: 7, Chain: chain[:]}
	template, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), Scope: true, DnsName: "www", DnsType: "A"})
	if err != nil {
		t.Fatal(err)
	}
	world.template = template
	return world
}

// The world's state, with every device approval-capable for its member and an evidence list of all three channels.
func (self *testSpendWorld) state() *testSpendFixtureState {
	state := &testSpendFixtureState{
		pin:          self.pin,
		chains:       self.chains,
		identityKeys: map[Id][]byte{},
		approvalCapable: map[[2]Id]bool{
			{self.laptop, self.member}: true, {self.phone, self.member}: true,
			{self.otherDevice, self.other}: true, {self.adminDevice, self.admin}: true,
		},
		presenceKeys: []*bridge.KeyRow{{
			KeyId: bytes.Clone(self.presence.keyId), MemberId: self.member.Bytes(), Alg: self.presence.alg,
			PublicKey: bytes.Clone(self.presence.publicKey), Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
			Signer: self.phone.Bytes(), At: 6, NotAfter: self.nowMs + 24*testConfigHourMs,
		}},
		rule: &testSpendFixtureRule{evidence: slices.Clone(spendAllChannels), count: 1, named: []Id{self.member}},
	}
	for sidecarId, key := range self.keys {
		state.identityKeys[sidecarId] = testIdentityPublicKey(key)
	}
	return state
}

// A decision body of the world's approval for its action, requested by the laptop at the pin, an hour away.
func (self *testSpendWorld) body(approver Id, channel protocol.ApprovalChannel) *protocol.ApprovalDecision {
	return testSpendDecisionBody(self.action, self.approvalId, approver, channel, self.laptop, self.pin, self.nowMs+testConfigHourMs)
}

// body signed by a device of the world.
func (self *testSpendWorld) signed(t testing.TB, sidecarId Id, body *protocol.ApprovalDecision) *bridge.Signed {
	return testSpendSignedBy(t, sidecarId, self.keys[sidecarId], body)
}

// body as a presence decision of a device of the world, M's presence key countersigning its act beside it (D-MCP-43).
func (self *testSpendWorld) presenceSigned(t testing.TB, sidecarId Id, body *protocol.ApprovalDecision) *bridge.Signed {
	return testSpendSignedByPresence(t, testConfigDevice{sidecarId: sidecarId, key: self.keys[sidecarId]}, self.presence, body)
}

// Every vector, by name.
func testSpendVectorCases(t testing.TB) []*testSpendVectorCase {
	world := newTestSpendWorld(t)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	one := func(name string, state *testSpendFixtureState, signed *bridge.Signed, refusal SpendRefusalCode) *testSpendVectorCase {
		return &testSpendVectorCase{
			name: name, state: state, decisions: []*bridge.Signed{signed}, action: world.action.Bytes,
			spender: world.laptop, nowMs: world.nowMs, refusal: refusal,
		}
	}
	edited := func(edit func(body *protocol.ApprovalDecision), channel protocol.ApprovalChannel) *protocol.ApprovalDecision {
		body := world.body(world.member, channel)
		edit(body)
		return body
	}
	phoneSigned := world.signed(t, world.phone, world.body(world.member, device))
	cases := []*testSpendVectorCase{
		one("device", world.state(), phoneSigned, ""),
		one("presence", world.state(), world.presenceSigned(t, world.laptop, world.body(world.member, presence)), ""),
		one("presence by another device of the member", world.state(), world.presenceSigned(t, world.phone, world.body(world.member, presence)), ""),
		one("harness", world.state(), world.signed(t, world.laptop, world.body(world.member, harness)), ""),
	}

	forked := world.state()
	forked.forked = true
	cases = append(cases, one("forked", forked, phoneSigned, SpendRefusalForked))
	unknownSigner := world.signed(t, world.phone, world.body(world.member, device))
	unknownSigner.SignerId = testConfigId("spend vector stranger").Bytes()
	cases = append(cases, one("device by an unknown sidecar", world.state(), unknownSigner, SpendRefusalSigner))
	otherBytes := world.signed(t, world.phone, world.body(world.member, device))
	otherBytes.Body = testConfigMarshal(t, edited(func(body *protocol.ApprovalDecision) { body.Uses = 1; body.NotAfterMillis += 1 }, device))
	cases = append(cases, one("device over other bytes", world.state(), otherBytes, SpendRefusalSignature))
	cases = append(cases, one("deny", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
		body.Decision = uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	}, device)), SpendRefusalVerdict))
	cases = append(cases, one("device self-signed", world.state(), world.signed(t, world.laptop, world.body(world.member, device)), SpendRefusalSigner))
	notCapable := world.state()
	delete(notCapable.approvalCapable, [2]Id{world.phone, world.member})
	cases = append(cases, one("device not approval-capable", notCapable, phoneSigned, SpendRefusalSigner))
	cases = append(cases, one("harness by another sidecar", world.state(), world.signed(t, world.phone, world.body(world.member, harness)), SpendRefusalSigner))
	cases = append(cases, one("presence of another member", world.state(), world.presenceSigned(t, world.laptop, world.body(world.other, presence)), SpendRefusalSigner))
	// D-MCP-43: a presence key's signature alone decides nothing, and beside a device's decides only what that device may
	cases = append(cases, one("presence key alone", world.state(), testSpendSignedByPresenceAlone(t, world.presence, world.body(world.member, presence)), SpendRefusalSigner))
	cases = append(cases, one("presence without a countersignature", world.state(), world.signed(t, world.laptop, world.body(world.member, presence)), SpendRefusalSigner))
	cases = append(cases, one("presence beside another member's device", world.state(), world.presenceSigned(t, world.otherDevice, world.body(world.member, presence)), SpendRefusalSigner))
	presenceNotCapable := world.state()
	delete(presenceNotCapable.approvalCapable, [2]Id{world.laptop, world.member})
	cases = append(cases, one("presence by a device not approval-capable", presenceNotCapable, world.presenceSigned(t, world.laptop, world.body(world.member, presence)), SpendRefusalSigner))
	presenceOtherBytes := world.presenceSigned(t, world.laptop, world.body(world.member, presence))
	presenceOtherBytes.Webauthn = world.presenceSigned(t, world.laptop, edited(func(body *protocol.ApprovalDecision) { body.NotAfterMillis += 1 }, presence)).GetWebauthn()
	cases = append(cases, one("presence countersigning another decision", world.state(), presenceOtherBytes, SpendRefusalSignature))
	cases = append(cases, one("another requester", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
		body.RequesterSidecarId = world.otherDevice.Bytes()
	}, device)), SpendRefusalRequester))
	otherAction := testSpendDnsAction(t, "192.0.2.21")
	cases = append(cases, one("another action", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
		payload := otherAction.PayloadSha256()
		body.PayloadSha256 = payload[:]
	}, device)), SpendRefusalPayload))
	cases = append(cases, one("a multi-use decision of one action", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
		body.Uses = 3
	}, device)), SpendRefusalTemplate))
	templateBody := world.body(world.member, device)
	templatePayload := world.template.PayloadSha256()
	templateBody.PayloadSha256 = templatePayload[:]
	templateBody.Uses = 3
	templateCase := one("a template under a multi-use decision", world.state(), world.signed(t, world.phone, templateBody), "")
	templateCase.action = world.template.Bytes
	singleTemplate := proto.Clone(templateBody).(*protocol.ApprovalDecision)
	singleTemplate.Uses = 1
	singleTemplateCase := one("a template under a single-use decision", world.state(), world.signed(t, world.phone, singleTemplate), SpendRefusalTemplate)
	singleTemplateCase.action = world.template.Bytes
	cases = append(cases, templateCase, singleTemplateCase)
	expired := one("expired", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
		body.NotAfterMillis = world.nowMs - 61*1000
	}, device)), SpendRefusalExpired)
	expiredReserved := one("expired but reserved", world.state(), expired.decisions[0], "")
	expiredReserved.reserved = true
	cases = append(cases, expired, expiredReserved)
	offChain := sha256.Sum256([]byte("off the chain"))
	cases = append(cases,
		one("pin ahead", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
			body.AuthPin = &bridge.AuthPin{Version: 8, Chain: offChain[:]}
		}, device)), SpendRefusalPin),
		one("pin off the chain", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
			body.AuthPin = &bridge.AuthPin{Version: 6, Chain: offChain[:]}
		}, device)), SpendRefusalPin),
		one("pin not retained", world.state(), world.signed(t, world.phone, edited(func(body *protocol.ApprovalDecision) {
			body.AuthPin = &bridge.AuthPin{Version: 3, Chain: offChain[:]}
		}, device)), ""),
	)

	// channel unlock (owner decision 1151): the asking computer's word that its person unlocked it, over an act that is
	// over once it ran, alone, for one approver, under a list that names it or is the format's own three
	unlockBody := func(approver Id, action *StoredCanonicalAction) *protocol.ApprovalDecision {
		body := world.body(approver, ApprovalChannelUnlock)
		payload := action.PayloadSha256()
		body.PayloadSha256 = payload[:]
		return body
	}
	unlockOf := func(name string, state *testSpendFixtureState, action *StoredCanonicalAction, refusal SpendRefusalCode) *testSpendVectorCase {
		vector := one(name, state, world.signed(t, world.laptop, unlockBody(world.member, action)), refusal)
		vector.action = action.Bytes
		return vector
	}
	unlockSigned := world.signed(t, world.laptop, unlockBody(world.member, world.action))
	unlockNamed := world.state()
	unlockNamed.rule.evidence = []protocol.ApprovalChannel{ApprovalChannelUnlock}
	unlockUnnamed := world.state()
	unlockUnnamed.rule.evidence = []protocol.ApprovalChannel{device, presence}
	unlockNotCapable := world.state()
	delete(unlockNotCapable.approvalCapable, [2]Id{world.laptop, world.member})
	twoApprovers := world.state()
	twoApprovers.rule.count = 2
	lasting, err := NewCanonicalAction(testBuildableActions()["bridge_expose"])
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases,
		one("unlock", world.state(), unlockSigned, ""),
		one("unlock under a list that names it", unlockNamed, unlockSigned, ""),
		one("unlock under a list that leaves it out", unlockUnnamed, unlockSigned, SpendRefusalEvidence),
		one("unlock by another device of the member", world.state(), world.signed(t, world.phone, unlockBody(world.member, world.action)), SpendRefusalSigner),
		one("unlock of a computer not approval-capable", unlockNotCapable, unlockSigned, SpendRefusalSigner),
		one("unlock for another member", world.state(), world.signed(t, world.laptop, unlockBody(world.other, world.action)), SpendRefusalSigner),
		one("unlock of another action", world.state(), world.signed(t, world.laptop, unlockBody(world.member, testSpendDnsAction(t, "192.0.2.21"))), SpendRefusalPayload),
		one("unlock judged alone at k = 2", twoApprovers, unlockSigned, SpendRefusalUnlock),
		unlockOf("unlock of an act that lasts", world.state(), lasting, SpendRefusalUnlock),
		unlockOf("unlock of a template", world.state(), world.template, SpendRefusalUnlock),
	)

	ruleRefused := world.state()
	ruleRefused.rule.refused = true
	cases = append(cases, one("no rule governs", ruleRefused, phoneSigned, SpendRefusalRule))
	notEligible := world.state()
	notEligible.rule.named = nil
	cases = append(cases, one("approver not eligible", notEligible, phoneSigned, SpendRefusalApprover))
	deviceOutside := world.state()
	deviceOutside.rule.evidence = []protocol.ApprovalChannel{presence}
	cases = append(cases, one("channel outside the evidence", deviceOutside, phoneSigned, SpendRefusalEvidence))
	noChannel := world.state()
	noChannel.rule.evidence = nil
	cases = append(cases, one("an empty evidence list", noChannel, phoneSigned, SpendRefusalEvidence))

	// sets at k = 2, with the admin clause
	quorum := world.state()
	quorum.rule.count = 2
	quorum.rule.named = []Id{world.member, world.other}
	set := func(name string, state *testSpendFixtureState, refusal SpendRefusalCode, signeds ...*bridge.Signed) *testSpendVectorCase {
		vector := one(name, state, nil, refusal)
		vector.decisions = signeds
		vector.set = true
		return vector
	}
	otherSigned := world.signed(t, world.otherDevice, world.body(world.other, device))
	adminSigned := world.signed(t, world.adminDevice, world.body(world.admin, device))
	adminClause := world.state()
	adminClause.rule.count = 2
	adminClause.rule.named = []Id{world.member, world.other}
	adminClause.rule.admins = []Id{world.admin}
	adminClause.rule.adminNeeded = true
	otherRequestBody := world.body(world.other, device)
	otherRequestBody.ApprovalId = world.otherApprovalId.Bytes()
	cases = append(cases,
		set("two eligible at k = 2", quorum, "", phoneSigned, otherSigned),
		set("one at k = 2", quorum, SpendRefusalQuorum, phoneSigned),
		set("an approver twice", quorum, SpendRefusalSet, phoneSigned, world.signed(t, world.phone, world.body(world.member, device))),
		set("two requests", quorum, SpendRefusalSet, phoneSigned, world.signed(t, world.otherDevice, otherRequestBody)),
		set("the admin clause unmet", adminClause, SpendRefusalQuorum, phoneSigned, otherSigned),
		set("an unlock as a set of one", world.state(), "", unlockSigned),
		set("an unlock alone at k = 2", quorum, SpendRefusalUnlock, unlockSigned),
		set("an unlock beside another's decision", quorum, SpendRefusalUnlock, unlockSigned, otherSigned),
		// an admin the rule does not name meets the clause and is never one of the k (owner decision 471)
		set("an admin the rule does not name, at k = 2", adminClause, SpendRefusalQuorum, phoneSigned, adminSigned),
		set("the admin clause met beside k named approvers", adminClause, "", phoneSigned, otherSigned, adminSigned),
	)

	// at k = 1: the clause met by an admin the rule does not name, beside the one it names; that admin's decision alone
	// makes no k, though judged alone it spends for the clause, as the log judges each decision it embeds; and an admin
	// the rule names is one of the k and meets the clause at once
	clauseOne := world.state()
	clauseOne.rule.admins = []Id{world.admin}
	clauseOne.rule.adminNeeded = true
	namedAdmin := world.state()
	namedAdmin.rule.count = 2
	namedAdmin.rule.named = []Id{world.member, world.admin}
	namedAdmin.rule.admins = []Id{world.admin}
	namedAdmin.rule.adminNeeded = true
	noClause := world.state()
	noClause.rule.admins = []Id{world.admin}
	cases = append(cases,
		set("the admin clause met by an admin the rule does not name", clauseOne, "", phoneSigned, adminSigned),
		set("an admin the rule does not name, alone", clauseOne, SpendRefusalQuorum, adminSigned),
		set("the approver the rule names alone, the admin clause unmet", clauseOne, SpendRefusalQuorum, phoneSigned),
		one("an admin the rule does not name, judged alone for the clause", clauseOne, adminSigned, ""),
		set("an admin the rule names, at k = 2", namedAdmin, "", phoneSigned, adminSigned),
		one("an admin the rule does not name, where no clause applies", noClause, adminSigned, SpendRefusalApprover),
	)
	return cases
}

// The case's verdict: Spendable on one decision, SpendableSet on a set.
func testSpendRun(t testing.TB, vector *testSpendVectorCase) error {
	t.Helper()
	action, err := ParseStoredCanonicalAction(vector.action)
	if err != nil {
		t.Fatalf("%s: %v", vector.name, err)
	}
	decisions := []*StoredApprovalDecision{}
	for _, signed := range vector.decisions {
		decision, err := ParseSignedApprovalDecision(signed)
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		decisions = append(decisions, decision)
	}
	input := &SpendInput{Action: action, Spender: vector.spender, Now: time.UnixMilli(vector.nowMs), Reserved: vector.reserved}
	if vector.set {
		_, err := SpendableSet(decisions, input, vector.state, nil)
		return err
	}
	return Spendable(decisions[0], input, vector.state, nil)
}

// Every refusal returns its SpendRefusal: each case on the fixture state ends in its code.
func TestSpendEachRefusalHasItsCode(t *testing.T) {
	codes := map[SpendRefusalCode]bool{}
	for _, vector := range testSpendVectorCases(t) {
		testSpendExpect(t, vector.name, testSpendRun(t, vector), vector.refusal)
		codes[vector.refusal] = true
	}
	for _, code := range []SpendRefusalCode{
		SpendRefusalForked, SpendRefusalSigner, SpendRefusalSignature, SpendRefusalVerdict, SpendRefusalRequester,
		SpendRefusalPayload, SpendRefusalTemplate, SpendRefusalExpired, SpendRefusalPin, SpendRefusalRule,
		SpendRefusalApprover, SpendRefusalEvidence, SpendRefusalSet, SpendRefusalQuorum, SpendRefusalUnlock,
	} {
		if !codes[code] {
			t.Errorf("no case ends in %s", code)
		}
	}
	// nothing to judge
	world := newTestSpendWorld(t)
	testSpendExpect(t, "no decision", Spendable(nil, &SpendInput{Action: world.action}, world.state(), nil), SpendRefusalState)
	testSpendExpect(t, "no state", Spendable(testSpendParse(t, world.signed(t, world.phone, world.body(world.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE))),
		&SpendInput{Action: world.action}, nil, nil), SpendRefusalState)
	_, err := SpendableSet(nil, &SpendInput{Action: world.action}, world.state(), nil)
	testSpendExpect(t, "an empty set", err, SpendRefusalSet)
}

// testdata/record/spend/vectors.json in its JSON form.
type testSpendVectorFile struct {
	Comment string                `json:"comment"`
	Vectors []testSpendVectorJson `json:"vectors"`
}

// One vector in the file.
type testSpendVectorJson struct {
	Name      string             `json:"name"`
	State     testSpendStateJson `json:"state"`
	Decisions []string           `json:"decisions"`
	Action    string             `json:"action"`
	Spender   string             `json:"spender"`
	NowMs     int64              `json:"now_ms"`
	Reserved  bool               `json:"reserved"`
	Set       bool               `json:"set"`
	Refusal   string             `json:"refusal"`
}

// A vector's state in the file.
type testSpendStateJson struct {
	Pin             testSpendPinJson        `json:"pin"`
	Chains          []testSpendPinJson      `json:"chains"`
	Forked          bool                    `json:"forked"`
	IdentityKeys    []testSpendIdentityJson `json:"identity_keys"`
	ApprovalCapable []testSpendDeviceJson   `json:"approval_capable"`
	PresenceKeys    []string                `json:"presence_keys"`
	Rule            testSpendRuleJson       `json:"rule"`
}

// A pin or a retained digest in the file.
type testSpendPinJson struct {
	Version uint64 `json:"version"`
	Chain   string `json:"chain"`
}

// An identity key in the file.
type testSpendIdentityJson struct {
	SidecarId string `json:"sidecar_id"`
	PublicKey string `json:"public_key"`
}

// An approval-capable device of a member in the file.
type testSpendDeviceJson struct {
	SidecarId string `json:"sidecar_id"`
	MemberId  string `json:"member_id"`
}

// The governing rule in the file: named the members who count toward k, admins those whose decision meets the admin
// clause where admin_needed, named or not.
type testSpendRuleJson struct {
	Refused     bool     `json:"refused"`
	Evidence    []uint32 `json:"evidence"`
	Count       int      `json:"count"`
	Named       []string `json:"named"`
	Admins      []string `json:"admins"`
	AdminNeeded bool     `json:"admin_needed"`
}

// Hex ids, sorted, for a deterministic file.
func testSpendHexIds(ids []Id) []string {
	texts := []string{}
	for _, id := range ids {
		texts = append(texts, hex.EncodeToString(id.Bytes()))
	}
	slices.Sort(texts)
	return texts
}

// A vector in its JSON form.
func testSpendVectorToJson(t testing.TB, vector *testSpendVectorCase) testSpendVectorJson {
	state := vector.state
	stateJson := testSpendStateJson{
		Pin:    testSpendPinJson{Version: state.pin.GetVersion(), Chain: hex.EncodeToString(state.pin.GetChain())},
		Forked: state.forked,
		Rule: testSpendRuleJson{
			Refused: state.rule.refused, Count: state.rule.count,
			Named: testSpendHexIds(state.rule.named), Admins: testSpendHexIds(state.rule.admins), AdminNeeded: state.rule.adminNeeded,
		},
	}
	for _, channel := range state.rule.evidence {
		stateJson.Rule.Evidence = append(stateJson.Rule.Evidence, uint32(channel))
	}
	for version, chain := range state.chains {
		stateJson.Chains = append(stateJson.Chains, testSpendPinJson{Version: version, Chain: hex.EncodeToString(chain[:])})
	}
	slices.SortFunc(stateJson.Chains, func(a testSpendPinJson, b testSpendPinJson) int { return int(a.Version) - int(b.Version) })
	for sidecarId, key := range state.identityKeys {
		stateJson.IdentityKeys = append(stateJson.IdentityKeys, testSpendIdentityJson{SidecarId: hex.EncodeToString(sidecarId.Bytes()), PublicKey: hex.EncodeToString(key)})
	}
	slices.SortFunc(stateJson.IdentityKeys, func(a testSpendIdentityJson, b testSpendIdentityJson) int {
		return strings.Compare(a.SidecarId, b.SidecarId)
	})
	for pair, capable := range state.approvalCapable {
		if capable {
			stateJson.ApprovalCapable = append(stateJson.ApprovalCapable, testSpendDeviceJson{SidecarId: hex.EncodeToString(pair[0].Bytes()), MemberId: hex.EncodeToString(pair[1].Bytes())})
		}
	}
	slices.SortFunc(stateJson.ApprovalCapable, func(a testSpendDeviceJson, b testSpendDeviceJson) int {
		return strings.Compare(a.SidecarId, b.SidecarId)
	})
	for _, key := range state.presenceKeys {
		stateJson.PresenceKeys = append(stateJson.PresenceKeys, hex.EncodeToString(testConfigMarshal(t, key)))
	}
	vectorJson := testSpendVectorJson{
		Name: vector.name, State: stateJson, Action: hex.EncodeToString(vector.action), Spender: hex.EncodeToString(vector.spender.Bytes()),
		NowMs: vector.nowMs, Reserved: vector.reserved, Set: vector.set, Refusal: string(vector.refusal),
	}
	for _, signed := range vector.decisions {
		vectorJson.Decisions = append(vectorJson.Decisions, hex.EncodeToString(testConfigMarshal(t, signed)))
	}
	return vectorJson
}

// A vector from its JSON form.
func testSpendVectorFromJson(t testing.TB, vectorJson testSpendVectorJson) *testSpendVectorCase {
	t.Helper()
	unhex := func(text string) []byte {
		value, err := hex.DecodeString(text)
		if err != nil {
			t.Fatalf("%s: %v", vectorJson.Name, err)
		}
		return value
	}
	id := func(text string) Id {
		value, err := IdFromBytes(unhex(text))
		if err != nil {
			t.Fatalf("%s: %v", vectorJson.Name, err)
		}
		return value
	}
	stateJson := vectorJson.State
	state := &testSpendFixtureState{
		pin:             &bridge.AuthPin{Version: stateJson.Pin.Version, Chain: unhex(stateJson.Pin.Chain)},
		chains:          map[uint64][sha256.Size]byte{},
		forked:          stateJson.Forked,
		identityKeys:    map[Id][]byte{},
		approvalCapable: map[[2]Id]bool{},
		rule: &testSpendFixtureRule{
			refused: stateJson.Rule.Refused, count: stateJson.Rule.Count,
			adminNeeded: stateJson.Rule.AdminNeeded,
		},
	}
	for _, chain := range stateJson.Chains {
		state.chains[chain.Version] = [sha256.Size]byte(unhex(chain.Chain))
	}
	for _, identity := range stateJson.IdentityKeys {
		state.identityKeys[id(identity.SidecarId)] = unhex(identity.PublicKey)
	}
	for _, device := range stateJson.ApprovalCapable {
		state.approvalCapable[[2]Id{id(device.SidecarId), id(device.MemberId)}] = true
	}
	for _, keyHex := range stateJson.PresenceKeys {
		key := &bridge.KeyRow{}
		if err := proto.Unmarshal(unhex(keyHex), key); err != nil {
			t.Fatalf("%s: %v", vectorJson.Name, err)
		}
		state.presenceKeys = append(state.presenceKeys, key)
	}
	for _, channel := range stateJson.Rule.Evidence {
		state.rule.evidence = append(state.rule.evidence, protocol.ApprovalChannel(channel))
	}
	for _, member := range stateJson.Rule.Named {
		state.rule.named = append(state.rule.named, id(member))
	}
	for _, member := range stateJson.Rule.Admins {
		state.rule.admins = append(state.rule.admins, id(member))
	}
	vector := &testSpendVectorCase{
		name: vectorJson.Name, state: state, action: unhex(vectorJson.Action), spender: id(vectorJson.Spender),
		nowMs: vectorJson.NowMs, reserved: vectorJson.Reserved, set: vectorJson.Set, refusal: SpendRefusalCode(vectorJson.Refusal),
	}
	for _, signedHex := range vectorJson.Decisions {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(unhex(signedHex), signed); err != nil {
			t.Fatalf("%s: %v", vectorJson.Name, err)
		}
		vector.decisions = append(vector.decisions, signed)
	}
	return vector
}

// The file the cases make today.
func testComputeSpendVectors(t testing.TB) []byte {
	file := &testSpendVectorFile{
		Comment: "MCP-M3-03's spend check vectors: each case's state (P's pin and retained chains, whether it is known " +
			"forked, identity keys, approval-capable devices, presence key rows as stored and the governing rule: the " +
			"members it names, who alone count toward its k, and the admins whose decision meets the admin clause " +
			"where admin_needed, named or not), its Signed ApprovalDecisions and CanonicalAction as stored, the " +
			"spender, the verifier's time in ms, whether a use is reserved, whether it is judged as a k-approver set, " +
			"and the SpendRefusalCode it ends in, empty when it spends. A presence decision is its device's double " +
			"signature with the presence key's countersignature over the decision's act of one beside it (D-MCP-43). " +
			"Synthetic keys from fixed seeds; signatures are deterministic. go test -run TestSpendVectors " +
			"-update-spend-vectors rewrites this file.",
	}
	for _, vector := range testSpendVectorCases(t) {
		file.Vectors = append(file.Vectors, testSpendVectorToJson(t, vector))
	}
	encoded, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n')
}

// testdata/record/spend/vectors.json is what the cases make today, byte for byte, and every vector read from it ends in
// its code.
func TestSpendVectors(t *testing.T) {
	computed := testComputeSpendVectors(t)
	encoded := computed
	if *updateSpendVectors {
		if err := os.WriteFile(testSpendVectorsPath, computed, 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		read, err := testSpendFiles.ReadFile(testSpendVectorsPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read, computed) {
			t.Error("the vectors file differs from what the cases make; rerun with -update-spend-vectors after checking why")
		}
		encoded = read
	}
	file := &testSpendVectorFile{}
	if err := json.Unmarshal(encoded, file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, vectorJson := range file.Vectors {
		vector := testSpendVectorFromJson(t, vectorJson)
		testSpendExpect(t, vector.name, testSpendRun(t, vector), vector.refusal)
	}
}

// CheckApprovalCancel: the approver's device cancels its decision, whatever the decision's expiry, with a presence
// key's countersignature beside it or not; a presence key's signature alone cancels nothing (D-MCP-43), and a cancel
// another member's device signed, one naming another approval, one over a decision whose signature fails, and one of
// another type are refused.
func TestApprovalCancelIsTheApprovers(t *testing.T) {
	net := newTestSpendNet(t)
	key := newTestPresenceKey(t, "spend cancel presence", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	net.registerPresenceKey(net.phone, key)
	state := net.spendState(false)
	action := testSpendDnsAction(t, "192.0.2.70")
	approvalId := NewId()
	body := testSpendDecisionBody(action, approvalId, net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.laptop.sidecarId,
		net.log.State().Pin(), net.timeMs-testConfigHourMs)
	decision := testSpendParse(t, testSpendSignedBy(t, net.phone.sidecarId, net.phone.key, body))
	cancelBody := func(id Id) *protocol.ApprovalCancel { return &protocol.ApprovalCancel{ApprovalId: id.Bytes()} }
	signCancel := func(device testConfigDevice, id Id) *bridge.Signed {
		bodyBytes := testConfigMarshal(t, cancelBody(id))
		return &bridge.Signed{
			Body: bodyBytes, SignerId: device.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
			Signature: testRecordSigningKey(device.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, bodyBytes),
		}
	}
	testSpendExpect(t, "the approver's device, past the decision's expiry", CheckApprovalCancel(signCancel(net.phone, approvalId), decision, state), "")
	presenceCancel := key.sign(t, testGoodPresenceAssertion(), ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, testConfigMarshal(t, cancelBody(approvalId)))
	testSpendExpect(t, "the approver's presence key alone", CheckApprovalCancel(presenceCancel, decision, state), SpendRefusalSigner)
	presenceCancel.SignerId = net.phone.sidecarId.Bytes()
	testSpendExpect(t, "the approver's presence key alone, naming its device", CheckApprovalCancel(presenceCancel, decision, state), SpendRefusalSigner)
	countersigned := signCancel(net.phone, approvalId)
	key.countersign(t, testGoodPresenceAssertion(), net.phone.sidecarId.Bytes(), []*testPresenceActStatement{{purpose: ApprovalPurpose, signed: countersigned}})
	testSpendExpect(t, "the approver's device, countersigned", CheckApprovalCancel(countersigned, decision, state), "")
	testSpendExpect(t, "another member's device", CheckApprovalCancel(signCancel(net.otherDevice, approvalId), decision, state), SpendRefusalSigner)
	testSpendExpect(t, "another approval", CheckApprovalCancel(signCancel(net.phone, NewId()), decision, state), SpendRefusalCancel)
	asDecision := signCancel(net.phone, approvalId)
	asDecision.Type = uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION)
	testSpendExpect(t, "a cancel of another type", CheckApprovalCancel(asDecision, decision, state), SpendRefusalCancel)
	forged := testSpendParse(t, testSpendSignedBy(t, net.phone.sidecarId, net.phone.key, body))
	forged.Signed.Signature = bytes.Repeat([]byte{1}, bridge.SigningSignatureByteCount)
	testSpendExpect(t, "a decision whose signature fails", CheckApprovalCancel(signCancel(net.phone, approvalId), forged, state), SpendRefusalSignature)
	testSpendExpect(t, "nothing", CheckApprovalCancel(nil, decision, state), SpendRefusalState)
}
