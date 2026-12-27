// §8.8's GrantActivate on the fake view: grant_id's fixed vectors, each quorum branch (k = 1 and 2, a non-eligible
// approver, evidence, expiry, the spend check), the admin clause and its dst-owner exception, an admin's decision
// counting toward k only where the rule's approvers name it (QD-863), the match checks, the
// fold, and replays refused after activation, expiry and a GrantRevoke. Then FS-14 through TEAM's log: a grant whose
// requests rule a new config head deleted ends at that base. A dial or route grant here is a bridge_forward's at
// version 4, its ports and prefixes in a sealed_detail no verifier opens (QD-740), and the match checks hold the
// shape before it, a port or a prefix in the clear or a forward at version 1, refused. Pure, on every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/acl/grant
var testAclGrantFiles embed.FS

// grant_id over fixed vectors computed apart from this code (testdata/acl/grant/grant_id.json).
func TestAclGrantIdVectors(t *testing.T) {
	data, err := testAclGrantFiles.ReadFile("testdata/acl/grant/grant_id.json")
	if err != nil {
		t.Fatal(err)
	}
	document := struct {
		Vectors []struct {
			Name          string `json:"name"`
			ApprovalId    string `json:"approval_id"`
			PayloadSha256 string `json:"payload_sha256"`
			GrantId       string `json:"grant_id"`
		} `json:"vectors"`
	}{}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, vector := range document.Vectors {
		approvalId, err1 := hex.DecodeString(vector.ApprovalId)
		payload, err2 := hex.DecodeString(vector.PayloadSha256)
		if err := errors.Join(err1, err2); err != nil || len(approvalId) != 16 || len(payload) != 32 {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		grantId := AclGrantId(Id(approvalId), [sha256.Size]byte(payload))
		if hex.EncodeToString(grantId[:]) != vector.GrantId {
			t.Errorf("%s: %x", vector.Name, grantId)
		}
	}
}

// A spend check that lets a decision spend unless its approver is listed, or its requester is not the spender.
type aclTestSpendCheck struct {
	refused map[Id]bool
}

func (self *aclTestSpendCheck) Spendable(state *AclState, decision *StoredApprovalDecision, action *StoredCanonicalAction, spender Id, pin *bridge.AuthPin, now time.Time) error {
	if self.refused[Id(decision.Decision.GetApproverMemberId())] {
		return errors.New("refused by the test's spend check")
	}
	if Id(decision.Decision.GetRequesterSidecarId()) != spender || pin == nil {
		return errors.New("another spender")
	}
	return nil
}

// A requests rule in the fixture's rows, returning its id.
func (self *aclTestFixture) requestRule(src []Id, targets []*protocol.AclTarget, actions []protocol.AclAction, approverAtoms []Id, approvers uint32, evidence ...protocol.ApprovalChannel) []byte {
	rule := &protocol.AclRequestRule{RuleId: NewId().Bytes(), Targets: targets, Approvers: approvers}
	for _, atom := range src {
		rule.SrcAtoms = append(rule.SrcAtoms, atom.Bytes())
	}
	for _, action := range actions {
		rule.Actions = append(rule.Actions, uint32(action))
	}
	for _, atom := range approverAtoms {
		rule.ApproverAtoms = append(rule.ApproverAtoms, atom.Bytes())
	}
	for _, channel := range evidence {
		rule.Evidence = append(rule.Evidence, uint32(channel))
	}
	self.rows.Requests = append(self.rows.Requests, rule)
	return rule.RuleId
}

// One grant asked and approved: its action as stored, its approval and request, and the decisions made so far.
type aclTestGrant struct {
	actionBytes []byte
	approvalId  Id
	requestSha  [sha256.Size]byte
	subject     Id
	decisions   []*bridge.Signed
}

// The port a test forward names on its target, which its detail always holds.
const aclTestForwardPort = 22

// The CanonicalAction a test's grant rides, as a daemon fills it (QD-740). A grant asking dial or route alone is a
// bridge_forward's, at version 4: its target's port and each destination's port or prefix text ride its
// sealed_detail, sealed once the clear fields are final (QD-771), and the clear grant_dst names the same sidecars by
// id alone, a prefix nowhere. A grant asking anything else is no forward's, so it rides a socket_listen action at
// version 1 with the grant's fields alone, which seals nothing.
func aclTestGrantAction(ruleId []byte, subject Id, dst []string, allow []string, expiresMs int64) *protocol.CanonicalAction {
	action := &protocol.CanonicalAction{
		Kind: uint32(protocol.SidecarActionKind_SIDECAR_ACTION_KIND_LISTEN), Version: 1,
		RuleId: ruleId, Subject: subject.Bytes(), GrantDst: dst, GrantAllow: allow, ExpiresMillis: expiresMs,
	}
	if slices.ContainsFunc(allow, func(name string) bool { return !slices.Contains(canonicalActionSealedGrantAllows, name) }) {
		return action
	}
	action.Kind = uint32(protocol.SidecarActionKind_SIDECAR_ACTION_KIND_FORWARD)
	action.Version = canonicalActionVersionSealedGrant
	action.GrantDst = nil
	detail := &protocol.CanonicalActionDetail{TargetPort: aclTestForwardPort}
	for _, entry := range dst {
		clear := entry
		if !canonicalActionGrantDstClear(entry) {
			detail.GrantDst = append(detail.GrantDst, entry)
			kind, value, _ := strings.Cut(entry, ":")
			if kind != "sidecar" {
				// a prefix has no clear form
				continue
			}
			sidecarIdText, _, _ := strings.Cut(value, ":")
			clear = kind + ":" + sidecarIdText
		}
		if !slices.Contains(action.GrantDst, clear) {
			action.GrantDst = append(action.GrantDst, clear)
		}
	}
	return testWithSealedDetail(action, detail)
}

// A grant of dst and allow to subject under the requests rule, its action as stored (aclTestGrantAction).
func newAclTestGrant(t *testing.T, ruleId []byte, subject Id, dst []string, allow []string, expiresMs int64) *aclTestGrant {
	return newAclTestGrantOf(testConfigMarshal(t, aclTestGrantAction(ruleId, subject, dst, allow, expiresMs)), subject)
}

// A grant to subject whose action is these stored bytes, under a fresh approval.
func newAclTestGrantOf(actionBytes []byte, subject Id) *aclTestGrant {
	approvalId := NewId()
	return &aclTestGrant{
		actionBytes: actionBytes,
		approvalId:  approvalId,
		requestSha:  sha256.Sum256(append([]byte("request "), approvalId[:]...)),
		subject:     subject,
	}
}

// Rewrites the grant's action by hand, as no builder would, and drops the decisions made over the old bytes.
func (self *aclTestGrant) rewrite(t *testing.T, edit func(action *protocol.CanonicalAction)) *aclTestGrant {
	action := &protocol.CanonicalAction{}
	if err := proto.Unmarshal(self.actionBytes, action); err != nil {
		t.Fatal(err)
	}
	edit(action)
	self.actionBytes = testConfigMarshal(t, action)
	self.decisions = nil
	return self
}

// Adds an approver's decision on channel, expiring at notAfterMs.
func (self *aclTestGrant) approve(t *testing.T, approver Id, channel protocol.ApprovalChannel, notAfterMs int64) *aclTestGrant {
	payload := sha256.Sum256(self.actionBytes)
	decision := &protocol.ApprovalDecision{
		ApprovalId: self.approvalId.Bytes(), RequestSha256: self.requestSha[:], PayloadSha256: payload[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: notAfterMs,
		ApproverMemberId: approver.Bytes(), Channel: uint32(channel), RequesterSidecarId: self.subject.Bytes(),
		AuthPin: &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}, Version: 1,
	}
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		decision.EvidenceSha256 = bytes.Repeat([]byte{0xee}, 32)
	case ApprovalChannelUnlock:
		decision.Version = approvalDecisionVersionUnlock
	}
	self.decisions = append(self.decisions, &bridge.Signed{
		Body: testConfigMarshal(t, decision), Signature: make([]byte, bridge.SigningSignatureByteCount), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	})
	return self
}

// The GrantActivate carrying the decisions so far.
func (self *aclTestGrant) activate() *protocol.GrantActivate {
	grantId := AclGrantId(self.approvalId, sha256.Sum256(self.actionBytes))
	return &protocol.GrantActivate{GrantId: grantId[:], CanonicalAction: self.actionBytes, Decisions: self.decisions}
}

// A sidecar's grant_dst string.
func aclTestDst(sidecarId Id) string {
	return "sidecar:" + hex.EncodeToString(sidecarId.Bytes())
}

// An hour from aclTestNow, an approval's expiry.
var aclTestDecisionNotAfter = aclTestNow.Add(time.Hour).UnixMilli()

// The quorum: k distinct approvers the rule names, each on an evidence channel, unexpired and spendable; at k = 2 two
// members, never one twice; a non-eligible approver counts for nothing.
func TestAclGrantActivateQuorum(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	group := fixture.group(cast.owner, cast.admin)
	dial := []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	ownDevices := []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}
	selfRule := fixture.requestRule([]Id{member}, ownDevices, dial, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	twoRule := fixture.requestRule([]Id{member}, ownDevices, dial, []Id{group}, 2)
	deviceOnly := fixture.requestRule([]Id{member}, ownDevices, dial, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0, device)
	state := fixture.state(t)
	spend := &aclTestSpendCheck{refused: map[Id]bool{}}
	harness := protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
	grant := func(ruleId []byte) *aclTestGrant {
		return newAclTestGrant(t, ruleId, cast.laptop, []string{aclTestDst(cast.phone) + ":tcp:22"}, []string{"dial"}, 0)
	}
	cases := []struct {
		name    string
		grant   *aclTestGrant
		spend   AclSpendCheck
		refusal error
	}{
		{name: "the requester's owner", grant: grant(selfRule).approve(t, cast.member, device, aclTestDecisionNotAfter)},
		{name: "a member the rule does not name", grant: grant(selfRule).approve(t, cast.strangerUser, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "two of the group", grant: grant(twoRule).approve(t, cast.owner, device, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "one of two", grant: grant(twoRule).approve(t, cast.owner, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "one member twice", grant: grant(twoRule).approve(t, cast.owner, device, aclTestDecisionNotAfter).approve(t, cast.owner, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "a channel the evidence leaves out", grant: grant(deviceOnly).approve(t, cast.member, harness, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "a channel the evidence lists", grant: grant(deviceOnly).approve(t, cast.member, device, aclTestDecisionNotAfter)},
		// a computer's own unlock stands for one approver, alone (owner decision 1151)
		{name: "an unlock under a list of the format's own", grant: grant(selfRule).approve(t, cast.member, ApprovalChannelUnlock, aclTestDecisionNotAfter)},
		{name: "an unlock the evidence leaves out", grant: grant(deviceOnly).approve(t, cast.member, ApprovalChannelUnlock, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an unlock as one of two", grant: grant(twoRule).approve(t, cast.owner, ApprovalChannelUnlock, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an unlock beside another's decision", grant: grant(selfRule).approve(t, cast.member, ApprovalChannelUnlock, aclTestDecisionNotAfter).approve(t, cast.owner, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an expired decision", grant: grant(selfRule).approve(t, cast.member, device, aclTestNow.Add(-2*time.Minute).UnixMilli()), refusal: ErrConfigAuthority},
		{name: "within the skew", grant: grant(selfRule).approve(t, cast.member, device, aclTestNow.Add(-30*time.Second).UnixMilli())},
		{name: "the spend check refuses", grant: grant(selfRule).approve(t, cast.member, device, aclTestDecisionNotAfter), spend: &aclTestSpendCheck{refused: map[Id]bool{cast.member: true}}, refusal: ErrConfigAuthority},
		{name: "no spend check installed", grant: grant(selfRule).approve(t, cast.member, device, aclTestDecisionNotAfter), spend: AclSpendCheckUnbuilt{}, refusal: ErrConfigRuleMissing},
	}
	for _, c := range cases {
		check := c.spend
		if check == nil {
			check = spend
		}
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, c.grant.activate(), cast.laptop), check)
		if c.refusal == nil && err != nil || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
	// nil spend check: the unbuilt one
	_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, grant(selfRule).approve(t, cast.member, device, aclTestDecisionNotAfter).activate(), cast.laptop), nil)
	if !errors.Is(err, ErrAclSpendCheckUnbuilt) {
		t.Errorf("a nil spend check: %v", err)
	}
}

// §8.6's admin clause: reach to another member's device needs an admin whatever the rule says, unless that member
// approves as autogroup:dst-owner (owner decision 180); a share always needs an admin.
func TestAclGrantActivateAdminClause(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	members := []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}
	dial := []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	selfRule := fixture.requestRule([]Id{member}, members, dial, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	dstOwnerRule := fixture.requestRule([]Id{member}, members, dial, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)}, 0)
	dstOwnerListen := fixture.requestRule([]Id{member}, members, []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL, protocol.AclAction_ACL_ACTION_LISTEN},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)}, 0)
	otherNetwork := NewId()
	shareRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{{NetworkId: otherNetwork.Bytes()}}, dial, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	state := fixture.state(t)
	spend := &aclTestSpendCheck{}
	reachStranger := func(ruleId []byte, allow ...string) *aclTestGrant {
		return newAclTestGrant(t, ruleId, cast.laptop, []string{aclTestDst(cast.stranger)}, allow, 0)
	}
	cases := []struct {
		name    string
		grant   *aclTestGrant
		refusal error
	}{
		{name: "the requester's owner alone, reaching another member", grant: reachStranger(selfRule, "dial").approve(t, cast.member, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the requester's owner and an admin", grant: reachStranger(selfRule, "dial").approve(t, cast.member, device, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "the touched member as dst-owner", grant: reachStranger(dstOwnerRule, "dial").approve(t, cast.strangerUser, device, aclTestDecisionNotAfter)},
		{name: "dst-owner for more than reach", grant: reachStranger(dstOwnerListen, "dial", "listen").approve(t, cast.strangerUser, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "a share by the owner alone", grant: newAclTestGrant(t, shareRule, cast.laptop, []string{"network:" + hex.EncodeToString(otherNetwork.Bytes())}, []string{"dial"}, 0).
			approve(t, cast.member, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "a share with an admin", grant: newAclTestGrant(t, shareRule, cast.laptop, []string{"network:" + hex.EncodeToString(otherNetwork.Bytes())}, []string{"dial"}, 0).
			approve(t, cast.member, device, aclTestDecisionNotAfter).approve(t, cast.owner, device, aclTestDecisionNotAfter)},
		{name: "the owner's own device, no admin", grant: newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"dial"}, 0).
			approve(t, cast.member, device, aclTestDecisionNotAfter)},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, c.grant.activate(), cast.laptop), spend)
		if c.refusal == nil && err != nil || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
}

// An Owner's or Admin's decision counts toward k only where the rule's approvers name it (the owner's answer to
// acl-m6-05-admin-alone-reach, QD-863): under the directory's rule, autogroup:dst-owner alone, an admin's lone decision
// activates no reach to a worker another member sponsors or to that member's device, and the sponsor's does; under a
// rule naming autogroup:admin, or a group the admin is in, the admin's counts; and where autogroup:dst-owner finds no
// standing sponsor it resolves to autogroup:admin, whose decision then counts (D-ACL-23). An admin's decision that
// only meets the clause never makes up k.
func TestAclGrantActivateAdminCountsWhereNamed(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	tagId := fixture.tag(cast.strangerUser)
	worker := fixture.agent(cast.strangerUser, tagId)
	orphanWorker := fixture.agent(cast.strangerUser, tagId)
	delete(fixture.view.sponsors, orphanWorker)
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	dstOwner := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)
	adminAtom := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN)
	targets := []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER), aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED)}
	dial := []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	// the directory's rule, as Team's starting document compiles it
	directoryRule := fixture.requestRule([]Id{member}, targets, dial, []Id{dstOwner}, 1, device, presence)
	adminRule := fixture.requestRule([]Id{member}, targets, dial, []Id{adminAtom}, 1, device, presence)
	groupRule := fixture.requestRule([]Id{member}, targets, dial, []Id{fixture.group(cast.admin)}, 1, device, presence)
	dstOwnerTwo := fixture.requestRule([]Id{member}, targets, dial, []Id{dstOwner}, 2, device, presence)
	dstOwnerAndAdmin := fixture.requestRule([]Id{member}, targets, dial, []Id{dstOwner, adminAtom}, 2, device, presence)
	state := fixture.state(t)
	spend := &aclTestSpendCheck{}
	reach := func(ruleId []byte, destination Id) *aclTestGrant {
		return newAclTestGrant(t, ruleId, cast.laptop, []string{aclTestDst(destination)}, []string{"dial"}, 0)
	}
	cases := []struct {
		name    string
		grant   *aclTestGrant
		refusal error
	}{
		{name: "an admin alone for a sponsored worker under the directory's rule", grant: reach(directoryRule, worker).approve(t, cast.admin, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the owner alone for a sponsored worker under the directory's rule", grant: reach(directoryRule, worker).approve(t, cast.owner, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the owner and an admin for a sponsored worker under the directory's rule", grant: reach(directoryRule, worker).
			approve(t, cast.owner, device, aclTestDecisionNotAfter).approve(t, cast.admin, presence, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an admin alone for another member's device under the directory's rule", grant: reach(directoryRule, cast.stranger).approve(t, cast.admin, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the sponsor for its worker", grant: reach(directoryRule, worker).approve(t, cast.strangerUser, device, aclTestDecisionNotAfter)},
		{name: "the sponsor's presence for its worker", grant: reach(directoryRule, worker).approve(t, cast.strangerUser, presence, aclTestDecisionNotAfter)},
		{name: "the sponsor and an admin for its worker", grant: reach(directoryRule, worker).
			approve(t, cast.admin, device, aclTestDecisionNotAfter).approve(t, cast.strangerUser, device, aclTestDecisionNotAfter)},
		{name: "an admin under a rule naming autogroup:admin", grant: reach(adminRule, worker).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "the owner under a rule naming autogroup:admin", grant: reach(adminRule, worker).approve(t, cast.owner, device, aclTestDecisionNotAfter)},
		{name: "the sponsor under a rule naming autogroup:admin alone", grant: reach(adminRule, worker).approve(t, cast.strangerUser, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an admin under a rule naming its group", grant: reach(groupRule, worker).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "the owner under a rule naming a group it is not in", grant: reach(groupRule, worker).approve(t, cast.owner, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "an admin for a worker whose sponsor is gone", grant: reach(directoryRule, orphanWorker).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "the owner for a worker whose sponsor is gone", grant: reach(directoryRule, orphanWorker).approve(t, cast.owner, device, aclTestDecisionNotAfter)},
		{name: "its former sponsor for a worker whose sponsor is gone", grant: reach(directoryRule, orphanWorker).approve(t, cast.strangerUser, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the sponsor and an admin where dst-owner needs two", grant: reach(dstOwnerTwo, worker).
			approve(t, cast.strangerUser, device, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter), refusal: ErrConfigAuthority},
		{name: "the sponsor and an admin where dst-owner and autogroup:admin need two", grant: reach(dstOwnerAndAdmin, worker).
			approve(t, cast.strangerUser, device, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
		{name: "two admins where dst-owner and autogroup:admin need two", grant: reach(dstOwnerAndAdmin, worker).
			approve(t, cast.owner, device, aclTestDecisionNotAfter).approve(t, cast.admin, device, aclTestDecisionNotAfter)},
	}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, c.grant.activate(), cast.laptop), spend)
		if c.refusal == nil && err != nil || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}

	// an admin's decision that only meets the clause is held to the spend check as a counted one is: refused there, it
	// meets nothing, so the requester's owner alone reaches no other member's device
	selfRuleFixture := newAclStatementCast()
	selfRule := selfRuleFixture.fixture.requestRule([]Id{member}, []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}, dial,
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	selfState := selfRuleFixture.fixture.state(t)
	clause := func() *aclTestGrant {
		return newAclTestGrant(t, selfRule, selfRuleFixture.laptop, []string{aclTestDst(selfRuleFixture.stranger)}, []string{"dial"}, 0).
			approve(t, selfRuleFixture.member, device, aclTestDecisionNotAfter).approve(t, selfRuleFixture.admin, device, aclTestDecisionNotAfter)
	}
	if _, err := selfState.CheckStatement(selfRuleFixture.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, clause().activate(), selfRuleFixture.laptop), spend); err != nil {
		t.Errorf("the requester's owner and an admin under autogroup:self: %v", err)
	}
	refuseAdmin := &aclTestSpendCheck{refused: map[Id]bool{selfRuleFixture.admin: true}}
	if _, err := selfState.CheckStatement(selfRuleFixture.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, clause().activate(), selfRuleFixture.laptop), refuseAdmin); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("an admin's clause decision the spend check refuses: %v", err)
	}
}

// The match checks and the action's own: every decision approves this action for this requester under one approval,
// the grant_id is the one it fixes, the action keeps to its kind's server fields, the signer stands, and the rule
// takes the grant.
func TestAclGrantActivateMatch(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	selfRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	state := fixture.state(t)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	valid := func() *aclTestGrant {
		return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"dial"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter)
	}
	cases := []struct {
		name     string
		activate func() *protocol.GrantActivate
		signer   Id
		refusal  error
	}{
		{name: "valid", activate: func() *protocol.GrantActivate { return valid().activate() }, signer: cast.laptop},
		{name: "filed by another admitted sidecar", activate: func() *protocol.GrantActivate { return valid().activate() }, signer: cast.agent},
		{name: "filed by a read_only device", activate: func() *protocol.GrantActivate { return valid().activate() }, signer: cast.pageWorker, refusal: ErrConfigReadOnly},
		{name: "another grant_id", activate: func() *protocol.GrantActivate {
			activate := valid().activate()
			activate.GrantId = bytes.Repeat([]byte{1}, 32)
			return activate
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "a decision for another action", activate: func() *protocol.GrantActivate {
			grant := valid()
			other := newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.revoked)}, []string{"dial"}, 0)
			other.approvalId, other.requestSha = grant.approvalId, grant.requestSha
			grant.decisions = append(grant.decisions, other.approve(t, cast.owner, device, aclTestDecisionNotAfter).decisions...)
			return grant.activate()
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "a decision for another requester", activate: func() *protocol.GrantActivate {
			grant := valid()
			grant.subject = cast.phone
			grant.approve(t, cast.owner, device, aclTestDecisionNotAfter)
			grant.subject = cast.laptop
			return grant.activate()
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "decisions of two approvals", activate: func() *protocol.GrantActivate {
			grant := valid()
			grant.approvalId = NewId()
			grant.approve(t, cast.owner, device, aclTestDecisionNotAfter)
			return grant.activate()
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "no decision", activate: func() *protocol.GrantActivate {
			activate := valid().activate()
			activate.Decisions = nil
			return activate
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "a denial", activate: func() *protocol.GrantActivate {
			grant := valid()
			body := &protocol.ApprovalDecision{}
			if err := proto.Unmarshal(grant.decisions[0].GetBody(), body); err != nil {
				t.Fatal(err)
			}
			body.Decision = uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
			grant.decisions[0].Body = testConfigMarshal(t, body)
			return grant.activate()
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "a field off the kind's server row", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.Preview = "a preview no server sees"
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrConfigRule},
		{name: "a destination the rule does not take", activate: func() *protocol.GrantActivate {
			return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.stranger)}, []string{"dial"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrConfigAuthority},
		{name: "an action the rule does not take", activate: func() *protocol.GrantActivate {
			return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"route"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrConfigAuthority},
		{name: "another kind's action the rule does not take", activate: func() *protocol.GrantActivate {
			return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone)}, []string{"listen"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrConfigAuthority},
		{name: "a port sealed with its sidecar in the clear", activate: func() *protocol.GrantActivate {
			return newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone) + ":tcp:22"}, []string{"dial"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop},
		// QD-740: a dial or route grant shows a verifier no prefix and no port, and is a forward's at version 4 alone
		{name: "a prefix sealed and no destination in the clear", activate: func() *protocol.GrantActivate {
			return newAclTestGrant(t, selfRule, cast.laptop, []string{"ip:10.0.0.0/8"}, []string{"route"}, 0).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrAclGrantFieldInvalid},
		{name: "a prefix in the clear grant_dst", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.GrantDst = append(action.GrantDst, "ip:10.0.0.0/8")
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "a port in the clear grant_dst", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.GrantDst = []string{aclTestDst(cast.phone) + ":tcp:22"}
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "a forward with no sealed_detail", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.SealedDetail = nil
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "a forward whose sealed_detail is no sealed body", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.SealedDetail = testConfigMarshal(t, &protocol.CanonicalActionDetail{TargetPort: aclTestForwardPort})
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "a forward at version 1, its port in the clear", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.Version = 1
				action.SealedDetail = nil
				action.GrantDst = []string{aclTestDst(cast.phone) + ":tcp:22"}
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "a forward at version 1 with no port", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.Version = 1
				action.SealedDetail = nil
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
		{name: "another kind's grant naming a port in the clear", activate: func() *protocol.GrantActivate {
			return valid().rewrite(t, func(action *protocol.CanonicalAction) {
				action.Kind = uint32(protocol.SidecarActionKind_SIDECAR_ACTION_KIND_LISTEN)
				action.Version = 1
				action.SealedDetail = nil
				action.GrantDst = []string{aclTestDst(cast.phone) + ":tcp:22"}
			}).approve(t, cast.member, device, aclTestDecisionNotAfter).activate()
		}, signer: cast.laptop, refusal: ErrCanonicalActionInvalid},
	}
	spend := &aclTestSpendCheck{}
	for _, c := range cases {
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, c.activate(), c.signer), spend)
		if c.refusal == nil && err != nil || c.refusal != nil && !errors.Is(err, c.refusal) {
			t.Errorf("%s: %v, want %v", c.name, err, c.refusal)
		}
	}
}

// An activated grant folds to a rule from its subject's atom to its destinations, its expiry the rule's lifetime, its
// grant_id spent until its decisions' latest not_after plus the skew; and its replay is refused while it stands,
// after it expires and after a GrantRevoke, a re-signed one under a fresh header included.
func TestAclGrantActivateFoldsAndRefusesReplays(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	selfRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	state := fixture.state(t)
	spend := &aclTestSpendCheck{}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	grant := newAclTestGrant(t, selfRule, cast.laptop, []string{aclTestDst(cast.phone) + ":tcp:22"}, []string{"dial"}, 0).
		approve(t, cast.member, device, aclTestDecisionNotAfter).approve(t, cast.owner, device, aclTestDecisionNotAfter+5000)
	if reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.phone), aclTestNow); reach.Allowed {
		t.Fatal("reach before the grant")
	}
	activate := grant.activate()
	if bytes.Contains(activate.GetCanonicalAction(), []byte(":tcp:")) {
		t.Fatal("the GrantActivate shows its port in the clear")
	}
	statement := fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, cast.laptop)
	verdict, err := state.CheckStatement(statement, spend)
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(testConfigMarshal(t, rows), []byte(":tcp:")) {
		t.Fatal("the rows hold the grant's port")
	}
	fixture.rows = rows
	state = fixture.state(t)
	reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.phone), aclTestNow)
	if !reach.Allowed || !bytes.Equal(reach.Rule.GetRuleId(), activate.GetGrantId()) || !bytes.Equal(reach.Rule.GetSourceRuleId(), selfRule) ||
		reach.Rule.GetExpires() != aclTestNow.UnixMilli()+aclRequestDefaultExpiryMs {
		t.Fatalf("the activated grant: %+v", reach)
	}
	if !reach.Rule.GetPortsLimited() {
		t.Error("the grant's port did not fold as ports_limited")
	}
	if spent := state.spentGrant(activate.GetGrantId()); spent.GetRetainUntilMs() != aclTestDecisionNotAfter+5000+aclDecisionSkewMs {
		t.Errorf("retain_until_ms %d", spent.GetRetainUntilMs())
	}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, cast.laptop), spend); !errors.Is(err, ErrConfigReplay) {
		t.Errorf("a replay while it stands: %v", err)
	}
	expired := fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, cast.laptop)
	expired.TimeMs = aclTestNow.UnixMilli() + 2*aclRequestDefaultExpiryMs
	if _, err := state.CheckStatement(expired, spend); !errors.Is(err, ErrConfigReplay) {
		t.Errorf("a replay after its expiry: %v", err)
	}
	revoke := fixture.statement(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: activate.GetGrantId()}, cast.laptop)
	state, _ = fixture.apply(t, state, revoke)
	if reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.phone), aclTestNow); reach.Allowed {
		t.Error("the revoked grant reaches")
	}
	if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, cast.laptop), spend); !errors.Is(err, ErrConfigReplay) {
		t.Errorf("a replay after its revoke: %v", err)
	}
}

// A network whose log runs §16.6's spend check as the test's, and a requests rule and atom in its acl rows by a base.
func newAclTestGrantNet(t *testing.T, request *protocol.AclRequestRule) *testConfigNet {
	net := newTestConfigNet(t)
	settings := testConfigLogSettings()
	settings.AclSpendCheck = &aclTestSpendCheck{}
	log, err := NewConfigLog(settings, net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	for _, entryBytes := range net.entries {
		if _, err := log.Apply(entryBytes, net.source); err != nil {
			t.Fatal(err)
		}
	}
	net.log = log
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = append(rows.Requests, request)
	})
	return net
}

// A base at the tip folding everything, its acl rows edited.
func (self *testConfigNet) withAclRows(edit func(rows *protocol.AclRows)) {
	self.t.Helper()
	state := self.log.State()
	rows := state.Rows()
	aclRows := &protocol.AclRows{}
	if state.aclRows != nil {
		aclRows = proto.Clone(state.aclRows).(*protocol.AclRows)
	}
	edit(aclRows)
	rows.Acl = testConfigCompiledAcl(self.t, aclRows)
	if verdict := self.pushBase(self.owner, rows, self.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
}

// FS-14's GrantActivate case through TEAM's log: a grant activated under a requests rule ends at the base whose config
// head deleted that rule, for this reader and for one that re-applies the activation over that base.
func TestAclGrantEndsWithItsRequestsRuleAtABase(t *testing.T) {
	requestId := testConfigId("fs-14 requests rule").Bytes()
	request := &protocol.AclRequestRule{
		RuleId:        requestId,
		SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:       []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)},
		Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
		ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()},
	}
	net := newAclTestGrantNet(t, request)
	phone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	grant := newAclTestGrant(t, requestId, net.owner.sidecarId, []string{aclTestDst(phone.sidecarId)}, []string{"dial"}, 0).
		approve(t, net.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, net.timeMs+60*60*1000)
	activate := grant.activate()
	activate.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate)
	reaches := func(state *ConfigState) bool {
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		return acl.Reach(AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(phone.sidecarId), time.UnixMilli(net.timeMs)).Allowed
	}
	if !reaches(net.log.State()) {
		t.Fatal("the activated grant does not reach")
	}

	// a base that folds the activation but whose head deleted the requests rule ends the grant there
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = nil
	})
	if reaches(net.log.State()) {
		t.Error("the grant outlived its requests rule at the base")
	}

	// a base below the activation re-applies it over rows without the rule, and it folds no rule, only its grant_id
	// spent (config_base_test.go's TestReapplyEndsAGrantWhoseRequestsRuleIsGoneAndKeepsItSpent)
	other := newAclTestGrantNet(t, request)
	other.admitDevice(other.owner, phone, 0)
	second := newAclTestGrant(t, requestId, other.owner.sidecarId, []string{aclTestDst(phone.sidecarId)}, []string{"dial"}, 0).
		approve(t, other.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, other.timeMs+60*60*1000)
	secondActivate := second.activate()
	secondActivate.Header = other.header()
	activatedAt := other.mustPost(other.owner, bridge.SignedType_SIGNED_GRANT_ACTIVATE, secondActivate).Pin.GetVersion()
	folded := other.statesAt[activatedAt-1]
	rows := folded.Rows()
	aclRows := proto.Clone(folded.aclRows).(*protocol.AclRows)
	aclRows.Requests = nil
	rows.Acl = testConfigMarshal(t, aclRows)
	if verdict := other.pushBase(other.owner, rows, activatedAt-1, folded.Base().GetConfigVersion()+1, folded.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state := other.log.State()
	if reaches(state) || 0 < len(state.aclRows.GetRules()) {
		t.Errorf("the re-applied activation folded %d rules", len(state.aclRows.GetRules()))
	}
	if kept := other.log.keptEntry(activatedAt); kept == nil || !kept.verdict.Accepted() {
		t.Error("the activation's own verdict changed at the base")
	}
}

// A requested publish of host's tls/443 name at version 6 (QD-1510), under the requests rule ruleId, for subject.
func aclTestSignInPublishAction(ruleId []byte, subject Id, host string, audience protocol.AclAudience, openRoutes bool,
	visitorPays protocol.AclVisitorPays) *protocol.CanonicalAction {
	return &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Version: canonicalActionVersionTlsSignIn, Host: host, Port: 443,
		Audience: uint32(audience), AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP), RuleId: ruleId,
		Subject: subject.Bytes(), GrantDst: []string{"dns:" + host, "sock:tls/443/" + host}, GrantAllow: []string{"publish", "listen"},
		OpenRoutes: openRoutes, VisitorPays: uint32(visitorPays),
	}
}

// A requested version-6 publish of club's tls/443 name, invited, open routes as given and visitors paying, activated
// on the requester's owner's approval and folded into the cast's rows: the rows and the grant's id.
func aclTestSignInPublishFold(t *testing.T, cast *aclStatementCast, openRoutes bool) (*protocol.AclRows, []byte) {
	t.Helper()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	publishRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{{PublicName: "club"}, {PublicName: "tls/443/club"}},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	state := fixture.state(t)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	action := aclTestSignInPublishAction(publishRule, cast.laptop, "club", protocol.AclAudience_ACL_AUDIENCE_INVITED, openRoutes,
		protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED)
	grant := newAclTestGrantOf(testConfigMarshal(t, action), cast.laptop).approve(t, cast.member, device, aclTestDecisionNotAfter)
	if openRoutes {
		// open routes are an admin's to approve (QD-1506)
		grant.approve(t, cast.admin, device, aclTestDecisionNotAfter)
	}
	activate := grant.activate()
	statement := fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, cast.laptop)
	verdict, err := state.CheckStatement(statement, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	return rows, activate.GetGrantId()
}

// The fold of a version-6 publish's GrantActivate copies its open routes and visitors-pay mode into its rule, fields 13
// and 14, beside the audience and mode (acl_grant.go's fold; QD-1510).
func TestAclGrantActivateFoldsTheSignInFields(t *testing.T) {
	for _, openRoutes := range []bool{false, true} {
		cast := newAclStatementCast()
		rows, grantId := aclTestSignInPublishFold(t, cast, openRoutes)
		index := slices.IndexFunc(rows.GetRules(), func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), grantId) })
		if index < 0 {
			t.Fatal("the activated grant folded no rule")
		}
		rule := rows.GetRules()[index]
		if rule.GetAudience() != protocol.AclAudience_ACL_AUDIENCE_INVITED || rule.GetAppMode() != protocol.AclAppMode_ACL_APP_MODE_HTTP ||
			rule.GetOpenRoutes() != openRoutes || rule.GetVisitorPays() != protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED {
			t.Errorf("the folded rule, open routes %t: %v", openRoutes, rule)
		}
	}

	// a publish that sets neither folds 13 and 14 empty, as one stored before them does
	cast := newAclStatementCast()
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	publishRule := cast.fixture.requestRule([]Id{member}, []*protocol.AclTarget{{PublicName: "club"}, {PublicName: "tls/443/club"}},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	plain := aclTestSignInPublishAction(publishRule, cast.laptop, "club", protocol.AclAudience_ACL_AUDIENCE_MEMBERS, false,
		protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED)
	plain.Version = 1
	body, err := aclParseGrantActivate(newAclTestGrantOf(testConfigMarshal(t, plain), cast.laptop).approve(t, cast.member, device, aclTestDecisionNotAfter).activate())
	if err != nil {
		t.Fatal(err)
	}
	fold, err := aclGrantFoldOf(body, aclTestDecisionNotAfter)
	if err != nil || fold.rule.GetOpenRoutes() || fold.rule.GetVisitorPays() != protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED {
		t.Errorf("a version-1 publish folds as %v (%v)", fold.rule, err)
	}
}

// §8.6's admin clause for a publish (the owner's answer to tls-signin-plan-open-publish-approval, QD-1506): accounts,
// and any publish with open routes, are admin-only as public is, and invited stays as members, approved by the
// requester's owner alone. Judged both where the log activates the grant and by grantTouches directly.
func TestAclGrantActivateSignInPublishesNeedAnAdminWhereAnyoneMayReach(t *testing.T) {
	cast := newAclStatementCast()
	fixture := cast.fixture
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	publishRule := fixture.requestRule([]Id{member}, []*protocol.AclTarget{{PublicName: "shop"}, {PublicName: "tls/443/shop"}},
		[]protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	state := fixture.state(t)
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	members, invited := protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_INVITED
	accounts, public := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_PUBLIC
	ask := protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
	off := protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED
	cases := []struct {
		name        string
		audience    protocol.AclAudience
		openRoutes  bool
		visitorPays protocol.AclVisitorPays
		adminOnly   bool
	}{
		{name: "invited, visitors paying", audience: invited, visitorPays: ask},
		{name: "members, visitors paying", audience: members, visitorPays: ask},
		{name: "accounts", audience: accounts, visitorPays: ask, adminOnly: true},
		{name: "members with open routes", audience: members, openRoutes: true, adminOnly: true},
		{name: "invited with open routes", audience: invited, openRoutes: true, visitorPays: ask, adminOnly: true},
		{name: "public", audience: public, visitorPays: off, adminOnly: true},
	}
	for _, c := range cases {
		action := aclTestSignInPublishAction(publishRule, cast.laptop, "shop", c.audience, c.openRoutes, c.visitorPays)
		if !c.openRoutes && c.visitorPays == off {
			// a publish setting neither keeps its version
			action.Version = 1
		}
		actionBytes := testConfigMarshal(t, action)
		ownerAlone := newAclTestGrantOf(actionBytes, cast.laptop).approve(t, cast.member, device, aclTestDecisionNotAfter)
		_, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, ownerAlone.activate(), cast.laptop), &aclTestSpendCheck{})
		if c.adminOnly != errors.Is(err, ErrConfigAuthority) || (!c.adminOnly && err != nil) {
			t.Errorf("%s, approved by the requester's owner alone: %v", c.name, err)
		}
		withAdmin := newAclTestGrantOf(actionBytes, cast.laptop).approve(t, cast.member, device, aclTestDecisionNotAfter).
			approve(t, cast.admin, device, aclTestDecisionNotAfter)
		if _, err := state.CheckStatement(fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, withAdmin.activate(), cast.laptop), &aclTestSpendCheck{}); err != nil {
			t.Errorf("%s, with an admin's approval: %v", c.name, err)
		}
		parsed, err := ParseAclGrantAction(action)
		if err != nil {
			t.Fatal(err)
		}
		if adminOnly, touched := state.grantTouches(parsed, action, aclTestNow.UnixMilli()); adminOnly != c.adminOnly || len(touched) != 0 {
			t.Errorf("%s: grantTouches answers admin-only %t, touching %v", c.name, adminOnly, touched)
		}
	}
	// an audience this build does not name reaches anyone, the closed direction
	if !aclPublishReachesAnyone(protocol.AclAudience(9), false) || aclPublishReachesAnyone(protocol.AclAudience_ACL_AUDIENCE_LINK, false) ||
		aclPublishReachesAnyone(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, false) {
		t.Error("aclPublishReachesAnyone reads an audience wrong")
	}
}
