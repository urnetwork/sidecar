//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person's request for one agent on another's device: at the prompt level with a limit of 2.50 dollars, or to look.
func testAgentRequestAction(subject Id, target Id, agentId Id, level protocol.AclAgentLevel) *protocol.CanonicalAction {
	action := &protocol.CanonicalAction{
		Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionAgentRequest, Subject: subject.Bytes(),
		GrantDst: []string{aclTestDst(target)}, GrantAllow: []string{"ssh"}, RuleId: NewId().Bytes(), ExpiresMillis: aclTestDecisionNotAfter,
		AgentId: agentId.Bytes(), AgentLevel: uint32(level),
	}
	if level == protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT {
		action.SpendLimitNanoUsd = 2_500_000_000
	}
	return action
}

var testAgentLevels = []protocol.AclAgentLevel{protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK, protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT}

// Version 10 holds one agent, one level and its limit, and nothing it can't: whoever builds or reads anything else
// refuses it, and so does a build from before it.
func TestAgentRequestStrictVersion(t *testing.T) {
	subject, target := NewId(), NewId()
	look, prompt := testAgentLevels[0], testAgentLevels[1]
	for _, level := range testAgentLevels {
		action := testAgentRequestAction(subject, target, NewId(), level)
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseStoredCanonicalAction(stored.Bytes); err != nil {
			t.Fatal(err)
		}
		if err := CheckCanonicalActionForServer(stored); err != nil {
			t.Errorf("a server refuses level %d: %v", level, err)
		}
		if aclHarnessGrantAction(stored.Action) {
			t.Errorf("level %d reads as a request for every agent there", level)
		}
		if _, err := parseStoredCanonicalAction(stored.Bytes, func(version uint32) bool { return version < 10 }); !errors.Is(err, ErrCanonicalActionVersionUnknown) {
			t.Errorf("a reader from before version 10 says %v of level %d", err, level)
		}
		if _, err := ParseStoredCanonicalAction(append(bytes.Clone(stored.Bytes), 0x60, 10)); err == nil {
			t.Error("a repeated version passed")
		}
		// the version may be left to the builder, which reads it from the agent
		unversioned := proto.Clone(action).(*protocol.CanonicalAction)
		unversioned.Version = 0
		if built, err := NewCanonicalAction(unversioned); err != nil || !bytes.Equal(built.Bytes, stored.Bytes) {
			t.Errorf("level %d without a version: %v", level, err)
		}
		for name, change := range map[string]func(*protocol.CanonicalAction){
			"version 8":                  func(a *protocol.CanonicalAction) { a.Version = 8 },
			"version 7":                  func(a *protocol.CanonicalAction) { a.Version = 7 },
			"version 3":                  func(a *protocol.CanonicalAction) { a.Version = 3 },
			"version 1":                  func(a *protocol.CanonicalAction) { a.Version = 1 },
			"another kind":               func(a *protocol.CanonicalAction) { a.Kind = uint32(SidecarActionListen) },
			"a template":                 func(a *protocol.CanonicalAction) { a.Scope = true },
			"no agent":                   func(a *protocol.CanonicalAction) { a.AgentId = nil },
			"the zero agent":             func(a *protocol.CanonicalAction) { a.AgentId = make([]byte, 16) },
			"half an agent":              func(a *protocol.CanonicalAction) { a.AgentId = a.AgentId[:8] },
			"two agents":                 func(a *protocol.CanonicalAction) { a.AgentId = append(bytes.Clone(a.AgentId), NewId().Bytes()...) },
			"no level":                   func(a *protocol.CanonicalAction) { a.AgentLevel = 0 },
			"a level nobody named":       func(a *protocol.CanonicalAction) { a.AgentLevel = 3 },
			"a level past the enum":      func(a *protocol.CanonicalAction) { a.AgentLevel = math.MaxUint32 },
			"looking with a limit":       func(a *protocol.CanonicalAction) { a.AgentLevel, a.SpendLimitNanoUsd = uint32(look), 1 },
			"prompting without a limit":  func(a *protocol.CanonicalAction) { a.AgentLevel, a.SpendLimitNanoUsd = uint32(prompt), 0 },
			"a limit past an amount":     func(a *protocol.CanonicalAction) { a.AgentLevel, a.SpendLimitNanoUsd = uint32(prompt), math.MaxInt64+1 },
			"a shell and a port":         func(a *protocol.CanonicalAction) { a.GrantAllow = []string{"ssh", "dial"} },
			"another right":              func(a *protocol.CanonicalAction) { a.GrantAllow = []string{"dial"} },
			"a port":                     func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(target) + ":tcp:22"} },
			"two devices":                func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(target), aclTestDst(NewId())} },
			"the requester's own device": func(a *protocol.CanonicalAction) { a.GrantDst = []string{aclTestDst(subject)} },
			"no end":                     func(a *protocol.CanonicalAction) { a.ExpiresMillis = 0 },
			"no requester":               func(a *protocol.CanonicalAction) { a.Subject = nil },
			"no rule":                    func(a *protocol.CanonicalAction) { a.RuleId = nil },
			"a sealed detail":            func(a *protocol.CanonicalAction) { a.SealedDetail = []byte{1} },
			"another network":            func(a *protocol.CanonicalAction) { a.ShareNetworkId = NewId().Bytes() },
		} {
			changed := proto.Clone(action).(*protocol.CanonicalAction)
			change(changed)
			if _, err := NewCanonicalAction(changed); err == nil {
				t.Errorf("built %s at level %d", name, level)
			}
			if _, err := ParseStoredCanonicalAction(testConfigMarshal(t, changed)); err == nil {
				t.Errorf("read %s at level %d", name, level)
			}
		}
	}
}

// Version 8 stays what it was: with one of the new fields it is no request at all, never one for every agent there.
func TestAgentRequestLeavesVersionEight(t *testing.T) {
	older := testAgentRequestAction(NewId(), NewId(), NewId(), testAgentLevels[0])
	older.Version, older.AgentId, older.AgentLevel = canonicalActionVersionHarnessGrant, nil, 0
	stored, err := NewCanonicalAction(older)
	if err != nil || !aclHarnessGrantAction(stored.Action) || aclAgentRequestTerms(stored.Action) != nil {
		t.Fatalf("version 8: %v", err)
	}
	for name, change := range map[string]func(*protocol.CanonicalAction){
		"an agent": func(a *protocol.CanonicalAction) { a.AgentId = NewId().Bytes() },
		"a level":  func(a *protocol.CanonicalAction) { a.AgentLevel = 1 },
		"a limit":  func(a *protocol.CanonicalAction) { a.SpendLimitNanoUsd = 1 },
	} {
		changed := proto.Clone(older).(*protocol.CanonicalAction)
		change(changed)
		if _, err := ParseStoredCanonicalAction(testConfigMarshal(t, changed)); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("version 8 with %s: %v", name, err)
		}
	}
}

// Only the device that asks may name itself, and only for its person: a request that a run or an agent files is refused.
func TestAgentRequestIsAPersons(t *testing.T) {
	subject := NewId()
	stored, err := NewCanonicalAction(testAgentRequestAction(subject, NewId(), NewId(), testAgentLevels[1]))
	if err != nil {
		t.Fatal(err)
	}
	for name, each := range map[string]struct {
		change  func(*protocol.ApprovalRequest)
		refused bool
	}{
		"a person's":         {change: func(*protocol.ApprovalRequest) {}},
		"a run's":            {change: func(r *protocol.ApprovalRequest) { r.RunId = NewId().Bytes() }, refused: true},
		"an agent's":         {change: func(r *protocol.ApprovalRequest) { r.AgentId = NewId().Bytes() }, refused: true},
		"another device's":   {change: func(r *protocol.ApprovalRequest) { r.RequesterSidecarId = NewId().Bytes() }, refused: true},
		"asked for two uses": {change: func(r *protocol.ApprovalRequest) { r.Version, r.Uses = 2, 2 }, refused: true},
	} {
		request := testRecordRequest(t, stored.Bytes)
		request.RunId, request.AgentId, request.RequesterSidecarId = nil, nil, subject.Bytes()
		each.change(request)
		if _, err := ParseStoredApprovalRequest(testRecordStored(t, request)); (err != nil) != each.refused {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Whom a decision may come from: a person's device or their presence, once. Every other channel spends nothing.
func TestAgentRequestTakesAPersonsDecisionAlone(t *testing.T) {
	stored, err := NewCanonicalAction(testAgentRequestAction(NewId(), NewId(), NewId(), testAgentLevels[0]))
	if err != nil {
		t.Fatal(err)
	}
	for channel := range protocol.ApprovalChannel_name {
		person := protocol.ApprovalChannel(channel) == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE ||
			protocol.ApprovalChannel(channel) == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
		for _, uses := range []uint32{1, 2} {
			body := &protocol.ApprovalDecision{Channel: uint32(channel), Uses: uses}
			if got := harnessGrantDecision(body); got != (person && uses == 1) {
				t.Errorf("channel %d with %d uses: %v", channel, uses, got)
			}
			if person && uses == 1 {
				continue
			}
			refusal := spendUnderRuleWithBasis(&StoredApprovalDecision{Decision: body}, nil, stored, nil, nil)
			if refusal == nil || refusal.Code != SpendRefusalEvidence {
				t.Errorf("channel %d with %d uses spends: %+v", channel, uses, refusal)
			}
		}
	}
}

// What the owner reads: which agent on which device, what the other may do with it, until when and for how much, and
// never that every agent there is meant.
func TestAgentRequestSaysWhatItGives(t *testing.T) {
	subject, target, agentId := NewId(), NewId(), NewId()
	for _, each := range []struct {
		level   protocol.AclAgentLevel
		note    string
		meaning []string
		lines   []string
		// the limit as the terminal writes it
		limit string
	}{
		{level: testAgentLevels[0], note: ApprovalNoteDoesSeeAgent, meaning: []string{"works or waits", "nothing of what it works on"},
			lines: []string{"allows | word may_see_agent"}},
		{level: testAgentLevels[1], note: ApprovalNoteDoesPromptAgent, meaning: []string{"prompt, steer and stop", "$2.50", "no plan of yours", "cannot reach another agent",
			"only once you have read and sent it", "Files changed for them stay and may be run later", "reads it at your next prompt"},
			lines: []string{"allows | word may_prompt_agent", "spend_limit | amount 2500000000USD"}, limit: "$2.50 (2500000000 nano-USD)"},
	} {
		stored, err := NewCanonicalAction(testAgentRequestAction(subject, target, agentId, each.level))
		if err != nil {
			t.Fatal(err)
		}
		requested := testRecordRequest(t, stored.Bytes)
		requested.RunId, requested.AgentId, requested.RequesterSidecarId = nil, nil, subject.Bytes()
		request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
		if err != nil {
			t.Fatal(err)
		}
		render := RenderApprovalRequestDetail(request, nil)
		page := render.Page()
		if !render.Whole() || !page.Finished {
			t.Errorf("level %d: whole %v, finished %v", each.level, render.Whole(), page.Finished)
		}
		for _, want := range append([]string{agentId.String(), aclTestDst(target), "until"}, each.meaning...) {
			if !strings.Contains(render.Meaning, want) {
				t.Errorf("level %d does not say %q: %s", each.level, want, render.Meaning)
			}
		}
		if len(page.Meanings) != 1 || page.Meanings[0].Id != each.note || page.Meanings[0].Text == "" {
			t.Errorf("level %d means %+v", each.level, page.Meanings)
		}
		got := []string{}
		for _, line := range page.Lines {
			got = append(got, testApprovalLineText(line))
		}
		for _, want := range append([]string{"agent | code " + hex.EncodeToString(agentId.Bytes()), "reaches | device " + target.String(), "connects_from | device " + subject.String()}, each.lines...) {
			if !slices.Contains(got, want) {
				t.Errorf("level %d has no line %q:\n%s", each.level, want, strings.Join(got, "\n"))
			}
		}
		if slices.ContainsFunc(got, func(line string) bool { return strings.Contains(line, ApprovalWordMayRunHere) }) {
			t.Errorf("level %d says every agent there:\n%s", each.level, strings.Join(got, "\n"))
		}
		for _, field := range render.Fields {
			if field.Name == "spend_limit_nano_usd" && field.Value != each.limit {
				t.Errorf("level %d: the limit reads %q, not %q", each.level, field.Value, each.limit)
			}
			if !slices.ContainsFunc(page.Lines, func(line *ApprovalLine) bool { return line.Name == field.Name }) && !testApprovalFieldMeant(page, field.Name) && field.Name != "uses" {
				t.Errorf("level %d: %s stands in the text alone", each.level, field.Name)
			}
		}
	}
}

// A network with a device of a member that others may ask for, its agent_requests feature on or off.
func newTestAgentRequestNet(t *testing.T, on bool) *testEnclaveNet {
	t.Helper()
	testAgentRequestsImplemented(t)
	net := newTestEnclaveNet(t)
	if on {
		testAgentRequestsOn(t, net)
	}
	if net.log.State().AuthFeatureOn(AuthFeatureAgentRequests) != on {
		t.Fatalf("the feature is on: %v", !on)
	}
	return net
}

// A build that implements the feature, until the test ends.
func testAgentRequestsImplemented(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureAgentRequests != 0 {
		// an earlier round of the same test
		return
	}
	saved := authFeatureRegistrations
	t.Cleanup(func() { authFeatureRegistrations = saved })
	authFeatureRegistrations = slices.Clone(saved)
	registerAuthFeature(AuthFeatureAgentRequests, nil)
}

// The base of net's owner that turns the feature on, its second.
func testAgentRequestsOn(t *testing.T, net *testEnclaveNet) {
	t.Helper()
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(3))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves | AuthFeatureAgentRequests)}
	if verdict := net.fold(net.owner, net.n, 3); !verdict.Accepted() {
		t.Fatalf("the base that turns it on: %v", verdict.Refusal)
	}
}

// The owner's device asks, for one agent on the member's device, under request.
func testAgentGrant(t *testing.T, net *testEnclaveNet, request *protocol.AclRequestRule, target Id, agentId Id, level protocol.AclAgentLevel, endMs int64) *aclTestGrant {
	t.Helper()
	action := testAgentRequestAction(net.owner.sidecarId, target, agentId, level)
	action.RuleId, action.ExpiresMillis = request.RuleId, endMs
	return newAclTestGrantOf(testConfigMarshal(t, action), net.owner.sidecarId)
}

// Folds the statement of grant onto rows as every reader does, with an approval by the agent's person on their device.
func testAgentGrantFolded(t *testing.T, net *testEnclaveNet, rows *protocol.AclRows, grant *aclTestGrant, at time.Time) (*protocol.AclRows, error) {
	t.Helper()
	acl, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	statement := &AclStatement{Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: at.UnixMilli(),
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}},
		Body:    grant.approve(t, net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, at.Add(time.Minute).UnixMilli()).activate()}
	verdict, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{})
	if err != nil {
		return nil, err
	}
	folded, err := aclFoldGrantActivate(rows, verdict)
	if err != nil {
		t.Fatal(err)
	}
	return folded, nil
}

// Before the network's feature is on, a grant of one agent is refused at its place in the log, as a build that doesn't
// know the version refuses it, and a grant of every agent there is taken as before. Once it is on, only one agent of a
// person's device can be asked for.
func TestAgentRequestNeedsItsFeature(t *testing.T) {
	for _, on := range []bool{false, true} {
		net := newTestAgentRequestNet(t, on)
		at, target := time.UnixMilli(net.timeMs), net.sponsorDevice.sidecarId
		rows, request := testHarnessRequestRows(t, net, target)
		grant := testAgentGrant(t, net, request, target, NewId(), testAgentLevels[1], at.Add(time.Hour).UnixMilli())
		if _, err := testAgentGrantFolded(t, net, rows, grant, at); (err == nil) != on || err != nil && !errors.Is(err, ErrConfigAuthority) {
			t.Errorf("with the feature %v: %v", on, err)
		}
		if !on {
			testHarnessActivated(t, net, target, at)
		}
	}
	if AuthFeaturesImplemented()&AuthFeatureAgentRequests == 0 {
		t.Fatal("the test's own feature is gone")
	}
}

// Where one agent can be asked for, nobody can ask for every agent on a person's device: a request made by hand has no
// approver, its grant is refused at its place in the log, and one from before the feature counts for nothing. An enclave
// is asked for whole as before.
func TestAgentRequestIsNeverForAWholeDevice(t *testing.T) {
	net := newTestAgentRequestNet(t, false)
	host := net.incarnation("authorized recipient")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(host, net.member, testConfigId("explicit enclave")))
	at, target := time.UnixMilli(net.timeMs), net.sponsorDevice.sidecarId
	before, grantId := testHarnessActivated(t, net, target, at)
	from, to := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(target)
	if acl := testConsentReplayAcl(t, before); !bytes.Equal(acl.requestedManagement(from, to, at, nil), grantId) || acl.harnessAskedBySession(to, at) {
		t.Fatal("without the feature the grant doesn't stand, or the device is asked for one session at a time")
	}
	testAgentRequestsOn(t, net)
	after := configCopyState(net.log.State())
	after.aclRows = before.aclRows
	if acl := testConsentReplayAcl(t, after); acl.requestedManagement(from, to, at, nil) != nil || acl.requestedManagement(from, to, at, grantId) != nil {
		t.Error("a grant of the whole device from before the feature still counts")
	}

	rows, request := testHarnessRequestRows(t, net, target)
	acl, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if !acl.harnessAskedBySession(to, at) || acl.harnessAskedBySession(AclSidecarSubject(host.sidecarId), at) {
		t.Error("a person's device, and it alone, is asked for one session at a time")
	}
	endMs := at.Add(time.Minute).UnixMilli()
	ask := &AclGrantAsk{Subject: net.owner.sidecarId, Dst: request.GetTargets(), Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH},
		ExpiresMs: endMs, RuleId: request.GetRuleId()}
	if approvers := acl.grantApprovers(request, ask, at); len(approvers.MemberIds) != 0 {
		t.Errorf("who may give the whole device away: %v", approvers.MemberIds)
	}
	if _, err := MatchAclRequest(acl, ask, at); err == nil {
		t.Error("a rule takes a request for the whole device")
	}
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	statement := &AclStatement{Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: at.UnixMilli(),
		Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: net.owner.sidecarId}}}
	statement.Body = newAclTestGrant(t, request.RuleId, net.owner.sidecarId, []string{aclTestDst(target)}, []string{"ssh"}, endMs).rewrite(t, func(action *protocol.CanonicalAction) {
		action.Kind, action.Version = uint32(SidecarActionAccessRequest), canonicalActionVersionHarnessGrant
	}).approve(t, net.member, device, endMs).approve(t, net.ownerMemberId, device, endMs).activate()
	if _, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("a grant of the whole device, given by its person and an admin: %v", err)
	}
	testHarnessActivated(t, net, host.sidecarId, at)
}

// A new Team's people may ask each other for a session from its start, and only that session's person answers. Without the
// feature the start's document has no such rule.
func TestAgentRequestsAreATeamsFromItsStart(t *testing.T) {
	if AuthFeaturesImplemented()&AuthFeatureAgentRequests == 0 {
		t.Fatal("this build doesn't implement agent_requests")
	}
	asks := func(features AuthFeature) []*protocol.AclRequestRule {
		t.Helper()
		team := newAclTeamWorld(t, string(AclTeamStartDocumentFor(features)))
		input := team.world.input()
		input.AuthFeatures = features
		rows, err := CompileAcl(input)
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(rows.GetRequests(), func(rule *protocol.AclRequestRule) bool {
			return !slices.Equal(rule.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)})
		})
	}
	if rules := asks(AuthFeaturesImplemented() &^ AuthFeatureAgentRequests); len(rules) != 0 {
		t.Errorf("a team without the feature may ask for sessions: %v", rules)
	}
	rules := asks(AuthFeaturesImplemented())
	owner := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER)
	if len(rules) != 1 || len(rules[0].GetApproverAtoms()) != 1 || !bytes.Equal(rules[0].GetApproverAtoms()[0], owner.Bytes()) {
		t.Fatalf("a new team's rule for sessions: %v", rules)
	}
}

// Who may give an agent away: its device's person, by a device or their presence, for the device that asks. An admin, the
// person who asks and an agent's own answer give nothing.
func TestAgentRequestIsAnsweredByItsPerson(t *testing.T) {
	net := newTestAgentRequestNet(t, true)
	at, target := time.UnixMilli(net.timeMs), net.sponsorDevice.sidecarId
	rows, request := testHarnessRequestRows(t, net, target)
	acl, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	endMs := at.Add(time.Hour).UnixMilli()
	device, presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	for name, each := range map[string]struct {
		approver Id
		channel  protocol.ApprovalChannel
		signer   Id
		want     error
	}{
		"its person's device":     {approver: net.member, channel: device, signer: net.owner.sidecarId},
		"its person's presence":   {approver: net.member, channel: presence, signer: net.owner.sidecarId},
		"the person who asks":     {approver: net.ownerMemberId, channel: device, signer: net.owner.sidecarId, want: ErrConfigAuthority},
		"an agent of its person":  {approver: net.member, channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, signer: net.owner.sidecarId, want: ErrConfigAuthority},
		"filed by another device": {approver: net.member, channel: device, signer: target, want: ErrConfigAuthority},
	} {
		grant := testAgentGrant(t, net, request, target, NewId(), testAgentLevels[1], endMs).approve(t, each.approver, each.channel, endMs)
		statement := &AclStatement{Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: at.UnixMilli(),
			Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: each.signer}}, Body: grant.activate()}
		if _, err := acl.CheckGrantActivate(statement, &aclTestSpendCheck{}); !errors.Is(err, each.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A grant reaches its one agent, at its level and under its limit, from the device that asked, until it ends. It is never
// a grant of every agent there, and a rule whose fields don't fit each other gives nothing.
func TestAgentRequestReachesOneAgent(t *testing.T) {
	net := newTestAgentRequestNet(t, true)
	at, target, agentId := time.UnixMilli(net.timeMs), net.sponsorDevice.sidecarId, NewId()
	rows, request := testHarnessRequestRows(t, net, target)
	from, to := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(target)
	endMs := at.Add(time.Hour).UnixMilli()
	fold := func(level protocol.AclAgentLevel, endMs int64) []byte {
		grant := testAgentGrant(t, net, request, target, agentId, level, endMs)
		folded, err := testAgentGrantFolded(t, net, rows, grant, at)
		if err != nil {
			t.Fatal(err)
		}
		rows = folded
		return grant.activate().GetGrantId()
	}
	stateOf := func(rows *protocol.AclRows) *AclState {
		acl, err := NewAclState(rows, net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return acl
	}
	look := fold(testAgentLevels[0], endMs+1)
	acl := stateOf(rows)
	grant := acl.requestedAgentGrant(from, to, agentId, at, nil)
	if grant == nil || !bytes.Equal(grant.grantId, look) || grant.level != testAgentLevels[0] || grant.spendLimitNanoUsd != 0 || grant.expiresMs != endMs+1 {
		t.Fatalf("to look: %+v", grant)
	}
	prompt := fold(testAgentLevels[1], endMs)
	acl = stateOf(rows)
	if grant := acl.requestedAgentGrant(from, to, agentId, at, nil); grant == nil || !bytes.Equal(grant.grantId, prompt) ||
		grant.level != testAgentLevels[1] || grant.spendLimitNanoUsd != 2_500_000_000 || grant.expiresMs != endMs {
		t.Errorf("to prompt: %+v", grant)
	}
	if grant := acl.requestedAgentGrant(from, to, agentId, at, look); grant == nil || grant.level != testAgentLevels[0] {
		t.Errorf("work under the first grant: %+v", grant)
	}
	if grants := acl.requestedAgentGrants(from, to, at); len(grants) != 2 {
		t.Errorf("%d grants", len(grants))
	}
	if acl.requestedHarnessGrant(from, to, at, nil) != nil || acl.requestedHarnessGrant(from, to, at, prompt) != nil {
		t.Error("a grant of one agent is one of every agent there")
	}
	if by := acl.requestedManagement(from, to, at, nil); !bytes.Equal(by, aclGrantsOfSingleAgents) || !bytes.Equal(acl.requestedManagement(from, to, at, by), by) ||
		acl.requestedManagement(from, to, at, prompt) != nil || acl.requestedManagement(from, to, time.UnixMilli(endMs+1), by) != nil {
		t.Error("agents given one by one keep a link in another way")
	}
	if !bytes.Equal(acl.requestedReach(from, to, at), look) || acl.requestedReach(to, from, at) != nil {
		t.Error("the way stays open for another grant than the last to end")
	}
	denied := from
	denied.Deny = AclReasonAbuseHalt
	for name, got := range map[string]*aclAgentGrant{
		"another agent":      acl.requestedAgentGrant(from, to, NewId(), at, nil),
		"the other way":      acl.requestedAgentGrant(to, from, agentId, at, nil),
		"another device":     acl.requestedAgentGrant(AclSidecarSubject(NewId()), to, agentId, at, nil),
		"a denied device":    acl.requestedAgentGrant(denied, to, agentId, at, nil),
		"after its end":      acl.requestedAgentGrant(from, to, agentId, time.UnixMilli(endMs+1), nil),
		"a grant that ended": acl.requestedAgentGrant(from, to, agentId, time.UnixMilli(endMs), prompt),
		"no such grant":      acl.requestedAgentGrant(from, to, agentId, at, []byte("other")),
	} {
		if got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, change := range map[string]func(*protocol.AclRule){
		"no agent":           func(rule *protocol.AclRule) { rule.AgentId = nil },
		"half an agent":      func(rule *protocol.AclRule) { rule.AgentId = rule.AgentId[:8] },
		"no level":           func(rule *protocol.AclRule) { rule.AgentLevel = 0 },
		"another level":      func(rule *protocol.AclRule) { rule.AgentLevel = 3 },
		"no limit":           func(rule *protocol.AclRule) { rule.SpendLimitNanoUsd = 0 },
		"looking at a price": func(rule *protocol.AclRule) { rule.AgentLevel = testAgentLevels[0] },
		"a port beside it":   func(rule *protocol.AclRule) { rule.PortsLimited = true },
		"no request's rule":  func(rule *protocol.AclRule) { rule.SourceRuleId = nil },
	} {
		changed := aclRowsCopy(rows)
		changed.Rules = slices.Clone(rows.GetRules())
		index := slices.IndexFunc(changed.Rules, func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), prompt) })
		changed.Rules[index] = proto.Clone(changed.Rules[index]).(*protocol.AclRule)
		change(changed.Rules[index])
		if altered := stateOf(changed); altered.requestedAgentGrant(from, to, agentId, at, prompt) != nil || altered.requestedHarnessGrant(from, to, at, nil) != nil {
			t.Errorf("%s still grants", name)
		}
	}
	// the requests rule that let it through is gone from the policy
	without := aclRowsCopy(rows)
	without.Requests = nil
	if stateOf(without).requestedAgentGrant(from, to, agentId, at, nil) != nil {
		t.Error("a grant outlives its requests rule")
	}
}

// A base keeps the agent, the level and the limit with the rule, and one applied again after a base comes out the same.
func TestAgentRequestKeepsItsTermsAtABase(t *testing.T) {
	net := newTestAgentRequestNet(t, true)
	at, target, agentId := time.UnixMilli(net.timeMs), net.sponsorDevice.sidecarId, NewId()
	rows, request := testHarnessRequestRows(t, net, target)
	grant := testAgentGrant(t, net, request, target, agentId, testAgentLevels[1], at.Add(time.Hour).UnixMilli())
	folded, err := testAgentGrantFolded(t, net, rows, grant, at)
	if err != nil {
		t.Fatal(err)
	}
	activate := grant.activate()
	index := slices.IndexFunc(folded.GetRules(), func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), activate.GetGrantId()) })
	if index < 0 {
		t.Fatal("no rule")
	}
	rule := folded.GetRules()[index]
	if !bytes.Equal(rule.GetAgentId(), agentId.Bytes()) || rule.GetAgentLevel() != testAgentLevels[1] || rule.GetSpendLimitNanoUsd() != 2_500_000_000 {
		t.Fatalf("the rule: %v", rule)
	}
	if kept := aclGrantKeptAt(rule, map[Id]bool{Id(request.GetRuleId()): true}, at.UnixMilli()); !proto.Equal(kept, rule) {
		t.Errorf("a base keeps %v", kept)
	}
	again, err := aclReapplyGrantFold(folded, &AclStatement{TimeMs: at.UnixMilli()}, activate)
	if err != nil || again.rule == nil {
		t.Fatalf("applied again: %v", err)
	}
	if aclSortRule(again.rule); !proto.Equal(again.rule, rule) {
		t.Errorf("applied again: %v, not %v", again.rule, rule)
	}
}

// A device that files grants settles its forwards and its person's requests to manage another member's agents, all of
// them or one, until it closes, and an action that is no such request proves nothing of one.
func TestAclGrantFilerSettlesTheRequestedKinds(t *testing.T) {
	world := newAclGrantFileWorld(t)
	sidecar := newTestSidecar(t)
	filer := NewAclGrantFiler(sidecar, world.engine)
	remove := filer.registerRequested()
	for _, kind := range []SidecarActionKind{SidecarActionForward, SidecarActionAccessRequest} {
		if sidecar.records.effectLookups[kind] == nil {
			t.Fatalf("kind %d is refused before its use", kind)
		}
	}
	lookup := sidecar.records.effectLookups[SidecarActionAccessRequest].lookup
	if outcome, err := lookup(t.Context(), []byte("no action"), nil); err != nil || outcome.State != ApprovalOutcomeUncertain {
		t.Fatalf("a foreign action's outcome is %+v, %v", outcome, err)
	}
	// a use whose grant the log holds is done, whichever of the requests it was
	spendCtx := withApprovalSpend(t.Context(), &ApprovalSpend{ApprovalId: world.grant.approvalId, Action: world.grant.actionBytes})
	effectKey := bytes.Repeat([]byte{0x11}, 32)
	for _, level := range testAgentLevels {
		stored, err := NewCanonicalAction(testAgentRequestAction(NewId(), NewId(), NewId(), level))
		if err != nil {
			t.Fatal(err)
		}
		if outcome, err := lookup(spendCtx, stored.Bytes, effectKey); err != nil || outcome.State != ApprovalOutcomeDone ||
			!bytes.Equal(outcome.EffectRef, world.activate.GetGrantId()) {
			t.Fatalf("a request at level %d whose grant stands: %+v, %v", level, outcome, err)
		}
		if outcome, err := lookup(t.Context(), stored.Bytes, effectKey); err != nil || outcome.State != ApprovalOutcomeUncertain {
			t.Fatalf("a request at level %d with no approval: %+v, %v", level, outcome, err)
		}
	}
	remove()
	if count := len(sidecar.records.effectLookups); count != 0 {
		t.Fatalf("a closed network still settles %d kinds", count)
	}
}
