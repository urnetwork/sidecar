package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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

// Nobody is given what a rule can't hold yet: no grant comes from a request for one agent.
func TestAgentRequestIsNoGrantYet(t *testing.T) {
	for _, level := range testAgentLevels {
		if ask, err := ParseAclGrantAction(testAgentRequestAction(NewId(), NewId(), NewId(), level)); !errors.Is(err, ErrAclGrantFieldInvalid) {
			t.Errorf("level %d grants %+v, %v", level, ask, err)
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
	}{
		{level: testAgentLevels[0], note: ApprovalNoteDoesSeeAgent, meaning: []string{"works or waits", "nothing of what it works on"},
			lines: []string{"allows | word may_see_agent"}},
		{level: testAgentLevels[1], note: ApprovalNoteDoesPromptAgent, meaning: []string{"prompt, steer and stop", "$2.50", "cannot reach another agent"},
			lines: []string{"allows | word may_prompt_agent", "spend_limit | amount 2500000000USD"}},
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
			if !slices.ContainsFunc(page.Lines, func(line *ApprovalLine) bool { return line.Name == field.Name }) && !testApprovalFieldMeant(page, field.Name) && field.Name != "uses" {
				t.Errorf("level %d: %s stands in the text alone", each.level, field.Name)
			}
		}
	}
}
