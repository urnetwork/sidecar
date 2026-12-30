//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Owner decisions 1472 and 1558: the asking computer's own unlock approves an act that lasts where the person started it there
// themselves, and nowhere else. For each of the acts: its person's yes is shown with what it lets happen and how long, signed
// and spent; an agent's ask, one that nobody can tell from an agent's, and one under a policy that takes no unlock are refused.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One act that lasts, as its person starts it at the computer hostId.
type testStart struct {
	name   string
	action *StoredCanonicalAction
	detail *SidecarActionDetail
	// what the prompt says
	act string
	// whom it names beside it, zero for nobody
	agentId Id
	// it is over with the run it was asked in
	once bool
}

const testStartEnd = 1762387200000 // 2025-11-06 00:00 UTC

func testStarts(t *testing.T, hostId Id) []*testStart {
	t.Helper()
	build := func(kind string, edit func(action *protocol.CanonicalAction)) *StoredCanonicalAction {
		action := proto.Clone(testBuildableActions()[kind]).(*protocol.CanonicalAction)
		if action.Subject != nil {
			action.Subject = hostId.Bytes()
		}
		edit(action)
		return buildTestAction(t, action)
	}
	forward := proto.Clone(testBuildableActions()["bridge_forward"]).(*protocol.CanonicalAction)
	forward.SealedDetail, forward.Subject = nil, hostId.Bytes()
	sealed, err := NewSealedCanonicalAction(forward, testForwardDetail(), testConfigSealKey(testActionDetailGeneration), testActionDetailNetworkId(), testActionDetailRandom())
	testKeyAction(t, sealed, err)
	share, err := NewProgramShareAction(testShareApproval(), nil)
	testKeyAction(t, share, err)
	schedule, err := NewProgramScheduleAction(testStandingApproval(), nil)
	testKeyAction(t, schedule, err)
	finish, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{testingThreadFinishStep()}, Always: true})
	testKeyAction(t, finish, err)
	raise := func(period uint32) *StoredCanonicalAction {
		action := proto.Clone(testComputeActions(t)[SidecarActionComputeBudgetRaise]).(*protocol.CanonicalAction)
		action.Budget.Period = period
		// a raise always carries its sealed detail, which names a gateway grant where it is of one
		return testComputeBuilt(t, action, &protocol.CanonicalActionDetail5{})
	}
	spender, err := IdFromBytes(testComputeId(0x55))
	if err != nil {
		t.Fatal(err)
	}
	return []*testStart{
		{name: "a public name", detail: &SidecarActionDetail{LocalPort: 8080}, act: "let everyone on the internet reach port 8080 of this computer at blog.example, with no end",
			action: build("tls_publish", func(action *protocol.CanonicalAction) {
				action.Audience, action.AppMode = uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC), uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP)
				action.ExpiresMillis, action.LinkSpkiSha256 = aclGrantNoEndMs, nil
			})},
		{name: "a public name by link", act: "let anyone who has its link reach a program on this computer at blog.example, by any kind of connection, until 2025-11-06 00:00 UTC",
			action: build("tls_publish", func(action *protocol.CanonicalAction) {})},
		{name: "a socket", detail: &SidecarActionDetail{SocketName: "tls/443/blog"}, act: "let this computer take the connections to tls/443/blog in this network, until 2025-11-06 00:00 UTC",
			action: build("socket_listen", func(action *protocol.CanonicalAction) {})},
		{name: "a forward", action: sealed, act: "let this computer reach TCP port 8443 of the device 5152535455565758595a5b5c5d5e5f60, until 2025-11-06 00:00 UTC"},
		{name: "a port let in", act: "let this network's devices reach port 8080 of this computer and 192.0.2.0/24 through this computer, until 2025-11-06 00:00 UTC",
			action: build("bridge_expose", func(action *protocol.CanonicalAction) { action.TargetSidecarId = hostId.Bytes() })},
		{name: "the way out", act: "give this computer no way to the internet", action: buildTestAction(t, &protocol.CanonicalAction{
			Kind: uint32(SidecarActionEgressChange), Subject: hostId.Bytes(), EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE),
		})},
		{name: "a program by link", action: share,
			act: `share the part of the program "Morning digest" for the goal "Summarize the inbox" and its history with this network's members at https://xn--bcher-kva.example/abcd2345`},
		{name: "a program at its times", action: schedule,
			act: `let the program "Morning digest" run by itself on Laptop, "weekly mon,tue,wed,thu,fri 07:00", for up to 2.00 US dollars a run and 40.00 US dollars a month, ` +
				`where it may send mail, write to calendars, use connected services and send requests to websites without asking`},
		{name: "a higher limit a day", action: raise(approvalComputeBudgetPeriodDay), agentId: spender, act: "raise the spending limit to 10.00 US dollars a day, from 5.00 US dollars"},
		{name: "a higher limit for one run", action: raise(approvalComputeBudgetPeriodRun), agentId: spender, once: true,
			act: "raise the spending limit to 10.00 US dollars in its run, from 5.00 US dollars"},
		{name: "a group's address", action: build("alias_create", func(action *protocol.CanonicalAction) {}), act: "make the mail address billing, whose mail everyone in the group finance reads"},
		{name: "always finish", action: finish, act: "finish the open work that one plan shows, and from now on all finished work in app without asking"},
		{name: "mail to an unverified server", action: buildTestAction(t, &protocol.CanonicalAction{
			Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "old-mail.example", ExpiresMillis: testStartEnd,
		}), act: "let this computer send mail to old-mail.example though its mail server can't be authenticated, so that somebody between this computer and that server " +
			"could read it, until 2025-11-06 00:00 UTC"},
	}
}

// The unlock world with what this computer's ledger says of who started a request.
func newTestStartWorld(t *testing.T, started func(request *StoredApprovalRequest) bool) *testUnlockWorld {
	t.Helper()
	world := newTestUnlockWorld(t)
	states := world.approver.unlockStates
	world.approver = world.approver.WithDetailOpener(newTestActionDetailOpener(testActionDetailGeneration)).WithDetailOpener5(testComputeDetailOpener{}).
		WithDisclosureLines(testDeviceActionDisclosures{"inference:other": "Other runs the model outside any enclave"})
	world.approver.startedHere, world.approver.unlockStates = started, states
	world.remote = world.approver.ForHost(ApprovalHostAppRemote)
	return world
}

func testStartedByPerson(request *StoredApprovalRequest) bool { return true }

// What the person starts passes by the unlock alone: listed on its channel, a prompt that says what, for whom and how long
// and that it can be taken back, one decision, and that decision is spent.
func TestUnlockApprovesWhatThePersonStarts(t *testing.T) {
	hostId := newTestUnlockWorld(t).hostId
	for i := range testStarts(t, hostId) {
		world := newTestStartWorld(t, testStartedByPerson)
		start := testStarts(t, world.hostId)[i]
		request := world.putDetail(world.hostId, start.action, start.detail)
		item := world.listed(world.remote, request.ApprovalId())
		asked, err := world.remote.UnlockAsk(t.Context(), request.ApprovalId(), nil)
		if err != nil || item.Channel != ApprovalChannelUnlock || item.UnlockRefused != "" || item.Review != asked.Review || item.Code != asked.Code {
			t.Errorf("%s: %v, listed %+v", start.name, err, item)
			continue
		}
		if asked.Act != start.act || !asked.Started || asked.Key || asked.Lasts == start.once || asked.AgentId != start.agentId {
			t.Errorf("%s: asks %+v, want %q", start.name, asked, start.act)
		}
		prompt := (&approvalsUnlockAsking{agentName: func(ctx context.Context, agentId Id) string { return "lead" }}).prompt(t.Context(), asked)
		purpose := PersonUnlockApproveStart
		if start.once {
			purpose = PersonUnlockApprove
		}
		words := prompt.Words()
		if !prompt.whole() || prompt.Purpose != purpose || !strings.Contains(words, start.act) || strings.Contains(words, "\"lead\"") != (start.agentId != Id{}) ||
			strings.Contains(words, "Settings, Approvals") == start.once || strings.ContainsAny(words, "$<>&") {
			t.Errorf("%s: the prompt %s says %q", start.name, prompt.Purpose, words)
		}
		if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err != nil || world.decisionCount() != 1 {
			t.Errorf("%s: %v, %d decisions", start.name, err, world.decisionCount())
			continue
		}
		if refused := spendUnlockRules(world.lastDecision(), world.hostId, start.action, world.hostId); refused != nil {
			t.Errorf("%s: the unlock's decision is not spent: %v", start.name, refused)
		}
	}
}

// The same acts by an agent, by a caller nobody can tell from one, on a computer that keeps no word of it, under a policy
// that takes no unlock, and asked by another computer: no prompt, and nothing signed. A run that had read content from
// outside says so.
func TestUnlockLeavesWhatThePersonDidNotStart(t *testing.T) {
	hostId := newTestUnlockWorld(t).hostId
	for _, refused := range []struct {
		name    string
		started func(request *StoredApprovalRequest) bool
		edit    func(world *testUnlockWorld)
		err     error
	}{
		{name: "an agent's, or nobody can tell", started: func(request *StoredApprovalRequest) bool { return false }, err: ErrApprovalUnlockLasting},
		{name: "no word kept", err: ErrApprovalUnlockLasting},
		{name: "a Team's switch", started: testStartedByPerson, edit: func(world *testUnlockWorld) { world.states.documentRefuses = true }, err: ErrApprovalUnlockPolicy},
		{name: "two people asked", started: testStartedByPerson, edit: func(world *testUnlockWorld) { world.states.rule.count = 2 }, err: ErrApprovalUnlockPolicy},
	} {
		for i := range testStarts(t, hostId) {
			world := newTestStartWorld(t, refused.started)
			if refused.edit != nil {
				refused.edit(world)
			}
			start := testStarts(t, world.hostId)[i]
			request := world.putDetail(world.hostId, start.action, start.detail)
			if asked, err := world.remote.UnlockAsk(t.Context(), request.ApprovalId(), nil); !errors.Is(err, refused.err) || asked != nil {
				t.Errorf("%s, %s: asks %+v, %v", start.name, refused.name, asked, err)
			}
			if item := world.listed(world.remote, request.ApprovalId()); item.Channel == ApprovalChannelUnlock || slices.Contains(item.Decisions, SidecarDecisionApprove) {
				t.Errorf("%s, %s: listed %+v", start.name, refused.name, item)
			}
			if world.decisionCount() != 0 {
				t.Errorf("%s, %s: %d decisions", start.name, refused.name, world.decisionCount())
			}
		}
	}
	world := newTestStartWorld(t, testStartedByPerson)
	start := testStarts(t, world.requesterId)[0]
	other := world.putDetail(world.requesterId, start.action, start.detail)
	if _, err := world.remote.UnlockAsk(t.Context(), other.ApprovalId(), nil); err == nil {
		t.Error("another computer's start is approved here")
	}
	start = testStarts(t, world.hostId)[0]
	outside := world.putDetail(world.hostId, start.action, start.detail)
	world.change(func(waiting *RecordPendingApproval) {
		if waiting.Request.ApprovalId() == other.ApprovalId() {
			waiting.Request = outside
		}
		waiting.Flagged = true
	})
	world.log.stateLock.Lock()
	world.log.pending = world.log.pending[:1]
	world.log.stateLock.Unlock()
	asked, err := world.remote.UnlockAsk(t.Context(), outside.ApprovalId(), nil)
	if err != nil || !asked.Outside {
		t.Fatalf("a start beside content from outside: %+v, %v", asked, err)
	}
	prompt := (&approvalsUnlockAsking{}).prompt(t.Context(), asked)
	if prompt.Purpose != PersonUnlockApproveStartOutside || !strings.Contains(prompt.Words(), "content from outside") {
		t.Errorf("a start beside content from outside: %s, %q", prompt.Purpose, prompt.Words())
	}
}

// What nobody's unlock approves, whoever started it: a template, an invite, a repository put on the list, reach by SSH, a
// grant or a port of another computer's, a gateway key's limit, mail to an unverified server with no end.
func TestNoStartOpensEverything(t *testing.T) {
	hostId := NewId()
	template := proto.Clone(testBuildableActions()["dns_set"]).(*protocol.CanonicalAction)
	template.Scope = true
	other := proto.Clone(testBuildableActions()["tls_publish"]).(*protocol.CanonicalAction)
	shell := proto.Clone(testBuildableActions()["bridge_forward"]).(*protocol.CanonicalAction)
	shell.Subject, shell.GrantAllow = hostId.Bytes(), []string{"dial", "ssh"}
	gateway := proto.Clone(testComputeActions(t)[SidecarActionComputeBudgetRaise]).(*protocol.CanonicalAction)
	gateway.Budget.AgentId = nil
	for name, action := range map[string]*protocol.CanonicalAction{
		"a template":                               template,
		"an invite":                                {Kind: uint32(SidecarActionInvite)},
		"a repository listed":                      testKeyRepository(t, GitHostAskFirst).Action,
		"another computer's name":                  other,
		"another computer's port":                  testBuildableActions()["bridge_expose"],
		"reach by ssh":                             shell,
		"a gateway key's limit":                    gateway,
		"an enclave's own way out":                 testComputeActions(t)[SidecarActionEnclaveEgressDirect],
		"mail to an unverified server, no end":     {Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "old-mail.example"},
		"mail to an unverified server, a far end":  {Kind: uint32(SidecarActionMailTlsUnauthenticated), Host: "old-mail.example", ExpiresMillis: aclGrantNoEndMs},
		"mail to unverified servers, every domain": {Kind: uint32(SidecarActionMailTlsUnauthenticated), ExpiresMillis: testStartEnd},
		"no action":                                nil,
	} {
		if err := approvalUnlockHere(&StoredCanonicalAction{Action: action}, hostId, true); !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, start := range testStarts(t, hostId) {
		if err := approvalUnlockHere(start.action, hostId, false); !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("%s that nobody started: %v", start.name, err)
		}
		if err := approvalUnlockTakes(start.action, hostId); err != nil {
			t.Errorf("%s for a reader elsewhere: %v", start.name, err)
		}
	}
}

// The approval of request that the person at the spend world's laptop, which asked, gives with its unlock, as stored.
func testUnlockDecision(t *testing.T, spend *testSpendWorld, request *StoredApprovalRequest) []byte {
	t.Helper()
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	return testRecordStored(t, testSpendSignedBy(t, spend.laptop, spend.keys[spend.laptop], &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: request.Request.GetNotAfterMillis(),
		ApproverMemberId: spend.member.Bytes(), Channel: uint32(ApprovalChannelUnlock), RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin: spend.pin, Version: approvalDecisionVersionUnlock,
	}))
}

// The mark a call carries reaches the ledger and nothing else: it stands after a restart, the request doesn't say it, a
// start joins no request without it, and a decision by the unlock is kept for the marked request alone.
func TestTheLedgerKeepsWhoStartedWhatLasts(t *testing.T) {
	world := newTestApprovalWorld(t)
	// a port let in, as in the list of starts, until a day after this world's now: the list's own end is over by then
	expose := proto.Clone(testBuildableActions()["bridge_expose"]).(*protocol.CanonicalAction)
	expose.TargetSidecarId, expose.ExpiresMillis = world.spend.laptop.Bytes(), world.clock.Now().Add(24*time.Hour).UnixMilli()
	stored := buildTestAction(t, expose)
	// as the bridge registers one for the ports it lets in
	world.lookups[SidecarActionExpose] = world.effect.lookup
	own := func() *SidecarAction {
		action := world.action(stored)
		action.RunId, action.AgentId = nil, nil
		return action
	}
	person := WithPersonStart(t.Context(), SidecarActionExpose)
	// asked by nobody that can be told, by a run, and under a mark for another kind
	unknown := world.pendingRequest(world.gate.Authorize(t.Context(), own(), nil))
	agents := world.pendingRequest(world.gate.Authorize(person, world.action(stored), nil))
	if again := world.pendingRequest(world.gate.Authorize(WithPersonStart(t.Context(), SidecarActionPublish), own(), nil)); again.ApprovalId() != unknown.ApprovalId() {
		t.Error("a mark for another kind filed a request of its own")
	}
	started := world.pendingRequest(world.gate.Authorize(person, own(), nil))
	if started.ApprovalId() == unknown.ApprovalId() || started.ApprovalId() == agents.ApprovalId() {
		t.Fatal("the person's start joined a request that nobody can tell the asker of")
	}
	if again := world.pendingRequest(world.gate.Authorize(person, own(), nil)); again.ApprovalId() != started.ApprovalId() {
		t.Error("the person's start doesn't find its own request")
	}
	world.open()
	for request, want := range map[*StoredApprovalRequest]bool{unknown: false, agents: false, started: true} {
		if got := world.inbox.startedByPerson(request); got != want || world.state(request.ApprovalId()).Person != want {
			t.Errorf("after a restart %s: %t, want %t", request.ApprovalId(), got, want)
		}
	}
	if edited := proto.Clone(started.Request).(*protocol.ApprovalRequest); true {
		edited.Summary = "another text under the same id"
		other, err := ParseStoredApprovalRequest(testRecordStored(t, edited))
		if err != nil {
			t.Fatal(err)
		}
		if world.inbox.startedByPerson(other) {
			t.Error("the word stands for other bytes under the id")
		}
	}
	unlocked := func(request *StoredApprovalRequest) []byte { return testUnlockDecision(t, world.spend, request) }
	for _, request := range []*StoredApprovalRequest{unknown, agents} {
		if _, err := world.inbox.Receive(t.Context(), unlocked(request)); !errors.Is(err, ErrApprovalUnlockLasting) || len(world.state(request.ApprovalId()).Decisions) != 0 {
			t.Errorf("an unlock of a request that the person didn't start: %v", err)
		}
	}
	if _, err := world.inbox.Receive(t.Context(), unlocked(started)); err != nil || len(world.state(started.ApprovalId()).Decisions) != 1 {
		t.Errorf("an unlock of the person's start: %v", err)
	}
	action := own()
	if err := world.gate.Authorize(person, action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		t.Errorf("the approved start: %v, %+v", err, action.Outcome)
	}
}

// A mark counts for the kinds it names, outside runs or in the run it names, never for a program that acts as itself, and
// goes on with work that outlives the call.
func TestAPersonsStartIsTheCallsOwn(t *testing.T) {
	runId, otherId, agentId := NewId(), NewId(), NewId()
	act := func(kind SidecarActionKind, runId *Id, agentId *Id) *SidecarAction {
		return &SidecarAction{Kind: kind, RunId: runId, AgentId: agentId}
	}
	outside := WithPersonStart(t.Context(), SidecarActionPublish, SidecarActionForward)
	inRun := withPersonStartInRun(t.Context(), runId, SidecarActionComputeBudgetRaise)
	for name, test := range map[string]struct {
		ctx    context.Context
		action *SidecarAction
		want   bool
	}{
		"no mark":                  {ctx: t.Context(), action: act(SidecarActionPublish, nil, nil)},
		"its kind":                 {ctx: outside, action: act(SidecarActionPublish, nil, nil), want: true},
		"its other kind":           {ctx: outside, action: act(SidecarActionForward, nil, nil), want: true},
		"another kind":             {ctx: outside, action: act(SidecarActionExpose, nil, nil)},
		"in a run":                 {ctx: outside, action: act(SidecarActionPublish, &runId, nil)},
		"as an agent":              {ctx: outside, action: act(SidecarActionPublish, nil, &agentId)},
		"a program as itself":      {ctx: withSidecarProgramCaller(outside), action: act(SidecarActionPublish, nil, nil)},
		"the run's":                {ctx: inRun, action: act(SidecarActionComputeBudgetRaise, &runId, &agentId), want: true},
		"another run's":            {ctx: inRun, action: act(SidecarActionComputeBudgetRaise, &otherId, &agentId)},
		"a run's, asked by no run": {ctx: inRun, action: act(SidecarActionComputeBudgetRaise, nil, nil)},
		"carried on":               {ctx: carryPersonStart(outside, context.Background()), action: act(SidecarActionPublish, nil, nil), want: true},
		"carried from nothing":     {ctx: carryPersonStart(t.Context(), context.Background()), action: act(SidecarActionPublish, nil, nil)},
	} {
		if got := personStarts(test.ctx, test.action); got != test.want {
			t.Errorf("%s: %t, want %t", name, got, test.want)
		}
	}
}
