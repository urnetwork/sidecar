//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A teammate's session from the request to the end of the access, over a network's own log: asked for, answered yes or no
// by its person alone, filed, used, ended. Synthetic values only.

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// This device is a member's, and the session is on the network owner's device, whose person alone may say yes.
type testTeamAgents struct {
	*testBridgeFileWorld
	gate  *testGrantGate
	ref   TeamAgentRef
	shown map[TeamAgentRef]*DirectoryItem
	// what the session's own device keeps of its answers, and the cards of its person's sessions
	answers *testGuestAnswers
	cards   *testAgentCardsWorld
}

// The filing world's authority, whose newest state every page reads.
type testTeamAgentsAuthority struct {
	*testBridgeFileAuthority
}

func (self *testTeamAgentsAuthority) configVerifiedState() *ConfigState {
	return self.net.log.State()
}

func newTestTeamAgents(t *testing.T) *testTeamAgents {
	t.Helper()
	testAgentRequestsImplemented(t)
	world := &testTeamAgents{testBridgeFileWorld: newTestBridgeFileWorld(t, false)}
	net, sidecar := world.net, world.sidecar
	for version := net.log.State().Base().GetConfigVersion() + 1; version < net.log.State().Base().GetConfigVersion()+8; version += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureEnclaves | AuthFeatureAgentRequests)}
	}
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.HasDocument = true
		rows.Requests = append(rows.Requests, &protocol.AclRequestRule{
			RuleId:        testConfigId("a session's requests rule").Bytes(),
			SrcAtoms:      [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
			Targets:       []*protocol.AclTarget{{SidecarId: net.owner.sidecarId.Bytes()}},
			Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)},
			ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_DST_OWNER).Bytes()},
			Approvers:     1,
		})
	})
	if !net.log.State().AuthFeatureOn(AuthFeatureAgentRequests) {
		t.Fatal("the network's feature is off")
	}
	world.install()
	authority := &testTeamAgentsAuthority{testBridgeFileAuthority: &testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: net}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	config := &ConfigClient{wake: make(chan struct{}, 1), position: NewMonitorValue(net.log.Pin().GetVersion())}
	config.configLog.Store(net.log)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	sidecar.log = NewNoopLogger()
	sidecar.configFollower.Store(&SidecarConfigFollower{sidecar: sidecar, state: NewMonitorValue(SidecarConfigFollowerStanding), client: config,
		aclEngine: world.engine, ctx: ctx, cancel: cancel, clock: world.clock, log: sidecar.log})
	settings := *sidecar.settings
	directory := *settings.Directory
	directory.AccessRequests = true
	settings.Directory = &directory
	sidecar.settings = &settings
	sidecar.storage.limits.limits = &QuotaLimits{Tier: quotaTierTeam}
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := storeOf(t, instance, testNetworkId, teamAgentsName)
	keeper := &teamAgents{sidecar: sidecar, wake: make(chan struct{}, 1), links: map[teamAgentLinkKey]*teamAgentLink{}, tries: map[Id]*teamAgentTry{},
		store: func() (SidecarStore, error) { return store, nil }}
	keeper.ctx, keeper.cancel = context.WithCancel(ctx)
	world.answers = newTestGuestAnswers(t)
	world.answers.harnessGuestAnswers.clock = world.clock
	cards := newTestAgentCardsWorld(t)
	world.cards = cards
	cards.members[net.owner.sidecarId], cards.consented[net.owner.sidecarId] = cards.member, true
	client := cards.client(net.owner.sidecarId)
	registration, err := client.Register(t.Context(), &AgentRegisterArgs{Name: "notes", Harness: agentsHarnessName("1.2.3"), Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: teamAgentsName}, component: keeper},
		{registration: &sidecarComputeRegistration{name: harnessGuestAnswersName}, component: world.answers.harnessGuestAnswers},
		{registration: &sidecarComputeRegistration{name: agentsComponentName}, component: client},
	}})
	world.gate = installTestGrantGate(t, world.testBridgeFileWorld)
	// what the follower registers beside its gate on every host of it (registerHostedLookups)
	t.Cleanup(NewAclGrantFiler(sidecar, world.engine).registerRequested())
	world.gate.inbox.args.SignCancel = func(approvalId Id) ([]byte, error) {
		body, err := proto.Marshal(&protocol.ApprovalCancel{ApprovalId: approvalId.Bytes()})
		if err != nil {
			return nil, err
		}
		return proto.Marshal(&bridge.Signed{Body: body, SignerId: world.hostId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL)})
	}
	world.ref = TeamAgentRef{DeviceId: net.owner.sidecarId, AgentId: registration.AgentId}
	world.shown = map[TeamAgentRef]*DirectoryItem{world.ref: {SignerSidecarId: net.owner.sidecarId}}
	return world
}

func (self *testTeamAgents) keeper(t *testing.T) *teamAgents {
	t.Helper()
	keeper, err := self.sidecar.teamAgents()
	if err != nil {
		t.Fatal(err)
	}
	return keeper
}

func (self *testTeamAgents) state(t *testing.T) *teamAgentsState {
	t.Helper()
	state, err := self.sidecar.teamAgentsState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (self *testTeamAgents) args(level TeamAgentLevel) *TeamAgentAskArgs {
	args := &TeamAgentAskArgs{Ref: self.ref, Level: level, UntilMillis: self.clock.Now().Add(24 * time.Hour).UnixMilli(), Reason: "to look at\nthe draft", Confirmed: true}
	if level == TeamAgentLevelPrompt {
		args.LimitNanoUsd = 2_500_000_000
	}
	return args
}

// Asks, and answers the request as it was filed.
func (self *testTeamAgents) asked(t *testing.T, level TeamAgentLevel) *StoredApprovalRequest {
	t.Helper()
	requestId, err := self.sidecar.askTeamAgent(t.Context(), self.args(level), self.shown)
	if err != nil {
		t.Fatal(err)
	}
	return self.gate.pendingRequest(t, &ApprovalPendingError{ApprovalId: requestId})
}

// Its person says yes, and the access is filed.
func (self *testTeamAgents) given(t *testing.T, level TeamAgentLevel) *aclAgentGrant {
	t.Helper()
	self.gate.approve(t, self.asked(t, level), self.net.owner, self.net.ownerMemberId)
	if _, err := self.keeper(t).presentGranted(t.Context()); err != nil {
		t.Fatal(err)
	}
	self.install()
	grant := self.state(t).given(self.ref)
	if grant == nil {
		t.Fatal("nothing was given")
	}
	return grant
}

// The newest request for the session as a page shows it, nil for none.
func (self *testTeamAgents) request(t *testing.T) *TeamAgentRequest {
	t.Helper()
	return self.keeper(t).requests(self.state(t))[self.ref]
}

// From the request to the end: nothing is given before the session's person said yes, what is given is what was asked, and
// nothing of it is left after the end.
func TestTeamAgentAskedGivenAndEnded(t *testing.T) {
	world := newTestTeamAgents(t)
	filed := world.asked(t, TeamAgentLevelPrompt)
	request := world.request(t)
	if request == nil || request.State != DirectoryRequestPending || !request.Mine || request.Level != TeamAgentLevelPrompt ||
		request.LimitNanoUsd != 2_500_000_000 || request.AccessUntilMillis != world.args(TeamAgentLevelPrompt).UntilMillis {
		t.Fatalf("the request reads %+v", request)
	}
	if summary := filed.Request.GetSummary(); summary != "to look at the draft" {
		t.Errorf("the reason reads %q", summary)
	}
	keeper := world.keeper(t)
	if _, err := keeper.presentGranted(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.install()
	if world.state(t).given(world.ref) != nil {
		t.Fatal("access without a yes")
	}
	world.gate.approve(t, filed, world.net.owner, world.net.ownerMemberId)
	if request = world.request(t); request == nil || request.State != DirectoryRequestApproved || !request.Landing {
		t.Fatalf("after the yes the request reads %+v", request)
	}
	for range 2 {
		// a second pass presents nothing again
		if _, err := keeper.presentGranted(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.install()
	}
	state := world.state(t)
	grant := state.given(world.ref)
	if grant == nil || grant.agentId != world.ref.AgentId || teamAgentLevelOf(grant.level) != TeamAgentLevelPrompt || grant.spendLimitNanoUsd != 2_500_000_000 {
		t.Fatalf("what was given is %+v", grant)
	}
	if request = world.request(t); request == nil || request.State != DirectoryRequestApproved || request.Landing {
		t.Fatalf("once it is given the request reads %+v", request)
	}
	// it is access to that session alone
	other := world.ref
	other.AgentId = NewId()
	if state.given(other) != nil {
		t.Error("another session there was given too")
	}
	if all := state.accesses(func(source, device Id) bool { return true }); len(all) != 1 || all[0].source != world.hostId || all[0].device != world.ref.DeviceId {
		t.Errorf("%d accesses stand", len(all))
	}
	list, err := world.sidecar.TeamAgents(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Agents) != 1 || list.Closed || list.Agents[0].Given == nil || list.Agents[0].Work != TeamAgentAway || list.Agents[0].Own || list.Agents[0].Request == nil {
		t.Fatalf("a session that isn't shown any more, and was given, reads %+v", list.Agents)
	}
	key := list.Agents[0].Given.GrantKey
	for name, each := range map[string]struct {
		args *TeamAgentEndArgs
		want error
	}{
		"nobody confirmed": {args: &TeamAgentEndArgs{GrantKey: key}, want: ErrTeamAgentPerson},
		"another key":      {args: &TeamAgentEndArgs{GrantKey: strings.Repeat("ab", 32), Confirmed: true}, want: ErrTeamAgentGone},
		"no key":           {args: &TeamAgentEndArgs{Confirmed: true}, want: ErrTeamAgentGone},
	} {
		if err := world.sidecar.EndTeamAgentAccess(t.Context(), each.args); !errors.Is(err, each.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := world.sidecar.EndTeamAgentAccess(t.Context(), &TeamAgentEndArgs{GrantKey: key, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	world.install()
	if world.state(t).given(world.ref) != nil || world.request(t) != nil {
		t.Fatal("something of the access is left after its end")
	}
	if _, err := keeper.presentGranted(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.install()
	if world.state(t).given(world.ref) != nil {
		t.Fatal("an ended access came back")
	}
	if use, err := world.sidecar.TeamAgentUse(t.Context(), world.ref); err != nil || use.Work != TeamAgentOver || use.CanSend || use.CanStop {
		t.Errorf("after the end it reads %+v, %v", use, err)
	}
	if err := world.sidecar.SendTeamAgentTask(t.Context(), &TeamAgentTaskArgs{Ref: world.ref, TaskId: NewId(), Text: "go on", Confirmed: true}); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("a task after the end: %v", err)
	}
}

// A no gives nothing, whoever else says yes gives nothing, and a request that was taken back can't be answered any more.
func TestTeamAgentAnsweredNo(t *testing.T) {
	world := newTestTeamAgents(t)
	keeper := world.keeper(t)
	nothing := func(name string) {
		t.Helper()
		// what comes of a request that isn't answered yes is no error of the pass
		if _, err := keeper.presentGranted(t.Context()); err != nil {
			t.Logf("%s: %v", name, err)
		}
		world.install()
		if world.state(t).given(world.ref) != nil {
			t.Fatalf("%s gave access", name)
		}
	}
	filed := world.asked(t, TeamAgentLevelLook)
	world.gate.deny(t, filed, world.net.owner, world.net.ownerMemberId)
	nothing("a no")
	if request := world.request(t); request == nil || request.State != DirectoryRequestDenied {
		t.Fatalf("after the no the request reads %+v", request)
	}
	if err := world.sidecar.CancelTeamAgentRequest(t.Context(), filed.ApprovalId(), true); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("an answered request was taken back: %v", err)
	}

	// the next press is a later one, and the access it asks for ends later: a request of its own
	world.clock.advance(time.Second)
	first := world.asked(t, TeamAgentLevelLook)
	second := world.asked(t, TeamAgentLevelPrompt)
	if status, err := world.gate.inbox.Status(first.ApprovalId()); err != nil || status.State == ApprovalStatusPending {
		t.Errorf("two requests for one session wait: %+v, %v", status, err)
	}
	if err := world.sidecar.CancelTeamAgentRequest(t.Context(), second.ApprovalId(), false); !errors.Is(err, ErrTeamAgentPerson) {
		t.Errorf("taken back unconfirmed: %v", err)
	}
	if err := world.sidecar.CancelTeamAgentRequest(t.Context(), NewId(), true); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("another request taken back: %v", err)
	}
	if err := world.sidecar.CancelTeamAgentRequest(t.Context(), second.ApprovalId(), true); err != nil {
		t.Fatal(err)
	}
	if request := world.request(t); request != nil {
		t.Errorf("a request that was taken back reads %+v", request)
	}
	nothing("a request that was taken back")

	// the person who asks says yes to themselves
	third := world.asked(t, TeamAgentLevelLook)
	func() {
		defer func() { recover() }()
		world.gate.approvals.putDecision(third.ApprovalId(), testTeamAgentYes(t, world, third, world.laptop, world.member))
		_ = world.gate.inbox.Poll(t.Context())
	}()
	nothing("the asking person's own yes")
}

// A yes to request by approver, signed on signer.
func testTeamAgentYes(t *testing.T, world *testTeamAgents, request *StoredApprovalRequest, signer testConfigDevice, approver Id) []byte {
	t.Helper()
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	stored, err := proto.Marshal(testSpendSignedBy(t, signer.sidecarId, signer.key, &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:], Uses: 1,
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), NotAfterMillis: request.Request.GetNotAfterMillis(),
		ApproverMemberId: approver.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(), AuthPin: world.net.log.State().Pin(), Version: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// What can't be asked: a session nobody shows, one's own, a level without its limit, more than the network's rules allow,
// and anything for an agent, a program or nobody's press.
func TestTeamAgentAsksThatAreRefused(t *testing.T) {
	world := newTestTeamAgents(t)
	own := TeamAgentRef{DeviceId: world.laptop.sidecarId, AgentId: NewId()}
	elsewhere := TeamAgentRef{DeviceId: world.hostId, AgentId: NewId()}
	world.shown[own], world.shown[elsewhere] = world.shown[world.ref], world.shown[world.ref]
	for name, each := range map[string]struct {
		change func(args *TeamAgentAskArgs)
		want   error
	}{
		"nobody confirmed": {change: func(args *TeamAgentAskArgs) { args.Confirmed = false }, want: ErrTeamAgentPerson},
		"not shown":        {change: func(args *TeamAgentAskArgs) { args.Ref.AgentId = NewId() }, want: ErrTeamAgentGone},
		"another device's": {change: func(args *TeamAgentAskArgs) { args.Ref.DeviceId = NewId() }, want: ErrTeamAgentGone},
		"their own":        {change: func(args *TeamAgentAskArgs) { args.Ref = own }, want: ErrTeamAgentGone},
		"this device's":    {change: func(args *TeamAgentAskArgs) { args.Ref = elsewhere }, want: ErrTeamAgentGone},
		"no limit":         {change: func(args *TeamAgentAskArgs) { args.LimitNanoUsd = 0 }, want: ErrSidecarActionInvalid},
		"another level":    {change: func(args *TeamAgentAskArgs) { args.Level = "shell" }, want: ErrSidecarActionInvalid},
	} {
		args := world.args(TeamAgentLevelPrompt)
		each.change(args)
		if _, err := world.sidecar.askTeamAgent(t.Context(), args, world.shown); !errors.Is(err, each.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	called := harnessCallContext(t.Context(), &HarnessCall{})
	for name, act := range map[string]func(ctx context.Context) error{
		"the list": func(ctx context.Context) error { _, err := world.sidecar.TeamAgents(ctx); return err },
		"a page":   func(ctx context.Context) error { _, err := world.sidecar.TeamAgentPage(ctx, "notes"); return err },
		"answers":  func(ctx context.Context) error { _, err := world.sidecar.TeamAgentAnswers(ctx); return err },
		"the use":  func(ctx context.Context) error { _, err := world.sidecar.TeamAgentUse(ctx, world.ref); return err },
		"an ask": func(ctx context.Context) error {
			_, err := world.sidecar.askTeamAgent(ctx, world.args(TeamAgentLevelLook), world.shown)
			return err
		},
		"a cancel": func(ctx context.Context) error { return world.sidecar.CancelTeamAgentRequest(ctx, NewId(), true) },
		"to show": func(ctx context.Context) error {
			return world.sidecar.ShowTeamAgent(ctx, &TeamAgentShowArgs{AgentId: NewId(), Shown: true, Confirmed: true})
		},
		"an end": func(ctx context.Context) error {
			return world.sidecar.EndTeamAgentAccess(ctx, &TeamAgentEndArgs{GrantKey: "ab", Confirmed: true})
		},
		"a task": func(ctx context.Context) error {
			return world.sidecar.SendTeamAgentTask(ctx, &TeamAgentTaskArgs{Ref: world.ref, TaskId: NewId(), Text: "a", Confirmed: true})
		},
		"a stop": func(ctx context.Context) error { return world.sidecar.StopTeamAgent(ctx, world.ref, true) },
		"an answer": func(ctx context.Context) error {
			return world.sidecar.DecideTeamAgentAnswer(ctx, &TeamAgentAnswerArgs{AnswerId: NewId(), Send: true, Confirmed: true})
		},
	} {
		if err := act(called); !errors.Is(err, ErrTeamAgentPerson) {
			t.Errorf("%s for an agent: %v", name, err)
		}
	}
	if world.request(t) != nil || len(world.api.posts) != 0 {
		t.Error("a refused act left something")
	}
	// no rule lets anybody ask
	world.net.withAclRows(func(rows *protocol.AclRows) {
		rows.Requests = slices.DeleteFunc(rows.Requests, func(rule *protocol.AclRequestRule) bool {
			return slices.Equal(rule.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)})
		})
	})
	world.install()
	if _, err := world.sidecar.askTeamAgent(t.Context(), world.args(TeamAgentLevelLook), world.shown); !errors.Is(err, ErrTeamAgentRules) {
		t.Errorf("asked with no rule for it: %v", err)
	}
	if list, err := world.sidecar.TeamAgents(t.Context()); err != nil || !list.Closed {
		t.Errorf("without a rule the list reads %+v, %v", list, err)
	}
	world.sidecar.settings.Directory.AccessRequests = false
	if _, err := world.sidecar.askTeamAgent(t.Context(), world.args(TeamAgentLevelLook), world.shown); !errors.Is(err, ErrTeamAgentsNone) {
		t.Errorf("asked while it is off: %v", err)
	}
}

// Who may only look gives no task and stops nothing.
func TestTeamAgentLookGivesNoTask(t *testing.T) {
	world := newTestTeamAgents(t)
	world.given(t, TeamAgentLevelLook)
	if err := world.sidecar.SendTeamAgentTask(t.Context(), &TeamAgentTaskArgs{Ref: world.ref, TaskId: NewId(), Text: "go on", Confirmed: true}); !errors.Is(err, ErrTeamAgentLevel) {
		t.Errorf("a task: %v", err)
	}
	if err := world.sidecar.StopTeamAgent(t.Context(), world.ref, true); !errors.Is(err, ErrTeamAgentLevel) {
		t.Errorf("a stop: %v", err)
	}
	for name, args := range map[string]*TeamAgentTaskArgs{
		"no name": {Ref: world.ref, Text: "go on", Confirmed: true},
		"no text": {Ref: world.ref, TaskId: NewId(), Text: " \u202e\n", Confirmed: true},
		"a book":  {Ref: world.ref, TaskId: NewId(), Text: strings.Repeat("a", teamAgentTaskByteCount+1), Confirmed: true},
	} {
		if err := world.sidecar.SendTeamAgentTask(t.Context(), args); !errors.Is(err, ErrSidecarActionInvalid) {
			t.Errorf("a task with %s: %v", name, err)
		}
	}
	// the other device can't be asked now, which is no error of the page
	if use, err := world.sidecar.TeamAgentUse(t.Context(), world.ref); err != nil || use.Work != TeamAgentAway || use.CanSend || use.CanStop {
		t.Errorf("while the other device is away it reads %+v, %v", use, err)
	}
}

// In a browser the person's key ends an access: the sheet says whose, to which session and what they had, and without the
// key nothing ends.
func TestTeamAgentEndInABrowserTakesThePersonsKey(t *testing.T) {
	world := newTestTeamAgents(t)
	grant := world.given(t, TeamAgentLevelPrompt)
	world.sidecar.SetHarnessSavePresence(func(context.Context, *HarnessSaveStep) SidecarPresenceCheck { return nil })
	posts, said := len(world.api.posts), []string{}
	for name, check := range map[string]SidecarPresenceCheck{
		"no check": nil,
		"put away": func(countersigned []byte) (*bridge.WebAuthnEvidence, error) {
			said = testFactTexts(world.sidecar.presenceSigns.factsOf(countersigned))
			return nil, errors.New("put away")
		},
	} {
		if err := world.sidecar.EndTeamAgentAccess(t.Context(), &TeamAgentEndArgs{GrantKey: teamAgentGivenOf(grant).GrantKey, Confirmed: true, Check: check}); !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(world.api.posts) != posts {
		t.Fatal("it ended without the key")
	}
	for _, text := range []string{"act: session_access_taken_back", "session: " + world.ref.AgentId.String(), "device: " + world.ref.DeviceId.String(),
		"member: " + world.member.String(), "access: session_prompt"} {
		if !slices.Contains(said, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, said)
		}
	}
	if err := world.sidecar.DecideTeamAgentAnswer(t.Context(), &TeamAgentAnswerArgs{AnswerId: NewId(), Send: true, Confirmed: true}); !errors.Is(err, ErrTeamAgentElsewhere) {
		t.Errorf("an answer from a browser: %v", err)
	}
}

// While api doesn't answer, an approved request is presented again only after a wait that grows, however often the ledger's
// own rows wake the keeper. It gives access once api answers, and one that api refuses for good isn't tried again.
func TestTeamAgentGrantIsTriedWithPauses(t *testing.T) {
	world := newTestTeamAgents(t)
	keeper := world.keeper(t)
	// why it gave no access yet, which is said in the log
	said := []error{}
	wakes := func() (posts int, again time.Duration) {
		t.Helper()
		before := len(world.api.posts)
		said = nil
		for range 5 {
			var err error
			if again, err = keeper.presentGranted(t.Context()); err != nil {
				said = append(said, err)
			}
			world.install()
		}
		return len(world.api.posts) - before, again
	}
	for range 100 {
		world.api.answers = append(world.api.answers, "dropped")
	}
	world.gate.approve(t, world.asked(t, TeamAgentLevelPrompt), world.net.owner, world.net.ownerMemberId)
	first, again := wakes()
	if first == 0 || again != teamAgentTryWait {
		t.Fatalf("%d posts, the next in %s", first, again)
	}
	if request := world.request(t); request == nil || request.State != DirectoryRequestApproved || !request.Landing {
		t.Errorf("while nobody knows, the request reads %+v", request)
	}
	// the log's time moves with the device's: api dates what it takes by its own
	world.advance(teamAgentTryWait - time.Second)
	if posts, _ := wakes(); posts != 0 {
		t.Errorf("%d posts before the wait was over", posts)
	}
	world.advance(time.Second)
	if posts, again := wakes(); posts == 0 || posts > first || again != 2*teamAgentTryWait {
		t.Errorf("after the first wait %d posts, the first try made %d, the next in %s", posts, first, again)
	}
	world.advance(teamAgentTryWait)
	if posts, _ := wakes(); posts != 0 {
		t.Errorf("%d posts though the second wait is longer", posts)
	}
	world.api.answers = nil
	world.advance(teamAgentTryWait)
	if posts, again := wakes(); again != 0 || world.state(t).given(world.ref) == nil {
		t.Errorf("once api answers there is no access after %d posts, the next in %s: %v (the log: %v)", posts, again, said, world.api.refused)
	}
	if wait := teamAgentTryWaitOf(1000); wait != teamAgentTryWaitMax {
		t.Errorf("the wait grows to %s", wait)
	}
}

// One whose outcome nobody learns isn't tried for ever: some minutes after its approval has ended that is over, and the
// person can ask again.
func TestTeamAgentGrantIsGivenUp(t *testing.T) {
	world := newTestTeamAgents(t)
	keeper := world.keeper(t)
	for range 100 {
		world.api.answers = append(world.api.answers, "dropped")
	}
	world.gate.approve(t, world.asked(t, TeamAgentLevelPrompt), world.net.owner, world.net.ownerMemberId)
	again, err := keeper.presentGranted(t.Context())
	if again != teamAgentTryWait || len(world.api.posts) == 0 {
		t.Fatalf("%d posts, the next in %s", len(world.api.posts), again)
	}
	// what the log is told of the wait names its cause
	if unconfirmed := (*AclGrantUnconfirmedError)(nil); !errors.As(err, &unconfirmed) {
		t.Errorf("an access that isn't filed yet is said to wait for %v", err)
	}
	world.clock.advance(48 * time.Hour)
	posts := len(world.api.posts)
	if again, err := keeper.presentGranted(t.Context()); again != 0 || err != nil || len(world.api.posts) != posts {
		t.Errorf("long after: %d more posts, the next in %s, %v", len(world.api.posts)-posts, again, err)
	}
	if request := world.request(t); request != nil {
		t.Errorf("long after, the request reads %+v", request)
	}
}

// A session that isn't open on its device: its person still finds who has it and sends the answer that waits, and one
// that nobody was given is no page once its card is gone.
func TestTeamAgentPageOfAClosedSession(t *testing.T) {
	world := newTestTeamAgents(t)
	grant := world.given(t, TeamAgentLevelPrompt)
	guest := harnessGuestWork(grant, world.hostId).guests[0]
	world.answers.begun(t, guest, "say hello")
	if err := world.answers.ended(guest, "hello", ""); err != nil {
		t.Fatal(err)
	}
	// as the session's own device has it
	world.sidecar.identity.SidecarId = world.net.owner.sidecarId
	page, err := world.sidecar.TeamAgentPage(t.Context(), "notes")
	if err != nil {
		t.Fatal(err)
	}
	if page.AgentId != world.ref.AgentId || !page.Here || !page.Offered || page.NotShown != TeamAgentNotShownClosed ||
		len(page.Access) != 1 || page.Access[0].Works || page.Access[0].MemberId != world.member || page.Access[0].LimitNanoUsd != 2_500_000_000 || len(page.Answers) != 1 {
		t.Fatalf("the closed session's page is %+v", page)
	}
	list, err := world.sidecar.TeamAgents(t.Context())
	if err != nil || len(list.Agents) != 1 || !list.Agents[0].Own || list.Agents[0].Name != "notes" {
		t.Errorf("the person's own given session isn't in the list: %+v, %v", list, err)
	}
	// the session is closed for good, and once its name is free one on another device gets it: the answer that waits still has its page
	if _, err := world.cards.client(world.net.owner.sidecarId).Retire(t.Context(), "notes"); err != nil {
		t.Fatal(err)
	}
	if page, err = world.sidecar.TeamAgentPage(t.Context(), "notes"); err != nil || len(page.Access) != 1 || len(page.Answers) != 1 {
		t.Fatalf("the retired session's page is %+v, %v", page, err)
	}
	// a retired session keeps its name from every other device for NameReuseAfter
	world.cards.clock.Set(world.cards.clock.Now().Add(world.cards.settings.NameReuseAfter + time.Second))
	if other, err := world.cards.client(world.cards.phone).Register(t.Context(), &AgentRegisterArgs{Name: "notes", Harness: agentsHarnessName("1.2.3"), Model: "local-gemma"}); err != nil || other.Name != "notes" {
		t.Fatalf("the other device's session is %+v, %v", other, err)
	}
	if page, err = world.sidecar.TeamAgentPage(t.Context(), "notes"); err != nil || !page.Here || page.AgentId != world.ref.AgentId || len(page.Answers) != 1 {
		t.Fatalf("the page of the answer whose session's name another has is %+v, %v", page, err)
	}
	answer := page.Answers[0]
	if err := world.sidecar.DecideTeamAgentAnswer(t.Context(), &TeamAgentAnswerArgs{AnswerId: answer.AnswerId, Digest: answer.Digest, Send: true}); !errors.Is(err, ErrTeamAgentPerson) {
		t.Errorf("sent though nobody confirmed: %v", err)
	}
	if err := world.sidecar.DecideTeamAgentAnswer(t.Context(), &TeamAgentAnswerArgs{AnswerId: answer.AnswerId, Digest: answer.Digest, Send: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if told := world.answers.toldOf(t, guest); told.State != TeamAgentAnswerSent || told.Text != "hello" {
		t.Errorf("the guest is told %+v", told)
	}
	if page, err := world.sidecar.TeamAgentPage(t.Context(), "notes"); err != nil || page.Here || page.AgentId == world.ref.AgentId {
		t.Errorf("with no answer left, the page of the other device's session is %+v, %v", page, err)
	}
	if _, err := world.sidecar.TeamAgentPage(t.Context(), "drafts"); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("the page of no session: %v", err)
	}
}

// One task's name is sent once: a second call says that it was taken, or that nobody can tell.
func TestTeamAgentTaskIsGivenOnce(t *testing.T) {
	world := newTestTeamAgents(t)
	world.given(t, TeamAgentLevelPrompt)
	taken, unsure := NewId(), NewId()
	if err := world.keeper(t).keep(world.ref, func(used *teamAgentUsed) bool {
		used.Tasks[taken.String()] = teamAgentTask{AtMillis: world.clock.Now().UnixMilli(), Taken: true}
		used.Tasks[unsure.String()] = teamAgentTask{AtMillis: world.clock.Now().UnixMilli()}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	for taskId, want := range map[Id]error{taken: nil, unsure: ErrTeamAgentTaskUnsure} {
		if err := world.sidecar.SendTeamAgentTask(t.Context(), &TeamAgentTaskArgs{Ref: world.ref, TaskId: taskId, Text: "go on", Confirmed: true}); !errors.Is(err, want) {
			t.Errorf("a second call: %v, wanted %v", err, want)
		}
	}
}

// A request for a session that this device can't name can only be answered no, whoever hands the yes in.
func TestAgentRequestWithoutItsNameIsOnlyRefused(t *testing.T) {
	world := newTestApproverWorld(t)
	stored, err := NewCanonicalAction(testAgentRequestAction(world.requesterId, world.sidecar.currentIdentity().SidecarId, NewId(), testAgentLevels[1]))
	if err != nil {
		t.Fatal(err)
	}
	// a person's own ask, as every one for another person's agent is
	request := world.putEdited(world.requesterId, stored, func(request *protocol.ApprovalRequest) { request.RunId = nil })
	if item := world.item(request.ApprovalId()); !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) {
		t.Errorf("it can be answered %q", item.Decisions)
	}
	decide := func(decision string) error {
		return world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: decision, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil)
	}
	if err := decide(SidecarDecisionApprove); !errors.Is(err, ErrApprovalUnshown) || world.decisionCount() != 0 {
		t.Errorf("a yes to it: %v, %d decisions", err, world.decisionCount())
	}
	if err := decide(SidecarDecisionDeny); err != nil || world.decisionCount() != 1 {
		t.Errorf("a no to it: %v, %d decisions", err, world.decisionCount())
	}
}
