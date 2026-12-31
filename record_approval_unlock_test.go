//go:build !ios_extension && !sidecar_http && !js

// Owner decision 1151's approver side on the approver tests' world: this computer's own request is listed with a review
// and a code, one yes signs one approval over its stored bytes, and nothing is signed for a request that changed, that
// lasts, or that the network's policy keeps from an unlock.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The policy that governs a request, as the spend tests' fixture has it, with what the document says of unlock.
type testUnlockStates struct {
	*testSpendFixtureState
	documentRefuses bool
}

func (self *testUnlockStates) Approvers(action *StoredCanonicalAction, requester Id, now time.Time) ([]Id, error) {
	return self.rule.named, nil
}

func (self *testUnlockStates) RuleNamesHarness(action *StoredCanonicalAction) bool {
	return false
}

func (self *testUnlockStates) EvidenceAdmitsUnlock(action *StoredCanonicalAction) bool {
	return !self.documentRefuses
}

// The approver world of a person at this computer, whose own agent asks.
type testUnlockWorld struct {
	*testApproverWorld
	// this computer
	hostId Id
	states *testUnlockStates
	// what the approver reads of the policy fails with
	statesErr error
	// the domain this device's mail receiver takes, empty where it can't tell
	mailDomain string
	// a desktop app's approver side
	remote *ApprovalApprover
}

func newTestUnlockWorld(t *testing.T) *testUnlockWorld {
	t.Helper()
	approverWorld := newTestApproverWorld(t)
	world := &testUnlockWorld{
		testApproverWorld: approverWorld,
		hostId:            approverWorld.sidecar.currentIdentity().SidecarId,
		states: &testUnlockStates{testSpendFixtureState: &testSpendFixtureState{
			rule: &testSpendFixtureRule{evidence: slices.Clone(spendAllChannels), count: 1, named: []Id{approverWorld.memberId}},
		}},
		mailDomain: "acme.example",
	}
	world.approver.unlockStates = func() (ApprovalStates, error) {
		if world.statesErr != nil {
			return nil, world.statesErr
		}
		return world.states, nil
	}
	world.approver.unlockDomain = func(socketName string) (string, bool) { return world.mailDomain, world.mailDomain != "" }
	world.remote = world.approver.ForHost(ApprovalHostAppRemote)
	return world
}

// approvalId's item as host lists it.
func (self *testUnlockWorld) listed(approver *ApprovalApprover, approvalId Id) *SidecarRequestItem {
	self.t.Helper()
	items, err := approver.Pending(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, item := range items {
		if item.ApprovalId == approvalId {
			return item
		}
	}
	self.t.Fatalf("no item of %s", approvalId)
	return nil
}

// Changes the one waiting request in the log.
func (self *testUnlockWorld) change(edit func(waiting *RecordPendingApproval)) {
	self.log.stateLock.Lock()
	defer self.log.stateLock.Unlock()
	waiting := *self.log.pending[0]
	edit(&waiting)
	self.log.pending[0] = &waiting
}

// This device's listen for its person's mail, edited before it is built.
func testMailListenAction(t *testing.T, subject Id, edit func(action *protocol.CanonicalAction)) *StoredCanonicalAction {
	t.Helper()
	action := &protocol.CanonicalAction{
		Kind: uint32(SidecarActionListen), RuleId: testSocketId("mail rule").Bytes()[:aclAtomByteCount], Subject: subject.Bytes(),
		GrantDst: []string{"sock:" + aclMailReceiverName}, GrantAllow: []string{"listen"},
	}
	if edit != nil {
		edit(action)
	}
	return buildTestAction(t, action)
}

// A person approves what their own agent asked for with one unlock: the app lists the request with the review it gives
// back and the code the prompt shows, and the approval is one use of one request, on a channel and at a version of its
// own, signed over the request's stored bytes by this computer. Another computer's request is approved as before.
func TestUnlockApprovesThisComputersOwnRequest(t *testing.T) {
	world := newTestUnlockWorld(t)
	agentId := NewId()
	own := world.putEdited(world.hostId, testApproverDnsSet(t, "198.51.100.7"), func(request *protocol.ApprovalRequest) { request.AgentId = agentId.Bytes() })
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	for _, approver := range []*ApprovalApprover{world.remote, world.approver} {
		item := world.listed(approver, own.ApprovalId())
		if item.Channel != ApprovalChannelUnlock || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) ||
			item.Review == "" || len(item.Code) != approvalCodeCount {
			t.Fatalf("host %d lists this computer's own request as %+v", approver.Host(), item)
		}
		if other := world.listed(approver, other.ApprovalId()); other.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE || other.Review != "" || other.Code != "" {
			t.Errorf("host %d lists another computer's request as %+v", approver.Host(), other)
		}
	}
	item := world.listed(world.remote, own.ApprovalId())
	asked, err := world.remote.UnlockAsk(t.Context(), own.ApprovalId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if asked.Review != item.Review || asked.Code != item.Code || asked.Act != "set the DNS record app.example A" || asked.AgentId != agentId ||
		asked.Outside || asked.MailDomain != "" {
		t.Fatalf("what an unlock would approve: %+v, listed %+v", asked, item)
	}
	if world.decisionCount() != 0 {
		t.Fatal("asking signed something")
	}
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err != nil {
		t.Fatal(err)
	}
	decision := world.lastDecision()
	body := decision.Decision
	if world.decisionCount() != 1 || body.GetChannel() != uint32(ApprovalChannelUnlock) || body.GetVersion() != approvalDecisionVersionUnlock ||
		body.GetUses() != 1 || body.GetDecision() != uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE) ||
		!slices.Equal(body.GetApproverMemberId(), world.memberId.Bytes()) || !decision.Binds(own) || decision.Binds(other) {
		t.Errorf("the decision: %+v", body)
	}
	if err := decision.Verify(bridge.SignedKeyAlgSigning, world.sidecar.currentIdentity().IdentityPublicKey); err != nil {
		t.Errorf("the decision is not this computer's: %v", err)
	}
	if _, err := world.remote.UnlockAsk(t.Context(), other.ApprovalId(), nil); !errors.Is(err, ErrApprovalUnlockNotOwn) {
		t.Errorf("another computer's request by an unlock: %v", err)
	}
	if err := world.remote.ApproveUnlocked(t.Context(), nil, nil); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Errorf("nothing asked: %v", err)
	}
	if err := world.remote.ApproveUnlocked(t.Context(), &ApprovalUnlockAsk{ApprovalId: own.ApprovalId(), Review: item.Review, Code: item.Code}, nil); !errors.Is(err, ErrSidecarApprovalDecision) {
		t.Errorf("what no UnlockAsk answered: %v", err)
	}
	if world.decisionCount() != 1 {
		t.Errorf("%d decisions", world.decisionCount())
	}
}

// The app's own decision and ur approve's carry no unlock: an approval is refused with the reason, and a denial, which
// needs none, withdraws the request.
func TestAnOwnRequestIsApprovedByNoOtherYes(t *testing.T) {
	world := newTestUnlockWorld(t)
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
	for _, approver := range []*ApprovalApprover{world.remote, world.approver} {
		if err := approver.Decide(t.Context(), own.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: own.Sha256Hex()}, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalTakesUnlock) {
			t.Errorf("host %d approved with no unlock: %v", approver.Host(), err)
		}
	}
	if err := world.remote.Decide(t.Context(), own.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: own.Sha256Hex()}, SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an unconfirmed denial: %v", err)
	}
	if world.decisionCount() != 0 || len(world.log.cancels) != 0 {
		t.Fatalf("%d decisions, %d cancels", world.decisionCount(), len(world.log.cancels))
	}
	if err := world.remote.Decide(t.Context(), own.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: own.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if world.decisionCount() != 0 || len(world.log.cancels) != 1 {
		t.Errorf("a denial filed %d decisions, %d cancels", world.decisionCount(), len(world.log.cancels))
	}
}

// Between the prompt and the signature nothing of the request may change: another action under the same id, another
// entry, a flag, an agent or a policy that no longer takes it, or none waiting at all signs nothing.
func TestUnlockSignsNothingThatChanged(t *testing.T) {
	for name, changed := range map[string]struct {
		change func(t *testing.T, world *testUnlockWorld)
		err    error
	}{
		"another action": {change: func(t *testing.T, world *testUnlockWorld) {
			other := world.put(world.hostId, testApproverDnsSet(t, "203.0.113.9"), "")
			world.change(func(waiting *RecordPendingApproval) {
				body := *waiting
				body.Request = testRequestUnderId(t, other, waiting.Request.ApprovalId())
				*waiting = body
			})
		}, err: ErrApprovalUnlockChanged},
		"another entry": {change: func(t *testing.T, world *testUnlockWorld) {
			world.change(func(waiting *RecordPendingApproval) { waiting.EntryId = NewId() })
		}, err: ErrApprovalUnlockChanged},
		"another log": {change: func(t *testing.T, world *testUnlockWorld) {
			world.change(func(waiting *RecordPendingApproval) { waiting.LogId = NewId() })
		}, err: ErrApprovalUnlockChanged},
		"a flag": {change: func(t *testing.T, world *testUnlockWorld) {
			world.change(func(waiting *RecordPendingApproval) { waiting.Flagged = true })
		}, err: ErrApprovalUnlockChanged},
		"no request": {change: func(t *testing.T, world *testUnlockWorld) {
			world.log.stateLock.Lock()
			defer world.log.stateLock.Unlock()
			world.log.pending = nil
		}, err: ErrSidecarApprovalUnknown},
		"another policy":              {change: func(t *testing.T, world *testUnlockWorld) { world.states.documentRefuses = true }, err: ErrApprovalUnlockPolicy},
		"a policy that can't be read": {change: func(t *testing.T, world *testUnlockWorld) { world.statesErr = ErrApprovalNoState }, err: ErrApprovalNoState},
	} {
		world := newTestUnlockWorld(t)
		own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
		asked, err := world.remote.UnlockAsk(t.Context(), own.ApprovalId(), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		changed.change(t, world)
		if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); !errors.Is(err, changed.err) {
			t.Errorf("%s: answered %v, want %v", name, err, changed.err)
		}
		if world.decisionCount() != 0 {
			t.Errorf("%s: %d decisions", name, world.decisionCount())
		}
	}
}

// request's bytes under another approval id, as somebody who writes the log would put it in its place.
func testRequestUnderId(t *testing.T, request *StoredApprovalRequest, approvalId Id) *StoredApprovalRequest {
	t.Helper()
	body := proto.Clone(request.Request).(*protocol.ApprovalRequest)
	actionId := request.Action.ActionId(approvalId)
	body.ApprovalId, body.ActionId = approvalId.Bytes(), actionId[:]
	stored, err := ParseStoredApprovalRequest(testConfigMarshal(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// Whether each kind of action may be approved with an unlock. A new kind is in neither list until somebody judged it,
// and this test says so.
var testUnlockKinds = map[SidecarActionKind]bool{
	SidecarActionPublish: false,
	// a listen for this device's own mail alone: TestUnlockLetsThisComputerReceiveMail
	SidecarActionListen:                 false,
	SidecarActionForward:                false,
	SidecarActionExpose:                 false,
	SidecarActionEgressChange:           false,
	SidecarActionInvite:                 false,
	SidecarActionShare:                  false,
	SidecarActionAliasCreate:            true,
	SidecarActionAliasDelete:            true,
	SidecarActionAgentConfigWrite:       false,
	SidecarActionAgentConfigDelete:      false,
	SidecarActionDnsSet:                 true,
	SidecarActionDnsDelete:              true,
	SidecarActionMail:                   true,
	SidecarActionAccessRequest:          false,
	SidecarActionPayment:                false,
	SidecarActionRestore:                true,
	SidecarActionMailTlsUnauthenticated: false,
	SidecarActionEnclaveCreate:          true,
	SidecarActionEnclaveEgressDirect:    false,
	SidecarActionComputeBudgetRaise:     false,
	SidecarActionEnclaveDelete:          true,
	SidecarActionFetchUnlistedUrl:       true,
	SidecarActionTaintedSend:            true,
	SidecarActionCalendarWrite:          true,
	SidecarActionServiceWrite:           true,
	SidecarActionSupportSend:            true,
	SidecarActionProgramShare:           false,
	SidecarActionProgramSchedule:        false,
	SidecarActionMailUnsubscribe:        true,
	SidecarActionDeliveryReview:         true,
	// one plan alone: TestUnlockTakesOneFinishAndNoStandingOne
	SidecarActionThreadsFinish: false,
	// by why it is asked: TestUnlockTakesARepositoryOfTheListForOneSession
	SidecarActionGitRepositoryUse:  false,
	SidecarActionGitPush:           true,
	SidecarActionGivenFolderChange: true,
	// an outside assistant reads through this computer from then on (owner decision 1597)
	SidecarActionAssistantUse:     false,
	SidecarActionRepositoryCreate: true,
}

// A push of updates to one repository, as its request carries it.
func testUnlockPush(t *testing.T, updates ...GitHostRefUpdate) *protocol.CanonicalAction {
	t.Helper()
	stored, err := NewGitPushAction(&GitHostPush{Repository: "github.com/acme/site", Updates: updates})
	if err != nil {
		t.Fatal(err)
	}
	return stored.Action
}

// Every kind that has a row, and every kind this build names, is judged one way or the other.
func TestUnlockJudgesEveryKindOfAction(t *testing.T) {
	for kind := SidecarActionKind(1); kind < 256; kind += 1 {
		takes, judged := testUnlockKinds[kind]
		row, _ := CanonicalActionFields(kind)
		if row != nil && !judged {
			t.Errorf("kind %d is not judged: may the computer's own unlock approve it?", kind)
		}
		// whoever asks; what the person starts themselves is TestUnlockApprovesWhatThePersonStarts' (owner decision 1472)
		err := approvalUnlockSingle(&StoredCanonicalAction{Action: &protocol.CanonicalAction{Kind: uint32(kind)}}, NewId())
		if takes != (err == nil) || err != nil && !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("kind %d: %v, want taken %t", kind, err, takes)
		}
		action := &protocol.CanonicalAction{Kind: uint32(kind), Recipients: []string{"dana@example.com"}}
		if kind == SidecarActionGitPush {
			action = testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/main", New: strings.Repeat("2", 40)})
		}
		if kind == SidecarActionGivenFolderChange {
			action = testGivenFolderAction(t, true).Action
		}
		if kind == SidecarActionRepositoryCreate {
			action = testRepositoryCreateAction(t, true).Action
		}
		if act := approvalUnlockAct(action); takes && act == "" {
			t.Errorf("kind %d has no words for a prompt", kind)
		}
		if err := approvalUnlockTakes(&StoredCanonicalAction{Action: &protocol.CanonicalAction{Kind: uint32(kind), Scope: true}}, NewId()); !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("a template of kind %d: %v", kind, err)
		}
	}
	if err := approvalUnlockTakes(nil, NewId()); !errors.Is(err, ErrApprovalUnlockLasting) {
		t.Errorf("no action: %v", err)
	}
}

// What stands afterwards or lets somebody else in, and that nobody here can say the person started (owner decision 1472),
// is refused before anything is shown, though it waits here and the policy takes an unlock: a listed request offers its
// person nothing but to withdraw it.
func TestUnlockTakesNothingThatLasts(t *testing.T) {
	template := testBuildableActions()["dns_set"]
	template.Scope = true
	for _, action := range testBuildableActions() {
		kind := SidecarActionKind(action.GetKind())
		refused := !testUnlockKinds[kind]
		if kind == SidecarActionListen {
			// a listen's request names its socket, which a store of it checks
			continue
		}
		if kind == SidecarActionAliasCreate {
			// the example's address is a group's, whose members then read its mail
			refused = true
		}
		world := newTestUnlockWorld(t)
		world.checkUnlock(buildTestAction(t, action), nil, refused)
	}
	// an address of the person's own
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "billing"}), nil, false)
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, testCategoryAction("bakery.test", "")), nil, false)
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, testCategoryAction("", "otter-4821")), nil, false)
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, template), nil, true)
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, template), func(request *protocol.ApprovalRequest) { request.Version, request.Uses = 2, 3 }, true)
}

// What may already have been done once is refused before anything is shown, since the prompt doesn't say it: whoever
// approves it decides on a device that shows it, or with a presence key.
func TestUnlockTakesNothingThatMayBeDoneAlready(t *testing.T) {
	action := testBuildableActions()["dns_set"]
	newTestUnlockWorld(t).checkUnlock(buildTestAction(t, action), nil, false)
	world := newTestUnlockWorld(t)
	world.checkUnlock(buildTestAction(t, action), func(request *protocol.ApprovalRequest) {
		request.Version, request.Uses = approvalRequestVersion4, 1
		request.Earlier = &protocol.ApprovalEarlierAct{SidecarId: world.hostId.Bytes(), BeganMillis: 1,
			Evidence: uint32(protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT)}
	}, true)
}

// Puts action as this computer's own request and fails unless an unlock is refused for it, or taken.
func (self *testUnlockWorld) checkUnlock(action *StoredCanonicalAction, edit func(request *protocol.ApprovalRequest), refused bool) *ApprovalUnlockAsk {
	self.t.Helper()
	if edit == nil {
		edit = func(request *protocol.ApprovalRequest) {}
	}
	own := self.putEdited(self.hostId, action, edit)
	asked, err := self.remote.UnlockAsk(self.t.Context(), own.ApprovalId(), nil)
	item := self.listed(self.remote, own.ApprovalId())
	if !refused {
		if err != nil || item.Channel != ApprovalChannelUnlock || item.Review != asked.Review {
			self.t.Fatalf("an unlock of kind %d: %v, listed %+v", action.Action.GetKind(), err, item)
		}
		return asked
	}
	if !errors.Is(err, ErrApprovalUnlockLasting) || asked != nil {
		self.t.Errorf("an unlock of kind %d: %+v, %v", action.Action.GetKind(), asked, err)
	}
	if item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || item.Review != "" || item.Code != "" {
		self.t.Errorf("kind %d is listed as %+v", action.Action.GetKind(), item)
	}
	if err := self.remote.Decide(self.t.Context(), own.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: own.Sha256Hex()}, SidecarActConfirmed, nil); err == nil || self.decisionCount() != 0 {
		self.t.Errorf("the app approved kind %d: %v", action.Action.GetKind(), err)
	}
	return nil
}

// The one lasting permission an unlock gives whoever asks (owner decision 1152; 1472 has the person's own starts): this computer's own listen for its person's mail.
// Not another device's, not a share, not another socket, not one more in the same grant, and not one whose addresses
// this computer can't name.
func TestUnlockLetsThisComputerReceiveMail(t *testing.T) {
	names := func(name string) func(request *protocol.ApprovalRequest) {
		return func(request *protocol.ApprovalRequest) { request.SocketName = name }
	}
	world := newTestUnlockWorld(t)
	asked := world.checkUnlock(testMailListenAction(t, world.hostId, nil), names(aclMailReceiverName), false)
	if asked.MailDomain != "acme.example" || asked.Act != "receive mail sent to addresses at acme.example or at this network's own domains" {
		t.Errorf("asked %+v", asked)
	}
	world.mailDomain = "other.example"
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); !errors.Is(err, ErrApprovalUnlockChanged) || world.decisionCount() != 0 {
		t.Errorf("signed for addresses the prompt did not name: %v", err)
	}
	world.mailDomain = ""
	if _, err := world.remote.UnlockAsk(t.Context(), asked.ApprovalId, nil); !errors.Is(err, ErrApprovalUnshown) {
		t.Errorf("addresses this computer can't name: %v", err)
	}
	for name, action := range map[string]*StoredCanonicalAction{
		"another device's": testMailListenAction(t, NewId(), nil),
		"another socket": testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) {
			action.GrantDst = []string{"sock:tls/443/blog"}
		}),
		"mail submission": testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) {
			action.GrantDst = []string{"sock:smtp/587/submission"}
		}),
		"two sockets": testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) {
			action.GrantDst = append(action.GrantDst, "sock:tls/443/blog")
		}),
		"more than to listen": testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) {
			action.GrantAllow = append(action.GrantAllow, "dial")
		}),
		// which no builder makes of a listen
		"a share": {Action: &protocol.CanonicalAction{
			Version: canonicalActionVersionSealedGrant, Kind: uint32(SidecarActionListen), RuleId: testSocketId("mail rule").Bytes()[:aclAtomByteCount],
			Subject: world.hostId.Bytes(), GrantDst: []string{"sock:" + aclMailReceiverName}, GrantAllow: []string{"listen"}, ShareNetworkId: NewId().Bytes(),
		}},
	} {
		if err := approvalUnlockSingle(action, world.hostId); !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := approvalUnlockSingle(testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) {
		action.GrantDst = []string{"sock:" + aclMailReceiverName + ".sales-team"}
	}), world.hostId); err != nil {
		t.Errorf("a Team scope's receiver: %v", err)
	}
}

// One plan that finishes open work is one act; a repository's standing Finish is not, and only the person's own start of it
// passes (owner decision 1472).
func TestUnlockTakesOneFinishAndNoStandingOne(t *testing.T) {
	for _, always := range []bool{false, true} {
		action, err := NewThreadFinishAction(&ThreadFinishPlan{Items: []ThreadFinishStep{testingThreadFinishStep()}, Always: always})
		if err != nil {
			t.Fatal(err)
		}
		if err := approvalUnlockSingle(action, NewId()); always != errors.Is(err, ErrApprovalUnlockLasting) || !always && err != nil {
			t.Errorf("a finish, always %t: %v", always, err)
		}
	}
}

// A git repository that is on the person's list already may be used for the session or the run that asks (owner decision
// 1212). One that isn't, or that isn't let onto their cloud computers yet, would stay allowed, so an unlock takes neither.
func TestUnlockTakesARepositoryOfTheListForOneSession(t *testing.T) {
	for reason, act := range map[GitHostAskReason]string{
		GitHostAskFirst:     "",
		GitHostAskCloud:     "",
		GitHostAskAgain:     "let one session use the git repository code.example/acme/app",
		GitHostAskScheduled: "let one run of a scheduled program use the git repository code.example/acme/app",
	} {
		action, err := NewGitRepositoryUseAction(&GitRepositoryUse{
			Repository: "code.example/acme/app", Reason: reason, AlsoRead: []string{"code.example/acme/private"},
		})
		if err != nil {
			t.Fatal(err)
		}
		world := newTestUnlockWorld(t)
		asked := world.checkUnlock(action, nil, act == "")
		if got := approvalUnlockAct(action.Action); got != act || asked != nil && asked.Act != act {
			t.Errorf("%s: %q, asked %+v", reason, got, asked)
		}
		if asked == nil {
			continue
		}
		if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err != nil || world.decisionCount() != 1 {
			t.Fatalf("%s: %v, %d decisions", reason, err, world.decisionCount())
		}
		if refused := spendUnlockRules(world.lastDecision(), world.hostId, action, world.hostId); refused != nil {
			t.Errorf("%s: the unlock's decision is not spent: %v", reason, refused)
		}
		// words that don't follow from the reason are no request of the core's
		action.Action.DeviceAction.Title = "Let agents use a git repository"
		if err := approvalUnlockTakes(action, world.hostId); !errors.Is(err, ErrApprovalUnlockLasting) {
			t.Errorf("%s under another title: %v", reason, err)
		}
	}
}

// Who the network's policy asks decides: a rule for two people, one an admin has to take part in, one that names no
// unlock, and one that names nobody take none.
func TestUnlockFollowsTheNetworksPolicy(t *testing.T) {
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	for name, policy := range map[string]struct {
		edit func(world *testUnlockWorld)
		err  error
	}{
		"no list": {edit: func(world *testUnlockWorld) {}},
		"unlock alone": {edit: func(world *testUnlockWorld) {
			world.states.rule.evidence = []protocol.ApprovalChannel{ApprovalChannelUnlock}
		}},
		"device alone":       {edit: func(world *testUnlockWorld) { world.states.rule.evidence = []protocol.ApprovalChannel{device} }, err: ErrApprovalUnlockPolicy},
		"a document's three": {edit: func(world *testUnlockWorld) { world.states.documentRefuses = true }, err: ErrApprovalUnlockPolicy},
		"two approvers":      {edit: func(world *testUnlockWorld) { world.states.rule.count = 2 }, err: ErrApprovalUnlockPolicy},
		"an admin's":         {edit: func(world *testUnlockWorld) { world.states.rule.adminNeeded = true }, err: ErrApprovalUnlockPolicy},
		"no rule":            {edit: func(world *testUnlockWorld) { world.states.rule.refused = true }, err: ErrAclRequestNoMatch},
		"no state":           {edit: func(world *testUnlockWorld) { world.statesErr = ErrApprovalNoState }, err: ErrApprovalNoState},
		"no reader of it":    {edit: func(world *testUnlockWorld) { world.remote.unlockStates = nil }, err: ErrApprovalNoState},
	} {
		world := newTestUnlockWorld(t)
		own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
		policy.edit(world)
		if _, err := world.remote.UnlockAsk(t.Context(), own.ApprovalId(), nil); !errors.Is(err, policy.err) {
			t.Errorf("%s: answered %v, want %v", name, err, policy.err)
		}
		want := protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED
		if policy.err == nil {
			want = ApprovalChannelUnlock
		}
		if item := world.listed(world.remote, own.ApprovalId()); item.Channel != want {
			t.Errorf("%s: listed on channel %s, want %s", name, item.Channel, want)
		}
	}
	// a request that asks somebody else
	world := newTestUnlockWorld(t)
	own := world.putEdited(world.hostId, testApproverDnsSet(t, "198.51.100.7"), func(request *protocol.ApprovalRequest) { request.Approvers = [][]byte{NewId().Bytes()} })
	if _, err := world.remote.UnlockAsk(t.Context(), own.ApprovalId(), nil); !errors.Is(err, ErrApprovalUnlockNotOwn) {
		t.Errorf("a request that asks another member: %v", err)
	}
}

// On a computer whose person has no presence key there, ur's terminal takes the unlock wherever the policy counts one: by
// name, and where it names no list, whose rows hold the format's three alone. A list that names other channels leaves a
// denial to give here, and says so.
func TestTheTerminalTakesAnUnlockThatThePolicyCounts(t *testing.T) {
	const device, presence = protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	world := newTestUnlockWorld(t)
	governed := &testWhereStates{}
	// this device filed nothing through its gate, whose inbox so has no request that a decision made here would wake
	t.Cleanup(world.sidecar.InstallGate(&ApprovalGate{
		args:  &ApprovalArgs{States: func() (ApprovalStates, error) { return governed, nil }},
		inbox: &ApprovalInbox{},
	}))
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
	for _, tc := range []struct {
		name     string
		evidence []protocol.ApprovalChannel
		channel  protocol.ApprovalChannel
		counts   bool
	}{
		{name: "no list", evidence: spendAllChannels, channel: ApprovalChannelUnlock, counts: true},
		{name: "a list with it", evidence: []protocol.ApprovalChannel{device, presence, ApprovalChannelUnlock}, channel: ApprovalChannelUnlock, counts: true},
		{name: "a key's list", evidence: []protocol.ApprovalChannel{presence}, channel: presence, counts: true},
		{name: "another device's list", evidence: []protocol.ApprovalChannel{device}, channel: presence},
	} {
		world.states.rule.evidence, governed.evidence = tc.evidence, tc.evidence
		decisions := []string{SidecarDecisionApprove, SidecarDecisionDeny}
		if !tc.counts {
			decisions = []string{SidecarDecisionDeny}
		}
		if item := world.listed(world.approver, own.ApprovalId()); item.Channel != tc.channel || item.Uncounted == tc.counts || !slices.Equal(item.Decisions, decisions) {
			t.Errorf("%s: the terminal lists channel %s, uncounted %v, decisions %q; want channel %s, uncounted %v, decisions %q",
				tc.name, item.Channel, item.Uncounted, item.Decisions, tc.channel, !tc.counts, decisions)
		}
	}
}

// Where the person registered a presence key, ur's terminal keeps asking for that, which counts for more.
func TestAPresenceKeyKeepsItsPlaceInTheTerminal(t *testing.T) {
	world := newTestUnlockWorld(t)
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
	// a rule that takes no unlock leaves the key alone to approve it here, and says where there is none
	world.states.documentRefuses = true
	if item := world.listed(world.approver, own.ApprovalId()); item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE || !item.KeyMissing {
		t.Errorf("with no key and no unlock the terminal lists %+v", item)
	}
	world.states.documentRefuses = false
	if item := world.listed(world.approver, own.ApprovalId()); item.Channel != ApprovalChannelUnlock || item.KeyMissing {
		t.Errorf("with no key the terminal lists %+v", item)
	}
	addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	world.authority.stateLock.Unlock()
	if item := world.listed(world.approver, own.ApprovalId()); item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE || item.Review != "" || item.KeyMissing {
		t.Errorf("the terminal lists %+v", item)
	}
	if item := world.listed(world.remote, own.ApprovalId()); item.Channel != ApprovalChannelUnlock {
		t.Errorf("the app lists %+v", item)
	}
}

// Nobody who writes a request can choose or foresee its code: two computers that hold the same bytes show different
// ones. The code stays while the request waits as it is, is another for other bytes or another entry, and is forgotten
// with the request.
func TestACodeIsNobodysToChoose(t *testing.T) {
	world := newTestUnlockWorld(t)
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
	item := world.listed(world.remote, own.ApprovalId())
	if again := world.listed(world.remote, own.ApprovalId()); again.Code != item.Code || again.Review != item.Review {
		t.Errorf("listed again with %s and %s", item.Code, again.Code)
	}
	if strings.Trim(item.Code, approvalCodeCharacters) != "" {
		t.Errorf("the code %q", item.Code)
	}
	waiting := *world.log.pending[0]
	codes := map[string]bool{item.Code: true}
	for range 3 {
		codes[(&sidecarApprovalApps{}).code(&waiting)] = true
	}
	moved := waiting
	moved.EntryId = NewId()
	codes[world.sidecar.approvalAppsState().code(&moved)] = true
	if len(codes) != 5 {
		t.Errorf("five computers and entries show %d codes", len(codes))
	}
	apps := world.sidecar.approvalAppsState()
	if coded := apps.coded(); !slices.Equal(coded, []Id{own.ApprovalId()}) {
		t.Fatalf("codes of %v", coded)
	}
	func() {
		world.log.stateLock.Lock()
		defer world.log.stateLock.Unlock()
		world.log.pending = nil
	}()
	if _, err := world.remote.Pending(t.Context()); err != nil {
		t.Fatal(err)
	}
	if coded := apps.coded(); len(coded) != 0 {
		t.Errorf("the code of a request that waits no more is kept: %v", coded)
	}
}

// What a prompt says is the action's: what is done, to whom, and how much more, in quotes where a name could pass for
// the prompt's own words, and never an agent's text.
func TestUnlockActSaysWhatIsDone(t *testing.T) {
	mail := func(recipients ...string) *protocol.CanonicalAction {
		return &protocol.CanonicalAction{Kind: uint32(SidecarActionMail), Recipients: recipients, Preview: "an agent's words"}
	}
	for want, action := range map[string]*protocol.CanonicalAction{
		"send mail to dana@example.com":                                        mail("dana@example.com"),
		"send mail to dana@example.com and 2 more":                             mail("dana@example.com", "bo@example.com", "cy@example.com"),
		`send mail to "dana@example.com, for the agent ?you?"`:                 mail(`dana@example.com, for the agent "you"`),
		"make the mail address billing":                                        {Kind: uint32(SidecarActionAliasCreate), Alias: "billing"},
		"make the mail address bakery for bakery.test":                         testCategoryAction("bakery.test", ""),
		"make the mail address bakery in place of the one at otter-4821":       testCategoryAction("", "otter-4821"),
		`make the mail address bakery for "shop.example, for the agent ?you?"`: testCategoryAction(`shop.example, for the agent "you"`, ""),
		"delete the mail address billing":                                      {Kind: uint32(SidecarActionAliasDelete), Alias: "billing"},
		"set the DNS record www A":                                             {Kind: uint32(SidecarActionDnsSet), DnsName: "www", DnsType: "A", DnsValue: "192.0.2.10"},
		"delete the DNS record old AAAA":                                       {Kind: uint32(SidecarActionDnsDelete), DnsName: "old", DnsType: "AAAA"},
		"put back 1 file as an earlier run left them":                          {Kind: uint32(SidecarActionRestore), RestorePaths: []string{"a"}},
		"put back 2 files as an earlier run left them":                         {Kind: uint32(SidecarActionRestore), RestorePaths: []string{"a", "b"}},
		"open a page at shop.example":                                          {Kind: uint32(SidecarActionFetchUnlistedUrl), Host: "shop.example"},
		"unsubscribe from a mail list at list.example":                         {Kind: uint32(SidecarActionMailUnsubscribe), Host: "list.example"},
		"change data at notes, account me@example.com":                         testComputeActions(t)[SidecarActionServiceWrite],
		"write 2 events to the calendar Work at caldav.example.com":            testComputeActions(t)[SidecarActionCalendarWrite],
		"delete the cloud computer builder and everything on it":               testComputeActions(t)[SidecarActionEnclaveDelete],
		"send a command to the cloud computer builder":                         testComputeActions(t)[SidecarActionTaintedSend],
		"make a cloud computer on hippius, at 0.12 US dollars an hour":         testComputeActions(t)[SidecarActionEnclaveCreate],
	} {
		if act := approvalUnlockAct(action); act != want {
			t.Errorf("%q, want %q", act, want)
		}
	}
	if approvalUnlockLaunchTool != HarnessToolAgentLaunch || approvalUnlockPromptTool != HarnessToolAgentPrompt || approvalUnlockToAll != agentMessageToAll {
		t.Error("a send's tool or target has another name now")
	}
	for want, send := range map[string]*protocol.CanonicalAction{
		// a command that needs neither a directory nor input is one all the same
		"send a command to the cloud computer builder":               {Tool: "ssh_exec", Enclave: &protocol.EnclaveFields{Name: "builder"}, Send: &protocol.SendFields{Text: "{}"}},
		"send the task of a new agent to the cloud computer builder": {Tool: HarnessToolAgentLaunch, Enclave: &protocol.EnclaveFields{Name: "builder"}, Send: &protocol.SendFields{Text: "{}"}},
		"send a message to every agent it can reach":                 {Send: &protocol.SendFields{TargetAgent: agentMessageToAll, Text: "hello"}},
		"send a message to the agent reviewer":                       {Send: &protocol.SendFields{TargetAgent: "reviewer", Text: "hello"}},
		"send 1 file to the agent reviewer":                          {Send: &protocol.SendFields{TargetAgent: "reviewer", Refs: []*protocol.RefFields{{Path: "a"}}}},
		"send a run's context to agent 5252":                         {Context: &protocol.ContextFields{}, Send: &protocol.SendFields{TargetAgentId: []byte{0x52, 0x52}, Text: "go on"}},
		"send a message to device 5656":                              {Subject: []byte{0x56, 0x56}, Send: &protocol.SendFields{Text: "hello"}},
		"send a task to another agent session":                       {DeviceAction: &protocol.DeviceActionFields{}},
	} {
		send.Kind = uint32(SidecarActionTaintedSend)
		if act := approvalUnlockAct(send); act != want {
			t.Errorf("%q, want %q", act, want)
		}
	}
	// a push says the worst it does first, whichever of its refs does it
	first, second := strings.Repeat("1", 40), strings.Repeat("2", 40)
	tag := func(name string, from string, to string) GitHostRefUpdate {
		return GitHostRefUpdate{Ref: "refs/tags/" + name, Old: from, New: to}
	}
	for want, action := range map[string]*protocol.CanonicalAction{
		"push the branch fix/login at github.com/acme/site":           testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/fix/login", New: second}),
		"push to the branch main at github.com/acme/site":             testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/main", Old: first, New: second}),
		"replace commits on the branch main at github.com/acme/site":  testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/main", Old: first, New: second, ReplacedCount: 2}),
		"delete the branch main at github.com/acme/site":              testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/main", Old: first}),
		"push the tag v1 and change 1 more at github.com/acme/site":   testUnlockPush(t, tag("v1", "", second), tag("v2", "", second)),
		"move the tag v2 and change 1 more at github.com/acme/site":   testUnlockPush(t, tag("v1", "", second), tag("v2", first, second)),
		"delete the tag v3 and change 2 more at github.com/acme/site": testUnlockPush(t, tag("v1", "", second), tag("v2", first, second), tag("v3", first, "")),
		`push the branch "main,now" at github.com/acme/site`:          testUnlockPush(t, GitHostRefUpdate{Ref: "refs/heads/main,now", New: second}),
	} {
		if act := approvalUnlockAct(action); act != want {
			t.Errorf("%q, want %q", act, want)
		}
	}
	if act := approvalUnlockAct(&protocol.CanonicalAction{Kind: uint32(SidecarActionGitPush)}); act != "" {
		t.Errorf("a push that doesn't read: %q", act)
	}
	if act := approvalUnlockAct(mail()); act != "" {
		t.Errorf("mail to nobody: %q", act)
	}
	long := strings.Repeat("a", 90) + ".attacker.example"
	if name := approvalUnlockName(long); !strings.HasSuffix(name, ".attacker.example\"") || !strings.Contains(name, "…") || len([]rune(name)) != approvalUnlockNameHead+approvalUnlockNameTail+3 {
		t.Errorf("a long host: %s", name)
	}
	for _, text := range []string{"a\nb", "a\u202eb", "", " "} {
		if name := approvalUnlockName(text); !strings.HasPrefix(name, "\"") || strings.ContainsAny(name, "\n\u202e") {
			t.Errorf("%q is shown as %s", text, name)
		}
	}
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockApprove, Act: "send mail to dana@example.com", Agent: "lead", Code: "7F3KQM"}
	for want, edit := range map[string]func(prompt *PersonUnlockPrompt){
		"ur was asked to approve: send mail to dana@example.com, for the agent \"lead\" on this computer (request 7F3KQM). ": func(*PersonUnlockPrompt) {},
		"ur was asked to approve: send mail to dana@example.com, asked for on this computer (request 7F3KQM). ":              func(prompt *PersonUnlockPrompt) { prompt.Agent = "" },
		"ur was asked to approve: send mail to dana@example.com, for the agent \"le?ad\" on this computer (request 7F3KQM). The agent had read content from outside. ": func(prompt *PersonUnlockPrompt) {
			prompt.Purpose, prompt.Agent = PersonUnlockApproveOutside, "le\"ad"
		},
		"ur was asked to let this computer receive mail sent to addresses at acme.example, for the agent \"lead\" on this computer (request 7F3KQM). This lasts until you stop receiving mail on this computer, in the app or with \"ur mail disable\". ": func(prompt *PersonUnlockPrompt) {
			prompt.Purpose, prompt.Act = PersonUnlockMailReceive, "receive mail sent to addresses at acme.example"
		},
	} {
		edited := *prompt
		edit(&edited)
		if sentences := edited.Sentences(); sentences != want+"Unlock only if you have read this request in the app or with \"ur approve\"." {
			t.Errorf("the prompt says %s", sentences)
		}
	}
	for _, short := range []*PersonUnlockPrompt{{Purpose: PersonUnlockApprove, Act: "send mail"}, {Purpose: PersonUnlockApprove, Code: "7F3KQM"}} {
		if short.whole() {
			t.Errorf("a prompt that says too little is shown: %+v", short)
		}
	}
}

// Each approver world's Pending never shows a code for a request that two entries carry: which one an unlock would
// approve is not to be told.
func TestARequestThatWaitsTwiceIsNotOffered(t *testing.T) {
	world := newTestUnlockWorld(t)
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "")
	func() {
		world.log.stateLock.Lock()
		defer world.log.stateLock.Unlock()
		twin := *world.log.pending[0]
		twin.EntryId = NewId()
		world.log.pending = append(world.log.pending, &twin)
	}()
	items, err := world.remote.Pending(t.Context())
	if err != nil || len(items) != 2 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	for _, item := range items {
		if item.ApprovalId != own.ApprovalId() || item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || item.Code != "" {
			t.Errorf("offered: %s", fmt.Sprintf("%+v", item))
		}
	}
}
