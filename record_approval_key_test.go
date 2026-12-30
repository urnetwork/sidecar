//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A key held on the computer an agent runs on, for a request whose yes lasts (record_approval_key.go; owner decisions 1272,
// 1277): what it approves and what not, that the unlock comes first and the key right after it, for one request, and what
// a program that acts for itself gets from any of it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The computer's key, whose prompt a test holds open.
type testKeyPrompt struct {
	*testPresenceProvider
	// called while the prompt stands
	standing func()
	// the words of each prompt, for a system whose prompt shows some
	wordsLock sync.Mutex
	words     []string
}

func (self *testKeyPrompt) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	if self.standing != nil {
		self.standing()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return self.testPresenceProvider.Assert(ctx, keyId, message)
}

func (self *testKeyPrompt) assertCountNow() int {
	_, count := self.counts()
	return count
}

// A provider's error that says why its key signed nothing.
type testPresenceRefusal string

func (self testPresenceRefusal) Error() string {
	return "the key signed nothing"
}

func (self testPresenceRefusal) PresenceRefused() string {
	return string(self)
}

// A key whose own prompt shows words, as the Mac app's does.
type testKeyWordsPrompt struct {
	*testKeyPrompt
}

func (self *testKeyWordsPrompt) AssertWords(ctx context.Context, keyId []byte, message []byte, words string) (*bridge.WebAuthnEvidence, error) {
	self.wordsLock.Lock()
	self.words = append(self.words, words)
	self.wordsLock.Unlock()
	return self.Assert(ctx, keyId, message)
}

// A desktop app's computer that holds a key of its person's, registered by this device and live.
type testKeyWorld struct {
	*testUnlockWorld
	key  *testKeyPrompt
	keys *testPresenceAuthority
}

func newTestKeyWorld(t *testing.T) *testKeyWorld {
	t.Helper()
	unlocks := newTestUnlockWorld(t)
	provider := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	world := &testKeyWorld{
		testUnlockWorld: unlocks,
		key:             &testKeyPrompt{testPresenceProvider: provider},
		keys:            &testPresenceAuthority{testActAuthority: unlocks.authority, sidecarIdKeys: map[Id][]*bridge.KeyRow{}},
	}
	world.keys.give(world.hostId, provider.row(handle.KeyId, world.memberId, world.hostId))
	t.Cleanup(world.sidecar.InstallAuthority(world.keys))
	world.approver = world.approver.WithDisclosureLines(testDeviceActionDisclosures{"inference:other": "Other runs the model outside any enclave"})
	world.remote = world.approver.ForHost(ApprovalHostAppRemote).WithPresence(world.key)
	return world
}

func testKeyAction(t *testing.T, action *StoredCanonicalAction, err error) *StoredCanonicalAction {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return action
}

func testKeyRepository(t *testing.T, reason GitHostAskReason) *StoredCanonicalAction {
	t.Helper()
	action, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: reason})
	return testKeyAction(t, action, err)
}

// An admin turns this network's approvals by a computer's unlock off (evidenceUnlock).
func testUnlockOff(world *testKeyWorld) {
	world.states.documentRefuses = true
}

// The unlock and the key of world's computer at desk, for one request as the app shows it.
func (self *testKeyWorld) asking(desk *PersonUnlockDesk, presence PresenceProvider) *approvalsUnlockAsking {
	return &approvalsUnlockAsking{
		approver: self.remote, desk: desk, log: NewNoopLogger(),
		agentName: func(ctx context.Context, agentId Id) string { return "lead" },
		stands:    func() bool { return true },
		key:       newApprovalsUnlockKey(self.sidecar, presence),
	}
}

func (self *testKeyWorld) paramsOf(approvalId Id) *DaemonApprovalsUnlockParams {
	self.t.Helper()
	item := self.listed(self.remote, approvalId)
	return &DaemonApprovalsUnlockParams{ApprovalId: approvalId, Review: item.Review}
}

// Each of the three that a list shows and ends: the app's list offers it on channel presence with the review and the code,
// the prompt says what it lets happen, and the decision is the key's and the computer's own over the stored request.
func TestAKeyHereApprovesWhatIsListedAndTakenBack(t *testing.T) {
	share, err := NewProgramShareAction(testShareApproval(), nil)
	testKeyAction(t, share, err)
	whole := testShareApproval()
	whole.Piece, whole.Goal, whole.History, whole.Audience = ProgramSharePieceWhole, "", false, ProgramShareAudienceAnyone
	open, err := NewProgramShareAction(whole, nil)
	testKeyAction(t, open, err)
	schedule, err := NewProgramScheduleAction(testStandingApproval(), nil)
	testKeyAction(t, schedule, err)
	for _, test := range []struct {
		action *StoredCanonicalAction
		kind   StandingApprovalKind
		act    string
	}{
		{action: share, kind: StandingApprovalProgramShare,
			act: `share the part of the program "Morning digest" for the goal "Summarize the inbox" and its history with this network's members at https://xn--bcher-kva.example/abcd2345`},
		{action: open, kind: StandingApprovalProgramShare,
			act: `share the program "Morning digest" with anyone who has a URnetwork account at https://xn--bcher-kva.example/abcd2345`},
		{action: schedule, kind: StandingApprovalProgramSchedule,
			act: `let the program "Morning digest" run by itself on Laptop, "weekly mon,tue,wed,thu,fri 07:00", for up to 2.00 US dollars a run and 40.00 US dollars a month, ` +
				`where it may send mail, write to calendars, use connected services and send requests to websites without asking`},
		{action: testKeyRepository(t, GitHostAskFirst), kind: StandingApprovalRepository, act: "let all your agents read the git repository code.example/acme/app"},
		{action: testKeyRepository(t, GitHostAskCloud), kind: StandingApprovalRepository, act: "let agents on your cloud computers read the git repository code.example/acme/app"},
	} {
		world := newTestKeyWorld(t)
		if kind, ok := StandingApprovalKindOf(test.action.Action); !ok || kind != test.kind {
			t.Errorf("%s: listed as %q, %t", test.act, kind, ok)
		}
		request := world.put(world.hostId, test.action, "a synthetic request")
		item := world.listed(world.remote, request.ApprovalId())
		if item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) ||
			item.Review == "" || item.Code == "" || item.UnlockRefused != ApprovalsUnlockNotSingle || item.Instead != nil {
			t.Fatalf("%s: listed as %+v", test.act, item)
		}
		asked, err := world.remote.UnlockAsk(t.Context(), request.ApprovalId(), nil)
		if err != nil || !asked.Key || !asked.Lasts || asked.Act != test.act || asked.Review != item.Review || asked.Code != item.Code {
			t.Fatalf("the prompt says %+v, %v, want %q", asked, err, test.act)
		}

		// neither the app's word nor the unlock alone, whatever key the caller brings
		check := func(message []byte) (*bridge.WebAuthnEvidence, error) {
			return world.sidecar.assertHeldPresence(t.Context(), world.key, message, "")
		}
		for _, brought := range []SidecarPresenceCheck{nil, check} {
			decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: item.RequestSha256}
			if err := world.remote.Decide(t.Context(), request.ApprovalId(), decision, SidecarActConfirmed, brought); !errors.Is(err, ErrApprovalTakesUnlock) {
				t.Errorf("%s: approved on the app's word: %v", test.act, err)
			}
		}
		if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("%s: the unlock alone: %v", test.act, err)
		}
		if world.decisionCount() != 0 || world.key.assertCountNow() != 0 {
			t.Fatalf("%s: %d decisions and %d signatures before a person said anything", test.act, world.decisionCount(), world.key.assertCountNow())
		}

		if err := world.remote.ApproveKeyed(t.Context(), asked, nil, check); err != nil {
			t.Fatalf("%s: %v", test.act, err)
		}
		if world.decisionCount() != 1 || world.key.assertCountNow() != 1 {
			t.Fatalf("%s: %d decisions, %d signatures", test.act, world.decisionCount(), world.key.assertCountNow())
		}
		decision, err := ParseStoredApprovalDecision(world.log.decisions[0])
		if err != nil {
			t.Fatal(err)
		}
		body, sha256 := decision.Decision, request.Sha256()
		if body.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) || body.GetUses() != 1 || !bytes.Equal(body.GetRequestSha256(), sha256[:]) ||
			!bytes.Equal(decision.Signed.GetSignerId(), world.hostId.Bytes()) || len(decision.Signed.GetWebauthn().GetSignature()) == 0 {
			t.Errorf("%s: the decision %+v", test.act, decision)
		}
	}
}

// What a key here doesn't approve, and what the app's list says of it: everything else that lasts, as long as a session or
// the mail receiver too, a computer without the key, a policy that takes none or wants more people. An act that is over
// once it ran stays the unlock's where the policy takes it.
func TestAKeyHereApprovesNothingElse(t *testing.T) {
	listen := func(world *testKeyWorld) *StoredCanonicalAction {
		return testMailListenAction(t, world.hostId, func(action *protocol.CanonicalAction) { action.GrantDst = []string{"sock:tls/443/blog"} })
	}
	socket := func(name string) func(request *protocol.ApprovalRequest) {
		return func(request *protocol.ApprovalRequest) { request.SocketName = name }
	}
	repository := func(world *testKeyWorld) *StoredCanonicalAction { return testKeyRepository(t, GitHostAskFirst) }
	template := func(world *testKeyWorld) *StoredCanonicalAction {
		action, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), Scope: true, DnsName: "app.example", DnsType: "A"})
		return testKeyAction(t, action, err)
	}
	for _, test := range []struct {
		name    string
		action  func(world *testKeyWorld) *StoredCanonicalAction
		request func(request *protocol.ApprovalRequest)
		edit    func(world *testKeyWorld)
		channel protocol.ApprovalChannel
		reason  PersonUnlockReason
	}{
		{name: "access to a socket", action: listen, request: socket("tls/443/blog"), reason: ApprovalsUnlockNotSingle},
		{name: "a template", action: template, reason: ApprovalsUnlockNotSingle},
		{name: "a repository for one session", action: func(world *testKeyWorld) *StoredCanonicalAction { return testKeyRepository(t, GitHostAskAgain) }, channel: ApprovalChannelUnlock},
		{name: "one act", action: func(world *testKeyWorld) *StoredCanonicalAction { return testApproverDnsSet(t, "192.0.2.7") }, channel: ApprovalChannelUnlock},
		{name: "no key here", action: repository, reason: ApprovalsUnlockNotSingle, edit: func(world *testKeyWorld) { world.remote = world.remote.WithPresence(nil) }},
		{name: "a key that another device registered", action: repository, reason: ApprovalsUnlockNotSingle, edit: func(world *testKeyWorld) {
			world.keys.sidecarIdKeys = map[Id][]*bridge.KeyRow{world.requesterId: world.keys.sidecarIdKeys[world.hostId]}
		}},
		{name: "a key that is gone from here", action: repository, reason: ApprovalsUnlockNotSingle, edit: func(world *testKeyWorld) {
			world.key.Remove(world.keys.sidecarIdKeys[world.hostId][0].GetKeyId())
		}},
		{name: "a policy that takes no key", action: repository, reason: ApprovalsUnlockNotSingle, edit: func(world *testKeyWorld) {
			world.states.rule.evidence = []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalChannelUnlock}
		}},
		{name: "a policy nobody read", action: repository, reason: ApprovalsUnlockNotSingle, edit: func(world *testKeyWorld) { world.statesErr = errors.New("no policy reads") }},
		{name: "a repository for one session where the unlock is off", reason: ApprovalsUnlockPolicy, edit: testUnlockOff,
			action: func(world *testKeyWorld) *StoredCanonicalAction { return testKeyRepository(t, GitHostAskAgain) }},
		{name: "this computer's mail where the unlock is off", reason: ApprovalsUnlockPolicy, edit: testUnlockOff,
			action: func(world *testKeyWorld) *StoredCanonicalAction { return testMailListenAction(t, world.hostId, nil) }, request: socket(aclMailReceiverName)},
		{name: "one act that two people approve", reason: ApprovalsUnlockPolicy, edit: func(world *testKeyWorld) { testUnlockOff(world); world.states.rule.count = 2 },
			action: func(world *testKeyWorld) *StoredCanonicalAction { return testApproverDnsSet(t, "192.0.2.7") }},
		{name: "one act that an admin approves", reason: ApprovalsUnlockPolicy, edit: func(world *testKeyWorld) { testUnlockOff(world); world.states.rule.adminNeeded = true },
			action: func(world *testKeyWorld) *StoredCanonicalAction { return testApproverDnsSet(t, "192.0.2.7") }},
		{name: "one act where the policy takes neither", reason: ApprovalsUnlockPolicy, edit: func(world *testKeyWorld) {
			world.states.rule.evidence = []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE}
		}, action: func(world *testKeyWorld) *StoredCanonicalAction { return testApproverDnsSet(t, "192.0.2.7") }},
		{name: "somebody else is asked", action: repository, reason: ApprovalsUnlockNotOwn,
			request: func(request *protocol.ApprovalRequest) { request.Approvers = [][]byte{NewId().Bytes()} }},
	} {
		world := newTestKeyWorld(t)
		action := test.action(world)
		if test.edit != nil {
			test.edit(world)
		}
		if test.request == nil {
			test.request = func(request *protocol.ApprovalRequest) {}
		}
		request := world.putEdited(world.hostId, action, test.request)
		item := world.listed(world.remote, request.ApprovalId())
		if item.Channel != test.channel || item.UnlockRefused != test.reason || item.Channel == ApprovalChannelUnlock != slices.Contains(item.Decisions, SidecarDecisionApprove) {
			t.Errorf("%s: listed as %+v", test.name, item)
		}
		asked, err := world.remote.UnlockAsk(t.Context(), request.ApprovalId(), nil)
		if test.channel == ApprovalChannelUnlock {
			if err != nil || asked.Key {
				t.Errorf("%s: %+v, %v", test.name, asked, err)
			}
			check := func(message []byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("asked") }
			if err := world.remote.ApproveKeyed(t.Context(), asked, nil, check); !errors.Is(err, ErrSidecarApprovalDecision) {
				t.Errorf("%s by a key: %v", test.name, err)
			}
		} else if err == nil {
			t.Errorf("%s: a prompt: %+v", test.name, asked)
		}
		if world.decisionCount() != 0 || world.key.assertCountNow() != 0 {
			t.Errorf("%s: %d decisions, %d signatures", test.name, world.decisionCount(), world.key.assertCountNow())
		}
	}
}

// One call: the unlock's prompt with the words and the code, then the key, and no key is asked before the person unlocked
// for this very request. A no at either, a request that changed under either prompt, and a page that closed approve nothing.
func TestAKeyIsAskedRightAfterTheUnlockAndNeverWithoutIt(t *testing.T) {
	type stand struct {
		*testKeyWorld
		unlock  *testPersonUnlock
		desk    *PersonUnlockDesk
		answers chan testApprovalsUnlockAnswer
		close   context.CancelFunc
		request *StoredApprovalRequest
	}
	start := func(t *testing.T, edit func(request *protocol.ApprovalRequest)) (*stand, *testPersonPrompt) {
		t.Helper()
		world := newTestKeyWorld(t)
		if edit == nil {
			edit = func(request *protocol.ApprovalRequest) {}
		}
		self := &stand{testKeyWorld: world, unlock: &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)}, answers: make(chan testApprovalsUnlockAnswer, 1)}
		self.desk = NewPersonUnlockDesk(self.unlock, nil, nil)
		self.request = world.putEdited(world.hostId, testKeyRepository(t, GitHostAskFirst), edit)
		params, asking := world.paramsOf(self.request.ApprovalId()), world.asking(self.desk, world.key)
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		self.close = cancel
		go func() {
			reply, err := asking.approve(ctx, params)
			self.answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
		}()
		select {
		case shown := <-self.unlock.prompts:
			if world.key.assertCountNow() != 0 {
				t.Fatal("the key was asked beside the unlock")
			}
			return self, shown
		case answer := <-self.answers:
			t.Fatalf("no prompt: %+v, %v", answer.reply, answer.err)
		}
		return nil, nil
	}
	end := func(t *testing.T, self *stand, reason PersonUnlockReason, assertCount int) {
		t.Helper()
		answer := <-self.answers
		if answer.err != nil || answer.reply.Approved || answer.reply.Refused != reason || self.decisionCount() != 0 || self.key.assertCountNow() != assertCount {
			t.Fatalf("%+v, %v with %d decisions and %d signatures, want %s", answer.reply, answer.err, self.decisionCount(), self.key.assertCountNow(), reason)
		}
	}

	t.Log("a yes to both")
	{
		self, shown := start(t, nil)
		words := shown.Words()
		if shown.Purpose != PersonUnlockApproveLasting || !strings.Contains(words, "let all your agents read the git repository code.example/acme/app") ||
			!strings.Contains(words, "(request "+shown.Code+")") || !strings.Contains(words, "Your key approves this, and it lasts until you take it back in the app") {
			t.Errorf("the prompt: %s", words)
		}
		shown.answer <- nil
		if answer := <-self.answers; answer.err != nil || !answer.reply.Approved || self.decisionCount() != 1 || self.key.assertCountNow() != 1 {
			t.Fatalf("%+v, %v with %d decisions and %d signatures", answer.reply, answer.err, self.decisionCount(), self.key.assertCountNow())
		}
	}
	t.Log("outside content")
	{
		self, shown := start(t, func(request *protocol.ApprovalRequest) { request.Tainted = true })
		if shown.Purpose != PersonUnlockApproveLastingOutside || !strings.Contains(shown.Words(), "The agent had read content from outside") {
			t.Errorf("the prompt: %s", shown.Words())
		}
		shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		end(t, self, PersonUnlockDeclined, 0)
	}
	t.Log("a no to the unlock")
	{
		self, shown := start(t, nil)
		shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		end(t, self, PersonUnlockDeclined, 0)
	}
	t.Log("a no to the key")
	{
		self, shown := start(t, nil)
		self.key.refuse = &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		shown.answer <- nil
		end(t, self, PersonUnlockDeclined, 1)
	}
	for name, test := range map[string]struct {
		err    error
		reason PersonUnlockReason
	}{
		"a key that isn't plugged in":      {err: fmt.Errorf("%w: unplugged", ErrPresenceUnavailable), reason: PersonUnlockNoKey},
		"another key plugged in":           {err: ErrPresenceNoKey, reason: PersonUnlockNoKey},
		"a key that checks nobody":         {err: testPresenceRefusal(PresenceUnsupported), reason: PersonUnlockNoKey},
		"no finger in time":                {err: fmt.Errorf("assert: %w", testPresenceRefusal(PresenceRefused)), reason: PersonUnlockDeclined},
		"a key that takes no more tries":   {err: testPresenceRefusal(PresenceLockedOut), reason: PersonUnlockKeyLocked},
		"a reason that nobody knows":       {err: testPresenceRefusal("later"), reason: PersonUnlockFailed},
		"a key that fails and says no why": {err: errors.New("the device answered 0x7f"), reason: PersonUnlockFailed},
	} {
		t.Log(name)
		self, shown := start(t, nil)
		self.key.refuse = test.err
		shown.answer <- nil
		end(t, self, test.reason, 1)
		if _, err := self.remote.UnlockAsk(t.Context(), self.request.ApprovalId(), nil); err != nil {
			t.Errorf("the request waits no more: %v", err)
		}
	}
	t.Log("changed under the unlock")
	{
		self, shown := start(t, nil)
		self.change(func(waiting *RecordPendingApproval) { waiting.Flagged = true })
		shown.answer <- nil
		end(t, self, PersonUnlockChanged, 0)
	}
	t.Log("changed under the key")
	{
		self, shown := start(t, nil)
		self.key.standing = func() {
			self.change(func(waiting *RecordPendingApproval) { waiting.Flagged = true })
		}
		shown.answer <- nil
		end(t, self, PersonUnlockChanged, 1)
	}
	t.Log("the page closes under the key")
	{
		self, shown := start(t, nil)
		self.key.standing = self.close
		shown.answer <- nil
		end(t, self, PersonUnlockEnded, 0)
	}
}

// Where an admin turned the unlock off or left it out of the proofs, or the rule asks somebody else beside this admin, whose
// approval no unlock stands beside, the key approves one act (owner decision 1288): the
// list says that it is the key and why, and so does the prompt, which comes before the key as for every other. Where the
// policy takes the unlock, no key is asked.
func TestAKeyApprovesOneActWhereTheUnlockIsOff(t *testing.T) {
	for name, test := range map[string]struct {
		edit    func(world *testKeyWorld)
		tainted bool
		purpose PersonUnlockPurpose
	}{
		"turned off": {edit: testUnlockOff, purpose: PersonUnlockApproveKey},
		"left out": {purpose: PersonUnlockApproveKeyOutside, tainted: true, edit: func(world *testKeyWorld) {
			world.states.rule.evidence = []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE}
		}},
		"another approver besides": {purpose: PersonUnlockApproveKey, edit: func(world *testKeyWorld) {
			rule := world.states.rule
			rule.named, rule.adminNeeded, rule.admins = []Id{NewId()}, true, []Id{world.memberId}
		}},
	} {
		world := newTestKeyWorld(t)
		request := world.putEdited(world.hostId, testApproverDnsSet(t, "192.0.2.7"), func(request *protocol.ApprovalRequest) { request.Tainted = test.tainted })
		if item := world.listed(world.remote, request.ApprovalId()); item.Channel != ApprovalChannelUnlock || item.UnlockRefused != "" {
			t.Fatalf("%s: with the unlock on it is listed as %+v", name, item)
		}
		test.edit(world)
		item := world.listed(world.remote, request.ApprovalId())
		if item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE || !slices.Contains(item.Decisions, SidecarDecisionApprove) ||
			item.Review == "" || item.Code == "" || item.UnlockRefused != ApprovalsUnlockPolicy || item.Instead != nil {
			t.Fatalf("%s: listed as %+v", name, item)
		}
		unlock, answers := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)}, make(chan testApprovalsUnlockAnswer, 1)
		asking, params := world.asking(NewPersonUnlockDesk(unlock, nil, nil), world.key), world.paramsOf(request.ApprovalId())
		go func() {
			reply, err := asking.approve(t.Context(), params)
			answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
		}()
		select {
		case shown := <-unlock.prompts:
			words := shown.Words()
			if shown.Purpose != test.purpose || !strings.Contains(words, "(request "+item.Code+")") ||
				!strings.Contains(words, "Your key approves this: your network takes no approval by this computer's unlock alone") ||
				strings.Contains(words, "lasts") || test.tainted != strings.Contains(words, "The agent had read content from outside") {
				t.Errorf("%s: the prompt: %s", name, words)
			}
			if world.key.assertCountNow() != 0 || world.decisionCount() != 0 {
				t.Fatalf("%s: the key was asked beside the unlock", name)
			}
			shown.answer <- nil
		case answer := <-answers:
			t.Fatalf("%s: no prompt: %+v, %v", name, answer.reply, answer.err)
		}
		if answer := <-answers; answer.err != nil || !answer.reply.Approved || world.decisionCount() != 1 || world.key.assertCountNow() != 1 {
			t.Fatalf("%s: %+v, %v with %d decisions and %d signatures", name, answer.reply, answer.err, world.decisionCount(), world.key.assertCountNow())
		}
		decision, err := ParseStoredApprovalDecision(world.log.decisions[0])
		if err != nil || decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) {
			t.Errorf("%s: the decision %+v, %v", name, decision, err)
		}
	}
}

// The prompt's words read as the whole list of what a schedule may do outside this computer without a question, so each
// field of its scope has some, and a field nobody wrote words for fails here.
func TestTheWordsNameAllThatAScheduleReaches(t *testing.T) {
	scope := reflect.TypeFor[ProgramStandingScope]()
	said := map[string]string{}
	for i := range scope.NumField() {
		standing := testStandingApproval()
		standing.Scope = ProgramStandingScope{}
		field := reflect.ValueOf(&standing.Scope).Elem().Field(i)
		if field.Kind() != reflect.Slice {
			t.Fatalf("%s is no list: write its words and its case here", scope.Field(i).Name)
		}
		field.Set(reflect.MakeSlice(field.Type(), 1, 1))
		may := approvalKeyReach(standing)
		if len(may) != 1 {
			t.Errorf("a schedule with %s alone reaches %q", scope.Field(i).Name, may)
			continue
		}
		said[scope.Field(i).Name] = may[0]
	}
	if said["MailRecipients"] != said["MailDomains"] || said["FetchHosts"] == said["Connections"] || said["GitRepositories"] == said["FinishThreads"] {
		t.Errorf("the words %q", said)
	}
	bare := testStandingApproval()
	bare.Scope = ProgramStandingScope{}
	if may := approvalKeyReach(bare); len(may) != 0 {
		t.Errorf("a schedule that reaches nothing: %q", may)
	}
	bare.Agents[0].Model = "anthropickey-model-a"
	if may := approvalKeyReach(bare); !slices.Equal(may, []string{"spend from your own provider keys"}) {
		t.Errorf("a schedule on the person's own provider key: %q", may)
	}
	fetching := testStandingApproval()
	fetching.Scope = ProgramStandingScope{FetchHosts: []string{"status.example.com"}}
	action, err := NewProgramScheduleAction(fetching, nil)
	if act := approvalKeyAct(testKeyAction(t, action, err).Action); !strings.HasSuffix(act, ", where it may send requests to websites without asking") {
		t.Errorf("the prompt says %q", act)
	}
}

// A key whose own prompt shows the words is the only prompt, and it shows them.
func TestAKeyThatShowsTheWordsIsAskedAlone(t *testing.T) {
	world := newTestKeyWorld(t)
	key := &testKeyWordsPrompt{testKeyPrompt: world.key}
	world.remote = world.remote.WithPresence(key)
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)}
	request := world.put(world.hostId, testKeyRepository(t, GitHostAskFirst), "a synthetic request")
	params := world.paramsOf(request.ApprovalId())
	reply, err := world.asking(NewPersonUnlockDesk(unlock, nil, nil), key).approve(t.Context(), params)
	if err != nil || !reply.Approved || world.decisionCount() != 1 || len(unlock.prompts) != 0 {
		t.Fatalf("%+v, %v with %d decisions and %d other prompts", reply, err, world.decisionCount(), len(unlock.prompts))
	}
	if len(key.words) != 1 || !strings.Contains(key.words[0], "let all your agents read the git repository code.example/acme/app") {
		t.Errorf("the prompt showed %q", key.words)
	}
}

// An agent's program that asks the system for a signature under ur.io by itself, and gets the person's yes: the key's
// signature is no decision. Without this computer's identity key, which it hasn't, what it makes of it is nobody's.
func TestAProgramsOwnSignatureApprovesNothing(t *testing.T) {
	net := newTestSpendNet(t)
	action := testKeyRepository(t, GitHostAskFirst)
	key := newTestPresenceKey(t, "a key of the person's", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	net.registerPresenceKey(net.laptop, key)
	state, input := net.spendState(false), net.input(action, net.laptop.sidecarId)
	body := testSpendDecisionBody(action, NewId(), net.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, net.laptop.sidecarId,
		net.log.State().Pin(), net.timeMs+testConfigHourMs)
	spend := func(signed *bridge.Signed) error { return Spendable(testSpendParse(t, signed), input, state, nil) }
	testSpendExpect(t, "the person's own approval", spend(testSpendSignedByPresence(t, net.laptop, key, body)), "")
	testSpendExpect(t, "the key's signature alone", spend(testSpendSignedByPresenceAlone(t, key, body)), SpendRefusalSigner)
	// the key's true signature beside an identity signature of a key that the program made itself, in this computer's name
	forged := testSpendSignedByPresence(t, net.laptop, key, body)
	forged.Signature = testSpendSignedBy(t, net.laptop.sidecarId, net.otherDevice.key, body).GetSignature()
	testSpendExpect(t, "a program's own signature beside the key's", spend(forged), SpendRefusalSignature)
}

// The Linux prompt cuts words at its end, where a schedule's say what the program may do without asking: what it could not
// show whole, no key here approves.
func TestAKeyApprovesNoWordsThatAPromptWouldCut(t *testing.T) {
	helper, err := os.ReadFile("cli/ur-unlock/main_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(helper), "\tactMaxCount = "+strconv.Itoa(approvalKeyActMaxCount)+"\n") {
		t.Errorf("the Linux prompt shows another count of characters than %d", approvalKeyActMaxCount)
	}
	standing := testStandingApproval()
	standing.Schedule.Name, standing.Schedule.RunnerName = strings.Repeat("a long name ", 20)+"end", strings.Repeat("another one ", 20)+"end"
	standing.Scope.GitRepositories = []string{"code.example/acme/app"}
	standing.Agents[0].Model = "anthropickey-model-a"
	action, err := NewProgramScheduleAction(standing, nil)
	if count := utf8.RuneCountInString(approvalKeyWords(testKeyAction(t, action, err).Action)); count <= approvalKeyActMaxCount {
		t.Fatalf("%d characters, which a prompt shows whole", count)
	}
	testKeyAction(t, action, err)
	if act := approvalKeyAct(action.Action); act != "" {
		t.Fatalf("%d characters: %s", len(act), act)
	}
	world := newTestKeyWorld(t)
	request := world.put(world.hostId, action, "a synthetic request")
	if item := world.listed(world.remote, request.ApprovalId()); item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED ||
		!slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || item.Review != "" || item.Code != "" {
		t.Errorf("listed as %+v", item)
	}
}
