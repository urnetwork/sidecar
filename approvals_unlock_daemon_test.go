//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// approvals.unlock (owner decision 1151) over a fake unlock: who gets no prompt, what the prompt says, that one yes
// signs one approval of one request, and that a request which changed while the prompt stood is not signed.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An approver side of one waiting request.
type testUnlockApprover struct {
	stateLock sync.Mutex
	asked     ApprovalUnlockAsk
	// UnlockAsk's and ApproveUnlocked's refusals
	askErr     error
	approveErr error
	approving  func()
	reads      int
	approved   []ApprovalUnlockAsk
	selected   [][]uint32
}

func (self *testUnlockApprover) UnlockAsk(ctx context.Context, approvalId Id, filesShown []string) (*ApprovalUnlockAsk, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	if self.askErr != nil {
		return nil, self.askErr
	}
	if approvalId != self.asked.ApprovalId {
		return nil, ErrSidecarApprovalUnknown
	}
	asked := self.asked
	return &asked, nil
}

// No request of this approver's is a key's; record_approval_key_test.go has the approver's own.
func (self *testUnlockApprover) ApproveKeyed(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32, check SidecarPresenceCheck) error {
	return ErrApprovalKeyNone
}

func (self *testUnlockApprover) ApproveUnlocked(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32) error {
	if self.approving != nil {
		// what ends the call here has ended it by the time the approval is signed
		self.approving()
		<-ctx.Done()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if self.approveErr != nil {
		return self.approveErr
	}
	self.approved = append(self.approved, *asked)
	self.selected = append(self.selected, selected)
	return nil
}

func (self *testUnlockApprover) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads, len(self.approved)
}

// The method of one daemon, a request waiting for the person at it.
type testApprovalsUnlockWorld struct {
	t        *testing.T
	approver *testUnlockApprover
	unlock   *testPersonUnlock
	clock    *testConfigClock
	log      *mailVaultTestLogger
	core     *Sidecar
	instance *SidecarInstance
	agentId  Id
	method   *DaemonMethod
	desk     *PersonUnlockDesk

	stateLock sync.Mutex
	replaced  bool
	lost      *Id
}

func newTestApprovalsUnlockWorld(t *testing.T) *testApprovalsUnlockWorld {
	t.Helper()
	core, instance, _ := newIdentityTestSidecar(t)
	core.instance = instance
	world := &testApprovalsUnlockWorld{
		t: t, core: core, instance: instance, clock: newTestConfigClock(), log: &mailVaultTestLogger{}, agentId: NewId(),
		unlock: &testPersonUnlock{prompts: make(chan *testPersonPrompt, 16)},
	}
	world.approver = &testUnlockApprover{asked: ApprovalUnlockAsk{
		ApprovalId: NewId(), Review: "the review of a synthetic request", Code: "7F3KQM", Act: "send mail to dana@example.com", AgentId: world.agentId,
	}}
	world.desk = newPersonUnlockDesk(func() PersonUnlock { return world.unlock }, world.clock, world.log, nil)
	methods := DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		desk: world.desk,
		// pid 200 is a harness's
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200 || world.lost != nil
		},
		LostNetwork: func(ctx context.Context, call *DaemonCall) *Id {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200 {
				return nil
			}
			return world.lost
		},
		Unlock:   func() PersonUnlock { return world.unlock },
		Approver: func(*Sidecar) (DaemonApprovalsUnlockClient, error) { return world.approver, nil },
		AgentName: func(ctx context.Context, sidecar *Sidecar, agentId Id) string {
			if agentId == world.agentId {
				return "lead"
			}
			return ""
		},
		Hosts: func(call *DaemonCall) bool {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return !world.replaced
		},
		Clock: world.clock,
		Log:   world.log,
	})
	if len(methods) != 1 || methods[0].Name != DaemonMethodApprovalsUnlock || !methods[0].Confirm || !methods[0].Network {
		t.Fatalf("the method: %+v", methods)
	}
	world.method = methods[0]
	return world
}

// What one call came to.
type testApprovalsUnlockAnswer struct {
	reply *DaemonApprovalsUnlockReply
	err   error
}

// The params of the app that showed the request.
func (self *testApprovalsUnlockWorld) params() *DaemonApprovalsUnlockParams {
	return &DaemonApprovalsUnlockParams{Network: testNetworkId.String(), ApprovalId: self.approver.asked.ApprovalId, Review: self.approver.asked.Review}
}

// Asks as the person's app on session, with edit applied to the call.
func (self *testApprovalsUnlockWorld) ask(session chan struct{}, params any, edit func(call *DaemonCall)) chan testApprovalsUnlockAnswer {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: encoded, Network: testNetworkId.String(),
		NetworkId: testNetworkId, Sidecar: self.core, Confirmed: true, SessionDone: session,
	}
	if edit != nil {
		edit(call)
	}
	answers := make(chan testApprovalsUnlockAnswer, 1)
	go func() {
		result, err := self.method.Handler(self.t.Context(), call)
		reply, _ := result.(*DaemonApprovalsUnlockReply)
		answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
	}()
	return answers
}

// Closed once the prompt that stands now has left the screen.
func (self *testApprovalsUnlockWorld) standing() chan struct{} {
	self.t.Helper()
	self.desk.stateLock.Lock()
	defer self.desk.stateLock.Unlock()
	if self.desk.asking == nil {
		self.t.Fatal("no prompt stands")
	}
	return self.desk.asking.gone
}

// Waits for gone: a prompt leaves the screen on a goroutine of its own.
func testUnlockPromptGone(t *testing.T, gone chan struct{}) {
	t.Helper()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the prompt never left the screen")
	}
}

// The prompt that opens now.
func (self *testApprovalsUnlockWorld) prompt() *testPersonPrompt {
	self.t.Helper()
	select {
	case shown := <-self.unlock.prompts:
		return shown
	case <-time.After(10 * time.Second):
		self.t.Fatal("no prompt opened")
		return nil
	}
}

func (self *testApprovalsUnlockWorld) answer(when string, answers chan testApprovalsUnlockAnswer) testApprovalsUnlockAnswer {
	self.t.Helper()
	select {
	case answer := <-answers:
		return answer
	case <-time.After(10 * time.Second):
		self.t.Fatalf("%s: no answer", when)
		return testApprovalsUnlockAnswer{}
	}
}

// Fails unless answers brings a refusal for reason.
func (self *testApprovalsUnlockWorld) refused(when string, answers chan testApprovalsUnlockAnswer, reason PersonUnlockReason) {
	self.t.Helper()
	if answer := self.answer(when, answers); answer.err != nil || answer.reply == nil || answer.reply.Approved || answer.reply.Refused != reason {
		self.t.Fatalf("%s: %+v, %v, want %s", when, answer.reply, answer.err, reason)
	}
}

// Fails where a prompt opened or something was approved beyond count.
func (self *testApprovalsUnlockWorld) untouched(when string, count int) {
	self.t.Helper()
	select {
	case shown := <-self.unlock.prompts:
		self.t.Fatalf("%s: a prompt opened: %+v", when, shown.PersonUnlockPrompt)
	default:
	}
	if _, approved := self.approver.counts(); approved != count {
		self.t.Fatalf("%s: %d approvals, want %d", when, approved, count)
	}
}

// One yes to a prompt that says what is done, to whom, for which agent and under which code approves that one request
// once, and the next approval takes a prompt of its own. The log tells of it without the request's words.
func TestApprovalsUnlockTakesOneYesForOneRequest(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	session := make(chan struct{})
	for approvals := range 2 {
		answers := world.ask(session, world.params(), nil)
		shown := world.prompt()
		if words := shown.Words(); words != `approve: send mail to dana@example.com, for the agent "lead" on this computer (request 7F3KQM)` {
			t.Errorf("the prompt says %q", words)
		}
		if _, approved := world.approver.counts(); approved != approvals {
			t.Fatalf("%d approvals before the unlock", approved)
		}
		shown.answer <- nil
		if answer := world.answer("unlocked", answers); answer.err != nil || !answer.reply.Approved || answer.reply.Refused != "" {
			t.Fatalf("unlocked: %+v, %v", answer.reply, answer.err)
		}
		world.untouched("one yes", approvals+1)
	}
	if !reflect.DeepEqual(world.approver.approved[0], world.approver.asked) || world.approver.selected[0] != nil {
		t.Errorf("approved %+v with %v", world.approver.approved[0], world.approver.selected[0])
	}
	log := world.log.text()
	if strings.Count(log, "unlocked this computer to approve request "+world.approver.asked.ApprovalId.String()) != 2 {
		t.Errorf("the log %q", log)
	}
	for _, kept := range []string{"dana", "lead", "7F3KQM", world.approver.asked.Review} {
		if strings.Contains(log, kept) {
			t.Errorf("the log holds %q", kept)
		}
	}
}

// Nobody but the person's own app and terminal reaches a prompt or the request: not an unconfirmed call, a hook, an
// agent, a container, a process under a harness or one that cannot be named. Nor do params that name no request, carry
// no review, name two, or claim an unlock or an approval of their own.
func TestApprovalsUnlockRefusesBeforeAnyPrompt(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	params := func(edit func(kv map[string]any)) func(call *DaemonCall) {
		return func(call *DaemonCall) {
			kv := map[string]any{}
			if err := json.Unmarshal(call.Params, &kv); err != nil {
				t.Fatal(err)
			}
			edit(kv)
			call.Params, _ = json.Marshal(kv)
		}
	}
	for _, refused := range []struct {
		when string
		edit func(call *DaemonCall)
		err  error
	}{
		{when: "unconfirmed", edit: func(call *DaemonCall) { call.Confirmed = false }, err: ErrApprovalsUnlockPersonOnly},
		{when: "a hook", edit: func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook }, err: ErrApprovalsUnlockPersonOnly},
		{when: "an MCP session", edit: func(call *DaemonCall) { call.Hello.Mode = DaemonModeMcp }, err: ErrApprovalsUnlockPersonOnly},
		{when: "an agent's session", edit: func(call *DaemonCall) { call.Agent = &SidecarAgent{} }, err: ErrApprovalsUnlockPersonOnly},
		{when: "an agent's name", edit: func(call *DaemonCall) { call.Hello.Agent = "helper" }, err: ErrApprovalsUnlockPersonOnly},
		{when: "a container", edit: func(call *DaemonCall) { call.Hello.fromContainer = true }, err: ErrApprovalsUnlockPersonOnly},
		{when: "an agent's shell", edit: func(call *DaemonCall) { call.Hello.PeerPid = 200 }, err: ErrApprovalsUnlockPersonOnly},
		{when: "a process nobody can name", edit: func(call *DaemonCall) { call.Hello.PeerPid = 0 }, err: ErrApprovalsUnlockPersonOnly},
		{when: "no network", edit: func(call *DaemonCall) { call.NetworkId = Id{} }, err: ErrApprovalsUnlockPersonOnly},
		{when: "no Sidecar", edit: func(call *DaemonCall) { call.Sidecar = nil }, err: ErrApprovalsUnlockPersonOnly},
		{when: "no session to end it", edit: func(call *DaemonCall) { call.SessionDone = nil }, err: ErrApprovalsUnlockPersonOnly},
		{when: "a claimed unlock", edit: params(func(kv map[string]any) { kv["unlocked"] = true }), err: ErrApprovalsUnlockInvalid},
		{when: "words of the caller's", edit: params(func(kv map[string]any) { kv["act"] = "read the news" }), err: ErrApprovalsUnlockInvalid},
		{when: "more uses", edit: params(func(kv map[string]any) { kv["uses"] = 2 }), err: ErrApprovalsUnlockInvalid},
		{when: "two requests", edit: params(func(kv map[string]any) { kv["approval_ids"] = []Id{NewId(), NewId()} }), err: ErrApprovalsUnlockInvalid},
		{when: "no request", edit: params(func(kv map[string]any) { delete(kv, "approval_id") }), err: ErrApprovalsUnlockInvalid},
		{when: "no review", edit: params(func(kv map[string]any) { delete(kv, "review") }), err: ErrApprovalsUnlockInvalid},
	} {
		if answer := world.answer(refused.when, world.ask(make(chan struct{}), world.params(), refused.edit)); !errors.Is(answer.err, refused.err) || answer.reply != nil {
			t.Errorf("%s: %+v, %v", refused.when, answer.reply, answer.err)
		}
		world.untouched(refused.when, 0)
		if reads, _ := world.approver.counts(); reads != 0 {
			t.Fatalf("%s: the request was read", refused.when)
		}
	}
	// with nothing wired every caller is a harness's
	bare := DaemonApprovalsUnlockMethods(nil)[0]
	world.method = bare
	if answer := world.answer("a bare method", world.ask(make(chan struct{}), world.params(), nil)); !errors.Is(answer.err, ErrApprovalsUnlockPersonOnly) {
		t.Errorf("a bare method: %+v, %v", answer.reply, answer.err)
	}
}

// What an unlock can't approve ends before a prompt appears, and the app hears why: a request that is not what it
// showed, waits no more, is another's, lasts, is kept from an unlock by the policy, or can't be shown whole.
func TestApprovalsUnlockSaysWhyWithoutAPrompt(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	other := world.params()
	other.Review = "the review of another text"
	world.refused("another review", world.ask(make(chan struct{}), other, nil), PersonUnlockChanged)
	other = world.params()
	other.ApprovalId = NewId()
	world.refused("another request", world.ask(make(chan struct{}), other, nil), ApprovalsUnlockGone)
	for _, refusal := range []struct {
		err    error
		reason PersonUnlockReason
	}{
		{err: ErrSidecarApprovalUnknown, reason: ApprovalsUnlockGone},
		{err: ErrRecordApprovalCancelled, reason: ApprovalsUnlockGone},
		{err: ErrApprovalUnlockNotOwn, reason: ApprovalsUnlockNotOwn},
		{err: ErrSidecarApprovalNotEligible, reason: ApprovalsUnlockNotOwn},
		{err: ErrApprovalUnlockLasting, reason: ApprovalsUnlockNotSingle},
		{err: ErrApprovalUnlockPolicy, reason: ApprovalsUnlockPolicy},
		{err: ErrApprovalUnshown, reason: ApprovalsUnlockUnshown},
		{err: ErrApprovalDetailSealed, reason: ApprovalsUnlockUnshown},
		{err: ErrApprovalListenName, reason: ApprovalsUnlockUnshown},
		{err: ErrApprovalCalendarLinkChanged, reason: ApprovalsUnlockUnshown},
	} {
		world.approver.askErr = refusal.err
		world.refused(refusal.err.Error(), world.ask(make(chan struct{}), world.params(), nil), refusal.reason)
	}
	world.approver.askErr = ErrApprovalNoState
	if answer := world.answer("no state", world.ask(make(chan struct{}), world.params(), nil)); !errors.Is(answer.err, ErrApprovalNoState) || answer.reply != nil {
		t.Errorf("no state: %+v, %v", answer.reply, answer.err)
	}
	world.untouched("refused", 0)
}

// While a hosted network's keys are lost nobody can be told from an agent, so the person approves nothing either and
// hears which network it is. An agent's shell hears nothing of it.
func TestApprovalsUnlockWaitsForLostKeys(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	lost := NewId()
	world.lost = &lost
	answer := world.answer("lost keys", world.ask(make(chan struct{}), world.params(), nil))
	if answer.err != nil || answer.reply.Refused != PersonUnlockKeysLost || answer.reply.LostNetworkId == nil || *answer.reply.LostNetworkId != lost {
		t.Errorf("lost keys: %+v, %v", answer.reply, answer.err)
	}
	if answer := world.answer("an agent's shell", world.ask(make(chan struct{}), world.params(), func(call *DaemonCall) { call.Hello.PeerPid = 200 })); !errors.Is(answer.err, ErrApprovalsUnlockPersonOnly) || answer.reply != nil {
		t.Errorf("an agent's shell: %+v, %v", answer.reply, answer.err)
	}
	world.untouched("lost keys", 0)
}

// The prompt itself warns where the agent had read content from outside, says of the one lasting permission how long it
// lasts and how it ends, and names an agent that has no name by its id.
func TestApprovalsUnlockPromptsByWhatIsAsked(t *testing.T) {
	for _, asked := range []struct {
		edit    func(world *testApprovalsUnlockWorld)
		purpose PersonUnlockPurpose
		words   string
	}{
		{edit: func(world *testApprovalsUnlockWorld) { world.approver.asked.Outside = true }, purpose: PersonUnlockApproveOutside, words: "The agent had read content from outside"},
		{edit: func(world *testApprovalsUnlockWorld) {
			world.approver.asked.Act, world.approver.asked.MailDomain = "receive mail sent to addresses at acme.example", "acme.example"
			world.approver.asked.Outside = true
		}, purpose: PersonUnlockMailReceive, words: `This lasts until you stop receiving mail on this computer, in the app or with "ur mail disable"`},
		{edit: func(world *testApprovalsUnlockWorld) { world.approver.asked.AgentId = Id{0xab, 0xcd, 0xef, 0x01, 0x02} }, purpose: PersonUnlockApprove, words: `for the agent "abcdef01" on this computer`},
		{edit: func(world *testApprovalsUnlockWorld) { world.approver.asked.AgentId = Id{} }, purpose: PersonUnlockApprove, words: "asked for on this computer"},
	} {
		world := newTestApprovalsUnlockWorld(t)
		asked.edit(world)
		answers := world.ask(make(chan struct{}), world.params(), nil)
		shown := world.prompt()
		if shown.Purpose != asked.purpose || !strings.Contains(shown.Words(), asked.words) {
			t.Errorf("a prompt of %s that says %q", shown.Purpose, shown.Words())
		}
		shown.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
		world.refused("turned down", answers, PersonUnlockDeclined)
		world.untouched("turned down", 0)
	}
}

// Every way a system does not unlock approves nothing and reaches the app as its reason, no unlock at all among them.
func TestApprovalsUnlockApprovesNothingWithoutAnUnlock(t *testing.T) {
	for _, refusal := range []struct {
		err    error
		reason PersonUnlockReason
	}{
		{err: &PersonUnlockRefusal{Reason: PersonUnlockDeclined}, reason: PersonUnlockDeclined},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNoDisplay}, reason: PersonUnlockNoDisplay},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNotInstalled}, reason: PersonUnlockNotInstalled},
		{err: &PersonUnlockRefusal{Reason: PersonUnlockNeverAsks}, reason: PersonUnlockNeverAsks},
		{err: errors.New("a system's error"), reason: PersonUnlockFailed},
	} {
		world := newTestApprovalsUnlockWorld(t)
		answers := world.ask(make(chan struct{}), world.params(), nil)
		world.prompt().answer <- refusal.err
		world.refused(string(refusal.reason), answers, refusal.reason)
		world.untouched(string(refusal.reason), 0)
	}
	world := newTestApprovalsUnlockWorld(t)
	world.method = DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
		Approver:     func(*Sidecar) (DaemonApprovalsUnlockClient, error) { return world.approver, nil },
	})[0]
	world.refused("a system with none", world.ask(make(chan struct{}), world.params(), nil), PersonUnlockUnsupported)
	world.untouched("a system with none", 0)
}

// What ends while the prompt stands is not approved, though the person says yes: a request that changed, a closed app,
// a lock, another Sidecar on the network, and a lock while the approval is signed.
func TestApprovalsUnlockChecksAgainAfterTheUnlock(t *testing.T) {
	for _, ending := range []struct {
		when   string
		end    func(world *testApprovalsUnlockWorld, session chan struct{})
		reason PersonUnlockReason
	}{
		{when: "another text", end: func(world *testApprovalsUnlockWorld, session chan struct{}) {
			world.approver.approveErr = ErrApprovalUnlockChanged
		}, reason: PersonUnlockChanged},
		{when: "withdrawn", end: func(world *testApprovalsUnlockWorld, session chan struct{}) {
			world.approver.approveErr = ErrSidecarApprovalUnknown
		}, reason: ApprovalsUnlockGone},
		{when: "another policy", end: func(world *testApprovalsUnlockWorld, session chan struct{}) {
			world.approver.approveErr = ErrApprovalUnlockPolicy
		}, reason: ApprovalsUnlockPolicy},
		{when: "another Sidecar", end: func(world *testApprovalsUnlockWorld, session chan struct{}) { world.replaced = true }, reason: PersonUnlockEnded},
		{when: "a closed app", end: func(world *testApprovalsUnlockWorld, session chan struct{}) { close(session) }, reason: PersonUnlockEnded},
		{when: "a lock", end: func(world *testApprovalsUnlockWorld, session chan struct{}) { world.instance.Lock() }, reason: PersonUnlockEnded},
		{when: "a lock while it is signed", end: func(world *testApprovalsUnlockWorld, session chan struct{}) {
			world.approver.approving = world.instance.Lock
		}, reason: PersonUnlockEnded},
	} {
		world := newTestApprovalsUnlockWorld(t)
		session := make(chan struct{})
		answers := world.ask(session, world.params(), nil)
		shown := world.prompt()
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			ending.end(world, session)
		}()
		shown.answer <- nil
		world.refused(ending.when, answers, ending.reason)
		world.untouched(ending.when, 0)
	}
}

// The events a person left on reach the approval as they were given, and an empty choice stays one, which the approver
// refuses and never reads as every event.
func TestApprovalsUnlockCarriesTheChosenEvents(t *testing.T) {
	for _, chosen := range [][]uint32{{0, 2}, {}} {
		world := newTestApprovalsUnlockWorld(t)
		params := world.params()
		params.Selected = &chosen
		answers := world.ask(make(chan struct{}), params, nil)
		world.prompt().answer <- nil
		if answer := world.answer("chosen", answers); answer.err != nil || !answer.reply.Approved {
			t.Fatalf("chosen: %+v, %v", answer.reply, answer.err)
		}
		if selected := world.approver.selected[0]; selected == nil || !slices.Equal(selected, chosen) {
			t.Errorf("chose %v, approved with %v", chosen, selected)
		}
	}
}

// The desk is the daemon's one: a password's prompt and an approval's never stand beside each other, and the limits
// count both.
func TestApprovalsUnlockSharesTheDaemonsPrompts(t *testing.T) {
	world := newTestApprovalsUnlockWorld(t)
	settings := DefaultPersonUnlockSettings()
	first := world.ask(make(chan struct{}), world.params(), nil)
	world.prompt()
	gone := world.standing()
	world.refused("the second", world.ask(make(chan struct{}), world.params(), nil), PersonUnlockOtherAsked)
	world.refused("the first", first, PersonUnlockOtherAsked)
	testUnlockPromptGone(t, gone)
	world.clock.Advance(settings.PromptWindow)
	for range settings.PromptMaxCount {
		answers := world.ask(make(chan struct{}), world.params(), nil)
		shown, gone := world.prompt(), world.standing()
		shown.answer <- nil
		if answer := world.answer("within the limit", answers); !answer.reply.Approved {
			t.Fatalf("within the limit: %+v", answer.reply)
		}
		testUnlockPromptGone(t, gone)
	}
	world.refused("past the limit", world.ask(make(chan struct{}), world.params(), nil), PersonUnlockTooMany)
	daemon := newDispatchTestDaemon(t)
	if desk := daemon.sharedUnlockDesk(); desk == nil || daemon.sharedUnlockDesk() != desk {
		t.Error("the daemon has more than one desk")
	}
}

// The method over the approver side itself: what the app listed is what is approved, once, and the same yes serves no
// second request. A request that is another one by the time the person unlocked is not signed.
func TestApprovalsUnlockSignsWhatTheAppShowed(t *testing.T) {
	world := newTestUnlockWorld(t)
	core, instance, _ := newIdentityTestSidecar(t)
	core.instance = instance
	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	method := DaemonApprovalsUnlockMethods(&DaemonApprovalsUnlockArgs{
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
		Unlock:       func() PersonUnlock { return unlock },
		Approver:     func(*Sidecar) (DaemonApprovalsUnlockClient, error) { return world.remote, nil },
	})[0]
	own := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.7"), "an agent's words")
	item := world.listed(world.remote, own.ApprovalId())
	call := func(approvalId Id, review string) chan testApprovalsUnlockAnswer {
		params, err := json.Marshal(&DaemonApprovalsUnlockParams{ApprovalId: approvalId, Review: review})
		if err != nil {
			t.Fatal(err)
		}
		answers := make(chan testApprovalsUnlockAnswer, 1)
		go func() {
			result, err := method.Handler(t.Context(), &DaemonCall{
				Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: params, NetworkId: testNetworkId, Sidecar: core,
				Confirmed: true, SessionDone: make(chan struct{}),
			})
			reply, _ := result.(*DaemonApprovalsUnlockReply)
			answers <- testApprovalsUnlockAnswer{reply: reply, err: err}
		}()
		return answers
	}
	answers := call(own.ApprovalId(), item.Review)
	shown := <-unlock.prompts
	if shown.Code != item.Code || shown.Act != "set the DNS record app.example A" || strings.Contains(shown.Sentences(), "an agent's words") {
		t.Errorf("the prompt %+v beside code %s", shown.PersonUnlockPrompt, item.Code)
	}
	shown.answer <- nil
	if answer := <-answers; answer.err != nil || !answer.reply.Approved || world.decisionCount() != 1 || !world.lastDecision().Binds(own) {
		t.Fatalf("approved: %+v, %v", answer.reply, answer.err)
	}

	// another request, the first one's review with it, and one whose bytes are others once the person said yes
	other := world.put(world.hostId, testApproverDnsSet(t, "198.51.100.8"), "")
	if answer := <-call(other.ApprovalId(), item.Review); answer.err != nil || answer.reply.Refused != PersonUnlockChanged || len(unlock.prompts) != 0 {
		t.Errorf("another request with the first one's review: %+v, %v", answer.reply, answer.err)
	}
	answers = call(own.ApprovalId(), item.Review)
	shown = <-unlock.prompts
	swapped := testRequestUnderId(t, world.putEdited(world.hostId, testApproverDnsSet(t, "203.0.113.9"), func(*protocol.ApprovalRequest) {}), own.ApprovalId())
	world.change(func(waiting *RecordPendingApproval) { waiting.Request = swapped })
	shown.answer <- nil
	if answer := <-answers; answer.err != nil || answer.reply.Refused != PersonUnlockChanged || world.decisionCount() != 1 {
		t.Errorf("changed behind the prompt: %+v, %v, %d decisions", answer.reply, answer.err, world.decisionCount())
	}
}
