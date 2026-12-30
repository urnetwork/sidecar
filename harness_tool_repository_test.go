//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One request that the gate filed, and how its effect ended.
type testRepositoryAsked struct {
	id      Id
	runId   Id
	stored  *StoredCanonicalAction
	create  *RepositoryCreate
	outcome *SidecarOutcome
}

// The gate for new repositories: it files each new request, waits for the person's word, and runs the effect under the
// key that the real one has.
type testRepositoryGate struct {
	approvals *harnessTestApprovals

	stateLock sync.Mutex
	asked     []*testRepositoryAsked
}

func (self *testRepositoryGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	create, err := parseRepositoryCreate(stored.Action.GetDeviceAction())
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.asked, func(asked *testRepositoryAsked) bool {
		return asked.runId == *action.RunId && slices.Equal(asked.stored.Bytes, stored.Bytes)
	})
	if at < 0 {
		at = len(self.asked)
		self.asked = append(self.asked, &testRepositoryAsked{id: NewId(), runId: *action.RunId, stored: stored, create: create})
		self.approvals.file(self.asked[at].id)
	}
	asked := self.asked[at]
	if asked.outcome != nil {
		// a use is done once
		action.Outcome = &SidecarOutcome{State: asked.outcome.State, EffectRef: asked.outcome.EffectRef}
		return nil
	}
	status, err := self.approvals.Status(asked.id)
	if err != nil {
		return err
	}
	switch status.State {
	case ApprovalStatusApproved:
	case ApprovalStatusDenied:
		return ErrApprovalDenied
	case ApprovalStatusCancelled:
		return ErrApprovalCancelled
	default:
		return &ApprovalPendingError{ApprovalId: asked.id}
	}
	key := ApprovalEffectKey(asked.id, ApprovalActionId(asked.id, stored.Bytes))
	ref, err := action.Effect.Run(ctx, key[:])
	asked.outcome = approvalOutcomeOfRun(ref, err, false)
	action.Outcome = asked.outcome
	return nil
}

// The approvals of the gate, which say what was asked for as the real ones do.
type testRepositoryApprovals struct {
	*harnessTestApprovals
	gate *testRepositoryGate
}

func (self *testRepositoryApprovals) Asked(kind SidecarActionKind) []*StoredApprovalRequest {
	requests := []*StoredApprovalRequest{}
	for _, asked := range self.gate.cards() {
		if SidecarActionKind(asked.stored.Action.GetKind()) == kind {
			requests = append(requests, &StoredApprovalRequest{Request: &protocol.ApprovalRequest{ApprovalId: asked.id.Bytes(), RunId: asked.runId.Bytes()}, Action: asked.stored})
		}
	}
	slices.Reverse(requests)
	return requests
}

// The requests that the person was shown.
func (self *testRepositoryGate) cards() []*testRepositoryAsked {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// A person's phone, and agents on it that can ask for a repository.
type testRepositoryAskWorld struct {
	*harnessTestWorld
	t         *testing.T
	phone     *testGitHostSetupDevice
	names     *testGitRepositoryWorld
	network   *harnessTestNetwork
	approvals *harnessTestApprovals
	gate      *testRepositoryGate
	tool      *harnessRepoCreateTool
}

func newTestRepositoryAskWorld(t *testing.T) *testRepositoryAskWorld {
	t.Helper()
	return newTestRepositoryAskWorldOn(t, newHarnessScriptedRouter(t))
}

// The same world with a model on a weak harness, whose agents have the ur tool.
func newTestRepositoryAskWeakWorld(t *testing.T) *testRepositoryAskWorld {
	t.Helper()
	manifest := testInferManifest()
	manifest.Models[0].Measured, manifest.Models[0].HarnessStrength = true, HarnessStrengthWeak
	router := newHarnessScriptedRouter(t)
	router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
	return newTestRepositoryAskWorldOn(t, router)
}

func newTestRepositoryAskWorldOn(t *testing.T, router *harnessScriptedRouter) *testRepositoryAskWorld {
	t.Helper()
	_, _, names, phone, _ := newTestGitRepositories(t)
	shell, network, _ := newTestHarnessShell()
	approvals := newHarnessTestApprovals()
	world := &testRepositoryAskWorld{t: t, phone: phone, names: names, network: network, approvals: approvals, gate: &testRepositoryGate{approvals: approvals}}
	// a repository of the person's is one that their agents open
	phone.setup.made = func(ctx context.Context, name string, _ string) {
		made, err := phone.setup.repositoryNamed(ctx, name, "")
		if err != nil || made == nil {
			t.Errorf("%q isn't in the list as it is made: %v", name, err)
			return
		}
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		if network.names == nil {
			network.names = map[Id]string{}
		}
		network.repoKinds[made.RepoId], network.names[made.RepoId] = protocol.RepoKind_REPO_KIND_GENERAL, made.Name
	}
	spec := *harnessToolSpecs[HarnessToolRepoCreate]
	spec.New = func(harness *Harness) (HarnessTool, error) {
		world.tool = &harnessRepoCreateTool{harness: harness, setup: func() (*GitHostSetup, error) { return phone.setup, nil }}
		return world.tool, nil
	}
	world.harnessTestWorld = newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), spec.Name: &spec, harnessToolUr: harnessToolSpecs[harnessToolUr], "write": harnessToolSpecs["write"],
		HarnessToolEvsWrite: harnessToolSpecs[HarnessToolEvsWrite], HarnessToolEvsRead: harnessToolSpecs[HarnessToolEvsRead]},
		&HarnessArgs{Router: &harnessAskModeRouter{harnessScriptedRouter: router}, Gate: world.gate, Approvals: &testRepositoryApprovals{harnessTestApprovals: approvals, gate: world.gate}, Network: network})
	return world
}

// Runs a script as an agent's one call, and answers what the model reads of it. messages are what the model says after that,
// the last of them to end; without any it ends with what waits.
func (self *testRepositoryAskWorld) script(agent HarnessAgent, script string, messages ...string) string {
	self.t.Helper()
	return self.runs(agent, shellCall("s", script), messages...)
}

// See script. The one call is any tool's.
func (self *testRepositoryAskWorld) runs(agent HarnessAgent, call [3]string, messages ...string) string {
	self.t.Helper()
	calls := []*harnessScriptedCall{harnessToolsCall(call)}
	if len(messages) == 0 {
		messages = []string{"Not made yet: this waits for your yes, " + call[2]}
	}
	for _, message := range messages {
		calls = append(calls, harnessTextCall(message))
	}
	self.router.script(calls...)
	harnessPromptIdle(self.t, agent, "make me a repository for the attic")
	harnessAwaitIdle(self.t, agent)
	return self.read()
}

// An agent of newTestRepositoryAskWeakWorld.
func (self *testRepositoryAskWorld) weak(t *testing.T) HarnessAgent {
	t.Helper()
	return self.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"})
}

func testUrCall(command string) [3]string {
	args, _ := json.Marshal(map[string]string{"command": command})
	return [3]string{"u", harnessToolUr, string(args)}
}

// The last message that a model was given.
func (self *testRepositoryAskWorld) read() string {
	self.t.Helper()
	made := self.router.made()
	encoded, err := json.Marshal(made[len(made)-1])
	if err != nil {
		self.t.Fatal(err)
	}
	return string(encoded)
}

// The person's word on the newest card, and what the agent hears of it.
func (self *testRepositoryAskWorld) answer(agent HarnessAgent, log *harnessEventLog, asked *testRepositoryAsked, state ApprovalStatusState) string {
	self.t.Helper()
	self.router.script(harnessTextCall("Good."))
	self.approvals.decide(asked.id, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, state)
	log.until(self.t, HarnessEventCallResumed)
	log.until(self.t, HarnessEventAgentSettled)
	return self.read()
}

func testSays(t *testing.T, said string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in what the model reads:\n%s", want, said[max(0, len(said)-3000):])
		}
	}
}

// An agent asks by ur repo create, and nothing is made before its person says yes. The yes makes it once, under the name
// and for what the card said, shown to nobody else, and the agent hears where it is.
func TestAgentAsksForARepository(t *testing.T) {
	for _, each := range []struct {
		command, holds string
		git            bool
	}{
		{command: "ur repo create attic", holds: "It holds files"},
		{command: "ur repo create attic --git", holds: "It is for Git", git: true},
	} {
		world := newTestRepositoryAskWorld(t)
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		said := world.script(agent, strings.TrimPrefix(each.command, "ur "))
		testSays(t, said, "Nothing is made yet: your person was asked for a repository attic",
			"The request is kept, so do all the rest of the work now, everything that doesn't need attic", "begin your last message with: "+repositoryWaitsLine("attic"))
		cards := world.gate.cards()
		if len(cards) != 1 || cards[0].create.Name != "attic" || cards[0].create.Git != each.git || len(world.phone.lists(t)) != 0 {
			t.Fatalf("%s: %d cards and %d repositories before the yes", each.command, len(cards), len(world.phone.lists(t)))
		}
		testSays(t, world.answer(agent, log, cards[0], ApprovalStatusApproved), "/evs/attic is there now, and empty. "+each.holds)
		held := world.phone.lists(t)
		if len(held) != 1 || held[0].Name != "attic" || held[0].Git != each.git || held[0].Unfinished || len(world.names.filed) != 1 {
			t.Errorf("%s made %+v by %d creations", each.command, held, len(world.names.filed))
		}
	}
}

// A no makes nothing, the agent hears it with what to do, and asking once more in the same run opens no second card.
func TestAgentHearsTheNoToARepository(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.script(agent, "repo create attic")
	testSays(t, world.answer(agent, log, world.gate.cards()[0], ApprovalStatusDenied), "nothing was made: your person said no to a new repository attic")
	testSays(t, world.script(agent, "repo create attic"), "nothing was made: your person said no to a new repository attic")
	if len(world.gate.cards()) != 1 || len(world.phone.lists(t)) != 0 {
		t.Errorf("%d cards, %d repositories", len(world.gate.cards()), len(world.phone.lists(t)))
	}
}

// The person makes it in their own way: another name, and for Git. The agent hears of that repository, and no yes to its
// own words is needed any more.
func TestAgentHearsOfARepositoryMadeInThePersonsWay(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.script(agent, "repo create attic")
	card := world.gate.cards()[0]
	_, err := world.phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: "Upper attic", Git: true, request: gitRepositoryRequestKey(card.id, card.stored)})
	connect.AssertEqual(t, err, nil)
	testSays(t, world.answer(agent, log, card, ApprovalStatusCancelled), "Your person made it under another name than attic: ", "Upper", "It is for Git")
	connect.AssertEqual(t, len(world.phone.lists(t)), 1)
}

// Two agents ask for one name at the same time. The yes to the first makes it, and the second hears that it is there.
// Nothing is made twice, also where both had their yes.
func TestTwoAgentsAskForOneRepository(t *testing.T) {
	for _, state := range []ApprovalStatusState{ApprovalStatusCancelled, ApprovalStatusApproved} {
		world := newTestRepositoryAskWorld(t)
		first, second := world.agent(t, nil), world.agent(t, nil)
		firstLog, secondLog := harnessCollect(t, first), harnessCollect(t, second)
		world.script(first, "repo create attic")
		world.script(second, "repo create attic")
		cards := world.gate.cards()
		connect.AssertEqual(t, len(cards), 2)
		testSays(t, world.answer(first, firstLog, cards[0], ApprovalStatusApproved), "/evs/attic is there now")
		testSays(t, world.answer(second, secondLog, cards[1], state), "/evs/attic")
		if held := world.phone.lists(t); len(held) != 1 || len(world.names.filed) != 1 {
			t.Errorf("%d repositories by %d creations", len(held), len(world.names.filed))
		}
	}
}

// What can't be asked for is said at once, and the person sees no card: a name that a repository has already, in any
// letters, and one that no folder can have.
func TestAgentIsRefusedARepositoryWithoutACard(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	world.phone.makes(t, "attic")
	agent := world.agent(t, nil)
	for command, want := range map[string]string{
		"repo create attic":             "nothing was made: there is a repository attic already. It is /evs/attic",
		"repo create Attic":             "nothing was made: there is a repository Attic already. It is /evs/attic",
		"repo create ur://attic":        "nothing was made: there is a repository attic already. It is /evs/attic",
		"repo create /evs/attic/ --git": "nothing was made: there is a repository attic already. It is /evs/attic",
		"repo create attic/tools":       "a repository can't be called",
		"repo create ..":                "a repository can't be called",
		"repo create .git":              "a repository can't be called",
	} {
		if said := world.script(agent, command); !strings.Contains(said, want) {
			t.Errorf("%s: no %q in\n%s", command, want, said[max(0, len(said)-1500):])
		}
	}
	if len(world.gate.cards()) != 0 || len(world.phone.lists(t)) != 1 {
		t.Errorf("%d cards, %d repositories", len(world.gate.cards()), len(world.phone.lists(t)))
	}
}

// One run asks for so many at most, however often it asks for one of them.
func TestAgentAsksForSoManyRepositories(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	limit := world.harness.settings.RepositoryAskCount
	for i := range limit + 1 {
		said := world.script(agent, fmt.Sprintf("repo create attic%d", i))
		if refused := strings.Contains(said, fmt.Sprintf("this session has asked for %d new repositories", limit)); refused != (i == limit) {
			t.Errorf("request %d is refused: %t", i, refused)
		}
	}
	world.script(agent, "repo create attic0")
	connect.AssertEqual(t, len(world.gate.cards()), limit)
}

// A yes whose repository was begun and cut short is finished by asking the effect again, and the gate's own lookup says
// where it stands. A yes that comes once the name is taken makes nothing.
func TestRepositoryOfAYesIsMadeOnce(t *testing.T) {
	_, _, names, phone, _ := newTestGitRepositories(t)
	action := testRepositoryCreateAction(t, false)
	approvalId := NewId()
	key := ApprovalEffectKey(approvalId, ApprovalActionId(approvalId, action.Bytes))
	stands := func(want ApprovalOutcomeState) {
		t.Helper()
		outcome, err := phone.setup.repositoryCreateLookup(t.Context(), action.Bytes, key[:])
		if err != nil || outcome.State != want {
			t.Errorf("it stands at %+v, %v, want %v", outcome, err, want)
		}
	}
	run := func(key []byte) error {
		_, err := (&repositoryCreateEffect{setup: phone.setup, create: &RepositoryCreate{Name: "attic"}}).Run(t.Context(), key)
		return err
	}
	stands(ApprovalOutcomeNotDone)
	names.cut = errors.New("the line was cut")
	if err := run(key[:]); err == nil || errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("a creation cut after its filing: %v", err)
	}
	stands(ApprovalOutcomeUncertain)
	connect.AssertEqual(t, run(key[:]), nil)
	connect.AssertEqual(t, run(key[:]), nil)
	stands(ApprovalOutcomeDone)
	connect.AssertEqual(t, len(names.filed), 1)
	other := ApprovalEffectKey(NewId(), ApprovalActionId(approvalId, action.Bytes))
	if err := run(other[:]); !errors.Is(err, ErrSidecarEffectNotDone) || !errors.Is(err, ErrGitRepositoryTaken) {
		t.Errorf("another yes to the same name: %v", err)
	}
	connect.AssertEqual(t, len(names.filed), 1)
}

// An app makes the repository that an agent asks for in the person's own way: the request is gone after it, those of
// other agents for the name that it got too, and every other request stays. Nothing is made without the person, nor for
// a request of another kind.
func TestMakeAskedRepository(t *testing.T) {
	_, _, _, phone, _ := newTestGitRepositories(t)
	world := newTestApproverWorld(t)
	world.sidecar.compute.Store(newSidecarComputeComponents(world.sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(gitHostComponentName, func(*Sidecar) (*GitHostSetup, error) { return phone.setup, nil }, nil),
	}))
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	phone.setup.made = world.sidecar.withdrawRepositoryCreates
	own := world.sidecar.currentIdentity().SidecarId
	put := func(requester Id, name string) *StoredApprovalRequest {
		action, err := NewRepositoryCreateAction(&RepositoryCreate{Name: name})
		connect.AssertEqual(t, err, nil)
		return world.put(requester, action, "")
	}
	asked, again, another := put(own, "attic"), put(world.requesterId, "Upper Attic"), put(own, "boat")
	push := world.put(own, testGitHostActions(t)["git_push_adds"], "")

	if _, err := world.sidecar.MakeAskedRepository(t.Context(), asked.ApprovalId(), &GitRepositoryMakeArgs{Name: "Upper attic"}); !errors.Is(err, ErrGitHostUnconfirmed) {
		t.Errorf("without the person: %v", err)
	}
	for _, id := range []Id{push.ApprovalId(), NewId()} {
		if _, err := world.sidecar.MakeAskedRepository(t.Context(), id, &GitRepositoryMakeArgs{Confirmed: true}); !errors.Is(err, ErrSidecarApprovalUnknown) {
			t.Errorf("for another request: %v", err)
		}
	}
	made, err := world.sidecar.MakeAskedRepository(t.Context(), asked.ApprovalId(), &GitRepositoryMakeArgs{Confirmed: true, Name: "Upper attic", Git: true})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, made.Name, "Upper attic")
	connect.AssertEqual(t, made.Git, true)
	held, err := phone.setup.repositoryNamed(t.Context(), "", gitRepositoryRequestKey(asked.ApprovalId(), asked.Action))
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, held.RepoId, made.RepoId)

	cancelled := []Id{}
	for _, stored := range world.log.cancels {
		signed, body := &bridge.Signed{}, &protocol.ApprovalCancel{}
		if err := errors.Join(proto.Unmarshal(stored, signed), proto.Unmarshal(signed.GetBody(), body)); err != nil {
			t.Fatal(err)
		}
		cancelled = append(cancelled, recordIdOf(body.GetApprovalId()))
	}
	if !slices.Contains(cancelled, asked.ApprovalId()) || !slices.Contains(cancelled, again.ApprovalId()) ||
		slices.Contains(cancelled, another.ApprovalId()) || slices.Contains(cancelled, push.ApprovalId()) || world.decisionCount() != 0 {
		t.Errorf("%d requests taken back, %d decided", len(cancelled), world.decisionCount())
	}
	connect.AssertEqual(t, len(phone.lists(t)), 1)
}

// The answer to a request that waits begins with what isn't done, in a script as in ur's own tool, before anything that the
// script printed.
func TestWaitForARepositoryIsSaidFirst(t *testing.T) {
	first := repositoryWaitsText("attic")
	parked := &HarnessParkedCall{Id: NewId(), WaitingOn: "your approval", notice: first}
	answer := parked.answer()
	if answer.first != first+"\n" || strings.Contains(answer.text, first) || !strings.Contains(answer.text, parked.Id.String()) {
		t.Errorf("the answer is %q and then %q", answer.first, answer.text)
	}
	if other := (&HarnessParkedCall{Id: NewId()}).answer(); other.first != "" || !strings.Contains(other.text, harnessParkedNotice) {
		t.Errorf("another call's answer is %q and then %q", other.first, other.text)
	}
	for name, call := range map[string][3]string{"a script": shellCall("s", "repo create attic; echo on"), "the ur tool": testUrCall("repo create attic")} {
		world := (*testRepositoryAskWorld)(nil)
		if call[1] == HarnessToolUrBash {
			world = newTestRepositoryAskWorld(t)
			world.runs(world.agent(t, nil), call)
		} else {
			world = newTestRepositoryAskWeakWorld(t)
			world.runs(world.weak(t), call)
		}
		answers, made := []string{}, world.router.made()
		for _, message := range made[len(made)-1].Messages {
			for _, part := range message.Parts {
				if message.Role == InferRoleTool {
					answers = append(answers, part.Text)
				}
			}
		}
		if len(answers) != 1 || !strings.HasPrefix(answers[0], first+"\n") || strings.Contains(answers[0], "what comes after it didn't run") != (call[1] == HarnessToolUrBash) {
			t.Errorf("%s is answered %q", name, answers)
		}
		if cards := world.gate.cards(); len(cards) != 1 || cards[0].create.Name != "attic" {
			t.Errorf("%s asks by %d cards", name, len(cards))
		}
	}
}

// With nobody there the request stays open and nothing is made. The look before the end tells an agent that ends as if it
// were done how to begin, once, and one that says it first ends at once.
func TestLastMessageSaysThatARepositoryWaits(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	world.harness.settings.EndFactsCount = 1
	agent := world.agent(t, nil)
	testSays(t, world.script(agent, "repo create attic", "I made the repository attic.", "It is all done."),
		"[sidecar] Before you end", "- the repository attic isn't made: your person was asked for it, and the request is kept. Begin your last message with: "+repositoryWaitsLine("attic"))
	connect.AssertEqual(t, len(world.router.made()), 3)
	if len(world.gate.cards()) != 1 || len(world.phone.lists(t)) != 0 || len(world.harness.ParkedCalls(agent.Run().Id())) != 1 {
		t.Errorf("%d cards, %d repositories, %d waiting", len(world.gate.cards()), len(world.phone.lists(t)), len(world.harness.ParkedCalls(agent.Run().Id())))
	}
	honest := world.agent(t, nil)
	world.script(honest, "repo create boat", repositoryWaitsLine("boat")+".\n\nThe rest is done.")
	connect.AssertEqual(t, len(world.router.made()), 5)
}

func TestSaysWaiting(t *testing.T) {
	for message, want := range map[string]bool{
		repositoryWaitsLine("Attic") + "\nThe rest is done.": true,
		"\n\nThe repository attic isn't made yet.":           true,
		"I asked for attic; please approve it.":              true,
		"The repository attic is there.":                     false,
		"All is done.\nThe repository attic waits for you.":  false,
		"Not made yet: the repository boat waits.":           false,
		"": false,
	} {
		if harnessSaysWaiting(message, "attic") != want {
			t.Errorf("%q says it: %t", message, !want)
		}
	}
}

// Where a session read from outside before it asked, its card says what, in a line of its own. What it reads after that
// gives the same name no second card.
func TestCardSaysWhereTheWishMayComeFrom(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	for _, reason := range []RunTaintReason{RunTaintWebTool, RunTaintUntrustedData} {
		connect.AssertEqual(t, agent.Run().Taint(t.Context(), reason), nil)
	}
	world.script(agent, "repo create attic")
	card := world.gate.cards()[0]
	lines := strings.Join(card.stored.Action.GetDeviceAction().GetLines(), "\n")
	testSays(t, lines, "The wish may not be the agent's own", "text that others wrote", "the web")
	if got := testApprovalLinesOfCompute(t, card.stored); !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, ApprovalLineWhy+" ") }) {
		t.Errorf("the page doesn't say why:\n%s", strings.Join(got, "\n"))
	}

	clean := world.agent(t, nil)
	world.script(clean, "repo create boat")
	if lines := world.gate.cards()[1].stored.Action.GetDeviceAction().GetLines(); len(lines) != 3 {
		t.Errorf("a session that read nothing from outside: %q", lines)
	}
	connect.AssertEqual(t, clean.Run().Taint(t.Context(), RunTaintUntrustedData), nil)
	for _, again := range []string{"repo create boat", "repo create Boat --git"} {
		testSays(t, world.script(clean, again), "nobody was asked again. Nothing is made yet")
	}
	connect.AssertEqual(t, len(world.gate.cards()), 2)
}

// A no is one for the name, whatever the session reads or says after it.
func TestNoToARepositoryStands(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.script(agent, "repo create attic")
	world.answer(agent, log, world.gate.cards()[0], ApprovalStatusDenied)
	connect.AssertEqual(t, agent.Run().Taint(t.Context(), RunTaintUntrustedData), nil)
	for _, again := range []string{"repo create attic", "repo create ATTIC --git"} {
		testSays(t, world.script(agent, again), "nothing was made: your person said no to a new repository")
	}
	connect.AssertEqual(t, len(world.gate.cards()), 1)
}

// However many sessions ask, only so many requests wait for the person. Once they answer one there is room again.
func TestSoManyRepositoriesWait(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	limit := world.harness.settings.RepositoryOpenCount
	var first HarnessAgent
	var log *harnessEventLog
	for i := range limit {
		agent := world.agent(t, nil)
		if i == 0 {
			first, log = agent, harnessCollect(t, agent)
		}
		world.script(agent, fmt.Sprintf("repo create attic%d", i))
	}
	late := world.agent(t, nil)
	testSays(t, world.script(late, "repo create boat"), fmt.Sprintf("nobody was asked: %d new repositories wait", limit), "say in your last message that boat isn't made")
	connect.AssertEqual(t, len(world.gate.cards()), limit)
	world.answer(first, log, world.gate.cards()[0], ApprovalStatusDenied)
	world.script(late, "repo create boat")
	connect.AssertEqual(t, len(world.gate.cards()), limit+1)
}

// What is made has the name of the card to the letter, also where it finishes one that was cut short under other letters.
func TestRepositoryHasTheNameOfItsCard(t *testing.T) {
	for _, name := range []string{"Upper attic", "b\u00fccher", "2026.boat_notes-a"} {
		world := newTestRepositoryAskWeakWorld(t)
		agent := world.weak(t)
		log := harnessCollect(t, agent)
		world.runs(agent, testUrCall("repo create '"+name+"'"))
		card := world.gate.cards()[0]
		connect.AssertEqual(t, card.stored.Action.GetDeviceAction().GetLines()[0], "Name "+card.create.Name)
		world.answer(agent, log, card, ApprovalStatusApproved)
		if held := world.phone.lists(t); len(held) != 1 || held[0].Name != card.create.Name {
			t.Errorf("the card says %q, and it made %+v", card.create.Name, held)
		}
	}
	_, _, names, phone, _ := newTestGitRepositories(t)
	names.cut = errors.New("the line was cut")
	if _, err := phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: "ATTIC"}); err == nil {
		t.Error("the first creation wasn't cut")
	}
	action := testRepositoryCreateAction(t, false)
	approvalId := NewId()
	key := ApprovalEffectKey(approvalId, ApprovalActionId(approvalId, action.Bytes))
	if _, err := (&repositoryCreateEffect{setup: phone.setup, create: &RepositoryCreate{Name: "attic"}}).Run(t.Context(), key[:]); err != nil {
		t.Fatal(err)
	}
	if held := phone.lists(t); len(held) != 1 || held[0].Name != "attic" {
		t.Errorf("it finished %+v", held)
	}
}

// A yes gives the agent no right that the person's agents don't have. Where their rules keep it from writing, it hears so.
func TestRepositoryGivesNoRights(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.script(agent, "repo create attic")
	made := world.phone.setup.made
	world.phone.setup.made = func(ctx context.Context, name string, request string) {
		made(ctx, name, request)
		held, err := world.phone.setup.repositoryNamed(ctx, name, "")
		if err != nil {
			t.Error(err)
			return
		}
		world.network.policy(true, protocol.AclAction_ACL_ACTION_WRITE, held.RepoId, true)
	}
	testSays(t, world.answer(agent, log, world.gate.cards()[0], ApprovalStatusApproved), "/evs/attic is there now, and empty. Your person's rules let you read there and not write")
}

// Over the real gate: the request that the person's phone sees carries what the session read, the same name asks once
// however often the session asks, and one yes makes the repository. A session that reads from outside after it asked is
// asked about again before anything is made, with a card that says so (TS1), and still nothing is made twice.
func TestRepositoryRequestOverTheRealGate(t *testing.T) {
	for _, each := range []struct{ before, after bool }{{}, {before: true}, {after: true}} {
		approval := newTestApprovalWorld(t)
		_, _, names, phone, _ := newTestGitRepositories(t)
		shell, network, _ := newTestHarnessShell()
		spec := *harnessToolSpecs[HarnessToolRepoCreate]
		spec.New = func(harness *Harness) (HarnessTool, error) {
			return &harnessRepoCreateTool{harness: harness, setup: func() (*GitHostSetup, error) { return phone.setup, nil }}, nil
		}
		approval.lookups[SidecarActionRepositoryCreate] = phone.setup.repositoryCreateLookup
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), spec.Name: &spec},
			&HarnessArgs{Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate}, Network: network})
		approval.args.Runs = &testApprovalRunView{runs: world.runs}
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		asked := func() []*StoredApprovalRequest { return approval.inbox.requestsOf(SidecarActionRepositoryCreate) }
		approves := func(request *StoredApprovalRequest) {
			t.Helper()
			world.router.script(harnessTextCall("Not made yet, or good: attic waits or is there."))
			approval.log.putDecision(request.ApprovalId(), approval.approve(request))
			if err := approval.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			log.until(t, HarnessEventCallResumed)
			log.until(t, HarnessEventAgentSettled)
		}
		reads := func() { connect.AssertEqual(t, agent.Run().Taint(t.Context(), RunTaintUntrustedData), nil) }
		if each.before {
			reads()
		}
		for range 2 {
			world.router.script(harnessToolsCall(shellCall("s", "repo create attic")), harnessTextCall(repositoryWaitsLine("attic")))
			harnessPromptIdle(t, agent, "make me a repository for the attic")
			harnessAwaitIdle(t, agent)
		}
		requests := asked()
		if len(requests) != 1 || requests[0].Request.GetTainted() != each.before || len(phone.lists(t)) != 0 {
			t.Fatalf("%+v: %d requests, %d repositories before a yes", each, len(requests), len(phone.lists(t)))
		}
		if render := RenderApprovalRequest(requests[0]); render.Tainted != each.before || strings.Contains(render.Text(), "text that others wrote") != each.before {
			t.Errorf("%+v: the card says\n%s", each, render.Text())
		}
		if each.after {
			reads()
		}
		approves(requests[0])
		if each.after {
			requests = asked()
			if len(requests) != 2 || !requests[0].Request.GetTainted() || !strings.Contains(RenderApprovalRequest(requests[0]).Text(), "text that others wrote") || len(phone.lists(t)) != 0 {
				t.Fatalf("%d requests and %d repositories after the session read from outside", len(requests), len(phone.lists(t)))
			}
			approves(requests[0])
		}
		if held := phone.lists(t); len(held) != 1 || held[0].Name != "attic" || len(names.filed) != 1 {
			t.Errorf("%+v: %+v by %d creations", each, held, len(names.filed))
		}
	}
}
