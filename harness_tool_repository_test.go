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
	world.harnessTestWorld = newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), spec.Name: &spec, "write": harnessToolSpecs["write"],
		HarnessToolEvsWrite: harnessToolSpecs[HarnessToolEvsWrite], HarnessToolEvsRead: harnessToolSpecs[HarnessToolEvsRead]},
		&HarnessArgs{Gate: world.gate, Approvals: approvals, Network: network})
	return world
}

// An agent whose one turn runs the script, and what the model reads of it. rests are what the model says after that.
func (self *testRepositoryAskWorld) script(agent HarnessAgent, script string, rests ...string) string {
	self.t.Helper()
	calls := []*harnessScriptedCall{harnessToolsCall(shellCall("s", script))}
	for _, rest := range append([]string{"All right."}, rests...) {
		calls = append(calls, harnessTextCall(rest))
	}
	self.router.script(calls...)
	harnessPromptIdle(self.t, agent, "make me a repository for the garden")
	harnessAwaitIdle(self.t, agent)
	return self.read()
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
		{command: "ur repo create garden", holds: "It holds files"},
		{command: "ur repo create garden --git", holds: "It is for Git", git: true},
	} {
		world := newTestRepositoryAskWorld(t)
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		said := world.script(agent, strings.TrimPrefix(each.command, "ur "), "It is there.")
		testSays(t, said, "There is no repository garden yet", "say in your last message that garden waits for their yes")
		cards := world.gate.cards()
		if len(cards) != 1 || cards[0].create.Name != "garden" || cards[0].create.Git != each.git || len(world.phone.lists(t)) != 0 {
			t.Fatalf("%s: %d cards and %d repositories before the yes", each.command, len(cards), len(world.phone.lists(t)))
		}
		testSays(t, world.answer(agent, log, cards[0], ApprovalStatusApproved), "/evs/garden is there now, and empty. "+each.holds)
		held := world.phone.lists(t)
		if len(held) != 1 || held[0].Name != "garden" || held[0].Git != each.git || held[0].Unfinished || len(world.names.filed) != 1 {
			t.Errorf("%s made %+v by %d creations", each.command, held, len(world.names.filed))
		}
	}
}

// A no makes nothing, the agent hears it with what to do, and asking once more in the same run opens no second card.
func TestAgentHearsTheNoToARepository(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.script(agent, "repo create garden", "Then not.")
	testSays(t, world.answer(agent, log, world.gate.cards()[0], ApprovalStatusDenied), "nothing was made: your person said no to a new repository garden")
	testSays(t, world.script(agent, "repo create garden"), "nothing was made: your person said no to a new repository garden")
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
	world.script(agent, "repo create garden", "Good.")
	card := world.gate.cards()[0]
	_, err := world.phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: "Kitchen garden", Git: true, request: gitRepositoryRequestKey(card.id, card.stored)})
	connect.AssertEqual(t, err, nil)
	testSays(t, world.answer(agent, log, card, ApprovalStatusCancelled), "Your person made it under another name than garden: ", "Kitchen", "It is for Git")
	connect.AssertEqual(t, len(world.phone.lists(t)), 1)
}

// Two agents ask for one name at the same time. The yes to the first makes it, and the second hears that it is there.
// Nothing is made twice, also where both had their yes.
func TestTwoAgentsAskForOneRepository(t *testing.T) {
	for _, state := range []ApprovalStatusState{ApprovalStatusCancelled, ApprovalStatusApproved} {
		world := newTestRepositoryAskWorld(t)
		first, second := world.agent(t, nil), world.agent(t, nil)
		firstLog, secondLog := harnessCollect(t, first), harnessCollect(t, second)
		world.script(first, "repo create garden", "Mine is there.")
		world.script(second, "repo create garden", "It is there.")
		cards := world.gate.cards()
		connect.AssertEqual(t, len(cards), 2)
		testSays(t, world.answer(first, firstLog, cards[0], ApprovalStatusApproved), "/evs/garden is there now")
		testSays(t, world.answer(second, secondLog, cards[1], state), "/evs/garden")
		if held := world.phone.lists(t); len(held) != 1 || len(world.names.filed) != 1 {
			t.Errorf("%d repositories by %d creations", len(held), len(world.names.filed))
		}
	}
}

// What can't be asked for is said at once, and the person sees no card: a name that a repository has already, in any
// letters, and one that no folder can have.
func TestAgentIsRefusedARepositoryWithoutACard(t *testing.T) {
	world := newTestRepositoryAskWorld(t)
	world.phone.makes(t, "garden")
	agent := world.agent(t, nil)
	for command, want := range map[string]string{
		"repo create garden":             "nothing was made: there is a repository garden already. It is /evs/garden",
		"repo create Garden":             "nothing was made: there is a repository Garden already. It is /evs/garden",
		"repo create ur://garden":        "nothing was made: there is a repository garden already. It is /evs/garden",
		"repo create /evs/garden/ --git": "nothing was made: there is a repository garden already. It is /evs/garden",
		"repo create garden/tools":       "a repository can't be called",
		"repo create ..":                 "a repository can't be called",
		"repo create .git":               "a repository can't be called",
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
		said := world.script(agent, fmt.Sprintf("repo create garden%d", i))
		if refused := strings.Contains(said, fmt.Sprintf("this session has asked for %d new repositories", limit)); refused != (i == limit) {
			t.Errorf("request %d is refused: %t", i, refused)
		}
	}
	world.script(agent, "repo create garden0")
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
		_, err := (&repositoryCreateEffect{setup: phone.setup, create: &RepositoryCreate{Name: "garden"}}).Run(t.Context(), key)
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
	asked, again, another := put(own, "garden"), put(world.requesterId, "Kitchen Garden"), put(own, "boat")
	push := world.put(own, testGitHostActions(t)["git_push_adds"], "")

	if _, err := world.sidecar.MakeAskedRepository(t.Context(), asked.ApprovalId(), &GitRepositoryMakeArgs{Name: "Kitchen garden"}); !errors.Is(err, ErrGitHostUnconfirmed) {
		t.Errorf("without the person: %v", err)
	}
	for _, id := range []Id{push.ApprovalId(), NewId()} {
		if _, err := world.sidecar.MakeAskedRepository(t.Context(), id, &GitRepositoryMakeArgs{Confirmed: true}); !errors.Is(err, ErrSidecarApprovalUnknown) {
			t.Errorf("for another request: %v", err)
		}
	}
	made, err := world.sidecar.MakeAskedRepository(t.Context(), asked.ApprovalId(), &GitRepositoryMakeArgs{Confirmed: true, Name: "Kitchen garden", Git: true})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, made.Name, "Kitchen garden")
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
