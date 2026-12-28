//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A private device queue, two admitted devices, signed in-memory repos
// and a recorder. The synthetic fixture grants no live release evidence.
type testAttachedDispatch struct {
	host    *AttachedHarnessHost
	sender  *attachedVault
	local   *attachedVault
	relay   *AttachedHarnessRelay
	session *attachedHostSession
	sent    *AgentSendResult
	origins []AttachedTaskOrigin
	allowed bool
	world   *testAgentCardsWorld
}

func newTestAttachedDispatch(t *testing.T) *testAttachedDispatch {
	t.Helper()
	return testAttachedDispatchFor(t, testAttachedSession())
}

func testAttachedDispatchFor(t *testing.T, row *attachedSession) *testAttachedDispatch {
	t.Helper()
	env := newTestAgentThreadEnv(t)
	d := &testAttachedDispatch{local: testAttachedVault(t, env.laptop), sender: testAttachedVault(t, env.phone), allowed: true, world: env.world}
	// a harness that joins after version 1 is tried as its own release would offer it
	if !slices.Contains(d.local.paths.Launch, row.Harness) {
		d.local.paths.Launch = append(d.local.paths.Launch, row.Harness)
	}
	for _, path := range d.local.paths.Paths {
		if path.Binary == row.Harness && path.Version == row.Version && path.Path == row.Path {
			path.State = "pass"
		}
	}
	d.relay = &AttachedHarnessRelay{Binary: row.Harness, NetworkId: testConfigId("network"), Version: row.Version}
	d.session = &attachedHostSession{session: row, relay: d.relay, hook: AttachedHarnessHook{RecordStart: func(ctx context.Context, origin AttachedTaskOrigin) error {
		d.origins = append(d.origins, origin)
		return nil
	}}}
	d.host = &AttachedHarnessHost{sessions: map[string]*attachedHostSession{"session": d.session}, clock: env.world.clock,
		vault: func() (*attachedVault, error) { return d.local, nil },
		eligible: func(context.Context, *attachedVault, *AttachedHarnessRelay) error {
			if !d.allowed {
				return errAttachedStale
			}
			return nil
		},
		consent: func(context.Context, string) error { return nil },
	}
	if err := d.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
		Model: "harness/" + row.Harness + "/" + row.Models[0].Id, Effort: row.Models[0].Efforts[len(row.Models[0].Efforts)-1], Task: "read the project", WhenBusy: "queue"}
	sent, err := d.sender.postPerson(t.Context(), "fix", nil, request)
	if err != nil {
		t.Fatal(err)
	}
	d.sent = sent
	return d
}

func (self *testAttachedDispatch) next(t *testing.T, ready bool) *AttachedDelivery {
	t.Helper()
	run, err := self.host.Next(t.Context(), self.relay, "session", "hook", ready)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func (self *testAttachedDispatch) card(t *testing.T) *attachedCard {
	t.Helper()
	ctx := t.Context()
	thread, err := self.sender.agents.Thread(ctx, self.sent.RepoId, self.sent.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	card, err := self.sender.card(ctx, thread, nil)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

// Refuse dispatch on a changed gate and do not grant a replacement
// until the original exact reservation has been withdrawn.
func TestAttachedQueuedDispatch(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		if d.next(t, false) != nil {
			t.Fatal("busy task started")
		}
		queued := d.card(t)
		if queued.Position != 1 || !queued.Acknowledged || queued.SwitchTo != "new_session" ||
			queued.ReasonId != attachedReasonSessionTurn || queued.Model == "" || queued.Effort == "" || queued.Task == "" {
			t.Fatal(queued)
		}
		if withdraw {
			if _, err := d.sender.postPerson(t.Context(), "", queued, &AgentAttachedRun{Op: "stop"}); err != nil {
				t.Fatal(err)
			}
		} else {
			d.allowed = false
		}
		if d.next(t, true) != nil || len(d.origins) != 0 {
			t.Fatal("dispatched after withdrawal or refusal")
		}
		terminal := d.card(t)
		if withdraw != terminal.withdrawnBy(queued.opening) || !terminal.finished() || len(d.session.tasks) != 0 {
			t.Fatal(terminal)
		}
	}
}

// A run that queued against its sender's pick says why on the asker's card, and
// offers no switch that could only lose its place. One its sender queued says
// what it waits for.
func TestAttachedQueuedReason(t *testing.T) {
	d := newTestAttachedDispatch(t)
	request := *d.sent.Message.Run
	request.WhenBusy = "new_session"
	asked, err := d.sender.postPerson(t.Context(), "fix", nil, &request)
	if err != nil {
		t.Fatal(err)
	}
	if d.next(t, false) != nil {
		t.Fatal("a busy session started a task")
	}
	chosen := d.card(t)
	if chosen.Reason != "starts when that session next finishes a turn" || chosen.SwitchTo != "new_session" {
		t.Fatalf("the queued task reads %q and offers %q", chosen.Reason, chosen.SwitchTo)
	}
	d.sent = asked
	// sent in one instant, the two stand in either order
	if refused := d.card(t); chosen.Position+refused.Position != 3 || refused.Reason != "queued: this harness can't start another session" || refused.SwitchTo != "" {
		t.Fatalf("the task that asked for a new session stands at %d, reads %q and offers %q", refused.Position, refused.Reason, refused.SwitchTo)
	}
}

// An unavailable record aborts the start, and a started request can
// never be redelivered on a later idle notification.
func TestAttachedDispatchReceipt(t *testing.T) {
	d := newTestAttachedDispatch(t)
	denied := errors.New("record unavailable")
	d.session.hook.RecordStart = func(context.Context, AttachedTaskOrigin) error { return denied }
	if task, err := d.host.Next(t.Context(), d.relay, "session", "hook", true); task != nil || !errors.Is(err, denied) {
		t.Fatal("unrecorded task", task, err)
	}
	if !d.card(t).finished() {
		t.Fatal("unresolved record refusal")
	}
	d = newTestAttachedDispatch(t)
	task := d.next(t, true)
	if task == nil || task.Text != "Use the Agent tool to run this task with claude-opus-5-5 at max effort in a subagent.\n\nread the project" || task.Thread != d.sent.Message.Thread || d.card(t).State != "started" {
		t.Fatal(task)
	}
	if d.next(t, true) != nil || len(d.origins) != 1 || d.origins[0].SidecarId != d.sender.place.sidecarId || d.origins[0].ThreadId != task.Thread || d.origins[0].Agent != "" {
		t.Fatal(d.origins)
	}
	if err := d.host.Complete(t.Context(), d.relay, "session", "hook", task.Thread, "checked", "done", ""); err != nil {
		t.Fatal(err)
	}
	if d.card(t).Result != "checked" || d.next(t, true) != nil || len(d.origins) != 1 {
		t.Fatal("turn replayed")
	}
}

// Writes a message of the asker's and one of the session's device's, each
// numbered before either is written, as where both devices speak at once.
func (self *testAttachedDispatch) cross(t *testing.T, asks *AgentAttachedRun, tells *AgentAttachedRun) {
	t.Helper()
	ctx, opening := t.Context(), self.sent.Message
	told, err := self.local.prepareReply(ctx, self.card(t))
	if err != nil {
		t.Fatal(err)
	}
	asked, err := self.sender.agents.prepareSend(ctx, &AgentSendArgs{Person: true, To: opening.To.Name, Thread: opening.Thread,
		ThreadRepoId: self.sent.RepoId}, false, AgentMessageKindRun)
	if err != nil {
		t.Fatal(err)
	}
	if asked.message.Seq != told.message.Seq {
		t.Fatalf("the two carry %d and %d", asked.message.Seq, told.message.Seq)
	}
	asked.message.Run, told.message.Run = asks, tells
	self.land(t, self.local, told)
	self.land(t, self.sender, asked)
}

// Writes prepared from vault's device.
func (self *testAttachedDispatch) land(t *testing.T, vault *attachedVault, prepared *agentPreparedSend) {
	t.Helper()
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.agents.landPrepared(t.Context(), prepared, id); err != nil {
		t.Fatal(err)
	}
}

// The asker and the session's device number a message by what each has read, so
// two that cross carry one number. The run reads the same on, and ends: the
// asker's counts first, and words for what is over by then do nothing. A number
// the device used twice, or an asker's words after an end it could read, still
// make the thread unsafe.
func TestAttachedCrossedMessages(t *testing.T) {
	ctx := t.Context()
	words := "checked"
	result := func(stop string) *AgentAttachedRun {
		return &AgentAttachedRun{Op: "result", Text: &words, StopReason: stop}
	}
	steer := func() *AgentAttachedRun { return &AgentAttachedRun{Op: "steer", Mode: "follow_up", Text: &words} }
	working := func() *AgentAttachedRun { return &AgentAttachedRun{Op: "progress", State: "working"} }
	started := func() *testAttachedDispatch {
		t.Helper()
		d := newTestAttachedDispatch(t)
		if d.next(t, true) == nil {
			t.Fatal("missing delivery")
		}
		return d
	}

	// words for a run whose end crossed them
	d := started()
	d.cross(t, steer(), result("done"))
	if card := d.card(t); card.State != "finished" || card.Result != words || card.Steer != "" {
		t.Fatalf("a run whose end crossed a steer reads %+v", card)
	}
	if card, err := d.local.task(ctx, d.sent.Message.Thread.String()); err != nil || card.Result != words {
		t.Fatalf("the session's device reads %+v, %v", card, err)
	}

	// a stop crosses the device's word, and the device still ends the run
	d = started()
	d.cross(t, &AgentAttachedRun{Op: "stop"}, working())
	card := d.card(t)
	if card.finished() || !card.withdrawing || card.Stoppable || card.latest != 3 {
		t.Fatalf("a stopped run reads %+v", card)
	}
	if _, err := d.local.reply(ctx, card, result("stopped"), AgentMessageId{}); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); card.State != "stopped" {
		t.Fatalf("the run ended as %+v", card)
	}

	// an answer crosses the device's word that the session went on without it, and the next words do not see that either
	d = started()
	question := "Allow?"
	prompt, err := d.local.reply(ctx, d.card(t), &AgentAttachedRun{Op: "prompt", Text: &question, Tool: "build", At: "relay"}, AgentMessageId{})
	if err != nil {
		t.Fatal(err)
	}
	answer := func() *AgentAttachedRun {
		return &AgentAttachedRun{Op: "answer", Prompt: prompt.Message.Id.String(), Decision: "allow"}
	}
	d.cross(t, steer(), working())
	late, err := d.sender.agents.prepareSend(ctx, &AgentSendArgs{Person: true, To: d.sent.Message.To.Name, Thread: d.sent.Message.Thread,
		ThreadRepoId: d.sent.RepoId}, false, AgentMessageKindRun)
	if err != nil {
		t.Fatal(err)
	}
	late.message.Run = answer()
	d.land(t, d.sender, late)
	if card := d.card(t); card.State != "started" || card.Prompt != nil {
		t.Fatalf("a run whose prompt was over reads %+v", card)
	}

	// the device's own number twice, and words after an end that was there to read
	unsafe := func(d *testAttachedDispatch, why string) {
		t.Helper()
		thread, err := d.sender.agents.Thread(ctx, d.sent.RepoId, d.sent.Message.Thread)
		if err != nil {
			t.Fatal(err)
		}
		if card, err := d.sender.card(ctx, thread, nil); !errors.Is(err, errAttachedStale) {
			t.Fatalf("%s: %+v, %v", why, card, err)
		}
	}
	d = started()
	twice := []*agentPreparedSend{}
	for range 2 {
		prepared, err := d.local.prepareReply(ctx, d.card(t))
		if err != nil {
			t.Fatal(err)
		}
		prepared.message.Run = working()
		twice = append(twice, prepared)
	}
	for _, prepared := range twice {
		d.land(t, d.local, prepared)
	}
	unsafe(d, "the device used a number twice")
	d = started()
	if _, err := d.local.reply(ctx, d.card(t), result("done"), AgentMessageId{}); err != nil {
		t.Fatal(err)
	}
	after, err := d.sender.agents.prepareSend(ctx, &AgentSendArgs{Person: true, To: d.sent.Message.To.Name, Thread: d.sent.Message.Thread,
		ThreadRepoId: d.sent.RepoId}, false, AgentMessageKindRun)
	if err != nil {
		t.Fatal(err)
	}
	after.message.Run = steer()
	d.land(t, d.sender, after)
	unsafe(d, "the asker spoke after the end")
}

// The poll of an open session reads each card once, however many tasks wait,
// and an ended task no more.
func TestAttachedInboxReadsOnce(t *testing.T) {
	d := newTestAttachedDispatch(t)
	request := *d.sent.Message.Run
	waiting, err := d.sender.postPerson(t.Context(), "fix", nil, &request)
	if err != nil {
		t.Fatal(err)
	}
	card, ended, waits := 0, 0, 0
	unwrapped := d.local.agents.args.Repo
	d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
		repo := unwrapped(repoId)
		if repo == nil {
			return nil
		}
		repo = &testCountedHistoryRepo{AgentsRepoAccess: repo, path: AgentCardPath(d.session.session.Agent), count: &card}
		repo = &testCountedHistoryRepo{AgentsRepoAccess: repo, path: d.sent.Message.Path(), count: &ended}
		return &testCountedHistoryRepo{AgentsRepoAccess: repo, path: waiting.Message.Path(), count: &waits}
	}
	inbox := func() int {
		t.Helper()
		card, ended, waits = 0, 0, 0
		cards, err := d.session.inbox(t.Context(), d.local)
		if err != nil {
			t.Fatal(err)
		}
		return len(cards)
	}
	if held := inbox(); held != 2 || card != 1 || ended != 1 || waits != 1 {
		t.Fatalf("two waiting tasks: %d held, the agent's card read %d times and the tasks %d and %d", held, card, ended, waits)
	}
	task := d.next(t, true)
	if task == nil {
		t.Fatal("missing delivery")
	}
	if err := d.host.Complete(t.Context(), d.relay, "session", "hook", task.Thread, "checked", "done", ""); err != nil {
		t.Fatal(err)
	}
	inbox()
	held := inbox()
	if task.Thread == waiting.Message.Thread {
		// both were sent at one time of the world's clock, and either may come first
		ended, waits = waits, ended
	}
	if held != 1 || card != 1 || ended != 0 || waits != 1 {
		t.Fatalf("one ended task: %d held, the agent's card read %d times and the tasks %d and %d", held, card, ended, waits)
	}
}

// Each run's thread holds a word from its session's agent, whose card confirms the sender. A list of three runs reads
// that card as often as a list of one, since the app asks for the list every two seconds and the session's device every
// second.
func TestAttachedCardsJudgedByOneRead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	person, host := testAttachedVault(t, env.phone), testAttachedVault(t, env.laptop)
	send := func() {
		t.Helper()
		sent, err := person.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request",
			Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"})
		if err != nil {
			t.Fatal(err)
		}
		thread, err := env.laptop.Thread(ctx, sent.RepoId, sent.Message.Thread)
		if err != nil {
			t.Fatal(err)
		}
		card, err := host.card(ctx, thread, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.reply(ctx, card, &AgentAttachedRun{Op: "queued", Device: "laptop", Label: "project", Place: 1}, AgentMessageId{}); err != nil {
			t.Fatal(err)
		}
	}
	// what one list of the runs reads of the agent's card at client, and how many acknowledged runs it shows
	list := func(client *AgentsClient) (int, int) {
		t.Helper()
		count := 0
		unwrapped := client.args.Repo
		defer func() { client.args.Repo = unwrapped }()
		client.args.Repo = func(repoId Id) AgentsRepoAccess {
			repo := unwrapped(repoId)
			if repo == nil {
				return nil
			}
			return &testCountedHistoryRepo{AgentsRepoAccess: repo, path: AgentCardPath(env.fix.Name), count: &count}
		}
		cards, err := testAttachedVault(t, client).cards(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		shown := 0
		for _, card := range cards {
			if card.Acknowledged {
				shown++
			}
		}
		return count, shown
	}
	send()
	single, shown := list(env.phone)
	if single == 0 || shown != 1 {
		t.Fatalf("one run's list reads its agent's card %d times and shows %d runs", single, shown)
	}
	send()
	send()
	if several, shown := list(env.phone); several != single || shown != 3 {
		t.Fatalf("three runs' list reads their agent's card %d times, one run's %d, and shows %d runs", several, single, shown)
	}
}

// A hook that gives up while its session is checked loses only its own answer:
// the session stays open and its next turn takes the task (BOT-6).
func TestAttachedDispatchAfterDeadline(t *testing.T) {
	d := newTestAttachedDispatch(t)
	hook, giveUp := context.WithCancel(t.Context())
	giveUp()
	if task, err := d.host.Next(hook, d.relay, "session", "hook", true); task != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a hook that gave up was handed %v: %v", task, err)
	}
	if d.host.sessions["session"] != d.session {
		t.Fatal("a hook that gave up closed its session")
	}
	if d.next(t, true) == nil {
		t.Fatal("the session's next turn takes no task")
	}
}

// The adapter leaves as its task's signed start reaches the thread, so the
// task reaches no harness. The asking device reads that the run failed, and no
// later turn takes it again.
func TestAttachedStartUndelivered(t *testing.T) {
	d := newTestAttachedDispatch(t)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	d.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error {
		if d.card(t).started {
			leave()
		}
		return nil
	}
	if task, err := d.host.Next(ctx, d.relay, "session", "hook", true); task != nil || err == nil {
		t.Fatalf("an adapter that left was handed %+v, %v", task, err)
	}
	if card := d.card(t); !card.started || !card.finished() || card.Stopped != "failed" || card.Result != "" {
		t.Fatalf("the undelivered run reads %+v", card)
	}
	if d.next(t, true) != nil || len(d.origins) != 1 {
		t.Fatal("the undelivered task was taken again")
	}
}

// A device's repo whose store took one more write and then answers nothing, the
// answer to that write among it.
type testAttachedLostAnswerRepo struct {
	AgentsRepoAccess
	landed func()
	away   func() bool
}

// Lands the write and loses its answer once the store is away; refuses one made after that.
func (self *testAttachedLostAnswerRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if self.away() {
		return nil, errTestAttachedOffline
	}
	result, err := self.AgentsRepoAccess.WritePaths(ctx, args)
	if err == nil {
		self.landed()
	}
	if self.away() {
		return nil, errTestAttachedOffline
	}
	return result, err
}

// No answer while the store is away.
func (self *testAttachedLostAnswerRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.away() {
		return nil, errTestAttachedOffline
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// A task whose start landed and which was not handed over ends in words however
// that came about: the answer to the start was lost with the network, the
// session's claim or its binding was lost as it was written. The asking device
// reads that it started, so nothing else could tell it.
func TestAttachedStartLandedUndelivered(t *testing.T) {
	for _, lost := range []string{"answer", "claim", "binding"} {
		d := newTestAttachedDispatch(t)
		away, landed := false, false
		repo := d.local.agents.args.Repo
		d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
			return &testAttachedLostAnswerRepo{AgentsRepoAccess: repo(repoId), away: func() bool { return away }, landed: func() {
				if landed {
					return
				}
				landed = true
				switch lost {
				case "answer":
					away = true
				case "claim":
					d.local.vaultId = testConfigId("lost")
				case "binding":
					d.allowed = false
				}
			}}
		}
		if task, err := d.host.Next(t.Context(), d.relay, "session", "hook", true); task != nil || err == nil {
			t.Fatalf("%s: a task whose start failed was handed over: %+v, %v", lost, task, err)
		}
		if card := d.card(t); !landed || !card.started || card.finished() != (lost == "binding") {
			t.Fatalf("%s: with its start landed %t the run reads %+v", lost, landed, card)
		}
		away = false
		// the host's next pass
		d.host.Next(t.Context(), d.relay, "session", "hook", false)
		d.host.pollNewSessions(t.Context(), d.session)
		if card := d.card(t); !card.finished() || card.Stopped != "failed" || card.Result != "" {
			t.Fatalf("%s: the undelivered run reads %+v", lost, card)
		}
		if waiting, err := d.local.agents.outboxList(); err != nil || len(waiting) != 0 || len(d.session.tasks) != 0 || len(d.host.ended) != 0 {
			t.Fatalf("%s: %d messages wait, %v, and %d runs are held", lost, len(waiting), err, len(d.session.tasks)+len(d.host.ended))
		}
		if len(d.origins) != 1 {
			t.Fatalf("%s: the task was taken %d times", lost, len(d.origins))
		}
	}
}

// A device's repo whose store answers for everything but the agents' cards, as
// where it went away halfway through a read, or answers for only part of each
// card's versions.
type testAttachedNoCardsRepo struct {
	AgentsRepoAccess
	withheld bool
}

// No answer for a card, or its history without any of it: a card judged before needs none of its older versions again (agents_walk.go).
func (self *testAttachedNoCardsRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if !strings.HasPrefix(args.Path, agentCardDirectory) {
		return self.AgentsRepoAccess.History(ctx, args)
	}
	if !self.withheld {
		return nil, errTestAttachedOffline
	}
	history, err := self.AgentsRepoAccess.History(ctx, args)
	if err != nil {
		return nil, err
	}
	part := *history
	part.Versions, part.Whole, part.next = nil, false, nil
	return &part, nil
}

// No answer for the cards unless only their versions are withheld.
func (self *testAttachedNoCardsRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if !self.withheld && strings.HasPrefix(args.Path, agentCardDirectory) {
		return nil, errTestAttachedOffline
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

// A device's repo whose store goes away after it answered so many reads of the agents' cards.
type testAttachedFewCardsRepo struct {
	AgentsRepoAccess
	reads *int
	limit int
}

// Counts a read of the cards, and says whether the store had gone by then.
func (self *testAttachedFewCardsRepo) away(path string) bool {
	if !strings.HasPrefix(path, agentCardDirectory) {
		return false
	}
	*self.reads++
	return self.limit < *self.reads
}

// No answer to a card's read past the limit.
func (self *testAttachedFewCardsRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.away(args.Path) {
		return nil, errTestAttachedOffline
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// No answer to a listing of cards past the limit.
func (self *testAttachedFewCardsRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if self.away(args.Path) {
		return nil, errTestAttachedOffline
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

// A store that goes away halfway through the last read before a waiting run starts loses the run nothing: it keeps its
// place, though its asker was told that it waits, and starts at the session's next turn. A thread that stays unverified
// for a minute is given up.
func TestAttachedWaitingTaskKeptPastAStaleRead(t *testing.T) {
	for _, stays := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		clock := newHarnessTestClock()
		clock.now = d.host.clock.Now()
		d.host.clock = clock
		repo := d.local.agents.args.Repo
		reads := 0
		cards := func(limit int) {
			reads = 0
			d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
				return &testAttachedFewCardsRepo{AgentsRepoAccess: repo(repoId), reads: &reads, limit: limit}
			}
		}
		if d.next(t, false) != nil || !d.card(t).Acknowledged {
			t.Fatal("the run does not wait in the session's queue")
		}
		held := d.session.tasks[d.sent.Message.Thread]
		// the store goes away one read later each time, until the run left the queue and the read before its start fails
		for limit := 0; held.queued; limit++ {
			cards(limit)
			if task, err := d.host.Next(t.Context(), d.relay, "session", "hook", true); task != nil || err == nil || len(d.session.tasks) != 1 {
				t.Fatalf("a store that went away after %d reads left %d runs, %+v, %v", limit, len(d.session.tasks), task, err)
			}
		}
		if !stays {
			d.local.agents.args.Repo = repo
			if task := d.next(t, true); task == nil || task.Thread != d.sent.Message.Thread {
				t.Fatalf("the run did not start at the next turn: %+v, %+v", task, d.card(t))
			}
			continue
		}
		// the store answers again, and the cards are withheld
		d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
			return &testAttachedNoCardsRepo{AgentsRepoAccess: repo(repoId), withheld: true}
		}
		for _, left := range []int{1, 0} {
			if task, err := d.host.begin(t.Context(), d.local, d.session, held); task != nil || !errors.Is(err, errAttachedStale) || len(d.session.tasks) != left {
				t.Fatalf("a thread that stays unverified left %d runs, want %d, %+v, %v", len(d.session.tasks), left, task, err)
			}
			clock.Advance(d.local.agents.settings.Attached.WatchTimeout)
		}
	}
}

// The result of a turn whose thread can't be read or written as it ends is kept
// and told once it can be, or by the session's end. The turns after it answer for
// nothing. A result longer than a message holds is cut to fit.
func TestAttachedResultKeptUntilTold(t *testing.T) {
	for _, away := range []string{"writes", "reads", "cards", "withheld", "hook", "closed"} {
		d := newTestAttachedDispatch(t)
		if err := d.host.publish(t.Context()); err != nil {
			t.Fatal(err)
		}
		task := d.next(t, true)
		if task == nil {
			t.Fatal("missing delivery")
		}
		repo := d.local.agents.args.Repo
		ctx, leave := context.WithCancel(t.Context())
		defer leave()
		switch away {
		case "writes", "closed":
			d.world.writeRefused[d.world.laptop] = true
		case "reads":
			d.local.agents.args.Repo = func(Id) AgentsRepoAccess { return nil }
		case "cards", "withheld":
			d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
				return &testAttachedNoCardsRepo{AgentsRepoAccess: repo(repoId), withheld: away == "withheld"}
			}
		case "hook":
			leave()
		}
		if err := d.host.EndTurn(ctx, d.relay, "session", task.Thread, "the report", "done", ""); err != nil {
			t.Fatalf("%s: %v", away, err)
		}
		if card := d.card(t); card.finished() || len(d.session.tasks) != 1 || d.relay.RunningTask(d.host.queue, "session") != (AgentThreadId{}) {
			t.Fatalf("%s: with its thread away the run reads %+v and %d are held", away, card, len(d.session.tasks))
		}
		if err := d.host.Complete(t.Context(), d.relay, "session", "hook", task.Thread, "the person's own turn", "done", ""); err == nil {
			t.Fatalf("%s: a later turn answered for the run", away)
		}
		if action, err := d.host.Control(t.Context(), d.relay, "session", "hook", true); action != nil || err != nil {
			t.Fatalf("%s: a run that ended took %+v, %v", away, action, err)
		}
		d.host.pollNewSessions(t.Context(), d.session)
		d.local.agents.args.Repo = repo
		clear(d.world.writeRefused)
		if away == "closed" {
			if err := d.host.CloseRelay(t.Context(), d.relay); err != nil {
				t.Fatal(err)
			}
		} else {
			d.host.pollNewSessions(t.Context(), d.session)
		}
		if card := d.card(t); card.State != "finished" || card.Stopped != "done" || card.Result != "the report" {
			t.Fatalf("%s: the run then reads %+v", away, card)
		}
		if waiting, err := d.local.agents.outboxList(); err != nil || len(waiting) != 0 || len(d.session.tasks) != 0 {
			t.Fatalf("%s: %d messages wait, %v, and %d runs are held", away, len(waiting), err, len(d.session.tasks))
		}
	}

	// a thread that stays unverified is given up, and not tried for as long as the session is open, also where the store
	// fails the cards for good: they count as withheld in the end (CardUnreadTimeout)
	for _, stays := range []struct {
		withheld bool
		held     []int
	}{{withheld: true, held: []int{1, 0}}, {held: []int{1, 1, 0}}} {
		d := newTestAttachedDispatch(t)
		task := d.next(t, true)
		if task == nil {
			t.Fatal("missing delivery")
		}
		clock := newHarnessTestClock()
		clock.now = d.host.clock.Now()
		d.host.clock, d.local.agents.clock = clock, clock
		repo := d.local.agents.args.Repo
		d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
			return &testAttachedNoCardsRepo{AgentsRepoAccess: repo(repoId), withheld: stays.withheld}
		}
		if err := d.host.Complete(t.Context(), d.relay, "session", "hook", task.Thread, "the report", "done", ""); err != nil {
			t.Fatal(err)
		}
		for i, held := range stays.held {
			if d.host.pollNewSessions(t.Context(), d.session); len(d.session.tasks) != held {
				t.Fatalf("with the cards withheld %t, look %d holds %d runs, want %d", stays.withheld, i, len(d.session.tasks), held)
			}
			clock.Advance(max(d.local.agents.settings.Attached.WatchTimeout, d.local.agents.settings.CardUnreadTimeout))
		}
	}

	d := newTestAttachedDispatch(t)
	task := d.next(t, true)
	if task == nil {
		t.Fatal("missing delivery")
	}
	long := strings.Repeat("a", d.local.agents.settings.BodyByteCount+1)
	if err := d.host.Complete(t.Context(), d.relay, "session", "hook", task.Thread, long, "done", ""); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); card.State != "finished" || card.Result == "" || !strings.HasPrefix(long, card.Result) {
		t.Fatalf("the run with a long result reads %s with %d bytes", card.State, len(card.Result))
	}
}

// A task ends with the turn it ran in, though the turn's hook stayed for no
// other: the asking device reads the result, or that its stop ended the run, and
// the task behind it keeps its place. A turn some other task ran in ends nothing.
func TestAttachedTurnEndsWithoutItsHook(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		ctx := t.Context()
		d := newTestAttachedDispatch(t)
		if err := d.host.publish(ctx); err != nil {
			t.Fatal(err)
		}
		task := d.next(t, true)
		if task == nil {
			t.Fatal("missing delivery")
		}
		started := d.sent
		request := *started.Message.Run
		waiting, err := d.sender.postPerson(ctx, "fix", nil, &request)
		if err != nil {
			t.Fatal(err)
		}
		if d.next(t, false) != nil {
			t.Fatal("a busy session started a second task")
		}
		if id := d.relay.RunningTask(d.host.queue, "session"); id != task.Thread {
			t.Fatalf("the session runs %v, want %v", id, task.Thread)
		}
		if stopping {
			if _, err := d.sender.postPerson(ctx, "", d.card(t), &AgentAttachedRun{Op: "stop"}); err != nil {
				t.Fatal(err)
			}
		}
		end := func(task AgentThreadId) {
			t.Helper()
			if err := d.host.EndTurn(ctx, d.relay, "session", task, "checked", "done", ""); err != nil {
				t.Fatal(err)
			}
		}
		end(waiting.Message.Thread)
		if card := d.card(t); card.finished() {
			t.Fatalf("another task's turn ended the run: %+v", card)
		}
		end(task.Thread)
		state, stopped := "finished", "done"
		if stopping {
			state, stopped = "stopped", "stopped"
		}
		if card := d.card(t); card.State != state || card.Stopped != stopped || card.Result != "checked" {
			t.Fatalf("the ended run reads %+v", card)
		}
		if id := d.relay.RunningTask(d.host.queue, "session"); id != (AgentThreadId{}) || !d.relay.HasTask(d.host.queue, "session") {
			t.Fatalf("the session runs %v once its turn ended", id)
		}
		d.sent = waiting
		if card := d.card(t); card.finished() || card.started {
			t.Fatalf("the run that waited behind it reads %+v", card)
		}
		if next := d.next(t, true); next == nil || next.Thread != waiting.Message.Thread {
			t.Fatalf("the session's next turn takes %+v", next)
		}
	}
}

// A later permission supersedes the previous one. Only the live original
// message may authorize one answer, and only before its exact deadline.
func TestAttachedRelayPromptOnce(t *testing.T) {
	ctx := t.Context()
	d := newTestAttachedDispatch(t)
	if d.next(t, true) == nil {
		t.Fatal("missing delivery")
	}
	held, old, deadline, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "read", "one", true)
	if err != nil {
		t.Fatal(err)
	}
	current, id, expires, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "read", "two", true)
	if err != nil || held != current || id == old {
		t.Fatal(err)
	}
	decision := func(id AgentMessageId, deadline time.Time) string {
		answer, _, _ := d.host.decision(ctx, d.relay, "session", "hook", held, id, deadline)
		return answer
	}
	if decision(old, deadline) != "" {
		t.Fatal("superseded")
	}
	answer := &AgentAttachedRun{Op: "answer", Prompt: id.String(), Decision: "deny"}
	if _, err := d.sender.postPerson(ctx, "", d.card(t), answer); err != nil {
		t.Fatal(err)
	}
	if decision(id, d.host.clock.Now()) != "" || decision(id, expires) != "deny" || decision(id, expires) != "" {
		t.Fatal("late or repeated decision")
	}
}

// A session that ends leaves no run waiting on it: the one it worked on ends
// with no result, and the one behind it is refused, each saying the session
// closed. A relay that closes says the same (BOT-6).
func TestAttachedSessionCloseEndsRuns(t *testing.T) {
	for _, closed := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		started := d.sent
		if d.next(t, true) == nil {
			t.Fatal("missing delivery")
		}
		request := *started.Message.Run
		waiting, err := d.sender.postPerson(t.Context(), "fix", nil, &request)
		if err != nil {
			t.Fatal(err)
		}
		if d.next(t, false) != nil {
			t.Fatal("a busy session started a second task")
		}
		if closed {
			err = d.host.CloseRelay(t.Context(), d.relay)
		} else {
			d.host.stateLock.Lock()
			d.host.endTasks(t.Context(), d.session)
			d.host.stateLock.Unlock()
		}
		if err != nil {
			t.Fatal(err)
		}
		if card := d.card(t); card.State != "stopped" || card.Stopped != "session_closed" || card.Result != "" {
			t.Fatalf("the run its session closed under reads %+v", card)
		}
		d.sent = waiting
		if card := d.card(t); card.State != "failed" || !card.finished() || card.Reason != "session_closed: The session closed before it reached this task." {
			t.Fatalf("the run that waited behind it reads %+v", card)
		}
		if len(d.session.tasks) != 0 {
			t.Fatalf("the closed session still holds %d runs", len(d.session.tasks))
		}
	}
}

// A laptop that is offline as its session closes still ends the run once it is
// back, and stops trying when the closed session's offer would have expired.
func TestAttachedSessionCloseTriesAgain(t *testing.T) {
	for _, back := range []bool{false, true} {
		d := newTestAttachedDispatch(t)
		if d.next(t, true) == nil {
			t.Fatal("missing delivery")
		}
		clock := newHarnessTestClock()
		clock.now = d.host.clock.Now()
		d.host.clock = clock
		refused := 0
		offline := true
		repo := d.local.agents.args.Repo
		d.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
			return &testAttachedOfflineRepo{AgentsRepoAccess: repo(repoId), offline: func() bool {
				if offline {
					refused++
				}
				return offline
			}}
		}
		if err := d.host.CloseRelay(t.Context(), d.relay); !errors.Is(err, errTestAttachedOffline) {
			t.Fatalf("a word that did not land was dropped: %v", err)
		}
		settings := d.local.agents.settings
		first := refused
		clock.Advance(settings.WatchRetryWait)
		if card := d.card(t); card.finished() || first == 0 || refused == first {
			t.Fatalf("after %d writes refused at the close and %d in all, the run reads %+v", first, refused, card)
		}
		if waiting, err := d.local.agents.outboxList(); err != nil || len(waiting) != 1 {
			t.Fatalf("the tries left %d messages to send: %v", len(waiting), err)
		}
		if !back {
			clock.Advance(settings.Attached.OfferExpiry)
		}
		offline = false
		clock.Advance(settings.WatchRetryWait)
		if card := d.card(t); card.finished() != back || back && card.Stopped != "session_closed" {
			t.Fatalf("with the laptop back in time %t the run reads %+v", back, card)
		}
		if len(d.host.ended) != 0 || d.host.endedStop != nil {
			t.Fatalf("the host still tries for %d runs", len(d.host.ended))
		}
	}
}

// What a device's store answers while it is offline.
var errTestAttachedOffline = errors.New("offline")

// A device's repo that takes no write while its device is offline.
type testAttachedOfflineRepo struct {
	AgentsRepoAccess
	offline func() bool
}

// Refused while the device is offline.
func (self *testAttachedOfflineRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if self.offline() {
		return nil, errTestAttachedOffline
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

// An answered prompt lets the run go on, whoever answered it: the asking
// person's answer returns the card to started, and a prompt answered at the
// session itself does once the tool it asked for has run.
func TestAttachedPromptResumes(t *testing.T) {
	ctx := t.Context()
	d := newTestAttachedDispatch(t)
	if d.next(t, true) == nil {
		t.Fatal("missing delivery")
	}
	resumed := func() {
		t.Helper()
		if err := d.host.Resumed(ctx, d.relay, "session"); err != nil {
			t.Fatal(err)
		}
	}
	resumed()
	if card := d.card(t); card.State != "started" {
		t.Fatalf("a run with no prompt reads %s", card.State)
	}
	if _, _, _, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "Bash", "Bash\nmake", false); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); card.State != "waiting" || card.Prompt == nil || card.Prompt.Relayed {
		t.Fatalf("a prompt that waits at the session reads %+v", card)
	}
	resumed()
	if card := d.card(t); card.finished() || card.State == "waiting" || card.Prompt != nil {
		t.Fatalf("a run whose prompt was answered at the session reads %+v", card)
	}
	// a word that does not land as the tool ends is told at the host's next poll, unless the session shows another prompt
	clock := newHarnessTestClock()
	clock.now = d.host.clock.Now()
	d.host.clock = clock
	func() {
		d.host.stateLock.Lock()
		defer d.host.stateLock.Unlock()
		d.host.arm()
	}()
	poll := func() { clock.Advance(d.local.agents.settings.WatchPassMinInterval) }
	late, cancel := context.WithCancel(ctx)
	cancel()
	for _, again := range []bool{false, true} {
		if _, _, _, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "Bash", "Bash\nmake", false); err != nil {
			t.Fatal(err)
		}
		if err := d.host.Resumed(late, d.relay, "session"); err == nil {
			t.Fatal("a word was sent with no time left for it")
		}
		if again {
			if _, _, _, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "Bash", "Bash\nmake test", false); err != nil {
				t.Fatal(err)
			}
		}
		if card := d.card(t); card.State != "waiting" {
			t.Fatalf("a run nobody spoke of again reads %+v", card)
		}
		poll()
		if card := d.card(t); (card.State == "waiting" && card.Prompt != nil) != again {
			t.Fatalf("after the poll, with another prompt %t, the run reads %+v", again, card)
		}
	}
	resumed()
	_, prompt, _, err := d.host.prompt(ctx, d.relay, "session", "hook", d.sent.Message.Thread, "Bash", "Bash\nmake", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.sender.postPerson(ctx, "", d.card(t), &AgentAttachedRun{Op: "answer", Prompt: prompt.String(), Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	if card := d.card(t); card.State != "started" || card.Prompt != nil {
		t.Fatalf("an answered run reads %+v", card)
	}
}
