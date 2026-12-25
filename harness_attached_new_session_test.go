//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// Work sent to a busy open session that starts in a session of its own beside it: when it may, what it may do, how it
// ends, and what its asker is told whatever fails meanwhile.

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A harness that opens the sessions it is asked for. It holds no process.
type testAttachedStarter struct {
	ability  AttachedSessionAbility
	openings []AttachedSessionOpening
	opened   []*testAttachedNewSession
	fail     error
	// What it says of an opened session, where that differs from what was asked.
	change func(*AttachedNewSessionFacts)
	// Runs before a session is answered.
	before func()
}

// What the test says the harness can do.
func (self *testAttachedStarter) Ability(context.Context) AttachedSessionAbility {
	return self.ability
}

// Records the opening and answers a session of its own, or fails.
func (self *testAttachedStarter) Open(ctx context.Context, opening AttachedSessionOpening) (AttachedNewSession, error) {
	self.openings = append(self.openings, opening)
	if self.before != nil {
		self.before()
	}
	if self.fail != nil {
		return nil, self.fail
	}
	facts := AttachedNewSessionFacts{Session: "own-" + string(rune('a'+len(self.opened))), Directory: opening.Directory,
		Permission: opening.Permission, ReadOnly: opening.ReadOnly}
	if self.change != nil {
		self.change(&facts)
	}
	session := &testAttachedNewSession{facts: facts}
	self.opened = append(self.opened, session)
	return session, nil
}

// One such session, whose events the test supplies.
type testAttachedNewSession struct {
	facts     AttachedNewSessionFacts
	origins   []AttachedTaskOrigin
	submitted []string
	steered   []string
	answers   []string
	events    []*AttachedNewSessionEvent
	stops     int
	closed    int
	fail      error
	takesMid  bool
	// It goes on with its turn whatever it is told.
	deaf bool
	// Called as the next event is read.
	polled func()
}

// The session's facts.
func (self *testAttachedNewSession) Facts() AttachedNewSessionFacts { return self.facts }

// Records whose task it is.
func (self *testAttachedNewSession) RecordStart(ctx context.Context, origin AttachedTaskOrigin) error {
	self.origins = append(self.origins, origin)
	return nil
}

// Records the prompt, or fails to take it.
func (self *testAttachedNewSession) Submit(ctx context.Context, text string) error {
	self.submitted = append(self.submitted, text)
	return self.fail
}

// Records the words where the session takes them mid-turn.
func (self *testAttachedNewSession) Steer(ctx context.Context, text string) (bool, error) {
	if self.takesMid {
		self.steered = append(self.steered, text)
	}
	return self.takesMid, nil
}

// Counts the stop, which ends the turn unless the session is deaf to it.
func (self *testAttachedNewSession) Stop(context.Context) error {
	self.stops += 1
	if !self.deaf {
		self.events = append(self.events, &AttachedNewSessionEvent{Kind: "done"})
	}
	return nil
}

// Records the decision beside its prompt.
func (self *testAttachedNewSession) Answer(ctx context.Context, prompt string, decision string) error {
	self.answers = append(self.answers, prompt+" "+decision)
	return nil
}

// The next event, then what the test does once it was read.
func (self *testAttachedNewSession) Poll(context.Context) (*AttachedNewSessionEvent, error) {
	if len(self.events) == 0 {
		return nil, nil
	}
	event := self.events[0]
	self.events = self.events[1:]
	if self.polled != nil {
		self.polled()
	}
	return event, nil
}

// Counts the close.
func (self *testAttachedNewSession) Close() { self.closed += 1 }

// A busy session in the folder notes that asks for permissions, the folder
// site beside it, and a harness that can start others.
type testAttachedBeside struct {
	*testAttachedDispatch
	starter     *testAttachedStarter
	notes, site string
	// what every run sent asks for, before its test changes it
	request AgentAttachedRun
}

// A dispatch with folders to work in and a starter that opens sessions there, the fixture's own queued run taken
// back.
func newTestAttachedBeside(t *testing.T) *testAttachedBeside {
	t.Helper()
	d := newTestAttachedDispatch(t)
	folder := func() string {
		resolved, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	beside := &testAttachedBeside{testAttachedDispatch: d, request: *d.sent.Message.Run, notes: folder(), site: folder(),
		starter: &testAttachedStarter{ability: AttachedSessionAbility{Start: true, Prompt: true, ReadOnly: true}}}
	for _, path := range d.local.paths.Paths {
		if path.Binary == "claude" && path.Path == AttachedNewSessionPath {
			path.State = "pass"
		}
	}
	d.session.hook.Directory, d.session.hook.Permission, d.session.hook.Starter = beside.notes, "ask", beside.starter
	// the fixture's own queued run is taken back, so each test sends its own
	if _, err := d.sender.postPerson(t.Context(), "", d.card(t), &AgentAttachedRun{Op: "stop"}); err != nil {
		t.Fatal(err)
	}
	d.next(t, false)
	return beside
}

// Sends a run while the session is busy, and lets the host see it.
func (self *testAttachedBeside) send(t *testing.T, change func(*AgentAttachedRun)) *AgentSendResult {
	t.Helper()
	request := self.request
	request.WhenBusy = "auto"
	change(&request)
	sent, err := self.sender.postPerson(t.Context(), "fix", nil, &request)
	if err != nil {
		t.Fatal(err)
	}
	self.next(t, false)
	return sent
}

// One pass of the host over the runs that have their own sessions.
func (self *testAttachedBeside) pass(t *testing.T) {
	t.Helper()
	self.host.pollNewSessions(t.Context(), self.session)
}

// The device's store answers no read of the agents' cards from here on, so no
// thread verifies.
func (self *testAttachedBeside) leaveCards() {
	repo := self.local.agents.args.Repo
	self.local.agents.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAttachedNoCardsRepo{AgentsRepoAccess: repo(repoId)}
	}
}

// The card of one run as the device that sent it reads it.
func (self *testAttachedBeside) cardOf(t *testing.T, sent *AgentSendResult) *attachedCard {
	t.Helper()
	self.sent = sent
	return self.card(t)
}

// Separate work that only reads starts beside the busy session, in the
// harness's read-only mode, and its whole life is on its own card: the prompt
// its person answers, the result, and why it has a session of its own. The busy
// session goes on as if it were not there.
func TestAttachedNewSessionReads(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	if len(beside.starter.opened) != 1 || len(beside.origins) != 0 {
		t.Fatalf("the harness opened %d sessions and the busy one recorded %d runs", len(beside.starter.opened), len(beside.origins))
	}
	opening, session := beside.starter.openings[0], beside.starter.opened[0]
	if !opening.ReadOnly || opening.Directory != beside.notes || opening.Permission != "ask" || opening.Beside != "session" ||
		opening.Model != "claude-opus-5-5" || opening.Effort != "max" {
		t.Fatalf("the harness was asked for %+v", opening)
	}
	if len(session.origins) != 1 || session.origins[0].ThreadId != run.Message.Thread || !slices.Equal(session.submitted, []string{"read the project"}) {
		t.Fatalf("the new session recorded %+v and took %q", session.origins, session.submitted)
	}
	card := beside.cardOf(t, run)
	if card.State != "started" || !card.NewSession || card.Reason != "started in a new session: it only reads" || !card.Stoppable || card.Steer != "after_turn" {
		t.Fatalf("the started run reads %+v", card)
	}
	if progress := card.progress(); progress.Reason != card.Reason {
		t.Fatalf("an agent that sent it reads %+v", progress)
	}
	// its own hooks offer it to nobody while its run lasts
	if !beside.host.ownSessions[session.facts.Session] {
		t.Fatal("the host forgot the session it started")
	}
	// the busy session takes the next run itself, while the other goes on
	other := beside.send(t, func(request *AgentAttachedRun) { request.Task = "tidy the index" })
	if card := beside.cardOf(t, other); card.Reason != "queued: it would write in the same folder" {
		t.Fatalf("the run that writes reads %+v", card)
	}
	if delivery := beside.next(t, true); delivery == nil || delivery.Thread != other.Message.Thread || delivery.NewSession {
		t.Fatalf("the idle session was handed %+v", delivery)
	}
	if _, _, active, _, _, err := beside.host.active(t.Context(), beside.relay, "session", "hook"); err != nil || active.opening.Message.Thread != other.Message.Thread {
		t.Fatalf("the session's own turn is unclear: %v", err)
	}

	session.events = []*AttachedNewSessionEvent{{Kind: "prompt", Prompt: "7", Tool: "Read", Text: "Read notes/plan.md?"}}
	beside.pass(t)
	card = beside.cardOf(t, run)
	if card.State != "waiting" || card.Prompt == nil || !card.Prompt.Relayed || card.Prompt.Text != "Read notes/plan.md?" {
		t.Fatalf("the waiting run reads %+v", card)
	}
	beside.pass(t)
	if len(session.answers) != 0 {
		t.Fatalf("a prompt nobody answered was answered %q", session.answers)
	}
	if _, err := beside.sender.postPerson(t.Context(), "", card, &AgentAttachedRun{Op: "answer", Prompt: card.Prompt.Id, Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	beside.pass(t)
	if !slices.Equal(session.answers, []string{"7 allow"}) {
		t.Fatalf("the harness heard %q", session.answers)
	}
	session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "The plan is whole."}}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "finished" || card.Result != "The plan is whole." || card.Stopped != "done" {
		t.Fatalf("the finished run reads %+v", card)
	}
	if session.closed != 1 || beside.host.queue.extra != 0 || len(beside.session.tasks) != 1 {
		t.Fatalf("the ended session was closed %d times, %d places are held and %d runs remain", session.closed, beside.host.queue.extra, len(beside.session.tasks))
	}
	// its person may open it again as theirs
	if len(beside.host.ownSessions) != 0 {
		t.Fatalf("the host still holds the sessions %v", beside.host.ownSessions)
	}
}

// Work in another folder starts beside the busy session too. Two do at once on
// a device: the next waits, says so, and starts when a place is free. One that
// would write where one of the two writes waits for that one's end.
func TestAttachedNewSessionLimit(t *testing.T) {
	beside := newTestAttachedBeside(t)
	site := func(request *AgentAttachedRun) { request.Dir = beside.site }
	reads := func(request *AgentAttachedRun) { request.ReadOnly = true }
	builds := beside.send(t, site)
	beside.pass(t)
	looks, waits, writes := beside.send(t, reads), beside.send(t, reads), beside.send(t, site)
	beside.pass(t)
	if len(beside.starter.opened) != 2 || beside.starter.openings[0].Directory != beside.site || beside.starter.openings[0].ReadOnly {
		t.Fatalf("the harness was asked for %+v", beside.starter.openings)
	}
	if card := beside.cardOf(t, builds); card.Reason != "started in a new session: it works in another folder" {
		t.Fatalf("the first run reads %+v", card)
	}
	if card := beside.cardOf(t, looks); card.State != "started" {
		t.Fatalf("the second run reads %+v", card)
	}
	if card := beside.cardOf(t, waits); card.State != "queued" || card.Reason != "queued: 2 extra sessions already running" || card.SwitchTo != "new_session" {
		t.Fatalf("the third run reads %+v", card)
	}
	if card := beside.cardOf(t, writes); card.State != "queued" || card.Reason != "queued: it would write in the same folder" || card.SwitchTo != "new_session" {
		t.Fatalf("the run that writes beside the first reads %+v", card)
	}
	// an idle session never takes work for another folder as its own
	if delivery := beside.next(t, true); delivery != nil {
		t.Fatalf("the open session was handed %+v", delivery)
	}
	beside.starter.opened[1].events = []*AttachedNewSessionEvent{{Kind: "done", Text: "done"}}
	for range 3 {
		beside.pass(t)
	}
	if len(beside.starter.opened) != 3 {
		t.Fatalf("a free place started %d sessions", len(beside.starter.opened))
	}
	if card := beside.cardOf(t, waits); card.Reason != "started in a new session: it only reads" || card.State != "started" {
		t.Fatalf("the third run then reads %+v", card)
	}
	beside.starter.opened[2].events = []*AttachedNewSessionEvent{{Kind: "done", Text: "done"}}
	for range 3 {
		beside.pass(t)
	}
	if card := beside.cardOf(t, writes); card.State != "queued" {
		t.Fatalf("beside the first run's work the last one reads %+v", card)
	}
	beside.starter.opened[0].events = []*AttachedNewSessionEvent{{Kind: "done", Text: "done"}}
	for range 3 {
		beside.pass(t)
	}
	if card := beside.cardOf(t, writes); card.State != "started" || card.Reason != "started in a new session: it works in another folder" {
		t.Fatalf("the last run then reads %+v", card)
	}
}

// A run its sender queued waits for the open session's turn to end, and one the
// open session can't take as asked then starts in a session of its own.
func TestAttachedNewSessionAfterQueue(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.Dir, request.WhenBusy = beside.site, "queue" })
	beside.session.session.Idle = false
	beside.pass(t)
	if card := beside.cardOf(t, run); len(beside.starter.opened) != 0 || card.State != "queued" {
		t.Fatalf("the queued run reads %+v with %d sessions open", card, len(beside.starter.opened))
	}
	beside.session.session.Idle = true
	beside.pass(t)
	if card := beside.cardOf(t, run); len(beside.starter.opened) != 1 || card.Reason != "started in a new session: it works in another folder" {
		t.Fatalf("the run then reads %+v with %d sessions open", card, len(beside.starter.opened))
	}
}

// A follow-up of the work a program does in the session queues behind it, read
// only or not, and one of another program does not.
func TestAttachedNewSessionProgram(t *testing.T) {
	beside := newTestAttachedBeside(t)
	weekly, other := agentCardIdText(testConfigId("weekly")), agentCardIdText(testConfigId("other"))
	first := beside.send(t, func(request *AgentAttachedRun) { request.Program = weekly })
	if delivery := beside.next(t, true); delivery == nil || delivery.Thread != first.Message.Thread {
		t.Fatalf("the idle session was handed %+v", delivery)
	}
	next := beside.send(t, func(request *AgentAttachedRun) { request.Program, request.ReadOnly = weekly, true })
	apart := beside.send(t, func(request *AgentAttachedRun) { request.Program, request.ReadOnly = other, true })
	beside.pass(t)
	if card := beside.cardOf(t, next); card.State != "queued" || card.Reason != "queued: it continues the current work" {
		t.Fatalf("the program's next run reads %+v", card)
	}
	if card := beside.cardOf(t, apart); card.State != "started" || len(beside.starter.opened) != 1 {
		t.Fatalf("another program's run reads %+v", card)
	}
}

// A session opened with more than the busy one has, or somewhere else, takes no
// task and is closed, and the run says that none could start.
func TestAttachedNewSessionNeverWider(t *testing.T) {
	for name, change := range map[string]func(*AttachedNewSessionFacts){
		"wider permission": func(facts *AttachedNewSessionFacts) { facts.Permission = "bypass" },
		"another folder":   func(facts *AttachedNewSessionFacts) { facts.Directory += "/other" },
		"the busy session": func(facts *AttachedNewSessionFacts) { facts.Session = "session" },
		"no session":       func(facts *AttachedNewSessionFacts) { facts.Session = "" },
	} {
		beside := newTestAttachedBeside(t)
		beside.starter.change = change
		run := beside.send(t, func(request *AgentAttachedRun) { request.Dir = beside.site })
		beside.pass(t)
		session := beside.starter.opened[0]
		if len(session.submitted) != 0 || len(session.origins) != 0 || session.closed != 1 || beside.host.queue.extra != 0 {
			t.Fatalf("%s: the session took %q and was closed %d times", name, session.submitted, session.closed)
		}
		if card := beside.cardOf(t, run); card.State != "failed" || !strings.HasPrefix(card.Reason, "no_new_session: ") {
			t.Fatalf("%s: the run reads %+v", name, card)
		}
	}
	// read-only work never enters a session that may write
	beside := newTestAttachedBeside(t)
	beside.starter.change = func(facts *AttachedNewSessionFacts) { facts.ReadOnly = false }
	beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	if session := beside.starter.opened[0]; len(session.submitted) != 0 || session.closed != 1 {
		t.Fatalf("a session that writes took read-only work: %q", session.submitted)
	}
	// the busy session narrowed what it may do while the harness opened another
	beside = newTestAttachedBeside(t)
	beside.starter.before = func() { beside.session.hook.Permission = "plan" }
	beside.send(t, func(request *AgentAttachedRun) { request.Dir = beside.site })
	beside.pass(t)
	if session := beside.starter.opened[0]; len(session.submitted) != 0 || session.closed != 1 {
		t.Fatalf("a session wider than the busy one took %q", session.submitted)
	}
}

// Without a live pass, a process owner, a known permission mode, or a way to
// ask, no second session starts. Work the open session can take waits, and work
// it can't is refused in words before anything of it is kept.
func TestAttachedNewSessionClosed(t *testing.T) {
	for name, change := range map[string]func(*testAttachedBeside){
		"no live pass": func(beside *testAttachedBeside) {
			for _, path := range beside.local.paths.Paths {
				if path.Path == AttachedNewSessionPath {
					path.State = "open"
				}
			}
		},
		"no process owner":      func(beside *testAttachedBeside) { beside.session.hook.Starter = nil },
		"no known permission":   func(beside *testAttachedBeside) { beside.session.hook.Permission = "" },
		"no way to ask":         func(beside *testAttachedBeside) { beside.starter.ability.Prompt = false },
		"no start at this time": func(beside *testAttachedBeside) { beside.starter.ability.Start = false },
	} {
		beside := newTestAttachedBeside(t)
		change(beside)
		picked := beside.send(t, func(request *AgentAttachedRun) { request.WhenBusy = "new_session" })
		reads := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
		beside.pass(t)
		if card := beside.cardOf(t, picked); card.State != "queued" || card.Reason != harnessQueuedNoStart || card.SwitchTo != "" {
			t.Fatalf("%s: the picked run reads %+v", name, card)
		}
		if card := beside.cardOf(t, reads); card.State != "failed" || len(beside.starter.openings) != 0 {
			t.Fatalf("%s: the read-only run reads %+v", name, card)
		}
	}
	beside := newTestAttachedBeside(t)
	missing := beside.send(t, func(request *AgentAttachedRun) { request.Dir = filepath.Join(beside.site, "none") })
	if card := beside.cardOf(t, missing); !strings.HasPrefix(card.Reason, "no_folder: ") {
		t.Fatalf("a run for a missing folder reads %+v", card)
	}
}

// Stop ends the run at the harness, a steer it takes only after its turn is the
// next turn, and one it takes mid-turn goes straight in.
func TestAttachedNewSessionControl(t *testing.T) {
	for _, mid := range []bool{false, true} {
		beside := newTestAttachedBeside(t)
		run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
		beside.pass(t)
		session := beside.starter.opened[0]
		session.takesMid = mid
		for _, control := range []*AgentAttachedRun{{Op: "steer", Mode: "steer", Text: new("read the index first")}, {Op: "steer", Mode: "follow_up", Text: new("then count the pages")}} {
			if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), control); err != nil {
				t.Fatal(err)
			}
		}
		beside.pass(t)
		beside.pass(t)
		session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "first"}}
		beside.pass(t)
		after := "read the index first\n\nthen count the pages"
		if mid {
			after = "then count the pages"
		}
		if mid != slices.Equal(session.steered, []string{"read the index first"}) || !slices.Equal(session.submitted, []string{"read the project", after}) {
			t.Fatalf("the harness was steered with %q and took %q", session.steered, session.submitted)
		}
		if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "stop"}); err != nil {
			t.Fatal(err)
		}
		beside.pass(t)
		if card := beside.cardOf(t, run); card.State != "stopped" || card.Stopped != "stopped" || session.stops != 1 || session.closed != 1 {
			t.Fatalf("the stopped run reads %+v after %d stops", card, session.stops)
		}
	}
}

// A prompt nobody answers in time is denied, never allowed and never left: the
// session has no terminal. A run taken back while its session opens sends no
// word of its task.
func TestAttachedNewSessionPromptExpires(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	session := beside.starter.opened[0]
	session.events = []*AttachedNewSessionEvent{{Kind: "prompt", Prompt: "9", Tool: "Bash", Text: "Run make?"}}
	beside.pass(t)
	clock := newHarnessTestClock()
	clock.now = beside.host.clock.Now().Add(beside.local.agents.settings.Attached.PromptRelayTimeout + time.Second)
	beside.host.clock, beside.local.agents.clock = clock, clock
	beside.pass(t)
	if !slices.Equal(session.answers, []string{"9 deny"}) {
		t.Fatalf("the harness heard %q", session.answers)
	}
	if card := beside.cardOf(t, run); card.State != "started" || !strings.Contains(card.LastWords, "denied") {
		t.Fatalf("the run reads %+v", card)
	}

	beside = newTestAttachedBeside(t)
	run = beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.starter.before = func() {
		if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "stop"}); err != nil {
			t.Error(err)
		}
	}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.Stopped != "withdrawn" || len(beside.starter.opened[0].submitted) != 0 || beside.starter.opened[0].closed != 1 {
		t.Fatalf("the run taken back reads %+v", card)
	}
}

// A hand-over whose outcome is unknown is never repeated. A harness that opens
// nothing refuses the run. The open session's end ends what started beside it.
func TestAttachedNewSessionEnds(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	session := beside.starter.opened[0]
	session.fail = errors.New("no answer")
	if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "steer", Mode: "follow_up", Text: new("more")}); err != nil {
		t.Fatal(err)
	}
	session.events = []*AttachedNewSessionEvent{nil, {Kind: "done", Text: "first"}}
	for range 4 {
		beside.pass(t)
	}
	if card := beside.cardOf(t, run); card.Stopped != "delivery_unknown" || card.Result != "first" || len(session.submitted) != 2 || len(beside.starter.opened) != 1 {
		t.Fatalf("the run reads %+v after %q", card, session.submitted)
	}

	beside = newTestAttachedBeside(t)
	beside.starter.fail = errors.New("not signed in")
	run = beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	beside.pass(t)
	if card := beside.cardOf(t, run); !strings.HasPrefix(card.Reason, "no_new_session: ") || len(beside.starter.openings) != 1 || beside.host.queue.extra != 0 {
		t.Fatalf("the run reads %+v after %d tries", card, len(beside.starter.openings))
	}

	beside = newTestAttachedBeside(t)
	run = beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	if err := beside.host.CloseRelay(t.Context(), beside.relay); err != nil {
		t.Fatal(err)
	}
	if card := beside.cardOf(t, run); card.Stopped != attachedSessionClosed || beside.starter.opened[0].closed != 1 || beside.host.queue.extra != 0 {
		t.Fatalf("the run reads %+v and its session was closed %d times", card, beside.starter.opened[0].closed)
	}
}

// The end of a run is told, once and whole, however the thread fails as it
// comes: its session and its place don't wait for that, and its result does.
func TestAttachedNewSessionEndIsTold(t *testing.T) {
	for name, between := range map[string]func(*testAttachedBeside, *AgentSendResult){
		"nothing": func(*testAttachedBeside, *AgentSendResult) {},
		"a steer takes its place": func(beside *testAttachedBeside, run *AgentSendResult) {
			if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "steer", Mode: "steer", Text: new("and the index")}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		beside := newTestAttachedBeside(t)
		run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
		beside.pass(t)
		session := beside.starter.opened[0]
		session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "The plan is whole."}}
		beside.world.writeRefused = map[Id]bool{beside.world.laptop: true}
		beside.pass(t)
		beside.pass(t)
		if card := beside.cardOf(t, run); card.State != "started" || session.closed != 1 || beside.host.queue.extra != 0 || len(beside.session.tasks) != 1 {
			t.Fatalf("%s: with its thread closed to this device the run reads %+v, its session closed %d times and %d places held",
				name, card, session.closed, beside.host.queue.extra)
		}
		between(beside, run)
		beside.world.writeRefused = nil
		beside.pass(t)
		beside.pass(t)
		if card := beside.cardOf(t, run); card.State != "finished" || card.Result != "The plan is whole." || card.Stopped != "done" || len(beside.session.tasks) != 0 {
			t.Fatalf("%s: the run then reads %+v", name, card)
		}
		if waiting, err := beside.local.agents.outboxList(); err != nil || len(waiting) != 0 || session.closed != 1 {
			t.Fatalf("%s: %d messages still wait, %v", name, len(waiting), err)
		}
	}

	// a message holds only so much of what a harness says
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	beside.starter.opened[0].events = []*AttachedNewSessionEvent{{Kind: "done", Text: strings.Repeat("\"\n", beside.local.agents.settings.BodyByteCount)}}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "finished" || card.Result == "" {
		t.Fatalf("the run with a long result reads %s with %d bytes", card.State, len(card.Result))
	}

	// the open session's end says how a run ended whose thread didn't yet
	run = beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	beside.starter.opened[1].events = []*AttachedNewSessionEvent{{Kind: "done", Text: "Ninety."}}
	beside.world.writeRefused = map[Id]bool{beside.world.laptop: true}
	beside.pass(t)
	beside.world.writeRefused = nil
	if err := beside.host.CloseRelay(t.Context(), beside.relay); err != nil {
		t.Fatal(err)
	}
	if card := beside.cardOf(t, run); card.State != "finished" || card.Result != "Ninety." {
		t.Fatalf("the run whose session closed next reads %+v", card)
	}
}

// The person opens the closed session again while a run's result still waits for
// the store: the session's new registration leaves the run to the result.
func TestAttachedNewSessionResultAfterReopen(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	clock := newHarnessTestClock()
	clock.now = beside.host.clock.Now()
	beside.host.clock = clock
	beside.starter.opened[0].events = []*AttachedNewSessionEvent{{Kind: "done", Text: "Ninety."}}
	beside.world.writeRefused[beside.world.laptop] = true
	beside.pass(t)
	beside.host.stateLock.Lock()
	beside.host.forget("session")
	beside.host.sessions["session"] = &attachedHostSession{session: beside.session.session, relay: beside.relay, hook: beside.session.hook}
	beside.host.stateLock.Unlock()
	clear(beside.world.writeRefused)
	beside.next(t, false)
	if card := beside.cardOf(t, run); card.finished() || len(beside.host.ended) != 1 {
		t.Fatalf("the run whose result waits reads %+v with %d kept", card, len(beside.host.ended))
	}
	clock.Advance(beside.local.agents.settings.WatchRetryWait)
	if card := beside.cardOf(t, run); card.State != "finished" || card.Result != "Ninety." || len(beside.host.ended) != 0 {
		t.Fatalf("the run then reads %+v with %d kept", card, len(beside.host.ended))
	}
}

// A model policy that refuses the harness meanwhile ends a run at work in its
// own session by name, though it can't be told at once, and not one whose
// result was already there.
func TestAttachedNewSessionPolicyEnds(t *testing.T) {
	refusal := &AttachedModelRefusal{binary: "claude", rule: ComputeModelRuleTeeOnly}
	for _, done := range []bool{false, true} {
		beside := newTestAttachedBeside(t)
		run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
		beside.pass(t)
		session := beside.starter.opened[0]
		beside.world.writeRefused = map[Id]bool{beside.world.laptop: true}
		if done {
			session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "Ninety."}}
			beside.pass(t)
		}
		beside.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return refusal }
		if err := beside.host.closeIneligible(t.Context(), beside.local, beside.session, refusal); err != nil {
			t.Fatal(err)
		}
		if session.closed != 1 || beside.host.queue.extra != 0 {
			t.Fatalf("the refused session was closed %d times", session.closed)
		}
		beside.world.writeRefused = nil
		beside.pass(t)
		card := beside.cardOf(t, run)
		if want := map[bool]string{false: refusal.Error(), true: "done"}[done]; card.Stopped != want || (card.Result == "Ninety.") != done {
			t.Fatalf("the run reads %+v, want it ended by %q", card, want)
		}
	}
	// one whose session is still opening is refused by the same name, and the session closed unused
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.starter.before = func() {
		beside.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return refusal }
		if err := beside.host.closeIneligible(t.Context(), beside.local, beside.session, refusal); err != nil {
			t.Error(err)
		}
	}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "failed" || !strings.Contains(card.Reason, refusal.reason()) || beside.starter.opened[0].closed != 1 ||
		len(beside.starter.opened[0].submitted) != 0 || beside.host.queue.extra != 0 {
		t.Fatalf("the run refused while its session opened reads %+v", card)
	}
	// one its asker took back while its session opened reads so, whatever the policy says by then
	beside = newTestAttachedBeside(t)
	run = beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.starter.before = func() {
		if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "stop"}); err != nil {
			t.Error(err)
		}
		if err := beside.host.closeIneligible(t.Context(), beside.local, beside.session, refusal); err != nil {
			t.Error(err)
		}
	}
	beside.pass(t)
	if card := beside.cardOf(t, run); !card.finished() || card.Stopped != "withdrawn" || beside.starter.opened[0].closed != 1 ||
		len(beside.starter.opened[0].submitted) != 0 || len(beside.session.tasks) != 0 {
		t.Fatalf("the run taken back while its session opened reads %+v", card)
	}
}

// A start that can't be told hands nothing over, and leaves no start behind to
// be told later.
func TestAttachedNewSessionStartUntold(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	attempts := beside.local.agents.settings.MessageWriteAttemptCount
	beside.starter.before = func() {
		for range attempts {
			beside.world.nextWriteErrs = append(beside.world.nextWriteErrs, ErrEvsWriteInvalid)
		}
	}
	beside.pass(t)
	session := beside.starter.opened[0]
	if card := beside.cardOf(t, run); card.State != "failed" || len(session.submitted) != 0 || session.closed != 1 || beside.host.queue.extra != 0 {
		t.Fatalf("the run reads %+v and the harness took %q", card, session.submitted)
	}
	if waiting, err := beside.local.agents.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages still wait, %v", len(waiting), err)
	}
}

// A thread that can't be read for a moment costs a run neither its place nor
// its session.
func TestAttachedNewSessionReadFails(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	repo := beside.local.agents.args.Repo
	beside.local.agents.args.Repo = func(Id) AgentsRepoAccess { return nil }
	beside.pass(t)
	if len(beside.starter.openings) != 0 || len(beside.session.tasks) != 1 {
		t.Fatalf("the harness was asked for %+v with %d runs held", beside.starter.openings, len(beside.session.tasks))
	}
	beside.local.agents.args.Repo = repo
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "started" || len(beside.starter.opened) != 1 {
		t.Fatalf("the run then reads %+v", card)
	}
}

// The same as the harness opens the session, when the run has left the queue
// already: it keeps its place and that session, and starts there once a read
// decides. A thread that stays unverified for the watch's timeout is given up,
// and the session ends with it, once.
func TestAttachedNewSessionReadFailsAsItOpens(t *testing.T) {
	for _, row := range []struct {
		name string
		// what the opened session finds, and what the run's asker reads once the store answers again
		fail  func(beside *testAttachedBeside)
		later func(t *testing.T, beside *testAttachedBeside, run *AgentSendResult)
		state string
	}{
		{name: "no store", state: "started", fail: func(beside *testAttachedBeside) {
			beside.local.agents.args.Repo = func(Id) AgentsRepoAccess { return nil }
		}},
		{name: "a store that goes away halfway", state: "started", fail: (*testAttachedBeside).leaveCards},
		{name: "a run taken back meanwhile", state: "stopped", fail: (*testAttachedBeside).leaveCards, later: func(t *testing.T, beside *testAttachedBeside, run *AgentSendResult) {
			if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "stop"}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a thread that stays unverified", fail: (*testAttachedBeside).leaveCards},
	} {
		beside := newTestAttachedBeside(t)
		clock := newHarnessTestClock()
		clock.now = beside.host.clock.Now()
		beside.host.clock = clock
		run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
		repo := beside.local.agents.args.Repo
		beside.starter.before = func() { row.fail(beside) }
		for range 2 {
			beside.pass(t)
			if len(beside.starter.opened) != 1 || len(beside.session.tasks) != 1 {
				t.Fatalf("%s: %d sessions opened with %d runs held", row.name, len(beside.starter.opened), len(beside.session.tasks))
			}
			if session := beside.starter.opened[0]; session.closed != 0 || len(session.submitted) != 0 || !beside.host.ownSessions[session.facts.Session] {
				t.Fatalf("%s: the opened session was closed %d times and took %q", row.name, session.closed, session.submitted)
			}
		}
		session := beside.starter.opened[0]
		if row.state == "" {
			clock.Advance(beside.local.agents.settings.Attached.WatchTimeout)
			beside.pass(t)
		} else {
			beside.local.agents.args.Repo = repo
			if row.later != nil {
				row.later(t, beside, run)
			}
			beside.pass(t)
			if card := beside.cardOf(t, run); card.State != row.state {
				t.Fatalf("%s: the run reads %+v", row.name, card)
			}
		}
		if len(beside.starter.openings) != 1 {
			t.Fatalf("%s: the harness was asked for %d sessions", row.name, len(beside.starter.openings))
		}
		if row.state == "started" {
			if session.closed != 0 || len(session.submitted) != 1 {
				t.Fatalf("%s: the session was closed %d times and took %q", row.name, session.closed, session.submitted)
			}
			continue
		}
		if session.closed != 1 || len(session.submitted) != 0 || len(beside.session.tasks) != 0 || beside.host.queue.extra != 0 || len(beside.host.ownSessions) != 0 {
			t.Fatalf("%s: the session was closed %d times and took %q, with %d runs held and %v", row.name, session.closed, session.submitted, len(beside.session.tasks), beside.host.ownSessions)
		}
	}
}

// Every steer sent before the turn's end reaches the harness, one that came as
// it ended too.
func TestAttachedNewSessionSteerAtTheEnd(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	session := beside.starter.opened[0]
	session.takesMid = true
	for _, text := range []string{"read the index first", "then count the pages"} {
		if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "steer", Mode: "steer", Text: &text}); err != nil {
			t.Fatal(err)
		}
	}
	session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "first"}}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "started" || !slices.Equal(session.steered, []string{"read the index first"}) ||
		!slices.Equal(session.submitted, []string{"read the project", "then count the pages"}) {
		t.Fatalf("the run reads %+v, its harness steered with %q and handed %q", card, session.steered, session.submitted)
	}

	// nor is one lost where the thread can't be read as the turn ends
	text, repo := "and name them", beside.local.agents.args.Repo
	session.polled = func() {
		session.polled = nil
		if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "steer", Mode: "steer", Text: &text}); err != nil {
			t.Error(err)
		}
		beside.local.agents.args.Repo = func(Id) AgentsRepoAccess { return nil }
	}
	session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "second"}}
	beside.pass(t)
	beside.pass(t)
	beside.local.agents.args.Repo = repo
	if card := beside.cardOf(t, run); card.State != "started" || len(session.submitted) != 2 || session.closed != 0 {
		t.Fatalf("with its thread unread the run reads %+v", card)
	}
	beside.pass(t)
	if len(session.submitted) != 3 || session.submitted[2] != text {
		t.Fatalf("the harness was handed %q", session.submitted)
	}
	session.events = []*AttachedNewSessionEvent{{Kind: "done", Text: "third"}}
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "finished" || card.Result != "third" {
		t.Fatalf("the run then reads %+v", card)
	}
}

// A stop holds though the harness doesn't follow it: the session is this
// device's own, and it is closed.
func TestAttachedNewSessionStopHolds(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	session := beside.starter.opened[0]
	session.deaf = true
	if _, err := beside.sender.postPerson(t.Context(), "", beside.cardOf(t, run), &AgentAttachedRun{Op: "stop"}); err != nil {
		t.Fatal(err)
	}
	beside.pass(t)
	beside.pass(t)
	if card := beside.cardOf(t, run); card.finished() || session.stops != 1 || session.closed != 0 {
		t.Fatalf("the run reads %+v after %d stops", card, session.stops)
	}
	clock := newHarnessTestClock()
	clock.now = beside.host.clock.Now().Add(beside.local.agents.settings.Attached.NewSessionStopTimeout + time.Second)
	beside.host.clock, beside.local.agents.clock = clock, clock
	beside.pass(t)
	if card := beside.cardOf(t, run); card.State != "stopped" || card.Stopped != "stopped" || session.stops != 1 || session.closed != 1 {
		t.Fatalf("the run reads %+v after %d stops, its session closed %d times", card, session.stops, session.closed)
	}
}

// A prompt the asker can't be shown is denied, and they are told so.
func TestAttachedNewSessionPromptUnshown(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	session := beside.starter.opened[0]
	session.events = []*AttachedNewSessionEvent{{Kind: "prompt", Prompt: "9", Tool: "Bash"}}
	beside.pass(t)
	if card := beside.cardOf(t, run); !slices.Equal(session.answers, []string{"9 deny"}) || card.State != "started" || !strings.Contains(card.LastWords, "couldn't be shown") {
		t.Fatalf("the harness heard %q and the run reads %+v", session.answers, card)
	}
}

// A daemon that stopped without a word ends the run its session had once the
// open session is back, so its asker doesn't wait for it.
func TestAttachedNewSessionAfterACrash(t *testing.T) {
	beside := newTestAttachedBeside(t)
	run := beside.send(t, func(request *AgentAttachedRun) { request.ReadOnly = true })
	beside.pass(t)
	beside.session.tasks, beside.host.queue = nil, NewHarnessSessionQueue(nil)
	beside.next(t, false)
	if card := beside.cardOf(t, run); card.State != "stopped" || card.Stopped != attachedSessionClosed {
		t.Fatalf("the run reads %+v", card)
	}
	if beside.next(t, false); len(beside.session.tasks) != 0 || len(beside.starter.opened) != 1 {
		t.Fatalf("the run was taken again: %d sessions", len(beside.starter.opened))
	}
}
