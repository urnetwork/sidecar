//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A run in a session of its own, beside a busy one of the same harness
// (§34.11's new; CO-68, Q-PAR-1). The harness's verified process owner starts
// it, in the folder the run works in, under the person's own login and with the
// busy session's permission settings or its read-only mode, never wider. This
// host keeps the run's thread as it does for the open session: it relays each
// prompt to the device that asked, carries its steers and its stop, and seals
// its result. A session started here is recorded by its own hooks and is
// offered to nobody.
//
// The adapter is asked on the host's own poll, one step a pass, and no host
// lock crosses a call to it but Ability, which answers from memory. A task is
// handed over once: an open that fails sent no word of it and refuses the run,
// and a hand-over that fails leaves its outcome unknown and ends the run. The
// open session's end ends the sessions started beside it, whose answers only
// its registration may sign.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	errAttachedFolder = errors.New("no_folder")
	errAttachedApart  = errors.New("no_new_session")
)

// What a harness can do beside its busy session, as its process owner knows
// now. A harness that can neither relay a prompt nor show it starts none.
type AttachedSessionAbility struct {
	Start    bool
	Prompt   bool
	ReadOnly bool
}

// The session a run needs. No word of its task is here.
type AttachedSessionOpening struct {
	// The busy session, its process and the permission mode it runs in, which the
	// new one may not pass.
	Process    ProcessIdentity
	Beside     string
	Permission string
	// The harness's own read-only mode: Claude Code's plan mode, Codex's read-only
	// sandbox.
	ReadOnly  bool
	Directory string
	Model     string
	Effort    string
}

// What the harness itself says of the session it opened.
type AttachedNewSessionFacts struct {
	Session    string
	Directory  string
	Permission string
	ReadOnly   bool
}

// What happened in a new session: "prompt", a permission prompt it waits at;
// "resumed", it went on from one; and its turn's end, "done" or "failed".
type AttachedNewSessionEvent struct {
	Kind string
	// The harness's own id of a prompt, and the tool it asks for.
	Prompt string
	Tool   string
	// The prompt as the harness shows it, or its last message.
	Text string
	// The harness's own limit where one ended the turn.
	Limit string
}

// Starts sessions of one connected harness through an interface its vendor
// documents. Only the release adapter that verified the process supplies one.
type AttachedSessionStarter interface {
	// What it can do now, answered from what it already knows.
	Ability(context.Context) AttachedSessionAbility
	// Opens one session and starts no turn in it.
	Open(context.Context, AttachedSessionOpening) (AttachedNewSession, error)
}

// One session a starter opened. After Close every call fails.
type AttachedNewSession interface {
	Facts() AttachedNewSessionFacts
	// Seals the run's provenance as the new session's first record entry.
	RecordStart(context.Context, AttachedTaskOrigin) error
	// Hands over one turn's text, never twice.
	Submit(context.Context, string) error
	// Gives text to the running turn; false where the harness takes none mid-turn.
	Steer(context.Context, string) (bool, error)
	Stop(context.Context) error
	// Answers the prompt of that id, "allow" or "deny", once.
	Answer(ctx context.Context, prompt string, decision string) error
	// The next event, nil where there is none. It never waits for one.
	Poll(context.Context) (*AttachedNewSessionEvent, error)
	// Ends the session and its process and returns at once, calling no host.
	Close()
}

// A run's own session, from the decision to start one until the run ends.
// Under the host lock, but for the calls to session.
type attachedNewSession struct {
	// Why the run has one, in the words its card says.
	why     string
	session AttachedNewSession
	// The run's turn was handed over.
	submitted bool
	stopping  bool
	closed    bool
	// The prompt relayed and not answered: the harness's id, the message that
	// carries it, and when it is over.
	prompt   string
	relayed  AgentMessageId
	deadline time.Time
	// What the harness takes only after the turn, in order.
	after []string
}

// Ends the session where one opened. A second end does nothing.
func (self *attachedNewSession) close() {
	if self.closed {
		return
	}
	self.closed = true
	if self.session != nil {
		self.session.Close()
	}
}

// The folder on this device a run works in: the session's own unless it names
// another, which has to be here, its links resolved.
func (self *attachedHostSession) folder(task *AgentAttachedRun) (string, error) {
	if task.Dir == "" || task.Dir == self.hook.Directory {
		return self.hook.Directory, nil
	}
	if !filepath.IsAbs(task.Dir) || filepath.Clean(task.Dir) != task.Dir {
		return "", errAttachedFolder
	}
	resolved, err := filepath.EvalSymlinks(task.Dir)
	if err != nil {
		return "", errAttachedFolder
	}
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() {
		return "", errAttachedFolder
	}
	if own, err := filepath.EvalSymlinks(self.hook.Directory); err == nil && own == resolved {
		return self.hook.Directory, nil
	}
	return resolved, nil
}

// Whether the open session can't take the run as its sender asked for it. Its
// permission settings and its folder are its person's, and no run changes them.
func (self *attachedHostSession) apart(task *AgentAttachedRun) bool {
	folder, err := self.folder(task)
	return err != nil || folder != self.hook.Directory || task.ReadOnly && !self.hook.ReadOnly
}

// Whether this release may start another session of the harness: a verified
// process owner, a live pass for the exact version (§18), and a permission mode
// the busy session is known to run in, since the new one is held to it.
func (self *attachedHostSession) starts(vault *attachedVault) bool {
	return self.hook.Starter != nil && self.hook.Permission != "" &&
		vault.paths.enabled(self.session.Harness, self.session.Version, AttachedNewSessionPath)
}

// The trusted facts and the request the device's queue decides on.
func (self *attachedHostSession) admission(ctx context.Context, vault *attachedVault, card *attachedCard, ready bool) (HarnessSessionFacts, HarnessSessionRequest, error) {
	msg := card.opening.Message
	task := msg.Run
	folder, err := self.folder(task)
	if err != nil {
		return HarnessSessionFacts{}, HarnessSessionRequest{}, err
	}
	apart := self.apart(task)
	ability := AttachedSessionAbility{}
	if (apart || !ready) && self.starts(vault) {
		ability = self.hook.Starter.Ability(ctx)
	}
	facts := HarnessSessionFacts{Session: self.key(), Busy: !ready, Directory: self.hook.Directory,
		CanStart: ability.Start, CanPrompt: ability.Prompt, CanReadOnly: ability.ReadOnly || self.hook.ReadOnly}
	if apart && (!facts.CanStart || !facts.CanPrompt || task.ReadOnly && !facts.CanReadOnly) {
		return HarnessSessionFacts{}, HarnessSessionRequest{}, errAttachedApart
	}
	program := vault.workProgram(ctx, card.opening)
	request := HarnessSessionRequest{Id: Id(msg.Thread), Thread: Id(msg.Thread), Program: program, Directory: folder,
		WhenBusy: HarnessWhenBusy(task.WhenBusy), ReadOnly: task.ReadOnly, Apart: apart}
	for _, held := range self.tasks {
		// the work of a program goes on in one session at a time, whichever has it
		request.FollowUp = request.FollowUp || program != (Id{}) && held.program == program
	}
	return facts, request, nil
}

// The program a run is work of, zero for none: what its sender's own card says
// for an agent, and the page they sent it from for the person. It decides only
// whether the run waits for its program's work, and gives nobody anything.
func (self *attachedVault) workProgram(ctx context.Context, opening *AgentMessageRead) Id {
	if opening.Message.From.Person {
		program, err := parseAgentCardId(opening.Message.Run.Program, "program", true)
		if err != nil {
			return Id{}
		}
		return program
	}
	view, err := self.agents.Card(ctx, opening.Trust.Sender.Name)
	if err != nil {
		return Id{}
	}
	return view.Card.Program
}

// The registration candidate had, as it is now, nil once it is over.
func (self *AttachedHarnessHost) registered(candidate *attachedHostSession) *attachedHostSession {
	row := self.sessions[candidate.session.Session]
	if row == nil || row.relay != candidate.relay || row.registration != candidate.registration {
		return nil
	}
	return row
}

// Whether the run and its session are still this registration's, after a call
// to the adapter left the lock.
func (self *attachedHostSession) holds(held *attachedReservation) bool {
	return self != nil && self.tasks[held.opening.Message.Thread] == held && held.extra != nil && !held.extra.closed
}

// One step of each run of the session that has, or is due, a session of its own.
func (self *AttachedHarnessHost) pollNewSessions(ctx context.Context, candidate *attachedHostSession) {
	for _, held := range self.newSessionRuns(ctx, candidate) {
		if held.extra.session == nil {
			self.openNewSession(ctx, candidate, held)
		} else {
			self.stepNewSession(ctx, candidate, held)
		}
	}
}

// Those runs, oldest first, with each waiting one the device now has a place for.
func (self *AttachedHarnessHost) newSessionRuns(ctx context.Context, candidate *attachedHostSession) []*attachedReservation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.registered(candidate)
	if row == nil || self.queue == nil {
		return nil
	}
	idle := row.session.Idle && !slices.ContainsFunc(self.sessionRuns(row), (*attachedReservation).inSession)
	if vault, err := self.vault(); err == nil && row.starts(vault) {
		for {
			decision, ok := self.queue.Extra(row.key(), idle)
			if !ok {
				break
			}
			held := row.tasks[AgentThreadId(decision.Id)]
			if held == nil {
				self.queue.Withdraw(decision.Id)
				continue
			}
			held.queued, held.extra = false, &attachedNewSession{why: decision.Reason}
			row.session.Queued = row.waiting()
			self.publish(ctx)
		}
	}
	return slices.DeleteFunc(self.sessionRuns(row), func(held *attachedReservation) bool { return held.extra == nil })
}

// The session's runs in the order they were sent.
func (self *AttachedHarnessHost) sessionRuns(row *attachedHostSession) []*attachedReservation {
	runs := []*attachedReservation{}
	for _, held := range row.tasks {
		runs = append(runs, held)
	}
	slices.SortFunc(runs, func(a, b *attachedReservation) int {
		return cmp.Or(a.opening.Time.Compare(b.opening.Time), Id(a.opening.Message.Thread).Cmp(Id(b.opening.Message.Thread)))
	})
	return runs
}

// Takes the run's place, has the harness open its session, and hands the task
// over once the session's own record names the run and its asker reads that it
// started, and why.
func (self *AttachedHarnessHost) openNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) {
	starter, opening, origin := self.takeNewSession(ctx, candidate, held)
	if starter == nil {
		return
	}
	settings := self.newSessionSettings()
	openCtx, cancel := context.WithTimeout(ctx, settings.NewSessionOpenTimeout)
	defer cancel()
	opened, err := starter.Open(openCtx, opening)
	if err == nil && opened == nil {
		err = errAttachedApart
	}
	if err == nil {
		err = opening.confirms(opened.Facts())
	}
	if err == nil {
		err = opened.RecordStart(openCtx, origin)
	}
	text, ok := self.startNewSession(ctx, candidate, held, opening, opened, err)
	if !ok {
		if opened != nil {
			opened.Close()
		}
		return
	}
	callCtx, cancelCall := context.WithTimeout(ctx, settings.NewSessionCallTimeout)
	defer cancelCall()
	if err := opened.Submit(callCtx, text); err != nil {
		self.endNewSession(ctx, candidate, held, "", "delivery_unknown", "")
	}
}

// The settings of this device's connected harnesses, the defaults while its
// vault is away.
func (self *AttachedHarnessHost) newSessionSettings() *AttachedHarnessSettings {
	vault, err := self.vault()
	if err != nil {
		return DefaultAttachedHarnessSettings()
	}
	return &vault.agents.settings.Attached
}

// The last checks before a session is opened for the run: the same as before a
// task enters the open session, on a fresh read of its thread.
func (self *AttachedHarnessHost) takeNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) (AttachedSessionStarter, AttachedSessionOpening, AttachedTaskOrigin) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	none := func() (AttachedSessionStarter, AttachedSessionOpening, AttachedTaskOrigin) {
		return nil, AttachedSessionOpening{}, AttachedTaskOrigin{}
	}
	row := self.registered(candidate)
	if !row.holds(held) || held.started {
		return none()
	}
	vault, err := self.vault()
	if err != nil {
		return none()
	}
	id := held.opening.Message.Thread
	card, _, err := held.latest(ctx, vault)
	if err != nil || card.finished() || card.started {
		self.release(row, id)
		return none()
	}
	if card.withdrawing {
		self.withdraw(ctx, vault, row, card)
		return none()
	}
	task := held.opening.Message.Run
	folder, err := row.folder(task)
	if err == nil {
		err = self.checkTask(ctx, vault, row, card)
	}
	if err == nil && !row.starts(vault) {
		err = errAttachedApart
	}
	var origin AttachedTaskOrigin
	if err == nil {
		origin, err = vault.taskOrigin(card.opening)
	}
	if err != nil {
		self.refuse(ctx, vault, row, card, err)
		return none()
	}
	if _, err := self.queue.Take(Id(id)); err != nil {
		return none()
	}
	held.started = true
	model := strings.TrimPrefix(task.Model, "harness/"+row.session.Harness+"/")
	return row.hook.Starter, AttachedSessionOpening{Process: row.relay.Process, Beside: row.session.Session, Permission: row.hook.Permission,
		ReadOnly: task.ReadOnly || row.hook.ReadOnly, Directory: folder, Model: model, Effort: task.Effort}, origin
}

// The harness opened the session asked for: in that folder, and in the busy
// session's permission mode or its own read-only one.
func (self *AttachedSessionOpening) confirms(facts AttachedNewSessionFacts) error {
	if !attachedModelToken(facts.Session) || facts.Session == self.Beside || facts.Directory != self.Directory ||
		self.ReadOnly && !facts.ReadOnly || !facts.ReadOnly && facts.Permission != self.Permission {
		return errAttachedApart
	}
	return nil
}

// Binds the opened session to the run and tells its asker, answering the text
// to hand over. False leaves nothing of the run behind: it was refused, taken
// back, or its session is over.
func (self *AttachedHarnessHost) startNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation, opening AttachedSessionOpening, opened AttachedNewSession, cause error) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.registered(candidate)
	if !row.holds(held) {
		return "", false
	}
	vault, err := self.vault()
	if err != nil {
		self.release(row, held.opening.Message.Thread)
		return "", false
	}
	card, _, err := held.latest(ctx, vault)
	if err != nil || card.finished() || card.started {
		self.release(row, held.opening.Message.Thread)
		return "", false
	}
	if card.withdrawing {
		// taken back while the harness opened its session, before any of it left
		defer self.release(row, held.opening.Message.Thread)
		receipt, nothing := AgentMessageId{}, ""
		if card.stopId == attachedWithdrawalId(held.opening) {
			receipt = attachedWithdrawalReceipt(held.opening, card.stopId)
		}
		vault.reply(ctx, card, &AgentAttachedRun{Op: "result", Text: &nothing, StopReason: "withdrawn"}, receipt)
		return "", false
	}
	if cause != nil {
		cause = errAttachedApart
	} else {
		cause = self.checkTask(ctx, vault, row, card)
	}
	name := ""
	if cause == nil {
		name = opened.Facts().Session
		if other := self.sessions[name]; self.ownSessions[name] || other != nil && len(other.tasks) != 0 ||
			row.hook.Permission != opening.Permission || row.hook.ReadOnly && !opening.ReadOnly {
			// a session of someone's, or the busy one was narrowed meanwhile
			cause = errAttachedApart
		}
	}
	if cause != nil {
		self.refuse(ctx, vault, row, card, cause)
		return "", false
	}
	if self.ownSessions == nil {
		self.ownSessions = map[string]bool{}
	}
	self.ownSessions[name] = true
	if self.sessions[name] != nil {
		// its first hook came before the harness said which session it opened
		self.forget(name)
		self.publish(ctx)
	}
	if _, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "started", Path: AttachedNewSessionPath, Reason: held.extra.why}, AgentMessageId{}); err != nil {
		self.endUndelivered(ctx, vault, row, held)
		return "", false
	}
	if err := self.eligible(ctx, vault, row.relay); err != nil {
		self.endRefused(ctx, vault, row, held, err)
		return "", false
	}
	held.last = self.clock.Now()
	held.extra.session, held.extra.submitted = opened, true
	text := held.opening.Message.Run.Task
	if held.opening.attachedTaint {
		text = HarnessUntrustedText(string(held.opening.Trust.Sender.Name), text)
	}
	return text, true
}

// What one pass has to tell a run's own session.
type attachedNewSessionStep struct {
	// "stop", "steer" or "answer", empty where there is nothing to tell.
	op string
	// A steer's text, or an answer's decision.
	text   string
	prompt string
	// The message a steer came in.
	id AgentMessageId
	// Nobody answered the prompt in time.
	expired bool
}

// One pass of a run in its own session: what its asker sent goes in, and what
// happened there comes out.
func (self *AttachedHarnessHost) stepNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) {
	step, ok := self.nextNewSessionStep(ctx, candidate, held)
	if !ok {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, self.newSessionSettings().NewSessionCallTimeout)
	defer cancel()
	session := held.extra.session
	var err error
	switch step.op {
	case "stop":
		err = session.Stop(callCtx)
	case "answer":
		err = session.Answer(callCtx, step.prompt, step.text)
	case "steer":
		var taken bool
		taken, err = session.Steer(callCtx, step.text)
		if err == nil && !taken {
			self.afterNewSessionTurn(held, step.text)
		}
	}
	var event *AttachedNewSessionEvent
	if err == nil {
		if step.expired {
			self.tellNewSession(ctx, candidate, held, "nobody answered the permission prompt in time, so it was denied")
		}
		event, err = session.Poll(callCtx)
	}
	switch {
	case err != nil:
		// what the harness did with the run can't be told, and nothing is sent again
		self.endNewSession(ctx, candidate, held, "", "delivery_unknown", "")
	case event == nil:
		self.tellNewSession(ctx, candidate, held, "")
	case event.Kind == "prompt":
		if !self.relayNewSessionPrompt(ctx, candidate, held, event) && session.Answer(callCtx, event.Prompt, "deny") != nil {
			self.endNewSession(ctx, candidate, held, "", "delivery_unknown", "")
		}
	case event.Kind == "resumed":
		self.resumeNewSession(ctx, candidate, held)
	case event.Kind == "done":
		text, more := self.newSessionTurnEnd(ctx, candidate, held)
		if more {
			if session.Submit(callCtx, text) != nil {
				self.endNewSession(ctx, candidate, held, event.Text, "delivery_unknown", "")
			}
			return
		}
		self.endNewSession(ctx, candidate, held, event.Text, "done", event.Limit)
	default:
		self.endNewSession(ctx, candidate, held, event.Text, "failed", event.Limit)
	}
}

// Keeps a steer the harness takes only after its turn.
func (self *AttachedHarnessHost) afterNewSessionTurn(held *attachedReservation, text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held.extra.after = append(held.extra.after, text)
}

// The oldest thing the run's thread has for its session. False once the run is
// over. A stop comes before all else, and a prompt nobody answers in time is
// denied: the session has no terminal of its own to leave it at (K-124).
func (self *AttachedHarnessHost) nextNewSessionStep(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) (attachedNewSessionStep, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	none := attachedNewSessionStep{}
	row := self.registered(candidate)
	if !row.holds(held) || !held.extra.submitted {
		return none, false
	}
	vault, err := self.vault()
	if err != nil {
		return none, false
	}
	card, thread, err := held.latest(ctx, vault)
	if errors.Is(err, errAttachedStale) {
		// the thread is no run of this session's any more, and nothing can answer in it
		self.release(row, held.opening.Message.Thread)
		return none, false
	}
	if err != nil {
		// unread for now: the session goes on, and nothing is told it
		return none, false
	}
	if card.finished() || !card.started {
		self.release(row, held.opening.Message.Thread)
		return none, false
	}
	if err := self.eligible(ctx, vault, row.relay); err != nil {
		if attachedPolicyRefusal(row.session.Harness, err) {
			self.endRefused(ctx, vault, row, held, err)
		}
		return none, false
	}
	extra := held.extra
	if card.withdrawing {
		extra.prompt, extra.after = "", nil
		if extra.stopping {
			return none, true
		}
		extra.stopping = true
		return attachedNewSessionStep{op: "stop"}, true
	}
	if extra.prompt != "" {
		if card.Prompt != nil && card.Prompt.Id == extra.relayed.String() && card.Prompt.Relayed {
			return none, true
		}
		answer, err := self.answer(ctx, vault, row, held, card, thread, extra.relayed, extra.deadline)
		step := attachedNewSessionStep{op: "answer", text: answer, prompt: extra.prompt}
		if err != nil {
			step.text, step.expired = "deny", true
		}
		extra.prompt = ""
		return step, true
	}
	for _, entry := range thread.Messages {
		run := entry.Message.Run
		if held.handled[entry.Message.Id] || run == nil || run.Op != "steer" {
			continue
		}
		if self.checkTask(ctx, vault, row, card) != nil {
			return none, true
		}
		held.handled[entry.Message.Id] = true
		text := *run.Text
		if entry.attachedTaint {
			text = HarnessUntrustedText(string(entry.Message.From.Name), text)
		}
		if run.Mode == "follow_up" {
			extra.after = append(extra.after, text)
			continue
		}
		return attachedNewSessionStep{op: "steer", text: text}, true
	}
	return none, true
}

// The run's thread under the lock, nil once the run is over.
func (self *AttachedHarnessHost) newSessionCard(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) (*attachedVault, *attachedHostSession, *attachedCard) {
	row := self.registered(candidate)
	if !row.holds(held) {
		return nil, nil, nil
	}
	vault, err := self.vault()
	if err != nil {
		return nil, nil, nil
	}
	card, _, err := held.latest(ctx, vault)
	if err != nil || card.finished() || !card.started || !self.holdsRegistration(ctx, vault, row) {
		return nil, nil, nil
	}
	return vault, row, card
}

// The run is still working: said with words where there are some, and at the
// usual interval where there are none.
func (self *AttachedHarnessHost) tellNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation, words string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, _, card := self.newSessionCard(ctx, candidate, held)
	if card == nil {
		return
	}
	if words == "" {
		self.working(ctx, vault, held, card)
		return
	}
	if int(card.latest) < vault.agents.settings.Attached.ProgressMaxCount-1 && !card.withdrawing {
		if _, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "progress", State: "working", Text: &words}, AgentMessageId{}); err == nil {
			held.last = self.clock.Now()
		}
	}
}

// Relays a prompt to the device the run was sent from. False where it can't
// reach its person, which is no answer but a denial.
func (self *AttachedHarnessHost) relayNewSessionPrompt(ctx context.Context, candidate *attachedHostSession, held *attachedReservation, event *AttachedNewSessionEvent) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, row, card := self.newSessionCard(ctx, candidate, held)
	if card == nil || event.Prompt == "" || held.extra.prompt != "" || card.withdrawing ||
		int(card.latest) >= vault.agents.settings.Attached.ProgressMaxCount-2 || self.checkTask(ctx, vault, row, card) != nil {
		return false
	}
	deadline := self.clock.Now().Add(vault.agents.settings.Attached.PromptRelayTimeout)
	sent, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "prompt", Tool: event.Tool, Text: &event.Text, At: "relay"}, AgentMessageId{})
	if err != nil {
		return false
	}
	held.extra.prompt, held.extra.relayed, held.extra.deadline = event.Prompt, sent.Message.Id, deadline
	return true
}

// The session went on from its prompt without the relayed answer.
func (self *AttachedHarnessHost) resumeNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, _, card := self.newSessionCard(ctx, candidate, held)
	if card == nil {
		return
	}
	held.extra.prompt = ""
	if card.State == "waiting" && int(card.latest) < vault.agents.settings.Attached.ProgressMaxCount-1 {
		vault.reply(ctx, card, &AgentAttachedRun{Op: "progress", State: "working"}, AgentMessageId{})
	}
}

// What the run's asker sent for after the turn, the next turn's text.
func (self *AttachedHarnessHost) newSessionTurnEnd(ctx context.Context, candidate *attachedHostSession, held *attachedReservation) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, row, card := self.newSessionCard(ctx, candidate, held)
	if card == nil || card.withdrawing || len(held.extra.after) == 0 || self.checkTask(ctx, vault, row, card) != nil {
		return "", false
	}
	text := strings.Join(held.extra.after, "\n\n")
	held.extra.after = nil
	return text, true
}

// Seals the run's end and gives back its place. A stop that came first is what
// ended it.
func (self *AttachedHarnessHost) endNewSession(ctx context.Context, candidate *attachedHostSession, held *attachedReservation, text, reason, limit string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.registered(candidate)
	if !row.holds(held) {
		return
	}
	defer self.release(row, held.opening.Message.Thread)
	vault, _, card := self.newSessionCard(ctx, candidate, held)
	if card == nil {
		return
	}
	if card.withdrawing && reason != "delivery_unknown" {
		reason = "stopped"
	}
	text = attachedProse(text, vault.agents.settings.BodyByteCount)
	vault.reply(ctx, card, &AgentAttachedRun{Op: "result", Text: &text, StopReason: reason, Limit: attachedProse(limit, vault.agents.settings.BodyByteCount)}, AgentMessageId{})
}

// A harness's words as a thread carries them: whole characters, no NUL, and
// no more than max bytes.
func attachedProse(text string, max int) string {
	text = strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), "\x00", "")
	if len(text) <= max {
		return text
	}
	for max > 0 && !utf8.RuneStart(text[max]) {
		max -= 1
	}
	return text[:max]
}
