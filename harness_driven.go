//go:build !ios_extension && !sidecar_http && !js

// An agent whose loop is another harness's (DESIGN-COMPUTE §43.11, §7.12): an import's Claude Code or Codex, run
// headless in the import's container and driven here through the interface its vendor documents.
//
//	process   one for the agent's life, as the container's unprivileged user, over pipes only the Harness holds. Once
//	          it has ended the agent is over: Done closes, and whoever started it starts it again
//	message   what the person typed goes to the harness as typed, one message at a time. What comes for the agent
//	          meanwhile waits for the turn's end. Text from anyone else goes between untrusted-data markers
//	inbox     what others wrote to the agent goes after the next message that is no command, whose words it would become,
//	          in the same turn: it starts none by itself, as with every agent (harness_inbox.go). A message to the inbox is
//	          in the record, and taken, once the harness answers: a turn that did not start, or a harness that ended first,
//	          leaves it there
//	check     the import's owner is asked before each message, which goes nowhere without their yes. The harness's own
//	          ways to start a turn by itself, its schedules and background work, are off
//	events    the harness's text, tool calls and results are this Harness's events, journaled as any agent's
//	prompts   every question and permission prompt goes to the person (harness_driven_prompt.go)
//	taint     the run starts tainted, as everything that comes out of the container is
//	stop      the harness is asked to stop its turn, and killed where it doesn't within StopTimeout
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// The harnesses an agent can be driven by, by the names of owner decision 818.
const (
	HarnessDrivenClaude = "claude"
	HarnessDrivenCodex  = "codex"
)

var (
	// The start names no container, user, model or check, or a harness this release cannot drive.
	ErrHarnessDrivenStart = errors.New("this agent's harness cannot be started from here")
	// The harness broke its own interface, or would answer its permission prompts itself.
	ErrHarnessDrivenRefused = errors.New("the harness does not run as sidecar needs it to")
	// The harness's process ended.
	ErrHarnessDrivenEnded = errors.New("the harness ended")
)

// What a driven agent is started on. Nothing in it is a secret: the harness finds its gateway token at the container's
// own loopback, as `ur install <harness> --gateway` configured it.
type HarnessDrivenStart struct {
	// The agent's name, its harness, and the gateway model that harness runs on.
	Name    string
	Harness string
	Model   string
	// Where the harness runs, as which user, and that user's home and workspace, both absolute in the container.
	Container HarnessContainer
	User      string
	Home      string
	Workspace string
	// The import's own variables. One that would move the harness off its sealed settings or its gateway is left out.
	Environment map[string]string
	// Answers whether a message may start a turn now.
	Check func(ctx context.Context) error
}

// Whether every part is there. Root never runs a pack's harness (§43.11).
func (self *HarnessDrivenStart) valid() bool {
	return self != nil && self.Name != "" && self.Model != "" && self.Container != nil && self.Check != nil &&
		self.User != "" && self.User != "root" && !strings.HasPrefix(self.User, "0:") &&
		strings.HasPrefix(self.Home, "/") && strings.HasPrefix(self.Workspace, "/")
}

// One vendor's headless interface. receive is called with one line at a time, in order, and never waits for the person;
// every other method may be called beside it.
type harnessDrivenLink interface {
	// The harness's command line.
	command() []string
	// Whether the harness may have a variable of this name.
	takes(name string) bool
	// What the harness always runs with.
	environment() map[string]string
	// Opens the conversation, answering the pack's commands.
	open(ctx context.Context) ([]*harnessDrivenCommand, error)
	// Sends a message and answers a channel that gets the turn's end once: nil, or why it failed. It tells turn that the
	// harness has the message before the turn's end, and never of one the harness refused (harnessDrivenTurn.took).
	begin(text string, turn *harnessDrivenTurn) (<-chan error, error)
	// Asks the harness to stop its turn.
	stop()
	receive(line []byte) error
}

// One of the pack's commands.
type harnessDrivenCommand struct {
	// As the list shows it and the person types it, without its slash.
	name string
	// As the harness knows it.
	full string
	// Its one line.
	about string
	// Where a skill the harness is handed by its file is.
	path string
}

// A driven agent: one harness's process, and the Harness's agent that shows it.
type HarnessDriven struct {
	harness  *Harness
	start    HarnessDrivenStart
	settings *HarnessDrivenSettings
	agent    *harnessAgent
	// the model's provider and how it is reached, as its messages name them
	provider string
	kind     InferCatalogKind
	link     harnessDrivenLink
	commands []*harnessDrivenCommand
	// ends the process's own context
	cancel context.CancelFunc
	// closed once the process has ended and everything it wrote was read
	done chan struct{}
	// the prompts put to the person so far, counted by one turn at a time
	askCount uint64

	// ends as this side ends the harness
	over context.Context
	end  context.CancelFunc
	// one for each answer the harness has not read yet, at most AnswerMaxCount
	answers chan struct{}

	inputLock sync.Mutex
	input     *os.File

	stateLock sync.Mutex
	// nil until Exec answered it, which may be after the first of its output is read
	process EnclaveContainerProcess
	// why the process ended, where this side ended it
	failure error
	// the end of its error output
	errors []byte
}

// A harness not started yet, its link still to be set.
func newHarnessDriven(harness *Harness, settings *HarnessDrivenSettings) *HarnessDriven {
	over, end := context.WithCancel(context.Background())
	return &HarnessDriven{harness: harness, settings: settings, done: make(chan struct{}), over: over, end: end,
		answers: make(chan struct{}, max(settings.AnswerMaxCount, 1))}
}

// Starts start's harness and registers its agent, idle until its first message. The harness ends with ctx, or at Close.
func (self *Harness) StartDriven(ctx context.Context, start *HarnessDrivenStart) (*HarnessDriven, error) {
	if !start.valid() {
		return nil, ErrHarnessDrivenStart
	}
	resolution, err := self.modelEntry(ctx, start.Model)
	if err != nil {
		return nil, err
	}
	settings := self.settings.Driven
	if settings == nil {
		settings = DefaultHarnessDrivenSettings()
	}
	driven := newHarnessDriven(self, settings)
	driven.start, driven.provider, driven.kind = *start, resolution.Entry.Provider, resolution.Entry.Kind
	driven.start.Environment = maps.Clone(start.Environment)
	switch start.Harness {
	case HarnessDrivenClaude:
		driven.link = newHarnessClaudeLink(driven)
	case HarnessDrivenCodex:
		driven.link = newHarnessCodexLink(driven)
	default:
		return nil, fmt.Errorf("%w: %q", ErrHarnessDrivenStart, start.Harness)
	}
	if err := driven.run(ctx); err != nil {
		return nil, err
	}
	commands, err := driven.open(ctx)
	if err == nil {
		driven.commands = commands
		driven.agent, err = self.startAgent(ctx, &HarnessAgentSpec{Name: start.Name, Model: start.Model},
			&harnessAgentStart{driver: driven, taintReasons: []RunTaintReason{harnessContainerTaint}})
	}
	if err != nil {
		driven.Close()
		return nil, err
	}
	// its status is written for it: a reminder would be one more message to the harness, which nobody sent
	driven.agent.controls.SummaryReminders = HarnessSwitchOff
	context.AfterFunc(ctx, driven.Close)
	return driven, nil
}

// Starts the process over pipes this side holds.
func (self *HarnessDriven) run(ctx context.Context) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	life, cancel := context.WithCancel(context.WithoutCancel(ctx))
	process, err := func() (EnclaveContainerProcess, error) {
		// what the harness asks as it starts is answered once its process and input stand
		self.inputLock.Lock()
		defer self.inputLock.Unlock()
		process, err := self.start.Container.Exec(life, &EnclaveContainerExec{
			User: self.start.User, Argv: self.link.command(), Env: self.environment(), Dir: self.start.Workspace,
			// a file, which the process gets as it is: with nothing left to copy to it, its end is seen at once
			Stdin:  reader,
			Stdout: &harnessDrivenLines{driven: self},
			Stderr: &harnessDrivenErrors{driven: self},
		})
		if err == nil {
			self.cancel, self.input = cancel, writer
		}
		return process, err
	}()
	if err != nil {
		cancel()
		reader.Close()
		writer.Close()
		return fmt.Errorf("%w: %w", ErrHarnessDrivenStart, err)
	}
	self.stateLock.Lock()
	self.process = process
	self.stateLock.Unlock()
	if self.over.Err() != nil {
		// refused for what it wrote before Exec answered it
		self.killProcess(process)
	}
	go func() {
		code, err := process.Wait()
		self.fail(harnessDrivenExit(code, err))
		cancel()
		// a write still under way ends with its reader, before the writer is taken from it
		reader.Close()
		self.inputLock.Lock()
		defer self.inputLock.Unlock()
		self.input = nil
		writer.Close()
		close(self.done)
	}()
	return nil
}

// Why the process ended, by itself.
func harnessDrivenExit(code int, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessDrivenEnded, err)
	}
	return fmt.Errorf("%w with exit status %d", ErrHarnessDrivenEnded, code)
}

// The process's environment: the import's variables, then what the harness always runs with, then its home.
func (self *HarnessDriven) environment() []string {
	values := map[string]string{"LANG": "C.UTF-8"}
	for name, value := range self.start.Environment {
		if self.link.takes(name) {
			values[name] = value
		}
	}
	maps.Copy(values, self.link.environment())
	values["HOME"] = self.start.Home
	environment := []string{}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		environment = append(environment, name+"="+values[name])
	}
	return environment
}

// Opens the conversation within StartTimeout.
func (self *HarnessDriven) open(ctx context.Context) ([]*harnessDrivenCommand, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer self.harness.clock.AfterFunc(self.settings.StartTimeout, func() {
		cancel(fmt.Errorf("%w: it did not open within %s", ErrHarnessDrivenRefused, harnessDrivenTime(self.settings.StartTimeout)))
	})()
	commands, err := self.link.open(ctx)
	if err != nil && ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if err != nil && self.over.Err() != nil {
		// why it was ended says more than the write that found it gone
		return nil, self.ended()
	}
	return commands, err
}

// Notes why the harness is over, the first reason alone.
func (self *HarnessDriven) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure == nil {
		self.failure = err
	}
}

// Ends the harness for err. One whose process Exec has not answered yet is ended by run, once it has.
func (self *HarnessDriven) kill(err error) {
	self.fail(err)
	// before process is read, as run sets process before it reads over: one of the two sees the other
	self.end()
	self.stateLock.Lock()
	process := self.process
	self.stateLock.Unlock()
	if process != nil {
		self.killProcess(process)
	}
}

// Kills process, and notes where it could not be.
func (self *HarnessDriven) killProcess(process EnclaveContainerProcess) {
	if killErr := process.Kill(); killErr != nil {
		self.harness.log.Warningf("[harness]a driven harness was not killed: %v", killErr)
	}
}

// Why the harness is over, with what it last said of it.
func (self *HarnessDriven) ended() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	said := strings.TrimSpace(harnessDrivenText(strings.ToValidUTF8(string(self.errors), "")))
	if said == "" || !errors.Is(self.failure, ErrHarnessDrivenEnded) {
		return self.failure
	}
	return fmt.Errorf("%w: %s", self.failure, said)
}

// Writes one line to the harness.
func (self *HarnessDriven) write(value any) error {
	// no escaping of <, > and &: a message goes as typed
	line := &bytes.Buffer{}
	encoder := json.NewEncoder(line)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return err
	}
	self.inputLock.Lock()
	defer self.inputLock.Unlock()
	if self.input == nil {
		return ErrHarnessDrivenEnded
	}
	// a harness that has stopped reading would hold the write, and with it the turn, for good
	defer self.harness.clock.AfterFunc(self.settings.StopTimeout, func() {
		self.kill(fmt.Errorf("%w: it stopped reading", ErrHarnessDrivenRefused))
	})()
	if _, err := self.input.Write(line.Bytes()); err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessDrivenEnded, err)
	}
	return nil
}

// Sends the harness what nobody is asked about, beside its reader: while it waits for its output to be read it reads no
// answer. Past AnswerMaxCount answers it has not read the reader waits, so one that asks and reads nothing holds up itself
// alone, until write gives it up. note gets what write answered.
func (self *HarnessDriven) answer(write func() error, note func(err error)) {
	select {
	case self.answers <- struct{}{}:
	case <-self.over.Done():
		// its process is waited for until its output is read to the end
		return
	}
	go func() {
		defer func() { <-self.answers }()
		note(write())
	}()
}

// The harness's output, line by line, to its link.
type harnessDrivenLines struct {
	driven *HarnessDriven
	// only the process's one output writes here
	partial []byte
	broken  bool
}

// Never fails its writer, so a harness that broke its interface is still read to its end.
func (self *harnessDrivenLines) Write(data []byte) (int, error) {
	count := len(data)
	for !self.broken {
		line, rest, whole := bytes.Cut(data, []byte("\n"))
		if self.driven.settings.LineMaxByteCount < len(self.partial)+len(line) {
			self.fail(errors.New("a line past the longest it may write"))
			break
		}
		self.partial = append(self.partial, line...)
		if !whole {
			break
		}
		if text := bytes.TrimSpace(self.partial); 0 < len(text) {
			if err := self.driven.link.receive(text); err != nil {
				self.fail(err)
				break
			}
		}
		self.partial, data = self.partial[:0], rest
	}
	return count, nil
}

// Reads no further line, and ends the driven program with err as the refusal.
func (self *harnessDrivenLines) fail(err error) {
	self.broken, self.partial = true, nil
	self.driven.kill(fmt.Errorf("%w: %w", ErrHarnessDrivenRefused, err))
}

// Keeps the end of the harness's error output.
type harnessDrivenErrors struct {
	driven *HarnessDriven
}

// Keeps the last bytes of what the program writes to its error stream, at most ErrorMaxByteCount.
func (self *harnessDrivenErrors) Write(data []byte) (int, error) {
	self.driven.stateLock.Lock()
	defer self.driven.stateLock.Unlock()
	kept := append(self.driven.errors, data...)
	self.driven.errors = slices.Clone(kept[max(len(kept)-max(self.driven.settings.ErrorMaxByteCount, 0), 0):])
	return len(data), nil
}

// The agent as the Harness lists it.
func (self *HarnessDriven) Agent() HarnessManageAgent {
	row, _ := self.agent.manageListRow()
	row.Status = AgentStateIdle
	if self.agent.Running() {
		row.Status = AgentStateWorking
	}
	return row
}

// The pack's commands as the person types them, each with its one line. Whatever a pack calls its commands, the list
// is one the import's page shows (programImportState.view): a command the list leaves out still goes as typed.
func (self *HarnessDriven) Commands() map[string]string {
	limits := DefaultProgramImportSettings()
	commands := map[string]string{}
	for _, command := range self.commands {
		if limits.CommandMaxCount <= len(commands) {
			break
		}
		name, about := "/"+command.name, command.about
		if !featuredPlain(name) || limits.CommandNameMaxByteCount < len(name) {
			continue
		}
		if !featuredPlain(about) || limits.CommandDescriptionMaxByteCount < len(about) {
			about = harnessDrivenNoAbout
		}
		commands[name] = about
	}
	return commands
}

// Whether the conversation is open on a device of the person's now.
func (self *HarnessDriven) Attached() bool {
	return self.harness.ui.Attached(self.agent.run.Id())
}

// Closes once the harness is gone for good.
func (self *HarnessDriven) Done() <-chan struct{} {
	return self.done
}

// Ends the harness, then its agent. The harness sees its input end first, and has StopTimeout to leave by itself.
func (self *HarnessDriven) Close() {
	if self.agent != nil {
		self.agent.Abort()
	}
	self.inputLock.Lock()
	input := self.input
	self.input = nil
	self.inputLock.Unlock()
	if input != nil {
		input.Close()
	}
	stop := self.harness.clock.AfterFunc(self.settings.StopTimeout, func() { self.kill(ErrHarnessDrivenEnded) })
	<-self.done
	stop()
	if self.agent != nil {
		self.agent.Close()
	}
}

// See harnessAgentDriver.
func (self *HarnessDriven) prompt(ctx context.Context, agent *harnessAgent, input *harnessInput) {
	if err := agent.takeWorkSlotObserved(ctx); err != nil {
		agent.settle(ctx, nil, agent.slotEnd(ctx, err))
		return
	}
	defer agent.releaseWorkSlot()
	agent.run.startPrompt()
	agent.emit(NewHarnessAgentStartEvent())
	newMessages := []*HarnessPiMessage{}
	end := self.messages(ctx, agent, input, &newMessages)
	agent.settle(ctx, newMessages, end)
}

// Takes the run's message to its turn's end, then each one that came for the agent meanwhile.
func (self *HarnessDriven) messages(ctx context.Context, agent *harnessAgent, input *harnessInput, newMessages *[]*HarnessPiMessage) *harnessRunEnd {
	if len(input.images) != 0 {
		return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "this agent's harness takes text alone, so the pictures were not sent and nothing was started"}
	}
	item := &harnessQueued{calendar: input.calendar, decisions: input.decisions, wake: input.wake, text: input.text, origin: input.origin, inbox: input.inbox}
	// the person's message to the agent's inbox that started the run, nil once its turn is over
	waiting := input.waiting
	// the message taken from the queue and not in the record yet, nil for the run's own, which it gives back itself
	// (runPrompt)
	var taken *harnessQueued
	defer func() { agent.putBack(ctx, taken) }()
	for {
		if ctx.Err() != nil || !agent.lease.open() {
			return agent.aborted()
		}
		agent.emit(NewHarnessTurnStartEvent())
		agent.hooks(func(hook HarnessTurnHook) { hook.TurnStart(agent) })
		turn := newHarnessDrivenTurn(ctx, self, agent, newMessages)
		text, err := self.deliver(ctx, turn, item, waiting)
		if err == nil {
			if item.inbox == nil {
				taken = nil
			}
			// after the person's message is in the record, so they see which one was not sent
			if err = self.start.Check(ctx); err == nil {
				err = self.turn(ctx, turn, self.withInbox(ctx, turn, text, waiting))
			}
		}
		waiting = nil
		if ctx.Err() != nil {
			return agent.aborted()
		}
		if err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		// one alone: a turn that fails or is stopped leaves the rest in the queue, where the person sees it
		if taken = agent.takeNext(); taken == nil {
			return &harnessRunEnd{stopReason: HarnessStopEnded}
		}
		item = taken
		agent.run.startPrompt()
	}
}

// Has a message begin turn, answering what the harness is sent. What the person typed is journaled and shown before it
// goes. One from the agent's inbox, which waiting or the item's receipt stands for, waits there until the harness has it.
func (self *HarnessDriven) deliver(ctx context.Context, turn *harnessDrivenTurn, item *harnessQueued, waiting *harnessInboxMessage) (string, error) {
	agent := turn.agent
	message := NewHarnessPiUserMessage(item.text, nil, agent.harness.clock.Now().UnixMilli())
	message.decisions = item.decisions
	harnessStampPerson(message, item.origin)
	message.object.set(harnessQuestionStartsPrompt, true)
	text, untrusted, sender := item.text, !item.origin.Trusted(), ""
	if untrusted {
		sender = item.origin.SenderLabel()
		text = agent.run.Untrusted(sender, item.text)
	}
	journal := func(ctx context.Context) error {
		entry, err := agent.journalMessage(ctx, message, untrusted, sender)
		if err != nil {
			return err
		}
		turn.entryId = entry.Id()
		agent.rememberPerson(entry)
		agent.startQuestionPrompt(ctx, entry)
		agent.recordOutcome(item.decided)
		seq := agent.emitDeliveredMessage(message, turn.newMessages)
		item.calendar.publish(ctx, agent, item.origin, message, seq)
		return nil
	}
	if waiting == nil && item.inbox == nil {
		return text, journal(ctx)
	}
	if waiting != nil && waiting.note != "" {
		turn.arriving = append(turn.arriving, turn.inboxNote(waiting.note))
		text = waiting.note + "\n\n" + text
	}
	turn.arriving = append(turn.arriving, &harnessDrivenArrival{journal: journal, taken: func() {
		item.inbox.take()
		if waiting != nil {
			waiting.delivered()
		}
	}})
	return text, nil
}

// text, and after it what else than own waits in the agent's inbox, which this turn's request to the model is the next
// one for (harness_inbox.go). Each of those reads as another's words, between the markers, and waits there until the
// harness has it. A command goes as typed alone, and they wait for the message after it.
func (self *HarnessDriven) withInbox(ctx context.Context, turn *harnessDrivenTurn, text string, own *harnessInboxMessage) string {
	agent := turn.agent
	if strings.HasPrefix(strings.TrimSpace(text), "/") || !agent.hearsInbox() {
		return text
	}
	texts := []string{text}
	for _, waiting := range self.harness.inbox.next(agent) {
		if own != nil && waiting.key == own.key || !agent.admitsInbox(ctx, waiting) {
			continue
		}
		if waiting.note != "" {
			turn.arriving = append(turn.arriving, turn.inboxNote(waiting.note))
			texts = append(texts, waiting.note)
		}
		turn.arriving = append(turn.arriving, &harnessDrivenArrival{journal: func(ctx context.Context) error {
			message := agent.userMessage(&harnessInput{text: waiting.text})
			if _, err := agent.journalMessage(ctx, message, waiting.untrusted, waiting.sender); err != nil {
				return err
			}
			agent.emitDeliveredMessage(message, turn.newMessages)
			return nil
		}, taken: waiting.delivered})
		if waiting.untrusted {
			texts = append(texts, agent.run.Untrusted(waiting.sender, waiting.text))
		} else {
			texts = append(texts, waiting.text)
		}
	}
	return strings.Join(texts, "\n\n")
}

// Sends the harness text for turn, and follows it to its end.
func (self *HarnessDriven) turn(ctx context.Context, turn *harnessDrivenTurn, text string) error {
	ended, err := self.link.begin(text, turn)
	if err != nil {
		turn.finish()
		return err
	}
	err = self.await(ctx, turn, ended)
	return errors.Join(err, turn.finish())
}

// Waits for the turn's end. A turn that is stopped, or whose record failed, is ended at the harness first.
func (self *HarnessDriven) await(ctx context.Context, turn *harnessDrivenTurn, ended <-chan error) error {
	gone := func() error {
		// what it wrote last was read before it was seen to end
		select {
		case err := <-ended:
			return err
		default:
			return self.ended()
		}
	}
	select {
	case err := <-ended:
		return err
	case <-self.done:
		return gone()
	case <-ctx.Done():
	case <-turn.failed:
	}
	self.link.stop()
	late := make(chan struct{})
	defer self.harness.clock.AfterFunc(self.settings.StopTimeout, func() { close(late) })()
	select {
	case <-ended:
	case <-self.done:
	case <-late:
		self.kill(fmt.Errorf("%w: it did not stop when asked", ErrHarnessDrivenRefused))
		<-self.done
	}
	return ctx.Err()
}

// Splits what the person typed into one of the pack's commands and the words after it, nil for none of them.
func (self *HarnessDriven) command(text string) (*harnessDrivenCommand, string) {
	rest, slash := strings.CutPrefix(text, "/")
	if !slash {
		return nil, ""
	}
	at := strings.IndexFunc(rest, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' })
	if at < 0 {
		at = len(rest)
	}
	for _, command := range self.commands {
		if command.name == rest[:at] {
			return command, rest[at:]
		}
	}
	return nil, ""
}

// The pack's commands from what its harness lists: sidecar's own skills are no command of the pack's. A command shows
// by its short name, or by its whole one where two of the pack's share the short one, and with aboutCharCount characters
// of its line at most.
func harnessDrivenCommands(listed []*harnessDrivenCommand, aboutCharCount int) []*harnessDrivenCommand {
	short := func(full string) string { return full[strings.LastIndex(full, ":")+1:] }
	count := map[string]int{}
	commands := []*harnessDrivenCommand{}
	for _, command := range listed {
		name := short(command.full)
		if name == "" || strings.ContainsAny(command.full, " \t\r\n/") || name == harnessDrivenOwnSkill || strings.HasPrefix(name, harnessDrivenOwnSkill+"-") {
			continue
		}
		count[name] += 1
		commands = append(commands, command)
	}
	for _, command := range commands {
		command.name = command.full
		if name := short(command.full); count[name] == 1 {
			command.name = name
		}
		about, _, _ := strings.Cut(strings.TrimSpace(command.about), "\n")
		command.about = harnessDrivenCut(harnessDrivenLine(about), aboutCharCount)
	}
	return commands
}

const (
	// The name sidecar's own skills start with (§20.9).
	harnessDrivenOwnSkill = "sidecar"
	// The line of a command whose pack gives it none that can be shown.
	harnessDrivenNoAbout = "Its pack doesn't say what it does."
)

// text cut to count characters, a cut shown by its last one.
func harnessDrivenCut(text string, count int) string {
	if utf8.RuneCountInString(text) <= count {
		return text
	}
	return string([]rune(text)[:max(count-1, 0)]) + "…"
}
