// A prompt of ur harness (DESIGN-COMPUTE §7.11, CO-257): runs it and ends, as ur bash does with a script.
//
//	ur harness "add up what we spent on the garden in May"
//	ur harness < question.md                    the prompt from a file or a pipe
//	cat may.csv | ur harness "add these up"     the prompt, and what is on the pipe as material for it
//
//	session   one of its own, which the console lists, or with --agent the open one of that name, or a new one so named
//	stdout    the answer alone, what the agent says as it ends a turn, or with --json the run's events as they come
//	stderr    what the agent does meanwhile, a line each, where that is a terminal, and what went wrong
//	asks      at the person's terminal, never on standard input. Nobody approves anything without one: ur says what waits
//	          and how to go on, and ends
//	status    0 done, 1 failed or stopped at a limit, 2 a wrong use, 4 something waits for the person, 130 Ctrl-C, which
//	          stops the run
//
// Whose words the prompt is (§7.10's origin) decides whether the agent takes it as an order:
//
//	typed          the person's: their shell started ur as a job of its own, with the prompt among its arguments
//	in a program   of a script or an installer at the person's terminal: theirs once they say so there, and else not sent
//	no terminal    an unknown run's
//	standard input an unknown run's, whoever wrote the prompt beside it
//
// The daemon has the last word: under a harness process each of them is an unknown run's.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Tunables of a prompt.
type urHarnessPromptSettings struct {
	// The most text that is read from standard input: 256 KiB, a tool result's own cap. More is refused.
	StdinByteCount int
	// How long standard input may stay silent before ur says that it waits for it: 2 s.
	StdinNoteWait time.Duration
	// How long an agent at rest has to go on once what it waited for was decided: 30 s.
	WakeWait time.Duration
}

func defaultUrHarnessPromptSettings() *urHarnessPromptSettings {
	return &urHarnessPromptSettings{StdinByteCount: 256 * 1024, StdinNoteWait: 2 * time.Second, WakeWait: 30 * time.Second}
}

// What ur harness is asked.
type urHarnessAsked struct {
	prompt string
	// What stands on standard input beside the prompt, "" for nothing.
	material string
	// The prompt is the person's own words.
	person bool
	// A person is at the terminal, whom ur can ask.
	attended bool
}

// A wrong use of ur harness.
func urHarnessWrongUse(text string) error {
	return &urExitError{code: urExitUsage, err: errors.New(text)}
}

// What the words and standard input ask, nil where they open a session.
func (self *urCli) harnessAsked(ctx context.Context, options docopt.Opts) (*urHarnessAsked, error) {
	prompt, isGiven := options["<prompt>"].(string)
	if !isGiven {
		for _, name := range []string{"--plain", "--json"} {
			if on, _ := options.Bool(name); on {
				return nil, nil
			}
		}
		for _, name := range []string{"--enclave", "--device"} {
			if place, _ := options.String(name); place != "" {
				return nil, nil
			}
		}
	}
	piped := ""
	if !self.harnessStdinIsTerminal() {
		var err error
		if piped, err = self.readHarnessStdin(ctx); err != nil {
			return nil, err
		}
	} else if !isGiven {
		return nil, nil
	}
	if !isGiven || prompt == urHarnessPromptOfStdin {
		if piped == "" {
			if tty, err := self.openTty(); err == nil && !isGiven {
				// the line view reads the terminal
				tty.Close()
				return nil, nil
			}
			return nil, urHarnessWrongUse("standard input has no prompt. ur harness \"<prompt>\" asks your agent something")
		}
		typed, attended := self.harnessTyped()
		return &urHarnessAsked{prompt: piped, attended: attended && (typed || self.harnessShows())}, nil
	}
	if strings.TrimSpace(prompt) == "" {
		return nil, urHarnessWrongUse("the prompt is empty")
	}
	asked := &urHarnessAsked{prompt: prompt, material: piped}
	typed, foreground := self.harnessTyped(prompt)
	asked.person, asked.attended = typed, foreground && (typed || self.harnessShows())
	if !typed && asked.attended {
		yes, err := confirmOnTty(self, "Ask your agent this? A program here sends it, and with your yes it is your own word.\n"+sidecar.HarnessSanitize(prompt)+"\n")
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, errors.New("nothing was asked")
		}
		asked.person = true
	}
	return asked, nil
}

// Whether the person typed the command with prompt among its words, and whether they can be asked at the terminal now.
func (self *urCli) harnessTyped(prompt ...string) (typed bool, foreground bool) {
	tty, err := self.openTty()
	if err != nil {
		return false, false
	}
	tty.Close()
	if len(prompt) != 0 && !slices.Contains(os.Args[1:], prompt[0]) {
		// given without quotes, a word each
		prompt = strings.Split(prompt[0], " ")
	}
	return self.typedHere(prompt...)
}

// Whether the person sees any of what ur says or types into it. Under a harness that keeps its own terminal none of the
// three is one, and a question there would wait for nobody.
func (self *urCli) harnessShows() bool {
	return self.harnessStdinIsTerminal() || self.stdoutIsTerminal() || self.stderrIsTerminal()
}

// Whether standard input is a terminal, also where ur bash runs ur harness with its own.
func (self *urCli) harnessStdinIsTerminal() bool {
	if self.stdinIsTerminal() {
		return true
	}
	file, ok := self.stdin.(*os.File)
	return ok && isTerminal(file)
}

// The text on standard input, "" for blank. A pipe that stays silent is waited for, which ur says after a while.
func (self *urCli) readHarnessStdin(ctx context.Context) (string, error) {
	settings := self.settings.HarnessPrompt
	type read struct {
		content []byte
		err     error
	}
	started, done := make(chan struct{}, 1), make(chan read, 1)
	go func() {
		first := make([]byte, 1)
		count, err := io.ReadFull(self.stdin, first)
		started <- struct{}{}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			done <- read{content: first[:count], err: err}
			return
		}
		rest, err := io.ReadAll(io.LimitReader(self.stdin, int64(settings.StdinByteCount)))
		done <- read{content: append(first, rest...), err: err}
	}()
	select {
	case <-started:
	case <-time.After(settings.StdinNoteWait):
		fmt.Fprintln(self.stderr, "ur harness: waiting for what is on the pipe. Where there is nothing, add < /dev/null")
	case <-ctx.Done():
		return "", urHarnessInterrupted("")
	}
	select {
	case <-ctx.Done():
		return "", urHarnessInterrupted("")
	case got := <-done:
		switch {
		case got.err != nil:
			return "", fmt.Errorf("standard input: %w", got.err)
		case settings.StdinByteCount < len(got.content):
			return "", fmt.Errorf("standard input has more than %d KiB. Put it in a file under /evs, and name the file in the prompt", settings.StdinByteCount/1024)
		case !utf8.Valid(got.content) || bytes.IndexByte(got.content, 0) != -1:
			return "", errors.New("standard input isn't text. Put it in a file under /evs, and name the file in the prompt")
		case len(bytes.TrimSpace(got.content)) == 0:
			return "", nil
		}
		return strings.TrimRight(string(got.content), "\r\n"), nil
	}
}

// Ctrl-C's end, with text where there is something to say of it.
func urHarnessInterrupted(text string) error {
	if text == "" {
		return &urExitError{code: urExitInterrupted}
	}
	return &urExitError{code: urExitInterrupted, err: errors.New(text)}
}

var errUrHarnessClosedEarly = errors.New("the session was closed before the work was done")

// How a run answers its host: its prompt, its questions and its stop, which differ between this computer's Harness and a
// remote one.
type urHarnessPromptHost interface {
	// Sends the prompt, and answers the seq that its own events come after.
	prompt(ctx context.Context) (after uint64, err error)
	stop(ctx context.Context) error
	respond(ctx context.Context, response *sidecar.HarnessUiResponse) error
}

// How a run ended.
type urHarnessPromptEnd struct {
	reason  string
	message string
}

// One prompt while it is worked on. The goroutine of its run owns it.
type urHarnessPromptRun struct {
	cli   *urCli
	asked *urHarnessAsked
	view  *urHarnessView
	host  urHarnessPromptHost
	json  bool
	// The words after ur harness that go on in the session.
	goOn string

	// The prompt's own events come after this seq.
	after uint64
	// The last thing that the agent said, and whether an answer is on stdout already.
	said      string
	isWritten bool
	// How the last turn ended, nil while one goes on.
	end *urHarnessPromptEnd
	// Calls that wait for a decision, by their id, and the approvals that no such call names yet.
	parked map[sidecar.Id]*sidecar.HarnessParkedCall
	// The approvals to ask the person for, and where each one that they were asked for can be given still.
	toAsk []sidecar.Id
	left  map[sidecar.Id]string
	// Those that they gave here, until the run says so.
	given map[sidecar.Id]bool
	// The terminal is read for an answer: to the approval of this id, or by a line to the dialog of this id or to a
	// question.
	asking     bool
	approvalId sidecar.Id
	dialogId   string
	approved   chan urHarnessApproved
	lines      chan urHarnessInputLine
	hungUp     chan error
	tty        urTty
	// Something was decided since the turn ended, so the agent goes on, or has until then to.
	wake <-chan time.Time
}

// One answer of harness.events.
type urHarnessPromptPoll struct {
	reply *sidecar.HarnessEventsReply
	err   error
}

// How asking for one approval at the terminal ended.
type urHarnessApproved struct {
	id    sidecar.Id
	where string
	err   error
}

// Events that a line on stderr tells of while the agent works.
var urHarnessPromptShown = []sidecar.HarnessEventType{
	sidecar.HarnessEventToolExecutionStart, sidecar.HarnessEventAgentSpawned, sidecar.HarnessEventAutoRetryStart, sidecar.HarnessEventAutoRetryEnd,
	sidecar.HarnessEventPlanLimit, sidecar.HarnessEventProviderOnce, sidecar.HarnessEventApprovalResolved,
}

// A run of asked in view, whose agent is open, on host.
func newUrHarnessPromptRun(cli *urCli, view *urHarnessView, host urHarnessPromptHost, asked *urHarnessAsked, isJson bool) *urHarnessPromptRun {
	run := &urHarnessPromptRun{cli: cli, asked: asked, view: view, host: host, json: isJson, parked: map[sidecar.Id]*sidecar.HarnessParkedCall{},
		left: map[sidecar.Id]string{}, given: map[sidecar.Id]bool{}, approved: make(chan urHarnessApproved, 1), lines: make(chan urHarnessInputLine, 1), hungUp: make(chan error, 1)}
	run.goOn = "ur harness --agent=" + urHarnessShellWord(view.agent.Name)
	if view.network != "" {
		run.goOn += " --network=" + urHarnessShellWord(view.network)
	}
	return run
}

// word as a shell takes it whole.
func urHarnessShellWord(word string) string {
	if word != "" && !strings.ContainsFunc(word, func(r rune) bool {
		return !(r == '-' || r == '_' || r == '.' || r == ':' || r == '/' || '0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || 0x80 <= r)
	}) {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// Gives the view a renderer whose lines never reach stdout: on stderr where that is a terminal, else on the terminal
// that asks the person, else nowhere.
func (self *urHarnessPromptRun) openRenderer(network string) {
	var out io.Writer = io.Discard
	styled := self.cli.stderrIsTerminal()
	switch {
	case styled:
		out = self.cli.stderr
	case self.tty != nil:
		out = self.tty
	}
	var texts sidecar.HarnessDisclosureTexts
	if urHarnessDisclosureEntry != nil {
		texts, self.view.acker = urHarnessDisclosureEntry(self.cli, network)
	}
	self.view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: out, Styled: styled, Disclosures: texts})
}

// Runs the prompt on this computer's Harness.
func (self *urCli) runHarnessPrompt(ctx context.Context, params *sidecar.HarnessAgentParams, asked *urHarnessAsked, planFirst bool, isJson bool) error {
	agent := &sidecar.HarnessAgentReply{}
	view := &urHarnessView{planFirst: planFirst, cli: self, network: params.Network, person: asked.attended, agent: agent, settled: make(chan struct{}, 1), held: make(chan struct{}, 1)}
	params.Watch, params.TellTunedEnd = asked.attended, asked.attended && !isJson
	if params.Name == "" && asked.person {
		params.FirstWords = asked.prompt
	}
	dialCtx, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	client, err := self.connectDaemon(dialCtx, self.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err == nil {
		defer client.Close()
		err = client.Call(ctx, sidecar.HarnessDaemonMethodAgent, params, asked.person || asked.attended, agent)
	}
	if ctx.Err() != nil {
		return urHarnessInterrupted("")
	}
	if err != nil {
		return self.orNoModel(ctx, params, err)
	}
	local := &urHarnessLocalHost{cli: self, network: params.Network, agent: agent.Agent, asked: asked, planFirst: planFirst}
	run := newUrHarnessPromptRun(self, view, local, asked, isJson)
	if asked.attended {
		if run.tty, err = self.openTty(); err != nil {
			return err
		}
		defer run.tty.Close()
	}
	run.openRenderer(params.Network)
	defer func() {
		view.renderer = nil
		view.tellNotesNotStored()
	}()
	if self.stderrIsTerminal() {
		view.notice(agent.Name + " on " + agent.Model)
	}
	view.tellTunedEnd()
	if err := run.send(ctx); err != nil {
		return err
	}
	pollCtx, stopPolls := context.WithCancel(ctx)
	defer stopPolls()
	polls := make(chan urHarnessPromptPoll)
	go run.poll(pollCtx, client, polls)
	return run.follow(ctx, polls, nil, nil)
}

// This computer's Harness, through its daemon.
type urHarnessLocalHost struct {
	cli       *urCli
	network   string
	agent     string
	asked     *urHarnessAsked
	planFirst bool
}

func (self *urHarnessLocalHost) prompt(ctx context.Context) (uint64, error) {
	text := self.asked.prompt
	if self.planFirst && !strings.HasPrefix(text, "/plan ") {
		text = "/plan " + text
	}
	params := &sidecar.HarnessPromptParams{Network: self.network, Agent: self.agent, Text: text, Material: self.asked.material, Mode: sidecar.HarnessPromptModePrompt}
	reply := &sidecar.HarnessPromptReply{}
	err := self.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodPrompt, params, self.asked.person, reply)
	if err == nil && reply.Untrusted && self.asked.person {
		// a harness's process asked, so nobody at the terminal answers for it
		self.asked.person, self.asked.attended = false, false
	}
	return reply.After, err
}

func (self *urHarnessLocalHost) stop(ctx context.Context) error {
	params := &sidecar.HarnessPromptParams{Network: self.network, Agent: self.agent, Mode: sidecar.HarnessPromptModeAbort}
	return self.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodPrompt, params, self.asked.person || self.asked.attended, nil)
}

func (self *urHarnessLocalHost) respond(ctx context.Context, response *sidecar.HarnessUiResponse) error {
	params := &sidecar.HarnessRespondUiParams{Network: self.network, Agent: self.agent, Response: response}
	return self.cli.callDaemon(ctx, sidecar.HarnessDaemonMethodRespondUi, params, true, nil)
}

// Sends the prompt. A session that still works on another is left alone.
func (self *urHarnessPromptRun) send(ctx context.Context) error {
	after, err := self.host.prompt(ctx)
	switch {
	case ctx.Err() != nil:
		// it may have started all the same
		return self.interrupted(ctx)
	case err != nil && strings.Contains(err.Error(), sidecar.ErrHarnessAgentRunning.Error()):
		return fmt.Errorf("%s still works on something else, so nothing was asked. %s shows it", self.view.agent.Name, self.goOn)
	case err != nil:
		return err
	}
	self.after = after
	self.view.person = self.asked.attended
	return nil
}

// Long-polls the events that come after the prompt, until the run closes or ctx ends.
func (self *urHarnessPromptRun) poll(ctx context.Context, client *sidecar.DaemonClient, polls chan<- urHarnessPromptPoll) {
	params := &sidecar.HarnessEventsParams{Network: self.view.network, Agent: self.view.agent.Agent, After: self.after,
		WaitMs: self.cli.settings.HarnessEventsWait.Milliseconds()}
	confirmed := self.view.person
	for ctx.Err() == nil {
		reply := &sidecar.HarnessEventsReply{}
		callCtx, cancel := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
		err := client.Call(callCtx, sidecar.HarnessDaemonMethodEvents, params, confirmed, reply)
		cancel()
		select {
		case <-ctx.Done():
			return
		case polls <- urHarnessPromptPoll{reply: reply, err: err}:
		}
		if err != nil || reply.Closed {
			return
		}
		params.After = reply.Next
	}
}

// Follows the run to its end, asking the person what it asks. Its events come from polls, or are read at each tick.
func (self *urHarnessPromptRun) follow(ctx context.Context, polls <-chan urHarnessPromptPoll, tick <-chan time.Time, read func(ctx context.Context) error) error {
	for {
		self.ask(ctx)
		if isOver, err := self.over(ctx); isOver {
			return err
		}
		select {
		case <-ctx.Done():
			return self.interrupted(ctx)
		case poll := <-polls:
			if poll.err != nil {
				if ctx.Err() != nil {
					return self.interrupted(ctx)
				}
				return poll.err
			}
			if err := self.take(ctx, poll.reply); err != nil {
				return err
			}
		case <-tick:
			if err := read(ctx); err != nil {
				switch {
				case ctx.Err() != nil:
					return self.interrupted(ctx)
				case errors.Is(err, errUrHarnessRunClosed):
					return errUrHarnessClosedEarly
				}
				return err
			}
		case <-self.hungUp:
			return &urExitError{code: urExitWaitsForPerson, err: fmt.Errorf("waiting for your answer. %s asks again", self.goOn)}
		case line := <-self.lines:
			self.asking = false
			if err := self.answer(ctx, line); err != nil {
				self.view.notice(err.Error())
			}
		case approved := <-self.approved:
			self.asking = false
			if self.approvalId == approved.id {
				self.approvalId = sidecar.Id{}
				self.decided(approved)
			}
		case <-self.wake:
			self.wake = nil
			return self.last(ctx)
		}
	}
}

// Takes one answer of harness.events.
func (self *urHarnessPromptRun) take(ctx context.Context, reply *sidecar.HarnessEventsReply) error {
	if reply.Gap {
		self.view.notice(urHarnessGapNotice)
	}
	for _, raw := range reply.Events {
		event := &sidecar.HarnessEvent{}
		if err := json.Unmarshal(raw, event); err != nil {
			continue
		}
		self.event(ctx, raw, event)
	}
	for _, question := range reply.Questions {
		self.view.showQuestion(ctx, sidecar.NewHarnessQuestionEvent(question))
	}
	if err := self.view.waitsForPerson(); err != nil {
		return err
	}
	if reply.Closed && self.end == nil {
		return errUrHarnessClosedEarly
	}
	if len(reply.Events) == 0 && self.end == nil && !self.asked.attended && len(self.view.approvals) != 0 && len(self.parked) == 0 {
		// the run stands still on an approval that nobody here gives
		return self.waits(ctx)
	}
	return nil
}

// Takes one event of the agent's.
func (self *urHarnessPromptRun) event(ctx context.Context, raw json.RawMessage, event *sidecar.HarnessEvent) {
	if self.json {
		self.cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(raw), '\n'))
	}
	view := self.view
	view.followUnattended(event)
	decided := func() {
		if self.end != nil {
			self.wake = time.After(self.cli.settings.HarnessPrompt.WakeWait)
		}
	}
	switch event.Type {
	case sidecar.HarnessEventAgentStart:
		self.end, self.wake, self.said = nil, nil, ""
	case sidecar.HarnessEventMessageEnd:
		if message := event.Message(); message != nil && message.Role() == sidecar.HarnessPiRoleAssistant {
			self.said = message.Text()
		}
	case sidecar.HarnessEventAgentEnd:
		if self.cli.stderrIsTerminal() {
			view.showQuestionDecisions(event)
		}
		view.stateLock.Lock()
		view.notesNotStored = event.NotesNotStored()
		view.stateLock.Unlock()
	case sidecar.HarnessEventAgentSettled:
		end := &urHarnessPromptEnd{}
		event.Decode("stopReason", &end.reason)
		event.Decode("errorMessage", &end.message)
		self.end = end
		self.write()
	case sidecar.HarnessEventApprovalPending:
		var approvalId sidecar.Id
		view.trackApproval(event)
		if event.Decode("approvalId", &approvalId) && self.asked.attended && !slices.Contains(self.toAsk, approvalId) && self.left[approvalId] == "" {
			self.toAsk = append(self.toAsk, approvalId)
		}
	case sidecar.HarnessEventApprovalResolved:
		var approvalId sidecar.Id
		view.trackApproval(event)
		event.Decode("approvalId", &approvalId)
		self.toAsk = slices.DeleteFunc(self.toAsk, func(id sidecar.Id) bool { return id == approvalId })
		delete(self.left, approvalId)
		delete(self.given, approvalId)
		if self.approvalId == approvalId {
			// somebody decided it elsewhere while it was asked here
			self.approvalId = sidecar.Id{}
		}
		decided()
	case sidecar.HarnessEventCallParked:
		if call := event.ParkedCall(); call != nil {
			self.parked[call.Id] = call
			if call.Need == sidecar.HarnessNeedPrivateInput && self.asked.attended {
				view.notice("Your agent asks for a value that only you type. In another terminal: ur secrets answer")
			}
		}
	case sidecar.HarnessEventCallResumed:
		if call := event.ParkedCall(); call != nil && call.Outcome != sidecar.HarnessParkedChanged {
			delete(self.parked, call.Id)
			decided()
		}
	case sidecar.HarnessEventQuestion, sidecar.HarnessEventQuestionAnswered:
		view.showQuestion(ctx, event)
	case sidecar.HarnessEventUiRequest, sidecar.HarnessEventUiResponse:
		if self.asked.attended {
			view.renderer.Render(ctx, event)
		}
	}
	if self.cli.stderrIsTerminal() && slices.Contains(urHarnessPromptShown, event.Type) {
		view.renderer.Render(ctx, event)
	}
}

// Writes what the agent said as its turn ended. A turn that failed has said nothing yet.
func (self *urHarnessPromptRun) write() {
	text := strings.TrimRight(sidecar.HarnessSanitize(self.said), "\n")
	if self.json || text == "" || self.end.reason != sidecar.HarnessStopEnded && self.end.reason != sidecar.HarnessStopPlanPending {
		return
	}
	if self.isWritten {
		text = "\n" + text
	}
	self.isWritten = true
	fmt.Fprintln(self.cli.stdout, text)
}

// Asks the person the next thing that the run asks, one at a time.
func (self *urHarnessPromptRun) ask(ctx context.Context) {
	if self.asking || !self.asked.attended {
		return
	}
	dialog := self.view.renderer.Dialog()
	switch {
	case dialog != nil || self.view.questions.waiting():
		self.asking, self.dialogId = true, ""
		if !self.view.questions.waiting() {
			self.dialogId = dialog.Id
		}
		go func() {
			read := self.view.questions.beginRead()
			text, err := self.tty.readLine()
			question := self.view.questions.endRead(read)
			if err != nil {
				self.hungUp <- err
				return
			}
			self.lines <- urHarnessInputLine{text: text, question: question}
		}()
	case len(self.toAsk) != 0:
		id := self.toAsk[0]
		self.toAsk = self.toAsk[1:]
		self.asking, self.approvalId = true, id
		// a copy: what it waits on is its own, beside this run's calls
		cli := *self.cli
		go func() {
			where, err := urApproveInPlace(ctx, &cli, id, nil)
			self.approved <- urHarnessApproved{id: id, where: where, err: err}
		}()
	}
}

// Takes how asking for an approval ended.
func (self *urHarnessPromptRun) decided(approved urHarnessApproved) {
	switch {
	case approved.where != "":
		self.left[approved.id] = approved.where
		self.view.notice("Waiting for approval: " + approved.where)
	case approved.err != nil:
		self.left[approved.id] = "ur approve " + approved.id.String()
	case self.view.approval(urHarnessApprovalSubject+approved.id.String()) != nil:
		self.given[approved.id] = true
	}
}

// Whether the agent rests only until the run takes up what was decided.
func (self *urHarnessPromptRun) resumes() bool {
	if len(self.given) != 0 {
		return true
	}
	for _, call := range self.parked {
		if call.ApprovalId != (sidecar.Id{}) && self.view.approval(urHarnessApprovalSubject+call.ApprovalId.String()) == nil {
			return true
		}
	}
	return false
}

// Hands the person's line to what it was asked for.
func (self *urHarnessPromptRun) answer(ctx context.Context, line urHarnessInputLine) error {
	if handled, err := self.view.answerQuestionLine(ctx, line); handled {
		return err
	}
	dialog := self.view.renderer.Dialog()
	if dialog == nil || dialog.Id != self.dialogId {
		return errors.New("That question already ended.")
	}
	answer := self.view.renderer.Answer(ctx, line.text, self.view.acker)
	if answer == nil || answer.Response == nil {
		return nil
	}
	self.view.confirmSettings(ctx, dialog, answer.Response)
	return self.host.respond(ctx, answer.Response)
}

// Whether nothing of the prompt goes on, and how it ended.
func (self *urHarnessPromptRun) over(ctx context.Context) (bool, error) {
	if self.end == nil || self.approvalId != (sidecar.Id{}) {
		return false, nil
	}
	if self.wake == nil && self.resumes() {
		self.wake = time.After(self.cli.settings.HarnessPrompt.WakeWait)
	}
	if self.wake != nil {
		return false, nil
	}
	return true, self.last(ctx)
}

// How the prompt ended, once the agent rests.
func (self *urHarnessPromptRun) last(ctx context.Context) error {
	switch {
	case self.end == nil:
		return nil
	case self.end.reason == sidecar.HarnessStopPlanPending, self.end.reason == sidecar.HarnessStopDisclosureRequired:
		return self.waits(ctx)
	case self.end.reason != "" && self.end.reason != sidecar.HarnessStopEnded:
		return fmt.Errorf("the work stopped before it was done: %s. %s goes on from there", self.end.text(), self.goOn)
	case len(self.parked) != 0 || len(self.view.approvals) != 0:
		return self.waits(ctx)
	}
	if self.cli.stderrIsTerminal() {
		self.view.notice(self.goOn + " goes on from here")
	}
	return nil
}

// Why a turn ended, for a person.
func (self *urHarnessPromptEnd) text() string {
	if self.message != "" {
		return strings.TrimRight(self.message, ". ")
	}
	switch self.reason {
	case sidecar.HarnessStopAborted:
		return "somebody stopped it"
	case sidecar.HarnessStopMaxTurns:
		return "it took as many steps as one prompt may"
	case sidecar.HarnessStopLoop, sidecar.HarnessStopNoProgress:
		return "it made no progress"
	case sidecar.HarnessStopCheckFailed:
		return "its own check of the result failed"
	}
	return self.reason
}

// What waits for the person, and the command that each is given with.
func (self *urHarnessPromptRun) waits(ctx context.Context) error {
	waiting := []string{}
	named := map[sidecar.Id]bool{}
	approve := func(id sidecar.Id, what string) {
		if id == (sidecar.Id{}) || named[id] {
			return
		}
		named[id] = true
		where := self.left[id]
		if where == "" {
			where = urApproveWhere(ctx, self.cli, id)
		}
		waiting = append(waiting, what+": "+where)
	}
	for _, approval := range self.view.approvals {
		first, _, _ := strings.Cut(strings.TrimSpace(approval.text), "\n")
		if first == "" {
			first = approval.kind
		}
		approve(approval.id, sidecar.HarnessSanitizeLine(first))
	}
	for _, id := range self.parkedIds() {
		call := self.parked[id]
		switch {
		case call.ApprovalId != (sidecar.Id{}):
			approve(call.ApprovalId, sidecar.HarnessSanitizeLine(call.WaitingOn))
		case call.Need == sidecar.HarnessNeedPrivateInput:
			waiting = append(waiting, "a value that only you type: ur secrets answer")
		default:
			waiting = append(waiting, sidecar.HarnessSanitizeLine(call.WaitingOn))
		}
	}
	if self.end != nil {
		switch self.end.reason {
		case sidecar.HarnessStopPlanPending:
			waiting = append(waiting, "your word on its plan")
		case sidecar.HarnessStopDisclosureRequired:
			waiting = append(waiting, "your yes to who can read your work: ur models tiers accept")
		}
	}
	return &urExitError{code: urExitWaitsForPerson, err: fmt.Errorf("waiting for you: %s. Then go on with %s", strings.Join(waiting, "; "), self.goOn)}
}

// The ids of the calls that wait, the first to wait first.
func (self *urHarnessPromptRun) parkedIds() []sidecar.Id {
	ids := []sidecar.Id{}
	for id := range self.parked {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a sidecar.Id, b sidecar.Id) int { return strings.Compare(a.String(), b.String()) })
	return ids
}

// Ctrl-C: stops the run that this command started, and says how to go on.
func (self *urHarnessPromptRun) interrupted(ctx context.Context) error {
	if self.end == nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.cli.settings.CallTimeout)
		defer cancel()
		if err := self.host.stop(stopCtx); err != nil {
			return urHarnessInterrupted(fmt.Sprintf("left, and your agent works on, since it couldn't be stopped from here: %s. %s shows it", err, self.goOn))
		}
	}
	return urHarnessInterrupted("stopped. To go on: " + self.goOn + ` "<prompt>"`)
}
