// ur harness (DESIGN-COMPUTE §7.11, §15.1, R-HARN-1, R-HARN-2, D-HARN-10): a view of the daemon's Harness in the
// terminal, through the daemon's harness methods (the root's harness_daemon.go, appended to the daemon's with
// urDaemonMethodExtensions), so a run started here stays open after its terminal closes, and /close closes it:
//
//	ur harness [--agent=<name>] [--model=<name>] [--run-budget=<usd>] [--plain | --json] [--network=<net>]
//	    an agent of the daemon's Harness: the open one registered as <name>, else a new one on <model>, or on this
//	    device's recommended local model where none is named; its events rendered as terminal text (§7.11's renderer,
//	    the root's harness_render_terminal.go), or with --json printed raw, one a line. --run-budget caps a new
//	    agent's run in USD to the cent (the root's harness_run_budget.go); an open agent keeps its own
//	ur harness (--enclave=<name> | --device=<device>) [--agent=<name>] [--model=<name>] [--plain | --json] [--network=<net>]
//	    an attached remote session, which runUrHarnessAttach runs (HARN-M14-03): an open agent there, or a new one
//	    where the host has none, or none of that name
//	ur harness [-c] <prompt>, and ur harness < <file>
//	    one prompt, run and answered (cmd_harness_prompt.go)
//	ur harness <subcommand> ...
//	    each subcommand (rpc, ls, serve, show, runs, continue, export) from its own cmd_harness_<name>.go, which
//	    registers it with registerUrHarnessSubcommand at init, as registerUrCommand does for commands
//
// The person's input is read from /dev/tty, never stdin, and each call that carries it is confirmed, so the daemon takes
// it as the person's where no harness process is among this process's ancestors and as an unknown run's otherwise,
// which taints the run it reaches (§7.10's origin); with no terminal, lines come from stdin, unconfirmed: an unknown
// run's. A line is a prompt while the agent is idle and a steer while it runs; /follow <text> queues a follow-up,
// /abort ends the turn, /model <name> shows what changing the model costs the run's cache and /model <name> again
// changes it at the next call (DESIGN-SECOND-PASS.md entry 25 §50.6), /compact [focus] replaces the idle agent's earlier
// turns with a summary that keeps the focus in view (DESIGN-UI Q-UI-37), for as long as its model works and until /abort,
// the prompts typed meanwhile answered after it, /close ends the run, and /quit or the end of input leaves the view, the
// run open. /work earlier reads a page of the run's previous goals. After a mail_summary card
// (§23.4's Seen row), /read marks the messages the summary cites read, and no other: the person's own act through the
// daemon's mail.flags, sent confirmed (sidecar.HarnessMailMarkRead), never an agent's tool; a view whose input is not
// the person's marks nothing.
// While a dialog waits, the next line answers it (HarnessTerminalRenderer.Answer):
// a disclosure's "I understand" goes through CTRUST's acknowledgment (urHarnessDisclosureEntry), never as a reply to
// the model. With --json, stdout holds the events alone and the view's own lines go to stderr; such a view answers no
// dialog, which the person answers in another view or the app.

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur harness's own forms.
const urHarnessUsage = "  ur harness [--task=<type>] [--plan] [--agent=<name>] [--model=<name>] [--run-budget=<usd>] [--plain | --json] [--network=<net>]\n" +
	"  ur harness (--enclave=<name> | --device=<device>) [--agent=<name>] [--model=<name>] [--plain | --json] [--network=<net>]"

var (
	// The run the view watched closed: the view ends without an error.
	errUrHarnessRunClosed = errors.New("the run is closed")
)

// A subcommand of ur harness, registered from its own cmd_harness_<name>.go.
type urHarnessSubcommand struct {
	// The word after harness that selects it.
	name string
	// Its docopt usage lines, each starting "  ur harness <name>".
	usage string
	// Runs it with what docopt parsed.
	run func(ctx context.Context, cli *urCli, options docopt.Opts) error
}

// Every subcommand, by name. Written only by registerUrHarnessSubcommand, at init.
var urHarnessSubcommands = map[string]*urHarnessSubcommand{}

// Adds a subcommand, its usage lines joining ur harness's whichever file's init runs first. A second subcommand of one
// name, or usage lines that do not name it, is a programming error, found at start.
func registerUrHarnessSubcommand(subcommand *urHarnessSubcommand) {
	if subcommand == nil || subcommand.name == "" || subcommand.run == nil || urHarnessSubcommands[subcommand.name] != nil {
		panic(fmt.Sprintf("ur harness subcommand %q registered twice or without a run", subcommand.name))
	}
	for _, line := range strings.Split(subcommand.usage, "\n") {
		if !strings.HasPrefix(line, "  ur harness "+subcommand.name) {
			panic(fmt.Sprintf("ur harness subcommand %q has a usage line not its own: %q", subcommand.name, line))
		}
	}
	urHarnessSubcommands[subcommand.name] = subcommand
	if command := urCommands["harness"]; command != nil {
		command.usage = urHarnessUsageLines()
	}
}

// ur harness's usage: its own forms, then each subcommand's, by name.
func urHarnessUsageLines() string {
	lines := []string{urHarnessUsage, urHarnessPromptUsage}
	names := []string{}
	for name := range urHarnessSubcommands {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		lines = append(lines, urHarnessSubcommands[name].usage)
	}
	return strings.Join(lines, "\n")
}

// The signed policy's disclosure texts and the person's acknowledgment that ur harness's disclosure prompts use, for
// network: CTRUST's registry and its /dev/tty acknowledgment (§2.8), which its own cli file sets. Nil, a disclosure
// prompt says its text is not available here, and a line can only decline it.
var urHarnessDisclosureEntry func(cli *urCli, network string) (sidecar.HarnessDisclosureTexts, sidecar.HarnessDisclosureAcker)

// Registers ur harness, and the daemon's harness methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "harness",
		usage:   urHarnessUsageLines(),
		summary: "talk to an agent and watch it work, or give it one prompt and get the answer",
		run:     runUrHarness,
		refuses: refuseUrHarnessWords,
		arrange: arrangeUrHarnessWords,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessMethods)
}

// The daemon's harness methods, each over the network's Sidecar.
func urHarnessMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if running, ok := target.(*urDaemonNetwork); ok && running.daemon != nil {
		return running.daemon.HarnessMethods()
	}
	if hosted, ok := target.(interface {
		hosted() []sidecar.DaemonNetwork
	}); ok {
		return sidecar.HarnessDaemonMethods(hosted.hosted)
	}
	return sidecar.HarnessDaemonMethods()
}

// ur harness: a subcommand where docopt matched one, an attached session with --enclave or --device, else the view.
func runUrHarness(ctx context.Context, cli *urCli, options docopt.Opts) error {
	for name, subcommand := range urHarnessSubcommands {
		if on, _ := options.Bool(name); on {
			return subcommand.run(ctx, cli, options)
		}
	}
	device, err := urHarnessDeviceSelector(options)
	if err != nil {
		return err
	}
	asked, err := cli.harnessAsked(ctx, options)
	if err != nil {
		return err
	}
	if enclave, _ := options.String("--enclave"); enclave != "" || device != "" {
		return attachUrHarness(ctx, cli, options, asked)
	}
	network, _ := options.String("--network")
	name, _ := options.String("--agent")
	model, _ := options.String("--model")
	task, _ := options.String("--task")
	combination, err := cli.harnessCombination(ctx, network, task, model)
	if err != nil {
		return err
	}
	runBudget, _ := options.String("--run-budget")
	planFirst, _ := options.Bool("--plan")
	if err := cli.harnessRecordVault(ctx, network); err != nil {
		return err
	}
	jsonOut, _ := options.Bool("--json")
	if asked != nil {
		params := &sidecar.HarnessAgentParams{Network: network, Name: name, Task: task, Model: model, RunBudgetUsd: runBudget, Folder: urHarnessFolder()}
		combination.apply(params)
		return cli.runHarnessPrompt(ctx, params, asked, planFirst, jsonOut)
	}
	plain, _ := options.Bool("--plain")
	// the full-screen console names no run budget, so a budgeted agent opens in the line view
	if !plain && !jsonOut && runBudget == "" {
		if handled, err := cli.tryHarnessConsole(ctx, urHarnessConsoleArgs{network: network, agentName: name, modelName: model, task: task, planFirst: planFirst, combination: combination}); handled {
			return err
		}
	}

	// the person's input comes from /dev/tty; with none, lines come from stdin, an unknown run's
	view := &urHarnessView{planFirst: planFirst, cli: cli, network: network, json: jsonOut, settled: make(chan struct{}, 1), held: make(chan struct{}, 1)}
	tty, err := cli.openTty()
	if err == nil {
		defer tty.Close()
		view.person = true
		view.input = tty.readLine
	} else {
		reader := bufio.NewReader(cli.stdin)
		view.input = func() (string, error) {
			line, err := reader.ReadString('\n')
			if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
				return "", err
			}
			return strings.TrimRight(line, "\r\n"), nil
		}
	}
	agent := &sidecar.HarnessAgentReply{}
	params := &sidecar.HarnessAgentParams{
		Network: network, Name: name, Task: task, Model: model, Watch: view.person, RunBudgetUsd: runBudget, Folder: urHarnessFolder(),
		TellTunedEnd: view.person && !jsonOut,
	}
	combination.apply(params)
	client, err := view.openEventSession(ctx, params, agent)
	if err != nil {
		return cli.orNoModel(ctx, params, err)
	}
	defer client.Close()
	view.agent = agent
	view.running = agent.Running
	if !jsonOut {
		var texts sidecar.HarnessDisclosureTexts
		if urHarnessDisclosureEntry != nil {
			texts, view.acker = urHarnessDisclosureEntry(cli, network)
		}
		view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{
			Out:         cli.stdout,
			Styled:      cli.stdoutIsTerminal(),
			Disclosures: texts,
		})
		if view.person {
			view.work = newUrHarnessWorkView(agent.Agent, agent.Run)
		}
	}
	view.notice(fmt.Sprintf("%s on %s, run %s. Type to prompt; /help lists the commands.", agent.Name, agent.Model, agent.Run))
	view.tellTunedEnd()
	if !view.person {
		view.notice("no terminal: lines are read from stdin, as an unknown run's, which taints the run")
	}
	defer view.tellNotesNotStored()
	return view.run(ctx, client)
}

// Says on stderr, as the view ends, that notes of the run aren't in the person's memory (decision 1189), where no terminal
// showed the renderer's note of it. The exit code says nothing of it.
func (self *urHarnessView) tellNotesNotStored() {
	if self.renderer != nil && self.cli.stdoutIsTerminal() {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.notesNotStored != nil {
		fmt.Fprintln(self.cli.stderr, "ur: "+self.notesNotStored.Text())
	}
}

// The folder ur runs in, whose open threads a new session starts with (§36.14); "" where it cannot be read.
func urHarnessFolder() string {
	folder, err := os.Getwd()
	if err != nil {
		return ""
	}
	return folder
}

// One view of an agent: its input, its renderer or raw output, and what it tracks of the run.
type urHarnessView struct {
	planFirst bool
	cli       *urCli
	network   string
	agent     *sidecar.HarnessAgentReply
	json      bool
	// input read from /dev/tty, so its calls carry the person's confirmation
	person bool
	input  func() (string, error)
	// nil with --json
	renderer *sidecar.HarnessTerminalRenderer
	acker    sidecar.HarnessDisclosureAcker
	// The agent and run IDs are fixed. The events goroutine owns the projection.
	work *urHarnessWorkView
	// Person answers and event snapshots share the terminal question view.
	questions urHarnessQuestionView
	// The run's approvals that wait. The goroutine that reads the events owns them.
	approvals []urHarnessWaitingApproval
	// takes one token at each agent_settled the view reads
	settled chan struct{}
	// takes one token once a view with no person reads that the run waits for one
	held chan struct{}
	// Hears the end of the summary that /compact asked for, nil while none works. The loop that handles the lines owns it.
	compacted chan error

	stateLock sync.Mutex
	// whether the agent runs a prompt now, from its agent_start and agent_settled
	running bool
	// whether this view sent a prompt, and the seq its last one started after
	prompted      bool
	promptedAfter uint64
	// the seq of the last agent_settled the view read
	settledSeq uint64
	// the last mail summary card this view showed that cites a message, which /read marks
	mailSummary *sidecar.HarnessMailSummary
	// the model whose switch this view showed the cost of, which /model of it again takes
	pendingModel string
	// what the last prompt's end left out of the person's memory, nil for nothing
	notesNotStored *sidecar.HarnessNotesNotStored
	// the question that nobody watching the run can answer, nil for none
	unattended *sidecar.HarnessUiRequest
}

// /model's switch (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-29): the first /model of a name shows what the switch
// costs the run's cache and changes nothing; /model of the same name again takes it at the next call.
func (self *urHarnessView) switchModel(ctx context.Context, agentId string, model string) error {
	confirm := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		confirm := model != "" && self.pendingModel == model
		self.pendingModel = ""
		return confirm
	}()
	params := &sidecar.HarnessModelSwitchParams{Network: self.network, Agent: agentId, Model: model, Confirm: confirm}
	reply := &sidecar.HarnessModelSwitchReply{}
	if err := self.call(ctx, sidecar.HarnessDaemonMethodModelSwitch, params, reply); err != nil {
		return err
	}
	if reply.Switched {
		self.notice(fmt.Sprintf("The model changes to %s at the next call.", model))
		return nil
	}
	if reply.Cost == nil {
		return fmt.Errorf("the daemon did not say what switching to %s costs", model)
	}
	self.stateLock.Lock()
	self.pendingModel = model
	self.stateLock.Unlock()
	self.notice(reply.Cost.Text() + " Type /model " + model + " again to switch.")
	return nil
}

// Tells the person something: on the terminal through the renderer, or with --json on stderr, so stdout holds events.
func (self *urHarnessView) notice(text string) {
	if self.renderer != nil {
		self.renderer.Notice(text)
		return
	}
	fmt.Fprintln(self.cli.stderr, sidecar.HarnessSanitize(text))
}

// Says that the person's own settings for the model ended, where the agent's opening told so.
func (self *urHarnessView) tellTunedEnd() {
	if text := urTunedEndText(self.agent.TunedEnd); text != "" {
		self.notice(text)
	}
}

// Calls a harness method, the person's confirmation on it where the view's input is the person's.
func (self *urHarnessView) call(ctx context.Context, method string, params any, result any) error {
	return self.cli.callDaemon(ctx, method, params, self.person, result)
}

// Runs the view until the run closes, the person leaves, or the daemon goes: events on one goroutine, input on another,
// each line handled here in order.
func (self *urHarnessView) run(ctx context.Context, client *sidecar.DaemonClient) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	self.questions.ready = make(chan struct{}, 1)
	// Print the first status with the welcome before any run events. Even an immediate
	// result followed by /quit gets the same transcript on every line-renderer route.
	threadFeed := self.threadFeed(ctx)
	if threadFeed != nil {
		if left, ok := <-threadFeed; ok {
			self.notice(urHarnessThreadBadge(left, false))
		}
	}
	humanFeed := self.humanFeed(ctx)
	var asked []*sidecar.DaemonHumanRequest
	eventsDone := make(chan error, 1)
	go func() {
		eventsDone <- self.events(ctx, client)
	}()
	lines := make(chan urHarnessInputLine)
	readNext := make(chan struct{}, 1)
	inputDone := make(chan error, 1)
	go func() {
		for {
			read := self.questions.beginRead()
			line, err := self.input()
			question := self.questions.endRead(read)
			if err != nil {
				inputDone <- err
				return
			}
			select {
			case lines <- urHarnessInputLine{text: line, question: question}:
			case <-ctx.Done():
				return
			}
			// Only /redact borrows the terminal for a private read.
			// Ordinary lines must begin the next read while the current
			// question is still displayed, even if its reply is pending.
			if _, private := urHarnessRedactCommand(line); private {
				select {
				case <-readNext:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	ended := func(err error) error {
		if errors.Is(err, errUrHarnessRunClosed) {
			self.notice("the run is closed")
			return nil
		}
		return err
	}
	for {
		select {
		case left, ok := <-threadFeed:
			if !ok {
				threadFeed = nil
				continue
			}
			self.notice(urHarnessThreadBadge(left, false))
		case waiting, ok := <-humanFeed:
			if !ok {
				humanFeed = nil
				continue
			}
			if waiting == nil {
				// the daemon doesn't answer: what it listed is asked for again only if it is new then
				continue
			}
			if urHumanAsksAnew(asked, waiting.Requests) {
				self.notice("An agent asks for private input. Answer it in another terminal: ur secrets answer")
			}
			asked = waiting.Requests
		case err := <-eventsDone:
			return ended(err)
		case <-self.held:
			if err := self.waitsForPerson(); err != nil {
				return err
			}
		case <-inputDone:
			// the end of input leaves the view, after the summary it asked for and the prompt it sent settles; the run
			// stays open in the daemon
			for self.compacted != nil {
				select {
				case err := <-self.compacted:
					self.endCompact(err)
				case err := <-eventsDone:
					return ended(err)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			for self.awaitingSettle() && !self.questions.waiting() {
				select {
				case <-self.settled:
				case <-self.questions.ready:
				case <-self.held:
					if err := self.waitsForPerson(); err != nil {
						return err
					}
				case err := <-eventsDone:
					return ended(err)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			self.notice(fmt.Sprintf("left the view; the run stays open (ur harness --agent=%s returns to it, /close ends it)", self.agent.Name))
			return nil
		case err := <-self.compacted:
			self.endCompact(err)
		case line := <-lines:
			closeReply := &sidecar.HarnessCloseReply{}
			action, err := self.line(ctx, line, closeReply)
			if _, private := urHarnessRedactCommand(line.text); private {
				readNext <- struct{}{}
			}
			if err != nil {
				self.notice(err.Error())
			}
			switch action {
			case urHarnessLeave:
				return nil
			case urHarnessDrainClose:
				finishClose := func(err error) error {
					self.work.accept(closeReply.Work, self.notice)
					return ended(err)
				}
				select {
				case err := <-eventsDone:
					return finishClose(err)
				default:
				}
				self.notice("Waiting for the final work update.")
				drain, cancelDrain := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
				defer cancelDrain()
				select {
				case err := <-eventsDone:
					return finishClose(err)
				case <-drain.Done():
					return drain.Err()
				}
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Ends a view with no person where the run holds a question for one: the view never answers it, and the run keeps it.
// Nil where somebody answered it since held took its token.
func (self *urHarnessView) waitsForPerson() error {
	self.stateLock.Lock()
	question := self.unattended
	self.stateLock.Unlock()
	if question == nil {
		return nil
	}
	message := question.Title + ". " + question.Message
	return &urExitError{code: urExitWaitsForPerson, err: fmt.Errorf(
		"stopped, waiting for a person: %s Answer it with ur harness --agent=%s in a terminal, or in the app; the run keeps its work and the question",
		sidecar.HarnessSanitize(message), self.agent.Name)}
}

// Follows the one question that nobody watching the run can answer, for a view with no person.
func (self *urHarnessView) followUnattended(event *sidecar.HarnessEvent) {
	if self.person || event.Enclave != "" || event.Agent != self.agent.Agent {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch event.Type {
	case sidecar.HarnessEventUiRequest:
		if request := event.UiRequest(); request != nil && request.Unattended {
			self.unattended = request
		}
	case sidecar.HarnessEventUiResponse:
		id := ""
		if event.Decode("id", &id); self.unattended != nil && self.unattended.Id == id {
			self.unattended = nil
		}
	}
}

// Whether the last prompt this view sent has not settled yet. The first poll replays the run's earlier turns, so only an
// agent_settled past the prompt's start is its own.
func (self *urHarnessView) awaitingSettle() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.prompted && self.settledSeq <= self.promptedAfter
}

// Long-polls the agent's events on a session of its own, which the daemon takes as the person's view while it lasts,
// rendering or printing each, until the run closes or ctx ends.
func (self *urHarnessView) events(ctx context.Context, client *sidecar.DaemonClient) error {
	waitMs := self.cli.settings.HarnessEventsWait.Milliseconds()
	after := uint64(0)
	for {
		reply := &sidecar.HarnessEventsReply{}
		params := &sidecar.HarnessEventsParams{Network: self.network, Agent: self.agent.Agent, After: after, WaitMs: waitMs}
		err := func() error {
			callCtx, cancel := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
			defer cancel()
			return client.Call(callCtx, sidecar.HarnessDaemonMethodEvents, params, self.person, reply)
		}()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		self.presentEvents(ctx, reply, after)
		after = reply.Next
		if reply.Closed {
			return errUrHarnessRunClosed
		}
	}
}

// What a view says where the run's host dropped events that the view never showed.
const urHarnessGapNotice = "(some of the run's events are no longer kept, so they are not shown)"

// Applies one poll to the line or console renderer on its owning goroutine.
func (self *urHarnessView) presentEvents(ctx context.Context, reply *sidecar.HarnessEventsReply, after uint64) {
	if self.work != nil {
		self.work.setActivity(reply.Activity, reply.Closed)
		self.work.setCounts(reply.RunActivity)
	}
	if reply.Gap {
		self.notice(urHarnessGapNotice)
		self.questions.clear(sidecar.Id{})
	}
	settledSeq := self.settledAt()
	for _, raw := range reply.Events {
		self.show(ctx, raw)
	}
	for _, question := range reply.Questions {
		self.showQuestion(ctx, sidecar.NewHarnessQuestionEvent(question))
	}
	if self.work != nil {
		if after == 0 || reply.Gap {
			self.work.accept(reply.Work, self.notice)
		}
		self.work.sampleEstimate(reply.WorkEstimate, self.notice)
		self.work.showStatus(self.notice)
		if settledSeq < self.settledAt() {
			self.work.showCounts(self.notice)
		}
	}
	if after == 0 || reply.Gap {
		// a dialog raised before this view read its event still asks; past the first poll the view reads its event,
		// and one answered meanwhile is not raised again
		for _, request := range reply.Pending {
			if !self.person && request.Unattended {
				self.stateLock.Lock()
				self.unattended = request
				self.stateLock.Unlock()
			}
			if self.renderer != nil {
				self.renderer.Render(ctx, sidecar.NewHarnessUiRequestEvent(request))
			}
		}
	}
	// after the whole poll, since it may hold the answer too
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unattended != nil {
		select {
		case self.held <- struct{}{}:
		default:
		}
	}
}

// The seq of the last prompt's end that this view has seen, 0 for none.
func (self *urHarnessView) settledAt() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settledSeq
}

// One event: printed raw with --json, rendered otherwise; agent_start and agent_settled tracked either way.
func (self *urHarnessView) show(ctx context.Context, raw json.RawMessage) {
	if self.json {
		self.cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(raw), '\n'))
	}
	event := &sidecar.HarnessEvent{}
	if err := json.Unmarshal(raw, event); err != nil {
		self.notice("(an event that does not read)")
		return
	}
	self.followUnattended(event)
	switch event.Type {
	case sidecar.HarnessEventWorkUpdate:
		if self.work != nil {
			self.work.event(event, self.notice)
		}
		return
	case sidecar.HarnessEventQuestion, sidecar.HarnessEventQuestionAnswered:
		self.showQuestion(ctx, event)
		return
	case sidecar.HarnessEventApprovalPending, sidecar.HarnessEventApprovalResolved:
		self.trackApproval(event)
	case sidecar.HarnessEventAgentEnd:
		self.showQuestionDecisions(event)
		self.showChangedFiles(event)
		if event.Enclave == "" {
			self.stateLock.Lock()
			self.notesNotStored = event.NotesNotStored()
			self.stateLock.Unlock()
		}
	case sidecar.HarnessEventCompactionEnd:
		self.stoppedCompact(event)
	case sidecar.HarnessEventAgentStart:
		self.stateLock.Lock()
		self.running = true
		self.stateLock.Unlock()
	case sidecar.HarnessEventAgentSettled:
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.running = false
			self.settledSeq = max(self.settledSeq, event.Seq)
		}()
		select {
		case self.settled <- struct{}{}:
		default:
		}
	}
	if self.renderer != nil {
		self.renderer.Render(ctx, event)
	}
	if summary := event.MailSummary(); summary != nil && 0 < len(summary.Cited) && self.renderer != nil && self.person {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.mailSummary = summary
		}()
		self.notice(fmt.Sprintf("/read marks the %d messages in the summary read; the others stay unread", len(summary.Cited)))
	}
}

// The person's "Mark these read" for the last summary card this view showed (see the file header).
func (self *urHarnessView) markRead(ctx context.Context) error {
	summary := func() *sidecar.HarnessMailSummary {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mailSummary
	}()
	if summary == nil {
		self.notice("no mail summary to mark read")
		return nil
	}
	err := sidecar.HarnessMailMarkRead(ctx, summary, self.person, func(ctx context.Context, refs []sidecar.MailMessageRef, flags *sidecar.MailInboxFlags) error {
		ids := []string{}
		for _, ref := range refs {
			ids = append(ids, ref.String())
		}
		params := &urMailFlagsParams{Network: self.network, Ids: ids, MailInboxFlags: *flags}
		return self.cli.callDaemon(ctx, urMethodMailFlags, params, true, nil)
	})
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.mailSummary == summary {
			self.mailSummary = nil
		}
	}()
	self.notice(fmt.Sprintf("marked %d messages read", len(summary.Cited)))
	return nil
}

// How handling the person's line affects the event view.
type urHarnessLineAction int

const (
	urHarnessContinue urHarnessLineAction = iota
	urHarnessLeave
	urHarnessDrainClose
)

// The same exact command reserves the terminal in the reader and the
// dispatcher. Keep the leading separator to distinguish a typed argument.
func urHarnessRedactCommand(line string) (string, bool) {
	value, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "/redact")
	return value, ok && (value == "" || value[0] == ' ' || value[0] == '\t')
}

// Handles a dialog answer, a view command, or a prompt or steer.
func (self *urHarnessView) line(ctx context.Context, input urHarnessInputLine, closeReply *sidecar.HarnessCloseReply) (urHarnessLineAction, error) {
	agentId := self.agent.Agent
	line := input.text
	// Never let a command be captured as a prompt or dialog answer.
	if value, private := urHarnessRedactCommand(line); private {
		if !self.person {
			return urHarnessContinue, sidecar.ErrHarnessPersonOnly
		}
		if value != "" {
			tty, err := self.cli.openTty()
			if err != nil {
				return urHarnessContinue, errUrNoTty
			}
			// Clear the line just echoed by the terminal, including any argument.
			urFileSurface(tty)
			fmt.Fprint(tty, "\x1b[1A\r\x1b[2K/redact\n")
			tty.Close()
			value = value[1:]
		}
		return urHarnessContinue, urRedact(ctx, self.cli, self.network, value)
	}
	if handled, err := self.answerQuestionLine(ctx, input); handled {
		return urHarnessContinue, err
	}
	if input.question == (sidecar.Id{}) && self.renderer != nil && self.renderer.Dialog() != nil {
		dialog := self.renderer.Dialog()
		answer := self.renderer.Answer(ctx, line, self.acker)
		if answer != nil && answer.Response != nil {
			self.confirmSettings(ctx, dialog, answer.Response)
			params := &sidecar.HarnessRespondUiParams{Network: self.network, Agent: agentId, Response: answer.Response}
			return urHarnessContinue, self.call(ctx, sidecar.HarnessDaemonMethodRespondUi, params, nil)
		}
		return urHarnessContinue, nil
	}
	trimmed := strings.TrimSpace(line)
	reply := &sidecar.HarnessPromptReply{}
	prompt := func(mode string, text string) error {
		if self.planFirst && mode == sidecar.HarnessPromptModePrompt && !strings.HasPrefix(text, "/plan ") {
			text = "/plan " + text
		}
		params := &sidecar.HarnessPromptParams{Network: self.network, Agent: agentId, Text: text, Mode: mode}
		return self.call(ctx, sidecar.HarnessDaemonMethodPrompt, params, reply)
	}
	if handled, text, err := self.runAct(ctx, agentId, trimmed); handled {
		if text != "" {
			self.notice("back with you: " + text)
		}
		return urHarnessContinue, err
	}
	switch {
	case trimmed == "":
		return urHarnessContinue, nil
	case trimmed == "/threads":
		review, err := self.threadRead(ctx, "")
		if err != nil {
			return urHarnessContinue, err
		}
		for _, text := range urThreadsLines(review, self.threadLeft(ctx)) {
			self.notice(text)
		}
		return urHarnessContinue, nil
	case trimmed == "/quit":
		return urHarnessLeave, nil
	case trimmed == "/help":
		help := "a line prompts the agent, or steers it while it works; /follow <text> queues a follow-up; " +
			"/cache-longer [auto|off] shows or changes provider retention. /compact [focus] replaces the earlier turns with a summary; /abort ends the turn or the summary; /model <name> shows what changing the model costs, and again changes it; /close ends the run; " +
			"/redact asks privately for text to mask; /quit leaves it open"
		if self.work != nil {
			help += "\n/work earlier [before] shows earlier goals"
		}
		if self.person {
			help += "\n/redact reads a string with echo off and asks once before redacting it"
			help += "\n/jobs lists the running jobs, /stop <job> stops one\n/queued lists the messages that wait, /back [message] takes one of yours back"
			help += "\n/threads shows open work and questions\n/read marks the last mail summary's messages read"
		}
		self.notice(help)
		return urHarnessContinue, nil
	case self.work != nil && (trimmed == "/work earlier" || strings.HasPrefix(trimmed, "/work earlier ")):
		return urHarnessContinue, self.earlierWork(ctx, strings.TrimSpace(strings.TrimPrefix(trimmed, "/work earlier")))
	case trimmed == "/close":
		params := &sidecar.HarnessCloseParams{Network: self.network, Agent: agentId}
		wire := &urHarnessCloseReply{}
		var result any
		if self.work != nil {
			result = wire
		}
		if err := self.call(ctx, sidecar.HarnessDaemonMethodClose, params, result); err != nil {
			return urHarnessContinue, err
		}
		if self.work != nil && wire.WorkRunId == self.work.runId {
			*closeReply = sidecar.HarnessCloseReply{WorkRunId: wire.WorkRunId, Work: wire.finalWork()}
			return urHarnessDrainClose, nil
		}
		return urHarnessLeave, nil
	case trimmed == "/compact" || strings.HasPrefix(trimmed, "/compact "):
		return urHarnessContinue, self.compact(ctx, agentId, strings.TrimSpace(strings.TrimPrefix(trimmed, "/compact")))
	case trimmed == "/cache-longer" || strings.HasPrefix(trimmed, "/cache-longer "):
		return urHarnessContinue, self.cacheLonger(ctx, strings.TrimSpace(strings.TrimPrefix(trimmed, "/cache-longer")))
	case trimmed == "/read":
		return urHarnessContinue, self.markRead(ctx)
	case trimmed == "/abort":
		return urHarnessContinue, prompt(sidecar.HarnessPromptModeAbort, "")
	case strings.HasPrefix(trimmed, "/model "):
		return urHarnessContinue, self.switchModel(ctx, agentId, strings.TrimSpace(trimmed[len("/model "):]))
	case strings.HasPrefix(trimmed, "/follow "):
		return urHarnessContinue, prompt(sidecar.HarnessPromptModeFollowUp, strings.TrimSpace(trimmed[len("/follow "):]))
	case strings.HasPrefix(trimmed, "/"):
		return urHarnessContinue, fmt.Errorf("no command %s: /help lists them", strings.Fields(trimmed)[0])
	}
	// The daemon says whether the agent runs, not what this view read last: its first poll replays the run's earlier
	// turns, and a line that steered an idle agent would wait for a turn nobody starts.
	err := prompt(sidecar.HarnessPromptModePrompt, line)
	if err != nil && strings.Contains(err.Error(), sidecar.ErrHarnessAgentRunning.Error()) {
		return urHarnessContinue, prompt(sidecar.HarnessPromptModeSteer, line)
	}
	if err == nil {
		// a run that settled before this answer counts: its agent_settled is past After
		self.stateLock.Lock()
		self.prompted, self.promptedAfter = true, reply.After
		self.stateLock.Unlock()
	}
	return urHarnessContinue, err
}
