//go:build darwin || linux

// Binds one foreground terminal to one attended Harness event session.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"

	"golang.org/x/sys/unix"
)

// The local guard checks the active controlling terminal and foreground group on both descriptors.
// Accept a shell's canonical echoing display, declining nested raw displays and dumb terminals.
func (self *urCli) liveHarnessConsole() *urHarnessConsole {
	owner := func(ctx context.Context, input, output *os.File) bool {
		state, err := unix.IoctlGetTermios(int(input.Fd()), urHarnessConsoleReadTermios)
		return err == nil && state.Lflag&unix.ICANON != 0 && state.Lflag&unix.ECHO != 0 && self.getenv("TERM") != "dumb"
	}
	return self.fileConsole(newUrHarnessConsoleLocal(owner, self.runHarnessConsole))
}

// Only the poll worker touches the watched connection while attached. Display state stays on the main loop.
type urHarnessConsolePoll struct {
	after uint64
	// The person redacted a value: this reply starts the run again from its oldest kept event.
	redraw bool
	reply  *sidecar.HarnessEventsReply
	err    error
}

// Fetch events until cancellation or the end of the run. Never let a blocked send outlive the view.
func (self *urHarnessView) pollConsole(ctx context.Context, client *sidecar.DaemonClient, polls chan<- urHarnessConsolePoll) {
	defer close(polls)
	params := &sidecar.HarnessEventsParams{Network: self.network, Agent: self.agent.Agent, WaitMs: self.cli.settings.HarnessEventsWait.Milliseconds()}
	redrawn, redraw := uint64(0), false
	for ctx.Err() == nil {
		reply := &sidecar.HarnessEventsReply{}
		callCtx, cancel := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
		err := client.Call(callCtx, sidecar.HarnessDaemonMethodEvents, params, self.person, reply)
		cancel()
		if err == nil {
			// what came before a redaction shows the text as it was, so read the masked events from their start instead
			if redacted := urHarnessTakeRedactions(reply); redrawn < redacted {
				redrawn, redraw, params.After = redacted, true, 0
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case polls <- urHarnessConsolePoll{after: params.After, redraw: redraw, reply: reply, err: err}:
		}
		if err != nil || reply.Closed {
			return
		}
		redraw, params.After = false, reply.Next
	}
}

// Takes the redaction events out of a reply, since a console draws none, and answers the last one's seq.
func urHarnessTakeRedactions(reply *sidecar.HarnessEventsReply) uint64 {
	last := uint64(0)
	reply.Events = slices.DeleteFunc(reply.Events, func(raw json.RawMessage) bool {
		event := &sidecar.HarnessEvent{}
		if json.Unmarshal(raw, event) != nil || event.Type != sidecar.HarnessEventRedaction {
			return false
		}
		last = max(last, event.Seq)
		return true
	})
	return last
}

// Drops all this console drew of the run, its own scrollback and what it read of earlier prompts with it, before the
// masked events draw it again. A list of those prompts that is open is read again and stays open: the person's next key
// is meant for it, and on the prompt an Enter would send what is written there. The terminal's scrollback is the
// person's: nothing here clears it.
func (self *urHarnessLiveScreen) redrawRun(ctx context.Context) {
	clear(self.transcript.data[:cap(self.transcript.data)])
	self.transcript.data, self.transcript.discarded = self.transcript.data[:0], 0
	self.scrollback = urHarnessConsoleScrollback{}
	view, input := self.view, &self.input
	if self.newRenderer != nil {
		view.renderer = self.newRenderer()
		view.tellTunedEnd()
	}
	if view.work != nil {
		view.work = newUrHarnessWorkView(view.agent.Agent, view.agent.Run)
	}
	view.questions.clear(sidecar.Id{})
	view.approvals = nil
	input.history = nil
	input.search = urHarnessConsoleSearchResults{}
	input.query = ""
	if input.focus != urHarnessFocusHistory && input.focus != urHarnessFocusSearch {
		return
	}
	self.readHistory(ctx)
	if len(input.history) == 0 {
		input.prompt()
		return
	}
	input.search.rows = slices.Clone(input.history)
	if urHarnessConsoleChoiceIndex(input.history, input.selection) < 0 {
		input.selection = input.history[0].id
	}
}

// A terminal lifetime can include multiple attended sessions when the person switches agents.
func (self *urCli) runHarnessConsole(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, args urHarnessConsoleArgs, input <-chan []byte) error {
	var resume urHarnessConsoleSession
	// Older daemons lack console preferences and in-memory drafts.
	if err := self.callDaemon(ctx, urHarnessConsoleSessionMethod, &urHarnessConsoleSessionParams{Network: args.network}, true, &resume); err != nil {
		resume = urHarnessConsoleSession{}
	}
	params := &sidecar.HarnessAgentParams{Network: args.network, Name: args.agentName, Model: args.modelName, Task: args.task, Folder: urHarnessFolder(), Watch: true, TellTunedEnd: true}
	args.combination.apply(params)
	if args.agentName == "" && args.modelName == "" && args.task == "" {
		params.Agent = resume.Agent
	}
	if args.file != nil && args.file.agent != "" {
		// Returning from the file view reattaches the same agent. It cannot start a different task or pair.
		params = &sidecar.HarnessAgentParams{Network: args.network, Agent: args.file.agent, Watch: true, TellTunedEnd: true}
	}
	if params.Agent == "" && params.Task == "" && resume.Task.Label() != "" {
		params.Task = string(resume.Task)
	}
	shortGuide := resume.ShortGuide
	for {
		view := &urHarnessView{planFirst: args.planFirst, cli: self, network: args.network, person: true, settled: make(chan struct{}, 1), agent: &sidecar.HarnessAgentReply{}}
		client, err := view.openEventSession(ctx, params, view.agent)
		err = self.orNoModel(ctx, params, err)
		if err != nil && urHarnessConsoleNeedsPick(params, err) {
			task, err := self.pickBeforeRun(ctx, terminal, &size, input, args.network, sidecar.PickerTask(params.Task), defaultUrHarnessConsoleSettings().escapeTimeout)
			if task == "" || err != nil {
				return err
			}
			params.Task = string(task)
			continue
		}
		if err != nil {
			return err
		}
		view.running = view.agent.Running
		view.work = newUrHarnessWorkView(view.agent.Agent, view.agent.Run)
		settings := sidecar.DefaultHarnessSettings()
		transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, settings.OutputByteCount)}
		var texts sidecar.HarnessDisclosureTexts
		if urHarnessDisclosureEntry != nil {
			texts, view.acker = urHarnessDisclosureEntry(self, args.network)
		}
		newRenderer := func() *sidecar.HarnessTerminalRenderer {
			return sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: settings, Out: transcript, Disclosures: texts})
		}
		view.renderer = newRenderer()
		view.tellTunedEnd()
		screen := &urHarnessLiveScreen{newRenderer: newRenderer, modelTask: sidecar.PickerTask(view.agent.Task), view: view, transcript: transcript, settings: defaultUrHarnessConsoleSettings(), shortGuide: shortGuide}
		screen.input.privacy = &urHarnessConsolePrivacy{ctx: ctx, cli: self, network: args.network}
		frame := &screen.input.frame
		frame.sessionName = view.agent.Name
		frame.contextShare = view.agent.Model
		frame.hint = urHarnessConsoleOpeningHint(resume.Working, self.takeUpdateHint())
		if args.file != nil && args.file.notice != "" {
			frame.hint = args.file.notice
			args.file.notice = ""
		}
		if resume.Agent == view.agent.Agent && resume.Run == view.agent.Run {
			if resume.Task != "" {
				screen.modelTask = resume.Task
			}
			frame.insertPaste(resume.Draft)
		}
		err = screen.attach(ctx, client, terminal, &size, input)
		if err != nil {
			return err
		}
		save := &urHarnessConsoleSessionParams{Network: args.network, Save: &urHarnessConsoleSession{Agent: view.agent.Agent, Run: view.agent.Run, Task: screen.modelTask, Draft: frame.draft}}
		if err := view.call(ctx, urHarnessConsoleSessionMethod, save, nil); err != nil && frame.draft != "" {
			return errors.New("left the run open but the daemon could not keep this draft")
		}
		if screen.fileCommand != "" && args.file != nil {
			args.file.agent, args.file.words = view.agent.Agent, screen.fileCommand
		}
		if screen.nextAgent == "" {
			return nil
		}
		params = &sidecar.HarnessAgentParams{Network: args.network, Agent: screen.nextAgent, Watch: true, TellTunedEnd: true}
		resume = urHarnessConsoleSession{}
	}
}

// The hint line as the console opens: the agents still at work first (DESIGN-UI.md CN8), then a newer release.
func urHarnessConsoleOpeningHint(working int, update string) string {
	hint := ""
	switch {
	case working == 1:
		hint = "1 agent still working"
	case 1 < working:
		hint = fmt.Sprintf("%d agents still working", working)
	}
	if hint != "" && update != "" {
		return hint + " · " + update
	}
	return hint + update
}

// The renderer, keyboard and size changes share one loop. Detach cancels polling without aborting or closing the run.
func (self *urHarnessLiveScreen) attach(ctx context.Context, client *sidecar.DaemonClient, terminal *urHarnessConsoleTerminal, size *urHarnessConsoleSize, input <-chan []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	polls := make(chan urHarnessConsolePoll)
	go self.view.pollConsole(ctx, client, polls)
	defer func() {
		cancel()
		client.Close()
		for range polls {
		}
	}()
	decoder := newUrHarnessConsoleDecoder(self.settings.draftBytes)
	defer decoder.close()
	self.input.lifetime = decoder.lifetime
	self.humanCtx, self.humanOutcomes = ctx, make(chan string)
	self.refreshPills(ctx)
	threadFeed := self.view.threadFeed(ctx)
	overrunFeed := self.view.overrunFeed(ctx)
	humanFeed := self.view.humanFeed(ctx)
	var escape <-chan time.Time
	var decision *urHarnessConsoleEscapeDecision
	var approval <-chan time.Time
	resizes := terminal.resizes
	receive := func(event *urHarnessConsoleInputEvent) {
		self.receive(ctx, event)
		if self.nextAgent != "" || self.fileCommand != "" {
			decoder.close()
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if size.columns > 0 && size.rows > 0 {
			if err := terminal.write(self.layout(*size).screen()); err != nil {
				return err
			}
		}
		if !self.approvalWaits() || self.settings.approvalRetry <= 0 {
			approval = nil
		} else if approval == nil {
			approval = time.After(self.settings.approvalRetry)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-approval:
			approval = nil
			self.open(ctx, self.input.activePill)
		case _, ok := <-resizes:
			if !ok {
				resizes = nil
				continue
			}
			next, err := terminal.size()
			if err != nil {
				return err
			}
			*size = next
		case left, ok := <-threadFeed:
			if !ok {
				threadFeed = nil
				continue
			}
			self.threadSnapshot(left)
		case overruns, ok := <-overrunFeed:
			if !ok {
				overrunFeed = nil
				continue
			}
			self.overrunSnapshot(ctx, overruns)
		case humans, ok := <-humanFeed:
			if !ok {
				humanFeed = nil
				continue
			}
			self.humanSnapshot(ctx, humans)
		case outcome := <-self.humanOutcomes:
			self.humanOutcome(outcome)
		case poll, ok := <-polls:
			if !ok {
				return ctx.Err()
			}
			if poll.err != nil {
				return poll.err
			}
			if poll.redraw {
				self.redrawRun(ctx)
			}
			discarded := self.transcript.discarded
			self.view.presentEvents(ctx, poll.reply, poll.after)
			self.scrollback.discardTextPrefix(self.transcript.discarded - discarded)
			if poll.reply.Closed {
				return errUrHarnessRunClosed
			}
			self.refreshPills(ctx)
		case chunk, ok := <-input:
			if !ok {
				return nil
			}
			decoder.feed(chunk, receive)
			if decoder.lifetime.closed {
				return nil
			}
			if decoder.escape != decision {
				decision = decoder.escape
				escape = nil
				if decision != nil {
					escape = time.After(self.settings.escapeTimeout)
				}
			}
		case <-escape:
			decoder.expireEscape(decision, receive)
			escape = nil
			decision = nil
		}
	}
}
