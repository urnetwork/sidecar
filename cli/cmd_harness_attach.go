// The person's controlling terminal selects a verified agent, or starts one (cmd_harness_attach_start.go).
// One live daemon connection owns that view for the entire session.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
	"strings"
	"time"
)

// Both command forms use the same authenticated view and dispatch.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{words: []string{"attach"}, usage: "  ur enclave attach <name> [--plain | --json] [--network=<net>]", run: runUrHarnessAttach})
}

// The daemon assigns the view. A peer cannot redirect later commands
// to a different enclave or change the selected agent.
type urHarnessAttach struct {
	view   *urHarnessView
	name   string
	handle string
	// The view of the agent's own session, which carries its files. Opened by the first /open and held until this
	// terminal leaves. Once a file was asked for, the session is held again whenever the host comes back, so that a save
	// that waited goes on by itself.
	files string
	filed bool
	// The person's editor calls on this daemon, and the terminal an editor takes.
	edit   func(context.Context, string, *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error)
	tty    urTty
	client interface {
		Call(context.Context, string, any, bool, any) error
	}
	last         uint64
	reconnecting bool
	// A prompt given on the command line: what a new agent is started with, whether it was, and the run that takes the
	// events then (cmd_harness_prompt_remote.go).
	instructions string
	isStarted    bool
	prompted     *urHarnessPromptRun
}

// One bounded request on the original connection. A failed mutation
// never reopens a session, changes mode or resubmits the instruction.
func (self *urHarnessAttach) request(ctx context.Context, operation string, body any) (*sidecar.HarnessRemoteReply, error) {
	return self.requestOn(ctx, self.handle, operation, body)
}

// The same on another view this connection owns, or for a new one where view is empty.
func (self *urHarnessAttach) requestOn(ctx context.Context, view, operation string, body any) (*sidecar.HarnessRemoteReply, error) {
	call, cancel := context.WithTimeout(ctx, self.view.cli.settings.CallTimeout)
	defer cancel()
	return self.requestUnbound(call, view, operation, body)
}

// The same with no bound of its own, for a request in which ur daemon may be asking the person: Ctrl-C takes that back.
func (self *urHarnessAttach) requestUnbound(ctx context.Context, view, operation string, body any) (*sidecar.HarnessRemoteReply, error) {
	p := &sidecar.HarnessRemoteParams{Network: self.view.network, Harness: self.name, View: view, Operation: operation}
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		p.Body = data
	}
	reply := &sidecar.HarnessRemoteReply{}
	err := self.client.Call(ctx, sidecar.HarnessDaemonMethodRemote, p, true, reply)
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// Present only verified opaque ids and locally escaped labels. An empty
// or stale list cannot become an implicit create or a local selection.
func urHarnessChooseRemote(tty urTty, agents []sidecar.HarnessManageAgent) (sidecar.HarnessManageAgent, error) {
	var none sidecar.HarnessManageAgent
	seen := map[sidecar.Id]bool{}
	if len(agents) == 0 {
		return none, errors.New("no session is open in this remote Harness")
	}
	for _, row := range agents {
		if row.Id == (sidecar.Id{}) || row.Run == (sidecar.Id{}) || seen[row.Id] {
			return none, sidecar.ErrHarnessRpcRefused
		}
		seen[row.Id] = true
		// an agent that another started works within that one's session
		kind := "Session"
		if row.Parent != nil {
			kind = "Agent"
		}
		fmt.Fprintf(tty, "%s %s  %s  model %s  run %s\n", kind, row.Id.String(), fmt.Sprintf("%+q", row.Name), fmt.Sprintf("%+q", row.Model), row.Run.String())
	}
	if len(agents) == 1 {
		return agents[0], nil
	}
	fmt.Fprint(tty, "Enter the id to attach to: ")
	id, err := tty.readLine()
	if err != nil {
		return none, err
	}
	for _, row := range agents {
		if sidecar.ToolIdNames(id, row.Id) {
			return row, nil
		}
	}
	return none, errors.New("choose an id from this remote Harness")
}

// Verify the person's terminal before asking the daemon for any data.
// A detached terminal leaves the remote run open.
func runUrHarnessAttach(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return attachUrHarness(ctx, cli, options, nil)
}

// The same, or with a prompt that one alone, run and answered.
func attachUrHarness(ctx context.Context, cli *urCli, options docopt.Opts, asked *urHarnessAsked) error {
	if err := urHarnessRemoteAsks(cli, asked); err != nil {
		return err
	}
	device, err := urHarnessDeviceSelector(options)
	if err != nil {
		return err
	}
	name, _ := options.String("--enclave")
	if name == "" {
		name, _ = options.String("<name>")
	}
	if device == "" && name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/:\x00\n\r") {
		return sidecar.ErrHarnessRpcRefused
	}
	network, _ := options.String("--network")
	raw, _ := options.Bool("--json")
	wanted, _ := options.String("--agent")
	model, _ := options.String("--model")
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	if device == "" {
		where := fmt.Sprintf("%+q", name)
		if network != "" {
			where += fmt.Sprintf(", network %+q", network)
		}
		if wanted == "" {
			fmt.Fprintf(tty, "Attach to an existing session on enclave %s? [y/N] ", where)
		} else {
			fmt.Fprintf(tty, "Attach to session %+q on enclave %s? [y/N] ", wanted, where)
		}
		yes, err := tty.readLine()
		if err != nil {
			return err
		}
		if !strings.EqualFold(yes, "y") && !strings.EqualFold(yes, "yes") {
			return sidecar.ErrHarnessRpcRefused
		}
	}
	dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	view := &urHarnessView{cli: cli, person: true, json: raw, network: network, settled: make(chan struct{}, 1)}
	if !raw {
		view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: cli.stdout, Styled: cli.stdoutIsTerminal()})
	}
	remote := &urHarnessAttach{view: view, name: "enclave:" + name, client: client, edit: cli.fileEditorCall(network)}
	var result *sidecar.HarnessRemoteReply
	if device != "" {
		remote.name, result, err = cli.manageHarnessDevice(ctx, client, tty, network, device)
	} else {
		result, err = remote.request(ctx, "manage", nil)
	}
	if err != nil {
		return err
	}
	id, err := sidecar.ParseId(result.View)
	if err != nil || id == (sidecar.Id{}) || id.String() != result.View {
		return sidecar.ErrHarnessRpcRefused
	}
	remote.handle = result.View
	if asked != nil {
		remote.instructions = asked.prompt
	}
	defer remote.request(ctx, "unmanage", nil)
	agent, err := remote.choose(ctx, tty, result.Agents, wanted, model)
	if err != nil {
		return err
	}
	view.agent = &sidecar.HarnessAgentReply{Agent: agent.Id.String(), Run: agent.Run.String(), Name: agent.Name, Model: agent.Model}
	view.running = agent.Status == sidecar.AgentStateWorking
	if _, err := remote.request(ctx, "watch", &sidecar.HarnessWatchOptions{Agents: []string{view.agent.Agent}}); err != nil {
		return err
	}
	defer remote.leaveFiles(ctx)
	if asked != nil {
		return remote.askOnce(ctx, tty, asked, raw)
	}
	view.notice("Attached to remote agent " + view.agent.Agent + ". Its output is untrusted. Type /help for commands.")
	err = remote.run(ctx, tty)
	if errors.Is(err, errUrHarnessRunClosed) {
		return nil
	}
	return err
}

// The connection has one reader. Terminal lines never race an event
// request or trigger the local daemon's unrelated agent operations.
func (self *urHarnessAttach) run(ctx context.Context, tty urTty) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := self.events(ctx); err != nil {
		return err
	}
	self.tty = tty
	lines, next := make(chan string), make(chan struct{}, 1)
	go func() {
		defer close(lines)
		for {
			line, err := tty.readLine()
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case lines <- line:
			}
			// a line may give the terminal to an editor, which then reads it alone
			select {
			case <-ctx.Done():
				return
			case <-next:
			}
		}
	}()
	ticker := time.NewTicker(sidecar.DefaultHarnessSettings().WorkEventInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := self.events(ctx); err != nil {
				return err
			}
		case text, ok := <-lines:
			if !ok || strings.TrimSpace(text) == "/quit" {
				return nil
			}
			// a file's card says itself that the host is away
			if _, opens := urHarnessOpens(text); self.reconnecting && !opens {
				self.view.notice(urHarnessNotSent)
			} else if err := self.line(ctx, text); urHarnessReconnects(err) {
				// the link ended before a poll could say so; the next one does
				self.view.notice(urHarnessNotSent)
			} else if err != nil {
				return err
			}
			next <- struct{}{}
		}
	}
}

// What the terminal says of a line its host could not take.
const urHarnessNotSent = "Reconnecting. The line was not sent."

// What the terminal says of an answer whose dialog its host no longer takes.
const urHarnessDialogClosed = "That dialog is closed. If the agent still waits, attach to it again."

// Whether err is the daemon's word that the act was refused.
func urHarnessRefuses(err error) bool {
	var rpcErr *sidecar.DaemonRpcError
	return errors.Is(err, sidecar.ErrHarnessRpcRefused) || errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrHarnessRpcRefused.Error()
}

// Whether err is the daemon's word that the host is dialed again and nothing was sent.
func urHarnessReconnects(err error) bool {
	var rpcErr *sidecar.DaemonRpcError
	return errors.Is(err, sidecar.ErrHarnessRemoteReconnecting) || errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrHarnessRemoteReconnecting.Error()
}

// Only these terminal commands address the selected agent. Model changes,
// disclosure acknowledgments and approvals are separate person actions.
func (self *urHarnessAttach) line(ctx context.Context, text string) error {
	view := self.view
	trimmed := strings.TrimSpace(text)
	mode := sidecar.HarnessPromptModePrompt
	words, opens := urHarnessOpens(trimmed)
	switch {
	case trimmed == "":
		return nil
	case opens:
		return self.open(ctx, words)
	case trimmed == "/help":
		view.notice("A line prompts the agent, or steers it while it works. /follow <text> queues a follow-up. /abort ends the turn. /answer <choice> answers a retry dialog. /open <path or words> opens a file of the agent's. /quit leaves the run open.")
		return nil
	case strings.HasPrefix(trimmed, "/answer "):
		if view.renderer == nil || view.renderer.Dialog() == nil {
			view.notice("No local retry dialog is open.")
			return nil
		}
		dialog := view.renderer.Dialog()
		answer := view.renderer.Answer(ctx, strings.TrimSpace(strings.TrimPrefix(trimmed, "/answer ")), nil)
		if answer == nil || answer.Response == nil || answer.Response.Acknowledged {
			return nil
		}
		_, err := self.request(ctx, "respond_ui", answer.Response)
		if urHarnessReconnects(err) {
			// the agent still waits for this answer, so the question stands again
			view.renderer.Reopen(ctx, self.name, dialog)
		} else if urHarnessRefuses(err) {
			// answered from another device, or its agent went on; a view that may no longer read ends at its next poll
			view.notice(urHarnessDialogClosed)
			return nil
		}
		return err
	case trimmed == "/abort":
		mode = sidecar.HarnessPromptModeAbort
		text = ""
	case strings.HasPrefix(trimmed, "/follow "):
		mode = sidecar.HarnessPromptModeFollowUp
		text = strings.TrimSpace(strings.TrimPrefix(trimmed, "/follow "))
	case strings.HasPrefix(trimmed, "/"):
		view.notice("Use /help for the available remote commands.")
		return nil
	case view.renderer != nil && view.renderer.Dialog() != nil:
		view.notice("Use /answer <choice> for this dialog. The line was not sent.")
		return nil
	case view.running:
		mode = sidecar.HarnessPromptModeSteer
	}
	_, err := self.request(ctx, "command", &sidecar.HarnessRemoteCommand{Agent: view.agent.Agent, Mode: mode, Text: text})
	if err == nil && mode == sidecar.HarnessPromptModePrompt {
		view.running = true
	}
	return err
}

// Accept events only for this verified host and selected agent. The
// renderer handles terminal escaping. No event can invoke local tools.
func (self *urHarnessAttach) events(ctx context.Context) error {
	reply, err := self.request(ctx, "events", nil)
	if err != nil {
		return err
	}
	return self.show(ctx, reply)
}

// Draws what one request brought.
func (self *urHarnessAttach) show(ctx context.Context, reply *sidecar.HarnessRemoteReply) error {
	if reply.Reconnecting != self.reconnecting {
		self.reconnecting = reply.Reconnecting
		if self.reconnecting {
			self.view.notice("Reconnecting to the enclave.")
		} else {
			self.view.notice("Reattached to the enclave.")
			if self.filed {
				self.attachFiles(ctx)
			}
		}
	}
	if reply.Gap {
		self.view.notice(urHarnessGapNotice)
		// the host may number the agent's events anew
		self.last = 0
	}
	for _, raw := range reply.Events {
		var event sidecar.HarnessEvent
		if reply.Reconnecting || json.Unmarshal(raw, &event) != nil || event.Enclave != self.name || event.Agent != self.view.agent.Agent || event.Seq == 0 ||
			// this device's own word that what it showed is redacted comes under the seq it showed last
			event.Seq < self.last || event.Seq == self.last && event.Type != sidecar.HarnessEventRedaction {
			return sidecar.ErrHarnessRpcRefused
		}
		if event.Type != sidecar.HarnessEventRedaction {
			// past a gap a redaction still comes under the seq that was shown before it, which the events that follow it may
			// not reach
			self.last = event.Seq
		}
		if self.prompted != nil {
			if self.prompted.after < event.Seq {
				self.prompted.event(ctx, raw, &event)
			}
		} else if self.view.json {
			if _, err := self.view.cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(raw), '\n')); err != nil {
				return err
			}
		} else {
			self.view.renderer.Render(ctx, &event)
		}
		switch event.Type {
		case sidecar.HarnessEventAgentStart:
			self.view.running = true
		case sidecar.HarnessEventAgentSettled:
			self.view.running = false
		case sidecar.HarnessEventAgentExited:
			return errUrHarnessRunClosed
		}
	}
	return nil
}
