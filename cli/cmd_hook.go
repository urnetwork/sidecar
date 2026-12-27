// ur hook <harness> (§16.7, D-MCP-5): a harness runs this at each hook event, its payload on stdin, and it passes the
// payload to the daemon (hello mode hook, method hook.event) and exits 0, within Ingest.HookExitTimeout, or, for a
// PreToolUse naming paths, once the daemon holds them, within Ingest.HookPathTimeout, or, at the end of the turn of a
// session the daemon already has a task for, once the task is handed over, within Ingest.HookTaskTimeout, or, at the
// start of a session whose harness takes context from a hook, once the daemon answers with the open threads of its
// folder, within Ingest.HookContextTimeout. It fails open: with no daemon it starts one for the next event and exits
// at once, and a daemon that does not answer in time is passed over, since a lapse taints the run (hook_coverage.go)
// where a failed hook would stop the person's work. The event goes with the hello, in one write, so a daemon that is
// passed over while it is busy still records it once it comes to it. An event that reached no daemon leaves a note in the
// instance's state folder, from which the daemon counts a gap of the run (mcp's hook_note.go); where none can be left, the
// hook says on stderr that the event is lost. After `ur update` it is the new release's hook that calls the old daemon,
// until that restarts: the daemon takes the event all the same, and hands it no task (daemon_hello.go).
//
// On an ephemeral machine it names, at a session's start, the network the machine is in, for the person to see
// (mcp.HookEphemeralNetworkNotice).
//
// Claude Code and Codex may print a verified save summary on UserPromptSubmit, one admitted task reply, or at
// SessionStart the open threads of the session's folder as added context.
// For Grok Build's beforeMCPExecution it prints permission ask for ur's outward tools from the catalog built
// into this binary, which needs no daemon (mcp.GrokHookAnswer), for Gemini CLI's BeforeTool decision ask
// (mcp.GeminiHookAnswer), for Copilot CLI's preToolUse permissionDecision ask (mcp.CopilotHookAnswer) and for
// Antigravity's PreToolUse decision force_ask (mcp.AgyHookAnswer). A payload past Ingest.PayloadByteCount goes as its
// size alone, a gap; what goes wrong goes to stderr, without the payload's text.
//
// --required, which the fail-closed form ur install writes for a Team's record_required puts on each command
// (MCP-M6-04; plan-MCP-record-required), makes a hook whose event the daemon could not take exit 2, which Claude
// Code's onFailure block and Cursor's failClosed read as stop, and which blocks a Codex PreToolUse while it runs: no
// daemon answering, a refusal, an answer past the bound or a failed call. Its bound is Ingest.HookPathTimeout, since
// giving up stops the person's harness. A payload that could not be read is not the daemon's to take, so it fails
// open as before.
//
// --tui is on the commands of Grok Build's TUI's own file, which the daemon takes a TUI's events from alone, where that
// file is under the GROK_HOME the hook runs with (mcp's hook_grok_tui.go).

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "hook",
		usage:   "  ur hook <harness> [--required] [--tui]\n  ur hook <harness> --wait [--session=<id>] [--follow]\n  ur hook <harness> --sidecar",
		summary: "pass a harness hook's payload to the daemon: " + strings.Join(mcp.HookHarnesses(), ", "),
		run:     runUrHook,
	})
}

// The exit a --required hook gives when the daemon could not take its event: the code the harnesses read as block.
const urExitHookRequired = 2

// A hook's run. Every outcome but a usage error exits 0, but a --required hook's event the daemon could not take.
func runUrHook(ctx context.Context, cli *urCli, options docopt.Opts) error {
	harness, _ := options.String("<harness>")
	required, _ := options.Bool("--required")
	blocked := func(reason string) error {
		if !required {
			return nil
		}
		return &urExitError{code: urExitHookRequired, err: fmt.Errorf("ur hook --required: %s", reason)}
	}
	ingest := cli.ingest
	start := time.Now()
	deadline := start.Add(ingest.HookExitTimeout)
	if required {
		// giving up here stops the harness, where a fail-open hook's costs nothing, so a busy daemon gets the longer bound
		deadline = start.Add(max(ingest.HookExitTimeout, ingest.HookPathTimeout))
	}
	if urOptionBool(options, "--sidecar") && harness != "agy" {
		return errors.New("only the Antigravity App can start its background companion")
	}
	adapter, ok := mcp.HookAdapterFor(harness)
	if !ok {
		fmt.Fprintf(cli.stderr, "ur hook: no harness %q: one of %s\n", harness, strings.Join(mcp.HookHarnesses(), ", "))
		return nil
	}
	if urOptionBool(options, "--sidecar") {
		return runUrHookWait(ctx, cli, harness, "", true, true)
	}
	if urOptionBool(options, "--wait") {
		return runUrHookWait(ctx, cli, harness, urOptionString(options, "--session"), urOptionBool(options, "--follow"), false)
	}
	var event, taskEvent *mcp.HookEvent
	payload, byteCount, oversize, err := readUrHookPayload(cli.stdin, ingest.PayloadByteCount, time.Until(start.Add(ingest.HookPathTimeout)))
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur hook: the payload could not be read: %s\n", err)
		return nil
	}
	params := &mcp.HookEventParams{ByteCount: byteCount, Oversize: oversize, Tui: urOptionBool(options, "--tui"), GrokHome: cli.getenv("GROK_HOME")}
	var reply *mcp.HookFileReply
	if !oversize {
		params.Payload = payload
		if event, err = adapter.Parse(payload, ingest); err != nil {
			event = nil
		} else {
			if mcp.HookAcceptsFileSaves(event) {
				reply = &mcp.HookFileReply{}
			}
			if answer := mcp.HookAnswerFor(event); answer != nil {
				cli.stdout.Write(append(answer, '\n'))
			} else if notice := urHookNetworkNotice(cli, event); notice != nil {
				cli.stdout.Write(append(notice, '\n'))
			} else if !event.Unknown && !event.Drifted && event.SessionId != "" &&
				(event.Kind == mcp.HookEventStop || event.Kind == mcp.HookEventUserPrompt || event.Kind == mcp.HookEventPermissionRequest || mcp.HookTakesContext(event)) {
				taskEvent = event
				params.Attached = &mcp.HookTaskRequest{Version: 1}
				if event.Kind == mcp.HookEventPermissionRequest && harness == "claude" {
					deadline = start.Add(ingest.PermissionHookTimeout)
				} else if mcp.HookTakesContext(event) {
					if contextDeadline := start.Add(ingest.HookContextTimeout); deadline.Before(contextDeadline) {
						deadline = contextDeadline
					}
				} else if mcp.HookTakesTask(event) {
					if urHookTaskWaits(ctx, cli, harness, event.SessionId, start.Add(min(ingest.HookTaskAskTimeout, ingest.HookExitTimeout))) {
						deadline = start.Add(ingest.HookTaskTimeout)
					} else {
						// no task is asked for, so none is signed for a hook that has left
						params.Attached = nil
					}
				}
			}
			if event.Kind == mcp.HookEventPreToolUse && 0 < len(event.Paths) {
				deadline = start.Add(ingest.HookPathTimeout)
			}
		}
	}
	callCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur hook: %s\n", err)
		return blocked("no daemon socket")
	}
	hello := cli.hello(sidecar.DaemonModeHook)
	hello.Harness = harness
	// the event goes with the hello: a daemon too busy to answer the hello within the hook's time has it all the same
	hello.First = &sidecar.DaemonFirstCall{Method: mcp.McpHookMethod, Params: params}
	missed := startUrHookNote(callCtx, cli, harness, event, params.Tui)
	defer missed.drop()
	client, err := cli.dialDaemon(callCtx, socketPath, hello)
	if err != nil {
		if errors.Is(err, sidecar.ErrDaemonFirstCallSent) {
			// the daemon is there and takes the event once it comes to it, without the hook
			return blocked("the daemon gave no answer in time")
		}
		// before a daemon starts, so that one counts it
		noted := missed.leave()
		var refusal *sidecar.DaemonHelloRefusal
		if errors.As(err, &refusal) {
			fmt.Fprintf(cli.stderr, "ur hook: the daemon refused the hook: %s\n", refusal.Code)
			return blocked("the daemon refused the hook")
		}
		if callCtx.Err() != nil && !noted {
			// the event is lost, and no record will say so
			fmt.Fprintf(cli.stderr, "ur hook: the daemon did not take the event: %s\n", urHookCallError(callCtx.Err()))
		}
		// none answers: one starts for the next event, and this one fails open, or, required, stops the harness
		if err := cli.spawnDaemon([]string{"--instance", cli.instance, "--auto-spawned"}); err != nil {
			fmt.Fprintf(cli.stderr, "ur hook: no daemon answers and none could start: %s\n", err)
		}
		return blocked("no daemon answers")
	}
	defer client.Close()
	var raw json.RawMessage
	var result any
	if reply != nil || params.Attached != nil {
		result = &raw
	}
	if err := client.Answer(callCtx, result); err != nil {
		var refusal *sidecar.DaemonRpcError
		if callCtx.Err() == nil && !errors.As(err, &refusal) {
			// the daemon ended before it answered, so nobody knows whether it recorded the event: missed, the closed reading
			missed.leave()
		}
		fmt.Fprintf(cli.stderr, "ur hook: the daemon did not take the event: %s\n", urHookCallError(err))
		return blocked("the daemon did not take the event")
	}
	if callCtx.Err() == nil && len(raw) != 0 {
		// The two local replies are disjoint, including on a prompt
		// where both notices can be requested. Reject mixed answers.
		if reply != nil && jsonv2.Unmarshal(raw, reply, jsonv2.RejectUnknownMembers(true)) == nil {
			if lines := reply.Lines(); lines != "" {
				fmt.Fprint(cli.stdout, lines)
			}
			return nil
		}
		if params.Attached != nil {
			task := &mcp.HookTaskReply{}
			if jsonv2.Unmarshal(raw, task, jsonv2.RejectUnknownMembers(true)) == nil {
				if answer := task.Answer(taskEvent, ingest.PayloadByteCount); answer != nil {
					_, err := cli.stdout.Write(append(answer, '\n'))
					return err
				}
			}
		}
	}
	return nil
}

// The line that names an ephemeral machine's network at a session's start (mcp.HookEphemeralNetworkNotice), nil for none.
func urHookNetworkNotice(cli *urCli, event *mcp.HookEvent) []byte {
	if event.Kind != mcp.HookEventSessionStart || cli.stateDirectory == nil {
		return nil
	}
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return nil
	}
	network, ok := sidecar.DaemonEphemeralNetworkOf(stateDirectory)
	if !ok {
		return nil
	}
	return mcp.HookEphemeralNetworkNotice(event, network)
}

// The note of a hook's event that reaches no daemon (mcp's hook_note.go). It is written beside the call and never waited
// for past the hook's own end: Ingest.HookNoteTimeout before that end while the call is still under way, so a connect that
// hangs keeps the hook's whole time, or at once where the call fails sooner. Leaving it is a rename.
type urHookNote struct {
	ctx   context.Context
	write func() (*mcp.HookNoteDraft, error)
	timer *time.Timer
	// closed once write returned
	written chan struct{}

	stateLock sync.Mutex
	started   bool
	dropped   bool
	draft     *mcp.HookNoteDraft
}

// The note of event, nil for a payload that did not read, for a call under ctx, whose deadline is the hook's end.
func startUrHookNote(ctx context.Context, cli *urCli, harness string, event *mcp.HookEvent, tui bool) *urHookNote {
	note := &urHookNote{ctx: ctx, written: make(chan struct{})}
	note.write = func() (*mcp.HookNoteDraft, error) {
		if cli.container {
			// the daemon is outside, and so are its state and the pids it knows
			return nil, errors.New("no state folder in a container")
		}
		stateDirectory, err := cli.stateDirectory(cli.instance)
		if err != nil {
			return nil, err
		}
		cwd, err := cli.cwd()
		if err != nil {
			return nil, err
		}
		home, _ := os.UserHomeDir()
		return mcp.NewHookNotes(stateDirectory, cli.ingest, sidecar.SystemProcessTable()).Draft(&mcp.HookNoteArgs{
			Harness:       harness,
			Event:         event,
			Pid:           cli.pid,
			Cwd:           cwd,
			Home:          home,
			Tui:           tui,
			GrokDirectory: urGrokDirectory(cli.getenv("GROK_HOME"), home),
			Time:          time.Now(),
		})
	}
	if deadline, ok := ctx.Deadline(); ok {
		note.timer = time.AfterFunc(time.Until(deadline)-cli.ingest.HookNoteTimeout, note.start)
	}
	return note
}

// Writes the note, once.
func (self *urHookNote) start() {
	start := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		start := !self.started && !self.dropped
		self.started = true
		return start
	}()
	if !start {
		return
	}
	defer close(self.written)
	draft, err := self.write()
	if err != nil {
		return
	}
	dropped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.dropped {
			self.draft = draft
		}
		return self.dropped
	}()
	if dropped {
		draft.Drop()
	}
	testHookBarrier("hook.note.written", "")
}

// The draft, the caller's from now on; nil for none.
func (self *urHookNote) take() *mcp.HookNoteDraft {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	draft := self.draft
	self.draft = nil
	self.dropped = true
	return draft
}

// Leaves the note for the daemon, and says whether it stands. One that is not written by the hook's end is lost.
func (self *urHookNote) leave() bool {
	if self.ctx.Err() == nil {
		go self.start()
		select {
		case <-self.written:
		case <-self.ctx.Done():
		}
	}
	draft := self.take()
	return draft != nil && draft.Leave() == nil
}

// Forgets a note that was not left: its event was handed over.
func (self *urHookNote) drop() {
	if self.timer != nil {
		self.timer.Stop()
	}
	if draft := self.take(); draft != nil {
		draft.Drop()
	}
}

// Whether the daemon has a task for session, whose turn has ended. It asks on a connection of its own, so a daemon that
// does not say by deadline costs the event only that time: then, as for a refusal or no daemon, there is no task.
func urHookTaskWaits(ctx context.Context, cli *urCli, harness string, session string, deadline time.Time) bool {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		return false
	}
	hello := cli.hello(sidecar.DaemonModeHook)
	hello.Harness = harness
	client, err := cli.dialDaemon(ctx, socketPath, hello)
	if err != nil {
		return false
	}
	defer client.Close()
	var reply *mcp.HookTaskReply
	request := &mcp.HookEventParams{Attached: &mcp.HookTaskRequest{Version: 1, Ask: true, Session: session}}
	return client.Call(ctx, mcp.McpHookMethod, request, false, &reply) == nil && reply.Waits(session)
}

// A call's failure as stderr says it: a refusal's code alone, since a message may hold what the daemon read.
func urHookCallError(err error) string {
	var rpcError *sidecar.DaemonRpcError
	if errors.As(err, &rpcError) {
		return fmt.Sprintf("daemon rpc %d", rpcError.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	return "the session ended"
}

// The payload on stdin: up to maxByteCount bytes, or, past that, its size alone and oversize set. A stdin that does
// not end within timeout is read no further.
func readUrHookPayload(stdin io.Reader, maxByteCount int64, timeout time.Duration) ([]byte, int64, bool, error) {
	type read struct {
		payload   []byte
		byteCount int64
		err       error
	}
	done := make(chan read, 1)
	go func() {
		buffer := &bytes.Buffer{}
		kept, err := io.Copy(buffer, io.LimitReader(stdin, maxByteCount+1))
		byteCount := kept
		if err == nil && maxByteCount < kept {
			// counted, never kept
			rest, restErr := io.Copy(io.Discard, stdin)
			byteCount += rest
			err = restErr
		}
		done <- read{payload: buffer.Bytes(), byteCount: byteCount, err: err}
	}()
	select {
	case result := <-done:
		if result.err != nil {
			return nil, 0, false, result.err
		}
		if maxByteCount < result.byteCount {
			return nil, result.byteCount, true, nil
		}
		return result.payload, result.byteCount, false, nil
	case <-time.After(timeout):
		return nil, 0, false, errors.New("stdin did not end in time")
	}
}

// A watcher holds one hook-mode connection. It never spawns a daemon,
// follows another process or starts a second session after a disconnect.
func runUrHookWait(ctx context.Context, cli *urCli, harness, session string, follow, app bool) error {
	path, err := cli.socketPath(cli.instance)
	if err != nil {
		return err
	}
	hello := cli.hello(sidecar.DaemonModeHook)
	hello.Harness = harness
	dial, cancel := context.WithTimeout(ctx, cli.ingest.HookExitTimeout)
	client, err := cli.dialDaemon(dial, path, hello)
	cancel()
	if err != nil {
		return errors.New("no attached daemon is available")
	}
	defer client.Close()
	settings := sidecar.DefaultAttachedHarnessSettings()
	for {
		request := &mcp.HookEventParams{Attached: &mcp.HookTaskRequest{Version: 1, Wait: true, Session: session}}
		if app {
			request.Attached = &mcp.HookTaskRequest{Version: 2, Sidecar: true, Session: session}
		}
		call, stop := context.WithTimeout(ctx, settings.WatchTimeout+cli.ingest.HookExitTimeout)
		var reply *mcp.HookTaskReply
		err := client.Call(call, mcp.McpHookMethod, request, false, &reply)
		stop()
		if err != nil || reply == nil || reply.Version != request.Attached.Version || reply.Session == "" || session != "" && reply.Session != session ||
			int64(len(reply.Text)) > cli.ingest.PayloadByteCount || reply.Decision != "" {
			return errors.New("the connected harness's session is no longer available")
		}
		session = reply.Session
		// QD-2155. A companion never relays or displays the reviewed body.
		// Any failure or unexpected reply ends this connection immediately.
		if app {
			if reply.Text != "" || reply.Kind != "submitted" && reply.Kind != "timeout" {
				return errors.New("invalid background companion reply")
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			continue
		}
		switch reply.Kind {
		case "wake":
			return nil
		case "timeout":
		case "task":
			if reply.Text == "" {
				return errors.New("empty attached task")
			}
			if follow {
				line, err := urSearchJson(reply)
				if err != nil {
					return err
				}
				if _, err := cli.stdout.Write(line); err != nil {
					return err
				}
			} else {
				cli.printf("%s\n", urRunDisplay(reply.Text))
			}
		default:
			return errors.New("unknown attached task reply")
		}
		if !follow {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}
