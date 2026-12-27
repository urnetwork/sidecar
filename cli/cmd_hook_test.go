package cli

// ur hook (§16.7, D-MCP-5): the payload reaches the daemon whole in hook mode, the hook exits 0 within its bound with
// a stalled daemon, a PreToolUse naming paths waits for the daemon's ack, a dead daemon is failed open, and only
// Grok Build's beforeMCPExecution prints anything.
//
// No real time decides a test here, so load cannot fail one. A hook's own bounds end past the test's deadline unless
// the test sets one; a test whose bound must pass while the daemon holds the event runs the hook under a deadline it
// passes itself once the daemon took the event (testHookDeadline); the daemon's request bound runs on a clock nothing
// moves; and each wait ends on its event, on the hook's exit, or short of the test's own deadline.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What the hook tests wait with (QD-702).
type testHookSettings struct {
	// The share of the time left before the test's deadline that a wait leaves for its report: a wait still without
	// its event there fails, saying what it waited for, before go test's timeout ends the binary without saying.
	ReportShare float64
}

// The defaults, a fresh value each call.
func defaultTestHookSettings() *testHookSettings {
	return &testHookSettings{
		ReportShare: 0.1,
	}
}

// What a hook test's wait ends with, failing: ReportShare of the time left before t's deadline, or t's end with none.
func testHookWaits(t *testing.T) (context.Context, context.CancelFunc) {
	deadline, ok := t.Deadline()
	if !ok {
		return context.WithCancel(t.Context())
	}
	report := time.Duration(float64(time.Until(deadline)) * defaultTestHookSettings().ReportShare)
	return context.WithDeadline(t.Context(), deadline.Add(-report))
}

// A ur for a hook test on newTestUrCli's seams, its hook bounds ending past t's deadline, so neither passes while the
// test runs unless the test sets it. HookPathTimeout and HookTaskTimeout are twice HookExitTimeout, further apart than
// the test can run, so the deadline the hook sets on its call tells which bound it took. With no deadline, both are as
// long as a duration that doubles runs.
func newTestHookCli(t *testing.T, socketPath string) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	cli, stdout, stderr := newTestUrCli(socketPath)
	exitTimeout := time.Duration(math.MaxInt64 / 2)
	if deadline, ok := t.Deadline(); ok {
		exitTimeout = time.Until(deadline)
	}
	cli.ingest.HookExitTimeout = exitTimeout
	cli.ingest.HookPathTimeout = 2 * exitTimeout
	cli.ingest.HookTaskTimeout = 2 * exitTimeout
	cli.ingest.HookTaskAskTimeout = exitTimeout
	cli.ingest.HookContextTimeout = exitTimeout
	// never the state folder of whoever runs the test, where a hook would leave its note
	stateDirectory := t.TempDir()
	cli.stateDirectory = func(instance string) (string, error) { return stateDirectory, nil }
	return cli, stdout, stderr
}

// One dial of a hook's: the deadline it was under, which is its call's too, and when.
type testHookDial struct {
	deadline    time.Time
	hasDeadline bool
	dialTime    time.Time
	// closed once the dial returned, its hello answered
	returned chan struct{}
}

// Records each dial cli makes, in order.
func recordTestHookDials(cli *urCli) chan *testHookDial {
	dials := make(chan *testHookDial, 8)
	dial := cli.dialDaemon
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		deadline, hasDeadline := ctx.Deadline()
		made := &testHookDial{deadline: deadline, hasDeadline: hasDeadline, dialTime: time.Now(), returned: make(chan struct{})}
		dials <- made
		defer close(made.returned)
		return dial(ctx, socketPath, hello)
	}
	return dials
}

// Checks that the next dial, whose call the daemon took, ends bound after the hook's start: between the run's start
// plus the bound and the dial's time plus it. It returns once the hook read the hello's answer: the event comes with the
// hello, so the daemon may take it first, and only a hook past that answer waits for its call's.
func checkTestHookBound(t *testing.T, dials chan *testHookDial, startTime time.Time, bound time.Duration) {
	t.Helper()
	var dial *testHookDial
	select {
	case dial = <-dials:
	default:
		t.Fatal("the daemon took the call of a hook that never dialed")
	}
	if !dial.hasDeadline {
		t.Error("the hook's call has no deadline")
	} else if dial.deadline.Before(startTime.Add(bound)) || dial.dialTime.Add(bound).Before(dial.deadline) {
		t.Errorf("the hook's call ends %s after the run started, not %s after the hook did", dial.deadline.Sub(startTime), bound)
	}
	<-dial.returned
}

// A daemon whose hook.event a test controls: each call is handed to calls, and answered once the test closes its
// release, or never. Its request bound runs on a clock nothing moves, so nothing but the test ends a call it holds.
type testHookDaemon struct {
	socketPath string
	calls      chan *testHookCall
}

// One hook.event call as the daemon took it.
type testHookCall struct {
	reply     *mcp.HookFileReply
	taskReply *mcp.HookTaskReply
	hello     *sidecar.DaemonHello
	params    *mcp.HookEventParams
	release   chan struct{}
}

// A daemon in directory as startTestUrDaemon's, on a fake clock, closed at the test's end.
func startTestHookDaemon(t *testing.T, directory string) *testHookDaemon {
	t.Helper()
	hookDaemon := &testHookDaemon{socketPath: filepath.Join(directory, "s"), calls: make(chan *testHookCall, 8)}
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     hookDaemon.socketPath,
		Local:          sidecar.DefaultSidecarSettings().LocalSettings,
		Ingest:         sidecartest.IngestFrom(os.Getpid()),
		Version:        sidecar.Version,
		Clock:          sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = daemon.RegisterMethod(&sidecar.DaemonMethod{
		Name: mcp.McpHookMethod,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &mcp.HookEventParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			taken := &testHookCall{hello: call.Hello, params: params, release: make(chan struct{})}
			hookDaemon.calls <- taken
			select {
			case <-taken.release:
				if taken.reply != nil && taken.taskReply != nil {
					return struct {
						*mcp.HookFileReply
						*mcp.HookTaskReply
					}{HookFileReply: taken.reply, HookTaskReply: taken.taskReply}, nil
				}
				if taken.reply != nil {
					return taken.reply, nil
				}
				if taken.taskReply != nil {
					return taken.taskReply, nil
				}
			case <-ctx.Done():
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-done
	})
	return hookDaemon
}

// The next call the daemon took, from the hook whose exit code finished carries. A hook that exits first sends none,
// so that fails at once with its code, as a wait reaching the end testHookWaits gives it does.
func (self *testHookDaemon) next(t *testing.T, finished chan int) *testHookCall {
	t.Helper()
	waits, cancel := testHookWaits(t)
	defer cancel()
	select {
	case call := <-self.calls:
		return call
	case code := <-finished:
		t.Fatalf("ur hook exited %d before the daemon took its event", code)
	case <-waits.Done():
		t.Fatal("the daemon took no hook")
	}
	return nil
}

// Takes the question a turn's end asks before its event, whether a task waits for session, and answers it.
func (self *testHookDaemon) answerTask(t *testing.T, finished chan int, session string, waits bool) {
	t.Helper()
	call := self.next(t, finished)
	if request := call.params.Attached; request == nil || !request.Ask || request.Version != 1 || request.Wait || request.Session != session ||
		len(call.params.Payload) != 0 || call.params.ByteCount != 0 {
		t.Fatalf("a turn's end sent %+v before its question", call.params)
	}
	if waits {
		call.taskReply = &mcp.HookTaskReply{Version: 1, Session: session, Kind: "waiting"}
	}
	close(call.release)
}

// Runs `ur hook` with args under ctx, payload on stdin, answering its exit code on the channel.
func runTestHook(ctx context.Context, cli *urCli, payload string, args ...string) chan int {
	cli.stdin = strings.NewReader(payload)
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(ctx, append([]string{"ur", "hook"}, args...))
	}()
	return finished
}

// Waits for the hook's exit code.
func awaitTestHook(t *testing.T, finished chan int) int {
	t.Helper()
	waits, cancel := testHookWaits(t)
	defer cancel()
	select {
	case code := <-finished:
		return code
	case <-waits.Done():
		t.Fatal("ur hook did not exit")
	}
	return -1
}

// A deadline the test passes, for a hook run whose bound must pass while the daemon holds its event: the run's context
// ends with DeadlineExceeded once pass is called, as the hook's own deadline ends its call, so the test lets it pass
// only after the daemon took the event, an order no load can change. It has no deadline of its own, so the hook's call
// keeps the one the hook set.
type testHookDeadline struct {
	context.Context
	passed   chan struct{}
	passOnce sync.Once
}

// A deadline passed at t's end at the latest, so no hook run under it outlives the test.
func newTestHookDeadline(t *testing.T) *testHookDeadline {
	deadline := &testHookDeadline{Context: context.Background(), passed: make(chan struct{})}
	t.Cleanup(deadline.pass)
	return deadline
}

// Closed once passed.
func (self *testHookDeadline) Done() <-chan struct{} {
	return self.passed
}

// DeadlineExceeded once passed, nil before.
func (self *testHookDeadline) Err() error {
	select {
	case <-self.passed:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// Passes the deadline, ending a call made under it as its bound passing would.
func (self *testHookDeadline) pass() {
	self.passOnce.Do(func() {
		close(self.passed)
	})
}

// The payload reaches the daemon whole, in hook mode with the harness named, and Claude Code's stdout stays empty,
// since its SessionStart puts stdout into the model's context and this daemon gives none.
func TestHookPassesPayloadWhole(t *testing.T) {
	for _, row := range []struct {
		args []string
		tui  bool
	}{
		{args: []string{"claude"}},
		// the entry the Grok Build TUI's own configuration runs names it, so the daemon tells it from grok's hooks
		{args: []string{"grok", "--tui"}, tui: true},
	} {
		directory := shortTestDirectory(t)
		hookDaemon := startTestHookDaemon(t, directory)
		cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
		// the folder of the Grok Build TUI that may run the hook, which the daemon looks for its entries in
		grokHome := filepath.Join(directory, "grok-home")
		cli.getenv = func(name string) string {
			if name == "GROK_HOME" {
				return grokHome
			}
			return ""
		}
		payload := `{"session_id":"s1","cwd":"/tmp/sidecartest/project","hook_event_name":"SessionStart","source":"startup"}`
		finished := runTestHook(t.Context(), cli, payload, row.args...)
		call := hookDaemon.next(t, finished)
		close(call.release)
		if code := awaitTestHook(t, finished); code != urExitOk {
			t.Fatalf("%v: exit %d; stderr %q", row.args, code, stderr.String())
		}
		if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != row.args[0] || string(call.params.Payload) != payload ||
			call.params.ByteCount != int64(len(payload)) || call.params.Oversize || call.params.Tui != row.tui || call.params.GrokHome != grokHome {
			t.Errorf("%v: the daemon took %+v %+v", row.args, call.hello, call.params)
		}
		if stdout.Len() != 0 || stderr.Len() != 0 {
			t.Errorf("%v: stdout %q, stderr %q", row.args, stdout.String(), stderr.String())
		}
	}
}

// The former internal name is rejected before reading the event or resolving a daemon socket.
func TestHookRejectsFormerClaudeIdentity(t *testing.T) {
	for _, args := range [][]string{
		{"ur", "hook", "claude-code"},
		{"ur", "hook", "claude-code", "--required"},
	} {
		cli, stdout, stderr := newTestUrCli("")
		cli.socketPath = func(instance string) (string, error) {
			t.Fatal("unknown hook resolved a daemon socket")
			return "", nil
		}
		const payload = `{"session_id":"s1","hook_event_name":"SessionStart","source":"startup"}`
		stdin := strings.NewReader(payload)
		cli.stdin = stdin
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v exited %d", args, code)
		}
		if stdin.Len() != len(payload) || stdout.Len() != 0 || !strings.Contains(stderr.String(), `no harness "claude-code"`) {
			t.Fatalf("%v read %d bytes, stdout %q, stderr %q", args, len(payload)-stdin.Len(), stdout.String(), stderr.String())
		}
	}
}

// The former Cursor installer id never dispatches a live hook, even with --required.
func TestHookRejectsFormerCursorIdentity(t *testing.T) {
	for _, args := range [][]string{
		{"ur", "hook", "cursor"},
		{"ur", "hook", "cursor", "--required"},
	} {
		cli, stdout, stderr := newTestUrCli("")
		cli.socketPath = func(instance string) (string, error) {
			t.Fatal("the former Cursor id resolved a daemon socket")
			return "", nil
		}
		const payload = `{"conversation_id":"grok-fixture","hook_event_name":"beforeMCPExecution","server":"ur","tool_name":"mail_send"}`
		stdin := strings.NewReader(payload)
		cli.stdin = stdin
		if code := cli.main(t.Context(), args); code != urExitOk || stdin.Len() != len(payload) || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), `no harness "cursor"`) {
			t.Fatalf("%v exited %d, read %d bytes, stdout %q, stderr %q", args, code, len(payload)-stdin.Len(), stdout.String(), stderr.String())
		}
	}
}

// A daemon that never answers holds the hook no longer than HookExitTimeout, at the end of a turn no task waits for as
// at any other event: the hook bounds its calls by it, and once it passes with the daemon holding one, the hook exits
// 0, failing open.
func TestHookExitsWithinBound(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, _, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	dials := recordTestHookDials(cli)
	deadline := newTestHookDeadline(t)
	startTime := time.Now()
	finished := runTestHook(deadline, cli, `{"session_id":"s1","hook_event_name":"Stop"}`, "claude")
	hookDaemon.answerTask(t, finished, "s1", false)
	call := hookDaemon.next(t, finished)
	defer close(call.release)
	if call.params.Attached != nil || len(call.params.Payload) == 0 {
		t.Errorf("a turn no task waits for sent %+v", call.params)
	}
	checkTestHookBound(t, dials, startTime, cli.ingest.HookTaskAskTimeout)
	checkTestHookBound(t, dials, startTime, cli.ingest.HookExitTimeout)
	deadline.pass()
	if code := awaitTestHook(t, finished); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no answer in time") {
		t.Errorf("stderr %q", stderr.String())
	}
}

// The end of a session is no exception to HookExitTimeout (DESIGN.md 16.7): a daemon that never answers holds it that long
// and no longer, and the hook then exits 0 with nothing for the harness to read. REC-1 times the installed hook by the same
// bound, and REC-2 leaves out of it what its host takes to start ur, so a longer wait of the hook's own shows here.
func TestHookEndsASessionWithinBound(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	dials := recordTestHookDials(cli)
	deadline := newTestHookDeadline(t)
	startTime := time.Now()
	finished := runTestHook(deadline, cli, `{"session_id":"s1","hook_event_name":"SessionEnd","reason":"prompt_input_exit"}`, "claude")
	call := hookDaemon.next(t, finished)
	defer close(call.release)
	if call.params.Attached != nil || len(call.params.Payload) == 0 {
		t.Errorf("the end of a session sent %+v", call.params)
	}
	checkTestHookBound(t, dials, startTime, cli.ingest.HookExitTimeout)
	select {
	case <-dials:
		t.Error("the end of a session called the daemon twice")
	default:
	}
	deadline.pass()
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), "no answer in time") {
		t.Errorf("stderr %q", stderr.String())
	}
}

// A PreToolUse naming paths waits for the daemon's ack, which comes once its paths are held, under HookPathTimeout
// rather than HookExitTimeout: HookExitTimeout has passed by the time the hook starts, so a hook it bound would never
// reach the daemon.
func TestPreToolUseWaitsForPaths(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, _, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	cli.ingest.HookExitTimeout = 0
	payload := `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/tmp/sidecartest/project/a.go"}}`
	finished := runTestHook(t.Context(), cli, payload, "claude")
	call := hookDaemon.next(t, finished)
	select {
	case code := <-finished:
		t.Fatalf("ur hook exited %d before its paths were held", code)
	default:
	}
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stderr.Len() != 0 {
		t.Errorf("the ack was not waited for: stderr %q", stderr.String())
	}
}

// A daemon too busy to answer the hello within the hook's bound has the event all the same, since it came with the hello:
// the record of REC-6's session lost its prompt where the hook waited for that answer first, and nothing said so. The
// hook starts no daemon beside the busy one and, with nothing lost, says nothing; a required one still stops its harness.
func TestHookLeavesItsEventWithABusyDaemon(t *testing.T) {
	socketPath := filepath.Join(shortTestDirectory(t), "s")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const prompt = `{"session_id":"s1","hook_event_name":"UserPromptSubmit","prompt":"Split the parser"}`
	// past the 8 KiB that macOS keeps for a local socket's reader
	result := `{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"t1","tool_input":{"command":"ls"},"tool_response":"` +
		strings.Repeat("a", 100*1024) + `"}`
	for _, test := range []struct {
		args    []string
		payload string
		code    int
	}{
		{args: []string{"claude"}, payload: prompt, code: urExitOk},
		{args: []string{"claude"}, payload: result, code: urExitOk},
		{args: []string{"claude", "--required"}, payload: prompt, code: urExitHookRequired},
	} {
		cli, stdout, stderr := newTestHookCli(t, socketPath)
		cli.spawnDaemon = func(args []string) error {
			t.Errorf("%v: another daemon was started beside the busy one: %q", test.args, args)
			return nil
		}
		deadline := newTestHookDeadline(t)
		finished := runTestHook(deadline, cli, test.payload, test.args...)
		session, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		reader := bufio.NewReader(session)
		if _, err := reader.ReadBytes('\n'); err != nil {
			t.Fatalf("%v: the hook sent no hello: %s", test.args, err)
		}
		// the daemon has the hello and answers nothing until the hook's time is up
		deadline.pass()
		if code := awaitTestHook(t, finished); code != test.code || stdout.Len() != 0 || (stderr.Len() != 0) != (test.code != urExitOk) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", test.args, code, stdout.String(), stderr.String())
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("%v: the hook left with its event: %s", test.args, err)
		}
		var call struct {
			Method string              `json:"method"`
			Params mcp.HookEventParams `json:"params"`
		}
		if err := json.Unmarshal(line, &call); err != nil || call.Method != mcp.McpHookMethod || string(call.Params.Payload) != test.payload {
			t.Errorf("%v: the hook left %d bytes that are not its event of %d: %v", test.args, len(line), len(test.payload), err)
		}
	}
}

// A hook whose time is up before it reached a daemon has lost its event, and says so.
func TestHookSaysThatItsEventIsLost(t *testing.T) {
	cli, stdout, stderr := newTestHookCli(t, filepath.Join(shortTestDirectory(t), "s"))
	cli.spawnDaemon = func(args []string) error { return nil }
	deadline := newTestHookDeadline(t)
	deadline.pass()
	code := awaitTestHook(t, runTestHook(deadline, cli, `{"session_id":"s1","hook_event_name":"SessionEnd","reason":"exit"}`, "claude"))
	if code != urExitOk || stdout.Len() != 0 || !strings.Contains(stderr.String(), "did not take the event: no answer in time") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// With no daemon the hook starts one for the next event and exits 0 at once; a harness ur does not know exits 0 too.
func TestHookFailsOpenWithoutDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	cli, _, _ := newTestHookCli(t, filepath.Join(directory, "s"))
	spawned := make(chan []string, 1)
	cli.spawnDaemon = func(args []string) error {
		spawned <- args
		return nil
	}
	if code := awaitTestHook(t, runTestHook(t.Context(), cli, `{"session_id":"c1","hook_event_name":"SessionEnd"}`, "codex")); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	select {
	case args := <-spawned:
		if strings.Join(args, " ") != "--instance "+cli.instance+" --auto-spawned" {
			t.Errorf("spawned with %q", args)
		}
	default:
		t.Error("no daemon was started for the next event")
	}
	if code := awaitTestHook(t, runTestHook(t.Context(), cli, `{}`, "no-such-harness")); code != urExitOk {
		t.Errorf("an unknown harness exits %d", code)
	}
}

// A payload past PayloadByteCount goes as its size alone, a gap, never cut and sent.
func TestHookOversizeSendsSizeAlone(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, _, _ := newTestHookCli(t, filepath.Join(directory, "s"))
	cli.ingest.PayloadByteCount = 64
	payload := `{"session_id":"s1","hook_event_name":"PostToolUse","tool_response":"` + strings.Repeat("x", 200) + `"}`
	finished := runTestHook(t.Context(), cli, payload, "claude")
	call := hookDaemon.next(t, finished)
	close(call.release)
	awaitTestHook(t, finished)
	if !call.params.Oversize || len(call.params.Payload) != 0 || call.params.ByteCount != int64(len(payload)) {
		t.Errorf("an oversize payload went as %+v", call.params)
	}
}

// Grok Build's beforeMCPExecution keeps its local permission answer when the daemon is absent: ask for an outward tool of
// ur's by the catalog in the binary (§16.7), and nothing for mail_send, which files its own request for approval.
func TestHookCursorAsksWithoutDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	const payload = `{"conversation_id":"c1","hook_event_name":"beforeMCPExecution","workspace_roots":["/tmp/sidecartest/project"],"tool_name":"%s","tool_input":"{}","command":"/tmp/sidecartest/bin/ur mcp"}`
	outward := mcp.McpOutwardToolNames()
	if !slices.Contains(outward, "tls_publish") {
		t.Fatalf("tls_publish is not among ur's outward tools %q", outward)
	}
	for _, fixture := range []struct {
		tool string
		args []string
		exit int
		want string
	}{
		{tool: "tls_publish", args: []string{"grok"}, exit: urExitOk, want: "{\"permission\":\"ask\"}\n"},
		{tool: "tls_publish", args: []string{"grok", "--required"}, exit: urExitHookRequired, want: "{\"permission\":\"ask\"}\n"},
		{tool: "mail_send", args: []string{"grok"}, exit: urExitOk},
		{tool: "mail_send", args: []string{"grok", "--required"}, exit: urExitHookRequired},
	} {
		cli, stdout, _ := newTestHookCli(t, filepath.Join(directory, "s"))
		if code := awaitTestHook(t, runTestHook(t.Context(), cli, fmt.Sprintf(payload, fixture.tool), fixture.args...)); code != fixture.exit {
			t.Fatalf("%s: %v exited %d, want %d", fixture.tool, fixture.args, code, fixture.exit)
		}
		if stdout.String() != fixture.want {
			t.Errorf("%s: %v wrote stdout %q, want %q", fixture.tool, fixture.args, stdout.String(), fixture.want)
		}
	}
}

// --required, the fail-closed form's (MCP-M6-04): with no daemon, and with a daemon that does not answer in time, the
// hook exits 2, which the harness reads as block; with a daemon that takes the event it exits 0; and without the flag
// the same failures still exit 0.
func TestHookRequiredExitsTwoWhenTheDaemonCannotTakeIt(t *testing.T) {
	directory := shortTestDirectory(t)
	payload := `{"session_id":"s1","hook_event_name":"Stop"}`
	cli, _, _ := newTestHookCli(t, filepath.Join(directory, "s"))
	cli.spawnDaemon = func(args []string) error { return nil }
	if code := awaitTestHook(t, runTestHook(t.Context(), cli, payload, "claude", "--required")); code != urExitHookRequired {
		t.Errorf("no daemon, required: exit %d", code)
	}
	if code := awaitTestHook(t, runTestHook(t.Context(), cli, payload, "claude")); code != urExitOk {
		t.Errorf("no daemon, fail-open: exit %d", code)
	}
	hookDaemon := startTestHookDaemon(t, directory)
	answered, _, _ := newTestHookCli(t, filepath.Join(directory, "s"))
	finished := runTestHook(t.Context(), answered, payload, "claude", "--required")
	hookDaemon.answerTask(t, finished, "s1", false)
	call := hookDaemon.next(t, finished)
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk {
		t.Errorf("a daemon that took the event, required: exit %d", code)
	}
	// the bound passes once the daemon holds the event, so the hook meets a daemon that took it and did not answer
	stalled, _, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	deadline := newTestHookDeadline(t)
	finished = runTestHook(deadline, stalled, payload, "claude", "--required")
	hookDaemon.answerTask(t, finished, "s1", false)
	held := hookDaemon.next(t, finished)
	defer close(held.release)
	deadline.pass()
	if code := awaitTestHook(t, finished); code != urExitHookRequired || !strings.Contains(stderr.String(), "no answer in time") {
		t.Errorf("a daemon that did not answer in time, required: exit %d; stderr %q", code, stderr.String())
	}
}

// After `ur update` the hooks are the new release's while the daemon runs the old one until it restarts. It takes their
// events all the same, so a required hook does not stop the harness and the record misses nothing.
func TestHookRequiredReachesADaemonOfAnotherVersion(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	const call = `,"tool_name":"Bash","tool_use_id":"t1","tool_input":{"command":"ls"}`
	for _, test := range []struct {
		event  string
		fields string
	}{
		{event: "PreToolUse", fields: call}, {event: "PostToolUse", fields: call + `,"tool_response":"a"`}, {event: "Stop"}, {event: "SessionEnd", fields: `,"reason":"exit"`},
	} {
		event := test.event
		cli, _, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
		dial := cli.dialDaemon
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			hello.Version = "0.4.3-1"
			return dial(ctx, socketPath, hello)
		}
		payload := `{"session_id":"s1","hook_event_name":"` + event + `"` + test.fields + "}"
		finished := runTestHook(t.Context(), cli, payload, "claude", "--required")
		if event == "Stop" {
			hookDaemon.answerTask(t, finished, "s1", false)
		}
		taken := hookDaemon.next(t, finished)
		if taken.hello.Version != "0.4.3-1" || string(taken.params.Payload) != payload {
			t.Errorf("%s of another version reached the daemon as %+v %s", event, taken.hello, taken.params.Payload)
		}
		close(taken.release)
		if code := awaitTestHook(t, finished); code != urExitOk || stderr.Len() != 0 {
			t.Errorf("%s of another version, required: exit %d; stderr %q", event, code, stderr.String())
		}
	}
}

// A required hook stops its harness when it gives up, so it waits for a busy daemon under HookPathTimeout:
// HookExitTimeout has passed by the time this one starts, and its event is still taken and answered.
func TestHookRequiredWaitsForABusyDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, _, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	cli.ingest.HookExitTimeout = 0
	// an event with no longer bound of its own, as a session's start has: only --required has this one wait
	finished := runTestHook(t.Context(), cli, `{"session_id":"s1","hook_event_name":"SessionEnd","reason":"prompt_input_exit"}`, "claude", "--required")
	call := hookDaemon.next(t, finished)
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("a required hook of a busy daemon: exit %d; stderr %q", code, stderr.String())
	}
}

// Gemini CLI's BeforeTool answers ask for ur's outward tools from the binary's own catalog with no daemon, the
// fail-closed form exiting 2 besides, and prints nothing for any other event.
func TestHookGeminiAsksWithoutDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	const before = `{"session_id":"g1","transcript_path":"/tmp/sidecartest/g1.jsonl","cwd":"/tmp/sidecartest/project","hook_event_name":"BeforeTool","tool_name":"mcp__ur__dns_set","tool_input":{}}`
	const after = `{"session_id":"g1","transcript_path":"/tmp/sidecartest/g1.jsonl","cwd":"/tmp/sidecartest/project","hook_event_name":"AfterTool","tool_name":"mcp__ur__dns_set","tool_input":{},"tool_response":{}}`
	for _, fixture := range []struct {
		payload string
		args    []string
		exit    int
		stdout  string
	}{
		{payload: before, args: []string{"gemini"}, exit: urExitOk, stdout: "{\"decision\":\"ask\"}\n"},
		{payload: before, args: []string{"gemini", "--required"}, exit: urExitHookRequired, stdout: "{\"decision\":\"ask\"}\n"},
		{payload: after, args: []string{"gemini"}, exit: urExitOk},
	} {
		cli, stdout, _ := newTestHookCli(t, filepath.Join(directory, "s"))
		if code := awaitTestHook(t, runTestHook(t.Context(), cli, fixture.payload, fixture.args...)); code != fixture.exit {
			t.Fatalf("%v exited %d, want %d", fixture.args, code, fixture.exit)
		}
		if stdout.String() != fixture.stdout {
			t.Errorf("%v wrote stdout %q, want %q", fixture.args, stdout.String(), fixture.stdout)
		}
	}
}

// Only UserPromptSubmit may use the typed acknowledgment. A daemon
// replying to other events or emitting an invalid path cannot add text.
func TestUrOpenHookPrompt(t *testing.T) {
	directory := shortTestDirectory(t)
	daemon := startTestHookDaemon(t, directory)
	cases := []struct {
		event string
		name  string
		want  bool
	}{
		{event: "UserPromptSubmit", name: "notes/one two.md", want: true},
		{event: "SessionStart", name: "notes/one.md"},
		{event: "UserPromptSubmit", name: "notes/one\nnew line.md"},
		{event: "UserPromptSubmit", name: ""},
	}
	for _, item := range cases {
		cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
		payload := `{"session_id":"s1","cwd":"/tmp/sidecartest/project","hook_event_name":"` + item.event + `"}`
		finished := runTestHook(t.Context(), cli, payload, "claude")
		call := daemon.next(t, finished)
		if item.name != "" {
			call.reply = &mcp.HookFileReply{Saves: []sidecar.FilePromptSave{{Path: item.name, Hour: 14, Minute: 5, Version: 2, Added: 2, Removed: 1}}}
		}
		close(call.release)
		if code := awaitTestHook(t, finished); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("exit %d %q", code, stderr.String())
		}
		expected := ""
		if item.want {
			expected = "[sidecar] The person saved notes/one%20two.md at 14:05 (version 2): +2 −1 lines. Don't undo it unless they ask.\n"
		}
		if stdout.String() != expected {
			t.Fatalf("%s stdout %q", item.event, stdout.String())
		}
	}
}

// At a session's start the hook waits for the folder's open threads and prints them as its harness's added context.
func TestHookPrintsASessionsOpenThreads(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	// only the context's bound is left to wait by
	cli.ingest.HookExitTimeout = 0
	finished := runTestHook(t.Context(), cli, `{"session_id":"s1","hook_event_name":"SessionStart","source":"startup"}`, "claude")
	call := hookDaemon.next(t, finished)
	if call.params.Attached == nil || call.params.Attached.Version != 1 {
		t.Errorf("the hook asked for no context: %+v", call.params)
	}
	call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "s1", Kind: "context", Text: "2 threads"}
	close(call.release)
	want := `{"hookSpecificOutput":{"additionalContext":"2 threads","hookEventName":"SessionStart"}}` + "\n"
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.String() != want || stderr.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// An authenticated prompt can have either a save or a hint, never both.
func TestHookAttachedPromptReply(t *testing.T) {
	d := startTestHookDaemon(t, shortTestDirectory(t))
	for _, mixed := range []bool{false, true} {
		cli, stdout, stderr := newTestHookCli(t, d.socketPath)
		finished := runTestHook(t.Context(), cli, `{"session_id":"only","hook_event_name":"UserPromptSubmit"}`, "claude")
		call := d.next(t, finished)
		call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "waiting"}
		want := "A queued task will start after this turn.\n"
		if mixed {
			call.reply = &mcp.HookFileReply{Saves: []sidecar.FilePromptSave{{Path: "notes/one.md", Hour: 14, Minute: 5, Version: 2, Added: 2, Removed: 1}}}
			want = ""
		}
		close(call.release)
		if code := awaitTestHook(t, finished); code != urExitOk || stdout.String() != want || stderr.Len() != 0 {
			t.Fatalf("mixed %t exit %d stdout %q stderr %q", mixed, code, stdout, stderr)
		}
	}
}
