//go:build !js && !ios && !android && !sdk_mobile_bind

// These invented local exchanges test the adapters. They say nothing
// about live conformance of a release.

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Parse through the harness's actual hook reader. Neither a second
// session nor an earlier version of the local client gets an answer.
func TestAttachedHookEndOfTurn(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, harness := range []string{"codex", "claude", "gemini", "grok", "agy", "copilot"} {
		var trace struct {
			Event  json.RawMessage   `json:"event"`
			Answer map[string]string `json:"answer"`
		}
		data, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "attached", harness, "fake-turn.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &trace); err != nil {
			t.Fatal(err)
		}
		adapter, ok := HookAdapterFor(harness)
		if !ok {
			t.Fatal("unregistered hook")
		}
		event, err := adapter.Parse(trace.Event, ingest)
		if err != nil {
			t.Fatal(err)
		}
		reply := &HookTaskReply{Version: 1, Session: "fake-session", Kind: "task", Text: "local synthetic task"}
		expected, _ := json.Marshal(trace.Answer)
		if got := reply.Answer(event, ingest.PayloadByteCount); string(got) != string(expected) {
			t.Fatalf("event %+v, got %q, want %q", event, got, expected)
		}
		for _, change := range []func(*HookEvent, *HookTaskReply){
			func(event *HookEvent, _ *HookTaskReply) { event.Drifted = true },
			func(event *HookEvent, _ *HookTaskReply) { event.Unknown = true },
			func(event *HookEvent, _ *HookTaskReply) { event.HarnessEvent = "SubagentStop" },
			func(event *HookEvent, _ *HookTaskReply) { event.Kind = HookEventUserPrompt },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Version = 2 },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Session = "another" },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Decision = "allow" },
		} {
			e, r := *event, *reply
			change(&e, &r)
			if got := r.Answer(&e, ingest.PayloadByteCount); got != nil {
				t.Fatalf("changed reply %s", got)
			}
		}
		if got := reply.Answer(event, int64(len(expected)-1)); got != nil {
			t.Fatal("truncated reply")
		}
	}
}

// Only a session's start takes the open threads, in the shape its harness adds as context, and only from the harnesses
// that document one.
func TestAttachedHookContextAtSessionStart(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	const payload = `{"session_id":"ours","hook_event_name":"SessionStart","source":"startup"}`
	reply := &HookTaskReply{Version: 1, Session: "ours", Kind: "context", Text: "2 threads"}
	const want = `{"hookSpecificOutput":{"additionalContext":"2 threads","hookEventName":"SessionStart"}}`
	for _, harness := range []string{claudeHookHarness, codexHookHarness} {
		adapter, ok := HookAdapterFor(harness)
		if !ok {
			t.Fatalf("no adapter for %s", harness)
		}
		event, err := adapter.Parse([]byte(payload), ingest)
		if err != nil {
			t.Fatalf("%s: %v", harness, err)
		}
		if got := string(reply.Answer(event, ingest.PayloadByteCount)); got != want || !HookTakesContext(event) {
			t.Errorf("%s answered %q, want %q", harness, got, want)
		}
		event.Harness = geminiHookHarness
		if got := reply.Answer(event, ingest.PayloadByteCount); got != nil || HookTakesContext(event) {
			t.Errorf("a harness whose shape is not known was answered %q", got)
		}
	}
	adapter, _ := HookAdapterFor(claudeHookHarness)
	prompt, err := adapter.Parse([]byte(`{"session_id":"ours","hook_event_name":"UserPromptSubmit","prompt":"go"}`), ingest)
	if err != nil {
		t.Fatal(err)
	}
	if got := reply.Answer(prompt, ingest.PayloadByteCount); got != nil {
		t.Errorf("a prompt was answered %q", got)
	}
	if ingest.HookContextTimeout <= sidecar.DefaultThreadSettings().OpeningWait {
		t.Error("the hook leaves before the daemon answers")
	}
}

// The daemon rejects incompatible opt-ins before consulting an offer.
// Old acknowledgements and plain waits have no implicit event payload.
func TestAttachedHookSeparateModes(t *testing.T) {
	server := &McpServer{}
	handler := server.DaemonMethods()[0].Handler
	for _, payload := range []string{
		`{"attached":{"version":0,"wait":true}}`,
		`{"attached":{"version":1,"sidecar":true,"wait":true}}`,
		`{"attached":{"version":2,"wait":true}}`,
		`{"attached":{"version":2,"wait":true,"sidecar":true}}`,
		`{"attached":{"version":2,"wait":false,"sidecar":true}}`,
		`{"attached":{"version":2,"sidecar":true},"payload":{},"byte_count":2}`,
		`{"attached":{"version":2,"sidecar":true,"session":"a/b"}}`,
		`{"attached":{"version":2,"sidecar":true,"decision":"allow"}}`,

		`{"attached":{"version":1,"wait":true},"payload":{}}`,
		`{"attached":{"version":1,"wait":true},"byte_count":2}`,
		`{"attached":{"version":1,"wait":true,"session":"x/y"}}`,
		`{"attached":{"version":1,"wait":true,"allow":true}}`,
		`{"attached":{"version":1,"wait":true,"version":1}}`,
		`{"attached":{"version":1},"oversize":true,"byte_count":2}`,
		`{"attached":{"version":1,"session":"ours"},"payload":{},"byte_count":2}`,

		`{"attached":{"version":1,"ask":true}}`,
		`{"attached":{"version":2,"ask":true,"session":"ours"}}`,
		`{"attached":{"version":1,"ask":true,"session":"x/y"}}`,
		`{"attached":{"version":1,"ask":true,"wait":true,"session":"ours"}}`,
		`{"attached":{"version":2,"ask":true,"sidecar":true,"session":"ours"}}`,
		`{"attached":{"version":1,"ask":true,"session":"ours"},"payload":{},"byte_count":2}`,
	} {
		answer, err := handler(t.Context(), &sidecar.DaemonCall{Params: json.RawMessage(payload)})
		if err == nil || answer != nil {
			t.Fatalf("accepted %s", payload)
		}
	}
	if !(&HookEventParams{Attached: &HookTaskRequest{Version: 2, Sidecar: true}}).validTask() || !(&HookEventParams{}).validTask() || !(&HookEventParams{Attached: &HookTaskRequest{Version: 1, Wait: true}}).validTask() ||
		!(&HookEventParams{Payload: json.RawMessage("{}"), ByteCount: 2, Attached: &HookTaskRequest{Version: 1}}).validTask() ||
		!(&HookEventParams{Attached: &HookTaskRequest{Version: 1, Ask: true, Session: "ours"}}).validTask() {
		t.Fatal("ordinary forms refused")
	}
}

// A relay of harness's process on env's network, as a handshake leaves it, with the device's queue. The host has no
// session and no vault, so what answers here reads neither.
func testAttachedHookRelay(env *hookTestEnv, harness *sidecartest.FakeHarness, current func() bool) *sidecar.HarnessSessionQueue {
	queue := sidecar.NewHarnessSessionQueue(nil)
	bindings := &env.server.attached
	bindings.stateLock.Lock()
	defer bindings.stateLock.Unlock()
	bindings.queue = queue
	bindings.hosts = map[sidecar.Id]*sidecar.AttachedHarnessHost{env.networkId: {}}
	bindings.relays = map[*McpSession]*sidecar.AttachedHarnessRelay{{}: {
		NetworkId: env.networkId, Binary: claudeHookHarness, Process: harness.Process().Identity, Current: current,
	}}
	return queue
}

// `ur hook` asks at the end of a session's turn whether a task waits for it. The daemon says so for the one session of
// the caller's own harness that has one, waiting or running, and answers nothing for any other.
func TestAttachedHookAsksForATask(t *testing.T) {
	env := newHookTestEnv(t)
	harness, other := env.harness(claudeHookHarness), env.harness(claudeHookHarness)
	queue := testAttachedHookRelay(env, harness, func() bool { return true })
	handler := env.server.DaemonMethods()[0].Handler
	ask := func(harness *sidecartest.FakeHarness, session string) bool {
		t.Helper()
		pid := int64(harness.ShellChild("ur").Identity.Pid)
		params, err := json.Marshal(&HookEventParams{Attached: &HookTaskRequest{Version: 1, Ask: true, Session: session}})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := handler(t.Context(), &sidecar.DaemonCall{NetworkId: env.networkId, Params: params, Hello: &sidecar.DaemonHello{
			Mode: sidecar.DaemonModeHook, Version: sidecar.Version, Harness: claudeHookHarness, Pid: pid, PeerPid: pid,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if answer == nil {
			return false
		}
		reply, ok := answer.(*HookTaskReply)
		if !ok || !reply.Waits(session) || reply.Waits("another") {
			t.Fatalf("answered %+v", answer)
		}
		return true
	}
	if ask(harness, "ours") {
		t.Fatal("a task waits where none was sent")
	}
	id := sidecar.NewId()
	facts := sidecar.HarnessSessionFacts{Session: env.networkId.String() + "/" + claudeHookHarness + "/ours", Busy: true}
	if _, err := queue.Offer(facts, sidecar.HarnessSessionRequest{Id: id, WhenBusy: sidecar.HarnessWhenBusyQueue}); err != nil {
		t.Fatal(err)
	}
	if !ask(harness, "ours") || ask(harness, "another") || ask(other, "ours") {
		t.Fatal("a waiting task is its own session's alone")
	}
	// started, it still holds the session: its turn's end is where it is steered, stopped or finished
	if _, ok := queue.Idle(facts.Session); !ok {
		t.Fatal("the task did not start")
	}
	if _, err := queue.Take(id); err != nil {
		t.Fatal(err)
	}
	if !ask(harness, "ours") {
		t.Fatal("a running task holds no session")
	}
	queue.Finish(id)
	if ask(harness, "ours") {
		t.Fatal("a finished task still waits")
	}
}

// A turn's end that asks for no task is not held for the session's registration, which can take as long as the
// network does: the daemon goes on with it alone.
func TestAttachedHookWithNoTaskIsNotHeld(t *testing.T) {
	env := newHookTestEnv(t)
	ingest := env.server.settings.Ingest
	ingest.HookExitTimeout, ingest.HookTaskTimeout, ingest.AttachedObserveTimeout = time.Nanosecond, time.Hour, time.Hour
	harness := env.harness(claudeHookHarness)
	release := make(chan struct{})
	testAttachedHookRelay(env, harness, func() bool { <-release; return false })
	finished := make(chan error, 1)
	go func() { finished <- harness.Hook(harness.Payload("ours", "Stop", nil)) }()
	select {
	case err := <-finished:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(mcpTestTimeout):
		t.Error("the turn's end waited for the registration")
	}
	close(release)
}

// Whether a hook's goroutine stands at its session's registration.
func testHookWaitsForItsSession() bool {
	dump := make([]byte, 1024*1024)
	for _, stack := range strings.Split(string(dump[:runtime.Stack(dump, true)]), "\n\n") {
		head, frames, _ := strings.Cut(stack, "\n")
		if strings.Contains(head, "[select") && strings.HasPrefix(frames, "github.com/urnetwork/sidecar/mcp.(*attachedObservation).start(") {
			return true
		}
	}
	return false
}

// A turn's end that asks for its session's task waits for the session's registration past the bound every other hook
// has, since the task goes to the session as this event left it. Without the wait `ur hook` is answered with no task.
func TestAttachedHookWithATaskWaitsForItsSession(t *testing.T) {
	env := newHookTestEnv(t)
	ingest := env.server.settings.Ingest
	ingest.HookExitTimeout, ingest.HookTaskTimeout, ingest.AttachedObserveTimeout = 0, time.Hour, time.Hour
	harness := env.harness(claudeHookHarness)
	release := make(chan struct{})
	testAttachedHookRelay(env, harness, func() bool { <-release; return false })
	pid := int64(harness.ShellChild("ur").Identity.Pid)
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Version: sidecar.Version, Harness: claudeHookHarness, Cwd: hookTestCwd, Pid: pid, PeerPid: pid}
	payload := harness.Payload("ours", "Stop", nil)
	params := &HookEventParams{Payload: payload, ByteCount: int64(len(payload)), Attached: &HookTaskRequest{Version: 1}}
	finished := make(chan error, 1)
	go func() { finished <- env.server.HandleHook(t.Context(), hello, env.networkId, env.network, params) }()
	released := sync.OnceFunc(func() { close(release) })
	defer released()
	guard := time.After(mcpTestTimeout)
	for !testHookWaitsForItsSession() {
		select {
		case err := <-finished:
			t.Fatalf("a turn's end that asks for its task went on without its session: %v", err)
		case <-guard:
			t.Fatal("the turn's end never came to its session's registration")
		default:
			runtime.Gosched()
		}
	}
	released()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

// What the server warns of.
type testHookWarnings struct {
	sidecar.Logger
	stateLock sync.Mutex
	lines     []string
}

func (self *testHookWarnings) Warningf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, fmt.Sprintf(format, args...))
}

// A turn's end that asks for no task, its question unanswered in time, still ends the task that ran in the turn. The
// host here has no session to end it in, which the server warns of: once for the running task's own turn, and never for
// a task that waits, another session's turn or a subagent's.
func TestAttachedHookEndsTheTurnsTask(t *testing.T) {
	env := newHookTestEnv(t)
	log := &testHookWarnings{Logger: sidecar.NewNoopLogger()}
	env.server.log = log
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		captured.Event.attached = &attachedRecordTarget{run: &ingestRun{threadAssistant: "checked"}}
		return nil
	})
	harness := env.harness(claudeHookHarness)
	queue := testAttachedHookRelay(env, harness, func() bool { return false })
	check := func(when, session, event string, want int) {
		t.Helper()
		if err := harness.Hook(harness.Payload(session, event, nil)); err != nil {
			t.Fatal(err)
		}
		log.stateLock.Lock()
		defer log.stateLock.Unlock()
		if len(log.lines) != want {
			t.Fatalf("%s: warned %q, want %d", when, log.lines, want)
		}
	}
	id := sidecar.NewId()
	facts := sidecar.HarnessSessionFacts{Session: env.networkId.String() + "/" + claudeHookHarness + "/ours", Busy: true}
	if _, err := queue.Offer(facts, sidecar.HarnessSessionRequest{Id: id, WhenBusy: sidecar.HarnessWhenBusyQueue}); err != nil {
		t.Fatal(err)
	}
	check("a waiting task", "ours", "Stop", 0)
	if _, ok := queue.Idle(facts.Session); !ok {
		t.Fatal("the task did not start")
	}
	if _, err := queue.Take(id); err != nil {
		t.Fatal(err)
	}
	check("another session's turn", "another", "Stop", 0)
	check("a subagent's turn", "ours", "SubagentStop", 0)
	check("the task's turn", "ours", "Stop", 1)
	queue.Finish(id)
	check("a finished task", "ours", "Stop", 1)
}

// A turn's end whose session can't be read, as while the store is away, hands over no task and still ends the one that
// ran in the turn, however the turn ended. The host here has no session to read or end it in, which the server warns of.
func TestAttachedHookEndsTheTaskOfAnUnreadSession(t *testing.T) {
	env := newHookTestEnv(t)
	log := &testHookWarnings{Logger: sidecar.NewNoopLogger()}
	env.server.log = log
	harness := env.harness(claudeHookHarness)
	queue := testAttachedHookRelay(env, harness, func() bool { return true })
	pid := int64(harness.ShellChild("ur").Identity.Pid)
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Version: env.server.settings.Version, Harness: claudeHookHarness, Pid: pid, PeerPid: pid}
	id := sidecar.NewId()
	facts := sidecar.HarnessSessionFacts{Session: env.networkId.String() + "/" + claudeHookHarness + "/ours"}
	if _, err := queue.Offer(facts, sidecar.HarnessSessionRequest{Id: id, WhenBusy: sidecar.HarnessWhenBusyQueue}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Take(id); err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, check := range []struct {
		event HookEvent
		ends  bool
	}{
		{event: HookEvent{Kind: HookEventStop, HarnessEvent: "Stop"}, ends: true},
		{event: HookEvent{Kind: HookEventStop, HarnessEvent: "StopFailure", StopError: "rate_limit"}, ends: true},
		{event: HookEvent{Kind: HookEventStop, HarnessEvent: "SubagentStop"}},
		{event: HookEvent{Kind: HookEventUserPrompt, HarnessEvent: "UserPromptSubmit"}},
	} {
		event := check.event
		event.Harness, event.SessionId = claudeHookHarness, "ours"
		event.attached = &attachedRecordTarget{run: &ingestRun{threadAssistant: "checked"}}
		if reply := env.server.taskAtHook(t.Context(), hello, env.networkId, mcpCallerProcess{harness: harness.Process().Identity}, &event, nil); reply != nil {
			t.Fatalf("%s was answered %+v", event.HarnessEvent, reply)
		}
		if check.ends {
			want++
		}
		if len(log.lines) != want {
			t.Fatalf("%s: warned %q, want %d", event.HarnessEvent, log.lines, want)
		}
	}
}

// `ur hook` leaves after 300 ms, so on a busy machine it is gone while the daemon still takes its event. The task of the
// session it spoke for is found all the same: the host is asked to end it, and warned of as above, having no session.
func TestAttachedHookGoneBeforeItsTaskIsTold(t *testing.T) {
	env := newHookTestEnv(t)
	log := &testHookWarnings{Logger: sidecar.NewNoopLogger()}
	env.server.log = log
	harness := env.harness(claudeHookHarness)
	hook := harness.ShellChild("ur")
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		captured.Event.attached = &attachedRecordTarget{run: &ingestRun{threadAssistant: "checked"}}
		env.table.Exit(hook.Identity.Pid)
		return nil
	})
	queue := testAttachedHookRelay(env, harness, func() bool { return false })
	id := sidecar.NewId()
	facts := sidecar.HarnessSessionFacts{Session: env.networkId.String() + "/" + claudeHookHarness + "/ours"}
	if _, err := queue.Offer(facts, sidecar.HarnessSessionRequest{Id: id, WhenBusy: sidecar.HarnessWhenBusyQueue}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Take(id); err != nil {
		t.Fatal(err)
	}
	if err := harness.HookFrom(hook, harness.Payload("ours", "Stop", nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.table.Process(hook.Identity.Pid); err == nil {
		t.Fatal("the hook is still there")
	}
	log.stateLock.Lock()
	defer log.stateLock.Unlock()
	if len(log.lines) != 1 || strings.Contains(log.lines[0], errHookTaskUnavailable.Error()) {
		t.Fatalf("the task of a hook that left was not found: warned %q", log.lines)
	}
}

// Between `ur update` and the daemon's restart the hooks are the new release's. An event of theirs is captured, and the
// end of a turn ends the task that ran in it, which the host here, having no session, has the server warn of. But such
// a hook is told of no task and handed none, as the daemon's own version is.
func TestAttachedHookOfAnotherVersion(t *testing.T) {
	env := newHookTestEnv(t)
	log := &testHookWarnings{Logger: sidecar.NewNoopLogger()}
	env.server.log = log
	captured := 0
	env.server.SetHookCapture(func(ctx context.Context, hook *HookCaptured) error {
		captured += 1
		hook.Event.attached = &attachedRecordTarget{run: &ingestRun{threadAssistant: "checked"}}
		return nil
	})
	harness := env.harness(claudeHookHarness)
	queue := testAttachedHookRelay(env, harness, func() bool { return false })
	id := sidecar.NewId()
	facts := sidecar.HarnessSessionFacts{Session: env.networkId.String() + "/" + claudeHookHarness + "/ours"}
	if _, err := queue.Offer(facts, sidecar.HarnessSessionRequest{Id: id, WhenBusy: sidecar.HarnessWhenBusyQueue}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Take(id); err != nil {
		t.Fatal(err)
	}
	question, err := json.Marshal(&HookEventParams{Attached: &HookTaskRequest{Version: 1, Ask: true, Session: "ours"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		version string
		handed  bool
	}{
		{version: sidecar.Version, handed: true},
		{version: "another-version"},
	} {
		pid := int64(harness.ShellChild("ur").Identity.Pid)
		hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Version: check.version, Harness: claudeHookHarness, Cwd: hookTestCwd, Pid: pid, PeerPid: pid}
		answer, err := env.server.DaemonMethods()[0].Handler(t.Context(), &sidecar.DaemonCall{NetworkId: env.networkId, Params: question, Hello: hello})
		if err != nil || (answer != nil) != check.handed {
			t.Errorf("version %q is told of a task as %+v, %v, want told %t", check.version, answer, err, check.handed)
		}
		if _, _, err := env.server.taskPeer(hello, env.networkId); (err == nil) != check.handed {
			t.Errorf("version %q finds the session it may be handed a task of: %v, want found %t", check.version, err, check.handed)
		}
		// a turn's end tells of the task whatever the version, and so does an event that ur answers nothing where its hook
		// asked for a task all the same
		for _, end := range []struct {
			event string
			asked *HookTaskRequest
		}{{event: "Stop"}, {event: "StopFailure", asked: &HookTaskRequest{Version: 1}}} {
			before := captured
			payload := harness.Payload("ours", end.event, nil)
			params := &HookEventParams{Payload: payload, ByteCount: int64(len(payload)), Attached: end.asked}
			if err := env.server.HandleHook(t.Context(), hello, env.networkId, env.network, params); err != nil {
				t.Fatal(err)
			}
			warned := func() []string {
				log.stateLock.Lock()
				defer log.stateLock.Unlock()
				lines := log.lines
				log.lines = nil
				return lines
			}()
			if captured != before+1 || len(warned) != 1 || strings.Contains(warned[0], errHookTaskUnavailable.Error()) {
				t.Errorf("the %s of version %q was captured %d times, and warned %q of its task", end.event, check.version, captured-before, warned)
			}
		}
	}
}

// No task reply overrides an outward permission check or grants standing access.
func TestAttachedHookSingleDecision(t *testing.T) {
	e := &HookEvent{SessionId: "ours", Harness: "claude", Kind: HookEventPermissionRequest}
	r := &HookTaskReply{Version: 1, Session: e.SessionId, Kind: "permission", Decision: "allow"}
	if got := string(r.Answer(e, 1000)); got != `{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}` {
		t.Fatalf("permission %s", got)
	}
	r.Decision = "always allow"
	if r.Answer(e, 1000) != nil {
		t.Fatal("standing answer")
	}
	r.Decision = "deny"
	e.ToolServer = urMcpServerName
	if r.Answer(e, 1000) != nil {
		t.Fatal("outward tool")
	}
	e.ToolServer = ""
	e.Harness = "gemini"
	if r.Answer(e, 1000) != nil {
		t.Fatal("non-relay hook")
	}
}

// A detached shell's exit is a notification, never a permission result.
func TestAttachedNotification(t *testing.T) {
	event := &HookEvent{Kind: HookEventNotification, Harness: "copilot", HarnessEvent: "notification", SessionId: "owner"}
	reply := &HookTaskReply{Version: 1, Session: "owner", Kind: "notification", Text: "review only"}
	if answer := string(reply.Answer(event, 1024)); answer != "{\"additionalContext\":\"review only\"}" {
		t.Fatal(answer)
	}
	event.HarnessEvent = "permissionRequest"
	if reply.Answer(event, 1024) != nil {
		t.Fatal("notification reached a prompt")
	}
}

// A daemon connection can renew a bounded poll but cannot switch relay,
// version or session. Even a matching conversation on a new process is
// different, and an uncertain result makes further requests unusable.
func TestAttachedWatchConnection(t *testing.T) {
	bindings := &mcpAttachedBindings{}
	relay := &sidecar.AttachedHarnessRelay{Binary: "grok"}
	request := &HookTaskRequest{Version: 1, Wait: true}
	done := make(chan struct{})
	defer close(done)
	first, err := bindings.claimWatch(done, relay, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("two active waits")
	}
	bindings.finishWatch(first, &sidecar.AttachedHarnessWatch{}, &HookTaskReply{Version: 1, Session: "one", Kind: "timeout"})
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("missing session")
	}
	request.Session = "one"
	replacement := *relay
	if _, err := bindings.claimWatch(done, &replacement, request); err == nil {
		t.Fatal("inherited another process")
	}
	second, err := bindings.claimWatch(done, relay, request)
	if err != nil || second != first {
		t.Fatal("failed to renew", err)
	}
	bindings.finishWatch(second, nil, nil)
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("retried an uncertain result")
	}
	other := make(chan struct{})
	defer close(other)
	if _, err := bindings.claimWatch(other, &sidecar.AttachedHarnessRelay{Binary: "agy"}, &HookTaskRequest{Version: 2, Sidecar: true}); err == nil {
		t.Fatal("no trusted process owner")
	}
}

// `ur hook` leaves at its bound. What the asking device is told of an event no
// harness reads an answer to goes on, for a time of its own, and an answer the
// hook was to carry is given up with it.
func TestAttachedHookToldAfterItLeft(t *testing.T) {
	env := newHookTestEnv(t)
	left, leave := context.WithCancel(t.Context())
	leave()
	for _, check := range []struct {
		event  *HookEvent
		goesOn bool
	}{
		{event: &HookEvent{Harness: claudeHookHarness, Kind: HookEventStop, StopError: "rate_limit"}, goesOn: true},
		{event: &HookEvent{Harness: "grok", Kind: HookEventPermissionRequest}, goesOn: true},
		{event: &HookEvent{Harness: claudeHookHarness, Kind: HookEventPermissionRequest}},
		{event: &HookEvent{Harness: claudeHookHarness, Kind: HookEventStop}},
	} {
		ctx, cancel := env.server.taskHookContext(left, check.event)
		_, bounded := ctx.Deadline()
		if goesOn := ctx.Err() == nil; goesOn != check.goesOn || bounded != check.goesOn {
			t.Errorf("after its hook left, %+v goes on %t within a bound %t, want %t", check.event, goesOn, bounded, check.goesOn)
		}
		cancel()
	}
}

// Claude Code ends a turn its plan's limit stopped with StopFailure, not Stop:
// the event carries the error, no reply answers it, and only the plan's own
// limit is one (BOT-6).
func TestAttachedHookTurnFailure(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	adapter, ok := HookAdapterFor(claudeHookHarness)
	if !ok {
		t.Fatal("unregistered hook")
	}
	for _, check := range []struct{ field, word, reason, limit string }{
		{`"error":"rate_limit","error_details":"429 Too Many Requests",`, "rate_limit", "limit", "rate_limit"},
		{`"error":"billing_error",`, "billing_error", "limit", "billing_error"},
		{`"error":"server_error",`, "server_error", "failed", ""},
		{``, "unknown", "failed", ""},
	} {
		event, err := adapter.Parse([]byte(`{"session_id":"ours","transcript_path":"/work/t.jsonl","cwd":"/work/project","hook_event_name":"StopFailure",`+
			check.field+`"last_assistant_message":"synthetic limit"}`), ingest)
		if err != nil || event.Kind != HookEventStop || event.StopError != check.word || event.Unknown || event.Drifted {
			t.Fatalf("%q read as %+v, %v", check.field, event, err)
		}
		if reason, limit := hookTurnFailure(event.StopError); reason != check.reason || limit != check.limit {
			t.Fatalf("%q ends the run as %q with limit %q", check.word, reason, limit)
		}
	}
	event, err := adapter.Parse([]byte(`{"session_id":"ours","cwd":"/work/project","hook_event_name":"Stop","stop_hook_active":false}`), ingest)
	if err != nil || event.StopError != "" {
		t.Fatalf("a turn that ended by itself read as %+v, %v", event, err)
	}
	// Claude Code raises it only for a hook that asks for it
	args := testHarnessArgs(claudeHookHarness, t.TempDir(), t.TempDir())
	testInstallHarness(t, args)
	settings := struct {
		Hooks map[string]json.RawMessage `json:"hooks"`
	}{}
	if err := json.Unmarshal([]byte(testGatewayRead(t, filepath.Join(args.Home, ".claude", "settings.json"))), &settings); err != nil {
		t.Fatal(err)
	}
	if settings.Hooks["StopFailure"] == nil || settings.Hooks["Stop"] == nil {
		t.Fatalf("ur's install hooks only %d events", len(settings.Hooks))
	}
}

// A subagent that ends leaves its session at work: only the session's own turn end reports it idle, when its next task
// may start (BOT-6).
func TestAttachedSubagentLeavesItsSessionAtWork(t *testing.T) {
	env := newHookTestEnv(t)
	harness := env.harness(codexHookHarness)
	caller := mcpCallerProcess{harness: harness.Process().Identity}
	hello := harness.RelayHello("")
	key := mcpAttachedKey{network: env.networkId, process: caller.harness, binary: codexHookHarness}
	for event, idle := range map[string]bool{"Stop": true, "SubagentStop": false} {
		// with no relay yet, the server keeps what it would report
		env.server.noteAttached(t.Context(), env.networkId, hello, caller, &HookEvent{
			Harness: codexHookHarness, HarnessEvent: event, Kind: HookEventStop, SessionId: "ours", Model: "synthetic", Cwd: hookTestCwd,
			attached: &attachedRecordTarget{run: &ingestRun{networkId: env.networkId, runId: sidecar.NewId()}},
		}, nil, 0)
		if hook := env.server.attached.starts[key]; hook == nil || hook.Idle != idle {
			t.Errorf("%s reports %+v, want idle %t", event, hook, idle)
		}
	}
}

// The prompt of a harness that takes no answer from ur names the same tool and
// input in either spelling, and nothing where it names no tool.
func TestAttachedHookPermissionPrompt(t *testing.T) {
	for _, payload := range []string{
		`{"toolName":"shell","toolArgs":{"command":"make \u003e log \u0026"}}`,
		`{"tool_name":"shell","tool_input":{"command":"make > log &"}}`,
	} {
		if tool, input := hookPermissionPrompt([]byte(payload)); tool != "shell" || input != `{"command":"make > log &"}` {
			t.Fatalf("%s names %q with %q", payload, tool, input)
		}
	}
	for _, payload := range []string{`{}`, `[`} {
		if tool, _ := hookPermissionPrompt([]byte(payload)); tool != "" {
			t.Fatalf("%s names %q", payload, tool)
		}
	}
}
