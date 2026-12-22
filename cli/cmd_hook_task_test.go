package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A bounded local wait contains no event, prints nothing at timeout and
// never accepts another session's answer or an old acknowledgement.
func TestHookAttachedWait(t *testing.T) {
	for _, test := range []struct {
		reply   *mcp.HookTaskReply
		ok      bool
		printed string
	}{
		{&mcp.HookTaskReply{Version: 1, Session: "only", Kind: "timeout"}, true, ""},
		{&mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "try this"}, true, "try this\n"},
		{&mcp.HookTaskReply{Version: 1, Session: "other", Kind: "task", Text: "hidden"}, false, ""},
		{&mcp.HookTaskReply{Version: 1, Session: "only", Kind: "permission", Decision: "allow"}, false, ""},
		{nil, false, ""},
	} {
		d := startTestHookDaemon(t, shortTestDirectory(t))
		cli, stdout, stderr := newTestHookCli(t, d.socketPath)
		finished := runTestHook(t.Context(), cli, "ignored", "grok", "--wait", "--session=only")
		call := d.next(t, finished)
		call.taskReply = test.reply
		close(call.release)
		if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "grok" || call.params.Attached == nil || !call.params.Attached.Wait || call.params.Attached.Version != 1 || call.params.Attached.Session != "only" || call.params.ByteCount != 0 || len(call.params.Payload) != 0 {
			t.Fatalf("unexpected wait %+v", call.params)
		}
		code := awaitTestHook(t, finished)
		if (code == urExitOk) != test.ok || stdout.String() != test.printed {
			t.Fatalf("reply %+v exit %d stdout %q stderr %q", test.reply, code, stdout, stderr)
		}
	}
}

// The ordinary hook only opts in for events that can consume a reply.
func TestHookAttachedTurn(t *testing.T) {
	d := startTestHookDaemon(t, shortTestDirectory(t))
	cli, stdout, stderr := newTestHookCli(t, d.socketPath)
	payload := `{"session_id":"only","hook_event_name":"Stop"}`
	finished := runTestHook(t.Context(), cli, payload, "claude")
	call := d.next(t, finished)
	call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "a new task"}
	close(call.release)
	if call.params.Attached == nil || call.params.Attached.Wait || call.params.Attached.Session != "" || string(call.params.Payload) != payload || call.params.ByteCount != int64(len(payload)) {
		t.Fatalf("unexpected hook %+v", call.params)
	}
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.String() != `{"decision":"block","reason":"a new task"}`+"\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// At the end of its turn a session waits for the task the daemon is signing
// the start of, past HookExitTimeout, which has passed before the hook
// starts. A subagent's end hands nothing over and keeps the shorter bound.
func TestHookTurnEndWaitsForTheTask(t *testing.T) {
	d := startTestHookDaemon(t, shortTestDirectory(t))
	cli, stdout, stderr := newTestHookCli(t, d.socketPath)
	cli.ingest.HookExitTimeout = 0
	finished := runTestHook(t.Context(), cli, `{"session_id":"only","hook_event_name":"Stop"}`, "claude")
	call := d.next(t, finished)
	select {
	case code := <-finished:
		t.Fatalf("ur hook exited %d before the task was handed over", code)
	default:
	}
	call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "a new task"}
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.String() != `{"decision":"block","reason":"a new task"}`+"\n" || stderr.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	short, stdout, _ := newTestHookCli(t, d.socketPath)
	short.ingest.HookExitTimeout = 0
	short.spawnDaemon = func(args []string) error { return nil }
	if code := awaitTestHook(t, runTestHook(t.Context(), short, `{"session_id":"only","hook_event_name":"SubagentStop"}`, "claude")); code != urExitOk || stdout.Len() != 0 {
		t.Fatalf("a subagent's end: exit %d stdout %q", code, stdout)
	}
	select {
	case <-d.calls:
		t.Fatal("a subagent's end waited past HookExitTimeout")
	default:
	}
}

// Only a version 2 silent receipt may renew the App process. An old
// monitor, task text or different conversation terminates it immediately.
func TestHookAttachedApp(t *testing.T) {
	for _, reply := range []*mcp.HookTaskReply{
		{Version: 1, Session: "only", Kind: "timeout"},
		{Version: 2, Session: "other", Kind: "submitted"},
		{Version: 2, Session: "only", Kind: "task", Text: "hidden"},
		{Version: 2, Session: "only", Kind: "timeout", Text: "hidden"},
		{Version: 2, Session: "only", Kind: "submitted", Decision: "allow"},
	} {
		d := startTestHookDaemon(t, shortTestDirectory(t))
		cli, stdout, _ := newTestHookCli(t, d.socketPath)
		result := runTestHook(t.Context(), cli, "ignored", "agy", "--sidecar")
		session := ""
		for _, response := range []*mcp.HookTaskReply{
			{Version: 2, Session: "only", Kind: "submitted"},
			{Version: 2, Session: "only", Kind: "timeout"},
			reply,
		} {
			call := d.next(t, result)
			request := call.params.Attached
			if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "agy" || request == nil || request.Version != 2 ||
				!request.Sidecar || request.Session != session || request.Wait || call.params.ByteCount != 0 || len(call.params.Payload) != 0 {
				t.Fatal("unexpected companion request", request)
			}
			session = "only"
			call.taskReply = response
			close(call.release)
		}
		if awaitTestHook(t, result) == urExitOk || stdout.Len() != 0 {
			t.Fatal("invalid reply accepted or printed")
		}
	}
}
