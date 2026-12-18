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
