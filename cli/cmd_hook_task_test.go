package main

import (
	"testing"
	"time"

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
	d.answerTask(t, finished, "only", true)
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

// At the end of its turn a session the daemon has a task for waits, past HookExitTimeout, while the daemon signs the
// task's start.
func TestHookTurnEndWaitsForTheTask(t *testing.T) {
	d := startTestHookDaemon(t, shortTestDirectory(t))
	cli, stdout, stderr := newTestHookCli(t, d.socketPath)
	dials := recordTestHookDials(cli)
	startTime := time.Now()
	finished := runTestHook(t.Context(), cli, `{"session_id":"only","hook_event_name":"Stop"}`, "claude")
	d.answerTask(t, finished, "only", true)
	call := d.next(t, finished)
	checkTestHookBound(t, dials, startTime, cli.ingest.HookTaskAskTimeout)
	checkTestHookBound(t, dials, startTime, cli.ingest.HookTaskTimeout)
	call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "a new task"}
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.String() != `{"decision":"block","reason":"a new task"}`+"\n" || stderr.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// A daemon that does not say in time whether a task waits, or that says it of another session, holds the turn no
// longer than HookExitTimeout: the event goes on and asks for no task. A subagent's end asks nothing.
func TestHookTurnEndWithNoAnswerKeepsTheBound(t *testing.T) {
	d := startTestHookDaemon(t, shortTestDirectory(t))
	for _, c := range []struct {
		event string
		// the answer to the question, nil where its time has passed before it is asked
		answer *mcp.HookTaskReply
	}{
		{event: "Stop"},
		{event: "Stop", answer: &mcp.HookTaskReply{Version: 1, Session: "another", Kind: "waiting"}},
		{event: "Stop", answer: &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "hidden"}},
		{event: "SubagentStop"},
	} {
		cli, stdout, stderr := newTestHookCli(t, d.socketPath)
		if c.answer == nil {
			cli.ingest.HookTaskAskTimeout = 0
		}
		dials := recordTestHookDials(cli)
		startTime := time.Now()
		finished := runTestHook(t.Context(), cli, `{"session_id":"only","hook_event_name":"`+c.event+`"}`, "claude")
		if c.answer != nil {
			question := d.next(t, finished)
			question.taskReply = c.answer
			close(question.release)
		}
		call := d.next(t, finished)
		if len(call.params.Payload) == 0 {
			t.Fatalf("%s sent %+v", c.event, call.params)
		}
		if c.event == "Stop" {
			// the question's
			<-dials
			if call.params.Attached != nil {
				t.Fatalf("a turn no task waits for asked for one: %+v", call.params.Attached)
			}
		}
		checkTestHookBound(t, dials, startTime, cli.ingest.HookExitTimeout)
		call.taskReply = &mcp.HookTaskReply{Version: 1, Session: "only", Kind: "task", Text: "hidden"}
		close(call.release)
		if code := awaitTestHook(t, finished); code != urExitOk || stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("%s: exit %d stdout %q stderr %q", c.event, code, stdout, stderr)
		}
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
