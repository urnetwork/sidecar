package main

// The note ur hook leaves of an event that no daemon took (mcp's hook_note.go; DESIGN.md 16.7): written within the
// hook's own time, before a daemon is started, and only where the event is not the daemon's.

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A hook's prompt, which no note may hold.
const testHookNotePayload = `{"session_id":"s1","cwd":"/tmp/sidecartest/project","transcript_path":"/tmp/sidecartest/s1.jsonl",` +
	`"hook_event_name":"UserPromptSubmit","prompt":"Split the parser"}`

// Has cli's instance take notes, as one whose daemon holds a network does, and answers their folder.
func takeTestHookNotes(t *testing.T, cli *urCli) string {
	t.Helper()
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(stateDirectory, "hook-notes")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	return folder
}

// The names in folder. A hook's own goroutine may ask too, so nothing here ends the test.
func testHookNoteNames(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Error(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Fails t unless folder holds count notes, each whole and of session s1's prompt. A hook's own goroutine may ask too.
func checkTestHookNotes(t *testing.T, folder string, count int) {
	t.Helper()
	names := testHookNoteNames(t, folder)
	if len(names) != count {
		t.Errorf("the notes %v stand, not %d", names, count)
	}
	for _, name := range names {
		content, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			t.Error(err)
			continue
		}
		note := &mcp.HookNote{}
		if err := json.Unmarshal(content, note); err != nil || !strings.HasSuffix(name, ".json") {
			t.Errorf("%s is no note: %v", name, err)
			continue
		}
		if note.Harness != "claude" || note.SessionId != "s1" || note.Kind != mcp.HookEventUserPrompt || note.TimeMillis == 0 ||
			!note.Process.Known() || strings.Contains(string(content), "parser") || strings.Contains(string(content), "sidecartest") {
			t.Errorf("the note says %s", content)
		}
	}
}

// With no daemon the event is gone when the hook exits, so its note stands before a daemon is started, which counts it at
// its start. It says nothing of what the person wrote. A required hook leaves one too, and stops its harness as before.
func TestHookLeavesANoteWithoutDaemon(t *testing.T) {
	for _, test := range []struct {
		args []string
		code int
	}{
		{args: []string{"claude"}, code: urExitOk},
		{args: []string{"claude", "--required"}, code: urExitHookRequired},
	} {
		cli, stdout, _ := newTestHookCli(t, filepath.Join(shortTestDirectory(t), "s"))
		folder := takeTestHookNotes(t, cli)
		spawned := 0
		cli.spawnDaemon = func(args []string) error {
			spawned += 1
			checkTestHookNotes(t, folder, 1)
			return nil
		}
		if code := awaitTestHook(t, runTestHook(t.Context(), cli, testHookNotePayload, test.args...)); code != test.code || stdout.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", test.args, code, stdout.String())
		}
		if spawned != 1 {
			t.Errorf("%v: %d daemons were started", test.args, spawned)
		}
		checkTestHookNotes(t, folder, 1)
	}
}

// Whether the daemon took the event decides whether a note stays: one that ended before it answered may not have, one
// that refused the hook has not, and one that answered has, a refusal of the event itself among the answers.
func TestHookLeavesANoteOnlyOfAnUntakenEvent(t *testing.T) {
	for _, test := range []struct {
		name string
		// what the daemon answers the hello and the event with, before it closes
		answer string
		count  int
	}{
		{name: "ended", count: 1},
		{name: "ended after the hello", answer: `{"ur_local":1,"version":"0"}` + "\n", count: 1},
		{name: "refused the hook", answer: `{"ur_local":1,"version":"0","error":"mode"}` + "\n", count: 1},
		{name: "took it", answer: `{"ur_local":1,"version":"0"}` + "\n" + `{"jsonrpc":"2.0","id":1,"result":null}` + "\n"},
		{name: "refused the event", answer: `{"ur_local":1,"version":"0"}` + "\n" + `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no"}}` + "\n"},
	} {
		socketPath := filepath.Join(shortTestDirectory(t), "s")
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			t.Fatal(err)
		}
		cli, _, stderr := newTestHookCli(t, socketPath)
		folder := takeTestHookNotes(t, cli)
		finished := runTestHook(t.Context(), cli, testHookNotePayload, "claude")
		session, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(session)
		for range 2 {
			if _, err := reader.ReadBytes('\n'); err != nil {
				t.Fatalf("%s: the hook sent no event: %s", test.name, err)
			}
		}
		if _, err := session.Write([]byte(test.answer)); err != nil {
			t.Fatal(err)
		}
		session.Close()
		if code := awaitTestHook(t, finished); code != urExitOk {
			t.Errorf("%s: exit %d", test.name, code)
		}
		listener.Close()
		if names := testHookNoteNames(t, folder); len(names) != test.count {
			t.Errorf("%s: the notes %v stand, not %d; stderr %q", test.name, names, test.count, stderr.String())
		}
	}
}

// A hook that can leave no note, its folder full or none there, says that its event is lost, exits 0 at its bound and
// leaves nothing: a connect that hangs holds each of these until the deadline passes.
func TestHookWithoutRoomForANoteSaysItsEventIsLost(t *testing.T) {
	for _, full := range []bool{true, false} {
		cli, _, stderr := newTestHookCli(t, "fixture-unused")
		cli.spawnDaemon = func(args []string) error { return nil }
		// from the hook's start, as the last of a shorter time
		cli.ingest.HookNoteTimeout = cli.ingest.HookExitTimeout
		cli.ingest.HookNoteCount = 0
		folder := ""
		if full {
			folder = takeTestHookNotes(t, cli)
		}
		dialed := make(chan struct{})
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			close(dialed)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		deadline := newTestHookDeadline(t)
		finished := runTestHook(deadline, cli, testHookNotePayload, "claude")
		<-dialed
		deadline.pass()
		if code := awaitTestHook(t, finished); code != urExitOk || !strings.Contains(stderr.String(), "did not take the event: no answer in time") {
			t.Errorf("full %t: exit %d, stderr %q", full, code, stderr.String())
		}
		if full {
			checkTestHookNotes(t, folder, 0)
		}
	}
}
