//go:build sidecar_testhooks

package main

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Reports each note written, not yet left, and holds its hook until release is closed.
func holdTestHookNotes(t *testing.T) (written chan struct{}, release chan struct{}) {
	written, release = make(chan struct{}, 8), make(chan struct{})
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name, key string) {
		if name == "hook.note.written" {
			written <- struct{}{}
			<-release
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	return written, release
}

// Waits for the next note, short of the test's end.
func awaitTestHookNote(t *testing.T, written chan struct{}) {
	t.Helper()
	waits, cancel := testHookWaits(t)
	defer cancel()
	select {
	case <-written:
	case <-waits.Done():
		t.Fatal("ur hook wrote no note")
	}
}

// A connect that hangs, as to a daemon whose backlog is full, keeps the hook's whole time: its note is written beside it
// before the deadline, and is left once that passes, so the hook has nothing more to say.
func TestHookLeavesANoteWhenItsConnectHangs(t *testing.T) {
	written, release := holdTestHookNotes(t)
	close(release)
	cli, stdout, stderr := newTestHookCli(t, "fixture-unused")
	cli.spawnDaemon = func(args []string) error { return nil }
	cli.ingest.HookNoteTimeout = cli.ingest.HookExitTimeout
	folder := takeTestHookNotes(t, cli)
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	deadline := newTestHookDeadline(t)
	finished := runTestHook(deadline, cli, testHookNotePayload, "claude")
	awaitTestHookNote(t, written)
	select {
	case code := <-finished:
		t.Fatalf("ur hook exited %d while its connect still had time", code)
	default:
	}
	deadline.pass()
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	checkTestHookNotes(t, folder, 1)
}

// A daemon too busy to answer has the event, so the note written beside the call goes with the hook.
func TestHookDropsItsNoteWithABusyDaemon(t *testing.T) {
	written, release := holdTestHookNotes(t)
	close(release)
	socketPath := filepath.Join(shortTestDirectory(t), "s")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cli, _, stderr := newTestHookCli(t, socketPath)
	cli.ingest.HookNoteTimeout = cli.ingest.HookExitTimeout
	folder := takeTestHookNotes(t, cli)
	deadline := newTestHookDeadline(t)
	finished := runTestHook(deadline, cli, testHookNotePayload, "claude")
	session, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	reader := bufio.NewReader(session)
	for range 2 {
		if _, err := reader.ReadBytes('\n'); err != nil {
			t.Fatalf("the hook sent no event: %s", err)
		}
	}
	awaitTestHookNote(t, written)
	deadline.pass()
	if code := awaitTestHook(t, finished); code != urExitOk || stderr.Len() != 0 {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
	checkTestHookNotes(t, folder, 0)
}

// Two hooks of one session that miss the daemon at once each leave their own note.
func TestTwoHooksAtOnceLeaveTwoNotes(t *testing.T) {
	written, release := holdTestHookNotes(t)
	first, _, _ := newTestHookCli(t, filepath.Join(shortTestDirectory(t), "s"))
	folder := takeTestHookNotes(t, first)
	finished := []chan int{}
	for range 2 {
		cli, _, _ := newTestHookCli(t, filepath.Join(shortTestDirectory(t), "s"))
		cli.stateDirectory = first.stateDirectory
		finished = append(finished, runTestHook(t.Context(), cli, testHookNotePayload, "claude"))
	}
	awaitTestHookNote(t, written)
	awaitTestHookNote(t, written)
	close(release)
	for _, hook := range finished {
		if code := awaitTestHook(t, hook); code != urExitOk {
			t.Errorf("exit %d", code)
		}
	}
	checkTestHookNotes(t, folder, 2)
}
