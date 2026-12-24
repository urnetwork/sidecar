//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The process a session's hello names (daemon_peer.go): a pid that was handed on is no longer the caller's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// A caller whose process ended, its pid handed on to a program the person started: every rule that reads its ancestry
// takes it for one that has ended, and none for the stranger.
func TestDaemonPeerWhosePidWasHandedOnHasEnded(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	ingest := DefaultSidecarSettings().Ingest
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(40, 20, 400, "ur")
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	hello := &DaemonHello{Mode: DaemonModeControl}
	hello.setPeer(daemonPeerProcessOn(table, 40))
	ctx := withDaemonPeer(t.Context(), hello)

	// the agent's program ends, and the person's shell starts one that gets its pid
	table.add(40, 10, 900, "ur")
	if err := taintAncestorRunsOn(ctx, runs, table, ingest, 40); !errors.Is(err, ErrProcessUnknown) {
		t.Errorf("the taint: %v", err)
	}
	marked := false
	if err := ancestorRunsOn(ctx, runs, table, ingest, 40, func(runId Id) error { marked = true; return nil }); !errors.Is(err, ErrProcessUnknown) || marked {
		t.Errorf("the mark: %v", err)
	}
	if !harnessAncestorOn(ctx, runs, table, ingest, 40) {
		t.Error("the caller is taken for the person whose program has its pid")
	}
	if _, err := webSearchAncestorRunsOn(ctx, runs, table, ingest, 40); !errors.Is(err, ErrProcessUnknown) {
		t.Errorf("a web search's runs: %v", err)
	}
	if _, err := supportCallerRunOn(ctx, runs, table, ingest, 40); !errors.Is(err, ErrProcessUnknown) {
		t.Errorf("a support message's run: %v", err)
	}
	if hello.PeerIs(sshProcessChain(table, 40, ingest.AncestorDepthCount)[0]) {
		t.Error("a command over ssh takes the stranger's chain")
	}

	// the stranger's own call is the person's, and so is one whose session ctx does not name
	own := &DaemonHello{Mode: DaemonModeControl}
	own.setPeer(daemonPeerProcessOn(table, 40))
	for _, ctx := range []context.Context{withDaemonPeer(t.Context(), own), t.Context()} {
		if err := taintAncestorRunsOn(ctx, runs, table, ingest, 40); err != nil || harnessAncestorOn(ctx, runs, table, ingest, 40) {
			t.Errorf("the person's own program: %v", err)
		}
	}
	if runs.TaintRecorded(runId) {
		t.Error("a run was tainted by a program that is not the agent's")
	}
}

// A process that had ended before the daemon took its connection is nobody, whoever gets its pid.
func TestDaemonPeerThatEndedAtOnceIsNobody(t *testing.T) {
	table := testProcessTable{}
	hello := &DaemonHello{}
	hello.setPeer(daemonPeerProcessOn(table, 40))
	table.add(40, 1, 900, "ur")
	if hello.PeerPid != 40 || hello.PeerIs(ProcessIdentity{Pid: 40, StartMillis: 900}) || hello.PeerIs(ProcessIdentity{Pid: 40, StartMillis: 0}) {
		t.Errorf("a caller that ended before it was read: %+v", hello)
	}
	hello.setPeer(daemonPeerProcessOn(table, 0))
	if hello.PeerPid != 0 || hello.PeerIs(ProcessIdentity{}) {
		t.Errorf("a caller the system does not name: %+v", hello)
	}
}

// Dispatch hands each call the process its hello keeps: the same pid with another start is no longer the caller.
func TestDaemonDispatchKeepsTheCallersProcess(t *testing.T) {
	withoutTestDaemonRules(t)
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	started := startTestDaemon(t, nil)
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.person", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return !harnessAncestorOn(ctx, runs, SystemProcessTable(), DefaultSidecarSettings().Ingest, int(call.Hello.PeerPid)), nil
	}}); err != nil {
		t.Fatal(err)
	}
	var person bool
	if err := dialTestDaemon(t, started, DaemonModeControl).Call(t.Context(), "synthetic.person", nil, false, &person); err != nil || !person {
		t.Fatalf("this process's own call is the person's: %t %v", person, err)
	}
	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		when   string
		start  int64
		person string
	}{
		{when: "the process that connected", start: process.Identity.StartMillis, person: "true"},
		{when: "an earlier process with its pid", start: process.Identity.StartMillis - 10, person: "false"},
		{when: "a process that ended at once", start: daemonPeerEnded, person: "false"},
	} {
		hello := &DaemonHello{Mode: DaemonModeControl}
		hello.setPeer(ProcessIdentity{Pid: os.Getpid(), StartMillis: c.start})
		response := started.daemon.dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"synthetic.person"}`), &daemonSession{hello: hello}, runUnbounded)
		if response.Error != nil || !json.Valid(response.Result) || string(response.Result) != c.person {
			t.Errorf("%s: %s %+v", c.when, response.Result, response.Error)
		}
	}
}

// A hello's process is set in one place, with its start: a pid alone would let a program that gets it later stand for
// the caller.
func TestDaemonPeerIsSetWithItsStart(t *testing.T) {
	set := regexp.MustCompile(`\.PeerPid(, [\w.]+)* (=|:=|\+=) |PeerPid: `)
	found := []string{}
	for _, pattern := range []string{"*.go", "cli/*.go", "mcp/*.go"} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if matched, _ := filepath.Match("*_test.go", filepath.Base(path)); matched {
				continue
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for range set.FindAll(content, -1) {
				found = append(found, path)
			}
		}
	}
	// the second copies a call's hello, its start with it
	if !slices.Equal(found, []string{"daemon_peer.go", "harness_remote_daemon.go"}) {
		t.Errorf("a hello's process is set in %v", found)
	}
}

// Leaves the dispatch's judge of callers aside, for a test's own methods, which have no row and judge the caller
// themselves.
func withoutTestDaemonRules(t *testing.T) {
	t.Helper()
	held := daemonContentGuardOf
	daemonContentGuardOf = nil
	t.Cleanup(func() { daemonContentGuardOf = held })
}
