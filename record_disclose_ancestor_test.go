//go:build !js && !ios && !android && !sdk_mobile_bind

// RECORD.md section 20's "a command under a harness process is refused", the ancestry half
// (record_disclose_ancestor.go): a caller is under a harness when a run's harness process is among its ancestors, a
// process that reused a harness's pid is not one, and a caller whose ancestry cannot be read is taken as under one.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

func TestHarnessAncestorReadsTheCallersAncestry(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "bash")
	table.add(40, 30, 400, "ur")
	table.add(50, 10, 500, "ur")
	ctx := context.Background()
	ingest := DefaultSidecarSettings().Ingest
	if harnessAncestorOn(ctx, runs, table, ingest, 40) {
		t.Fatal("a caller with no run among its ancestors reads as under a harness")
	}
	// a run of an earlier process that held pid 20 is no ancestor
	if err := runs.Create(ctx, &RunFile{RunId: NewId(), Harness: "claude", ProcessId: 20, ProcessStartMillis: 50}); err != nil {
		t.Fatal(err)
	}
	if harnessAncestorOn(ctx, runs, table, ingest, 40) {
		t.Fatal("a run of a process that held the pid before reads as an ancestor")
	}
	if err := runs.Create(ctx, &RunFile{RunId: NewId(), Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	if !harnessAncestorOn(ctx, runs, table, ingest, 40) {
		t.Fatal("a command an agent's shell ran does not read as under its harness")
	}
	if harnessAncestorOn(ctx, runs, table, ingest, 50) {
		t.Fatal("a command a person typed beside the harness reads as under it")
	}
	// no readable ancestry: the closed reading
	if !harnessAncestorOn(ctx, runs, table, ingest, 999) || !harnessAncestorOn(ctx, runs, table, ingest, 0) {
		t.Fatal("a caller whose ancestry cannot be read is let through")
	}
}

// A daemon that hosts no network has no run file, so a harness's program or mark alone tells an agent there, and a
// caller whose ancestry does not read is one.
func TestHarnessAncestorWithoutANetwork(t *testing.T) {
	table := &testMarkTable{testProcessTable: testProcessTable{}, marks: map[int]string{40: "", 50: agentMarkVariable, 60: ""}}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "codex")
	table.add(40, 20, 400, "ur")
	table.add(50, 10, 500, "ur")
	table.add(60, 10, 600, "ur")
	ingest := DefaultSidecarSettings().Ingest
	ingest.Processes = table
	underHarness := programDaemonUnderHarness(&Daemon{settings: &DaemonSettings{Ingest: ingest}})
	for pid, under := range map[int]bool{40: true, 50: true, 60: false, 70: true, 0: true} {
		call := &DaemonCall{Hello: &DaemonHello{PeerPid: int64(pid)}}
		if got := underHarness(t.Context(), call); got != under {
			t.Errorf("process %d is under a harness: %t", pid, got)
		}
	}
	if !underHarness(t.Context(), &DaemonCall{}) {
		t.Error("a caller without a hello is not under a harness")
	}
}

// An agent that starts ur through other programs, however many, is an agent still: where the walk to it ends early the
// caller cannot be told from one. The same holds for the taint, which fails rather than find no run.
func TestHarnessAncestorIsNotLostBehindOtherPrograms(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	ctx := context.Background()
	ingest := DefaultSidecarSettings().Ingest
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "bash")
	table.add(31, 30, 310, "make")
	table.add(32, 31, 320, "python3")
	table.add(33, 32, 330, "ur")
	runId := NewId()
	if err := runs.Create(ctx, &RunFile{RunId: runId, Harness: "claude", ProcessId: 20, ProcessStartMillis: 200}); err != nil {
		t.Fatal(err)
	}
	if !harnessAncestorOn(ctx, runs, table, ingest, 33) {
		t.Error("ur started by a program that an agent's shell started reads as the person's")
	}
	// as many shells as the walk's bound between the agent and ur
	deep := 1000
	table.add(deep, 20, 400, "bash")
	for range ingest.AncestorDepthCount {
		table.add(deep+1, deep, 400, "bash")
		deep += 1
	}
	if !harnessAncestorOn(ctx, runs, table, ingest, deep) {
		t.Error("ur behind more shells than the walk reads is taken for the person's")
	}
	if err := taintAncestorRunsOn(ctx, runs, table, ingest, deep); !errors.Is(err, ErrProcessAncestryUntold) || runs.TaintRecorded(runId) {
		t.Errorf("its taint: %v", err)
	}
	// the shell between them does not read
	table.add(40, 39, 400, "ur")
	if !processKeepsExitedParent && !harnessAncestorOn(ctx, runs, table, ingest, 40) {
		t.Error("ur whose parent does not read is taken for the person's")
	}
}
