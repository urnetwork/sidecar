//go:build linux && sidecar_e2e

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// HOME-1's native harness capture scope. A fresh reader opens the sealed spool and run data in the
// fixture's local store after stopping the recorder. This covers the retry spool in the absence of a vault.
func TestE2eUserHome1LocalHarnessSpool(t *testing.T) {
	requireHome1Loopback(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	world := sidecartest.NewNet(ctx, nil)
	t.Cleanup(world.Close)
	engines := enginenet.NewEngines(t, world, nil)
	device, _, _ := bootstrapTestDaemonOwner(t, ctx, world, engines)
	networkId := device.Identity().NetworkId
	project := t.TempDir()
	directory := shortTestDirectory(t)
	install, tty := newTestInstallHarnessCli(t, t.TempDir(), directory, "y")
	install.cwd = func() (string, error) { return project, nil }
	const harnessName = sidecartest.FakeHarnessClaudeCode
	if code := install.main(ctx, []string{"ur", "install", harnessName, "--project"}); code != urExitOk {
		t.Fatalf("the harness project install exited %d: %s", code, tty.written.String())
	}
	clock := world.Clock()
	processes, err := sidecartest.NewFakeProcessTableOfThisProcess()
	if err != nil {
		t.Fatal(err)
	}
	harness := sidecartest.NewFakeHarness(processes, 1, harnessName, project, nil)
	processes.SpawnPid(os.Getpid(), harness.Process().Identity.Pid, "ur")
	daemon := startS9RecordingDaemon(t, directory, networkId, device, clock, processes, true)
	spool, err := device.Spool()
	if err != nil {
		t.Fatal(err)
	}
	if spool.ByteCount() != 0 {
		t.Fatal("the new device already has spooled records")
	}

	if err := engines.DisconnectStorageServices(ctx); err != nil {
		t.Fatal(err)
	}
	const session = "offline-field-notes"
	const prompt = "Summarize my field notes"
	send := func(event string, fields map[string]any) {
		t.Helper()
		cli, _, stderr := newTestHookCli(t, daemon.socketPath)
		cli.cwd = func() (string, error) { return project, nil }
		cli.stdin = bytes.NewReader(harness.Payload(session, event, fields))
		if code := cli.main(ctx, []string{"ur", "hook", harnessName}); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("the offline %s hook exited %d: %s", event, code, stderr.String())
		}
	}
	send("SessionStart", map[string]any{"source": "startup", "model": "test-model"})
	send("UserPromptSubmit", map[string]any{"prompt": prompt})
	send("SessionEnd", map[string]any{"reason": "prompt_input_exit"})

	localStore := device.LocalStore()
	daemon.daemon.Close()
	select {
	case <-daemon.done:
	case <-ctx.Done():
		t.Fatal("the local recorder did not stop")
	}
	if err := device.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultSidecarSettings()
	runStore, err := sidecar.NewRunStore(localStore, settings.Mcp, clock)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := runStore.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || !slices.Equal(runs[0].SessionIds, []string{session}) || runs[0].Harness != harnessName || runs[0].CoverageMillis == 0 {
		t.Fatalf("the local run store did not retain the finished %s session: %+v", session, runs)
	}
	reader, err := sidecar.NewSpool(localStore, settings.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	if reader.ByteCount() == 0 {
		t.Fatal("the independently opened local spool is empty")
	}
	const draftPrefix = "urnetwork-sidecar-v1/record-draft\x00"
	promptCount := 0
	if err := reader.Drain(ctx, func(_ sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
		if record.Kind != sidecar.SpoolRecordCapture || record.RunId != runs[0].RunId {
			return nil
		}
		encoded, ok := bytes.CutPrefix(record.Bytes, []byte(draftPrefix))
		if !ok {
			return nil
		}
		var draft struct {
			Kind   sidecar.RecordKind   `json:"kind"`
			Source sidecar.RecordSource `json:"source"`
			Body   []byte               `json:"body"`
		}
		if err := json.Unmarshal(encoded, &draft); err != nil {
			return err
		}
		if draft.Kind != sidecar.RecordKindContext || draft.Source != sidecar.RecordSourceHook {
			return nil
		}
		var captured protocol.ContextBody
		if err := proto.Unmarshal(draft.Body, &captured); err != nil {
			return err
		}
		if slices.Equal(captured.GetPrompts(), []string{prompt}) {
			promptCount++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if promptCount != 1 {
		t.Fatalf("the reopened sealed spool held %d context records with the native hook's exact prompt, want 1", promptCount)
	}
	t.Log("a fresh local spool reader reopened the exact offline prompt after the recorder stopped")
}
