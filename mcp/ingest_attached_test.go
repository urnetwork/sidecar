//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A signed sender reaches one stage-2 row on the exact session. Only
// this row, and no title, instruction or user content, is added at start.
func TestAttachedHookRecord(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	var event *HookEvent
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		event = captured.Event
		return env.ingest.captureHook(ctx, captured)
	})
	if err := harness.SessionStart("one", "startup"); err != nil {
		t.Fatal(err)
	}
	if event == nil || event.attached == nil {
		t.Fatal("no record target")
	}
	origin := sidecar.AttachedTaskOrigin{ThreadId: sidecar.AgentThreadId(sidecar.NewId()), SidecarId: sidecar.NewId(), MemberId: sidecar.NewId(), Agent: "asker", Tainted: true}
	before := len(env.writer.of(sidecar.RecordKindContext))
	target := event.attached
	stale := *target
	stale.session = "two"
	if err := stale.start(t.Context(), origin); !errors.Is(err, errAttachedRecord) {
		t.Fatal("wrong session", err)
	}
	if err := target.start(t.Context(), origin); err != nil {
		t.Fatal(err)
	}
	if err := target.start(t.Context(), origin); !errors.Is(err, errAttachedRecord) {
		t.Fatal("duplicate", err)
	}
	contexts := env.writer.of(sidecar.RecordKindContext)
	if len(contexts) != before+1 || !env.runFile(target.run.runId).Tainted {
		t.Fatal("receipt count or taint")
	}
	draft := contexts[before]
	body := draft.Body.(*protocol.ContextBody)
	if draft.RunId == nil || *draft.RunId != target.run.runId || body.Stage != 2 || body.Run == nil || !body.Run.Tainted ||
		body.Run.Agent != "asker" || !bytes.Equal(body.Run.ThreadId, origin.ThreadId[:]) || !bytes.Equal(body.Run.SidecarId, origin.SidecarId.Bytes()) ||
		!bytes.Equal(body.Run.MemberId, origin.MemberId.Bytes()) || len(body.Prompts) > 0 || body.Title != "" || len(body.InstructionFiles) > 0 {
		t.Fatal("wrong context", body)
	}
	original := proto.Clone(body)
	for _, private := range []bool{true, false} {
		team, err := sidecar.RecordProjectForTeam(sidecar.RecordKindContext, body, private)
		if err != nil || team.(*protocol.ContextBody).Run != nil || !proto.Equal(original, body) {
			t.Fatal("projection leaked or mutated the origin", err)
		}
	}
}

// A hosted network with a record of its own.
type testAttachedRecordNetwork struct {
	*fakeMcpNetwork
	record *sidecar.SidecarRecord
}

func (self *testAttachedRecordNetwork) Record() (*sidecar.SidecarRecord, error) {
	return self.record, nil
}

// A device that has not read its own stream yet keeps a session's first
// entries in the spool. The start of a task handed to that session seals now,
// behind what waited, and the task is not refused for it (FL-2).
func TestAttachedHookRecordAfterWaitingEntries(t *testing.T) {
	env := newIngestTestEnv(t)
	ctx := t.Context()
	args, vaultId := env.recordArgs(t)
	// a spool seals under an enrolled device's keys, which this network's store in memory has none of
	net := sidecartest.NewNet(ctx, sidecartest.DefaultNetSettings())
	defer net.Close()
	device, err := net.AddSidecar("laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	spool, err := device.Sidecar().Spool()
	if err != nil {
		t.Fatal(err)
	}
	env.network.spool, args.Spool = spool, spool
	record, err := sidecar.NewSidecarRecord(args)
	if err != nil {
		t.Fatal(err)
	}
	env.ingest = NewIngest(&IngestArgs{
		Server:    env.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return record.Writer(), nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
	var event *HookEvent
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		event = captured.Event
		return env.ingest.captureHook(ctx, captured)
	})
	if err := env.harnessIn(sidecartest.FakeHarnessClaudeCode).SessionStart("one", "startup"); err != nil {
		t.Fatal(err)
	}
	if event == nil || event.attached == nil {
		t.Fatal("no record target")
	}
	target := event.attached
	if target.run.state.LastSeq != 0 {
		t.Fatal("the session's first entry sealed before its device read its stream")
	}
	target.run.network = &testAttachedRecordNetwork{fakeMcpNetwork: env.network, record: record}
	origin := sidecar.AttachedTaskOrigin{ThreadId: sidecar.AgentThreadId(sidecar.NewId()), SidecarId: sidecar.NewId(), MemberId: sidecar.NewId()}
	if err := target.start(ctx, origin); err != nil {
		t.Fatalf("the task's start was not recorded: %v", err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.Reader().Sync(ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	entries := record.Reader().Entries(vaultId)
	if len(entries) < 2 {
		t.Fatalf("the vault has %d entries, want the session's own and the start", len(entries))
	}
	for i, entry := range entries {
		body := &protocol.ContextBody{}
		if entry.Header.Kind() == sidecar.RecordKindContext {
			if err := proto.Unmarshal(entry.Body, body); err != nil {
				t.Fatal(err)
			}
		}
		if last := i == len(entries)-1; last != (body.Run != nil) || last && !bytes.Equal(body.Run.ThreadId, origin.ThreadId[:]) {
			t.Fatalf("entry %d of %d names the task %+v", i+1, len(entries), body.Run)
		}
	}
}
