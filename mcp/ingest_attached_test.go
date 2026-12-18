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
