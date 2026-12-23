//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"encoding/json"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What became of an attached harness's stand-in is one entry of its run in the member's vault, the daemon's own word on
// it, and a command the person typed at their terminal, which is of no run, has none (DESIGN-COMPUTE 37.17).
func TestHumanInputHeldCallIsOnRecord(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	host := sidecar.EnrolledAgentxHostForTest(t, device.sidecarId, device.key.Seed(), world.clock, 64*1024, "no canary").Host
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	runs, err := host.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId, agentId := sidecar.NewId(), sidecar.NewId()
	if err := runs.Create(ctx, &sidecar.RunFile{RunId: runId, Harness: "claude-code"}); err != nil {
		t.Fatal(err)
	}
	answered := &sidecar.HarnessHumanInput{State: sidecar.HarnessHumanInputAnswered, RunId: runId, ToolName: "enclave_exec",
		Fields:  []*sidecar.HarnessHumanInputField{{Filled: sidecar.HarnessHumanFilledTyped}},
		Tainted: true, MemberId: sidecar.NewId(), DeviceId: device.sidecarId, DeviceName: "dana-laptop", At: world.clock.Now().UTC()}
	typedByHand := *answered
	typedByHand.RunId = sidecar.NewId()
	for _, input := range []*sidecar.HarnessHumanInput{&typedByHand, answered} {
		if err := sidecar.RecordHeldHumanInputForTest(ctx, host, agentId, input); err != nil {
			t.Fatal(err)
		}
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	kept := []*testRecordStored{}
	for _, stored := range world.storedEntries(device.sidecarId) {
		if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindHookEvent {
			kept = append(kept, stored)
		}
	}
	if len(kept) != 1 {
		t.Fatalf("%d entries for one run's stand-in and one command of the person's own", len(kept))
	}
	header, body, held := kept[0].header, &protocol.HookEventBody{}, &sidecar.HarnessHumanInput{}
	if err := proto.Unmarshal(kept[0].body, body); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body.GetPayload(), held); err != nil {
		t.Fatal(err)
	}
	if sidecar.Id(header.GetRunId()) != runId || sidecar.Id(header.GetAgentId()) != agentId || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceObserved ||
		body.GetEvent() != string(sidecar.HarnessEventHumanInput) || held.MemberId != answered.MemberId || held.DeviceId != answered.DeviceId ||
		held.DeviceName != answered.DeviceName || !held.At.Equal(answered.At) || len(held.Fields) != 1 || held.Fields[0].Filled != sidecar.HarnessHumanFilledTyped {
		t.Fatalf("the entry is %v with %s", header, body.GetPayload())
	}
}
