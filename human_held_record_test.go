//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

// The record of an attached harness's held call.

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What became of an attached harness's stand-in is one entry of its run in the member's vault, the daemon's own word on
// it, whether or not its harness ever sent a hook that made the run a file. A command the person typed at their terminal
// is of no run and has none (DESIGN-COMPUTE 37.17). Who follows the run's counts hears of the end once its entry is
// written, so the coverage they write again comes after it (37.22).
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
	kept := func() []*testRecordStored {
		t.Helper()
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		kept := []*testRecordStored{}
		for _, stored := range world.storedEntries(device.sidecarId) {
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindHookEvent {
				kept = append(kept, stored)
			}
		}
		return kept
	}
	hooked, unhooked, memberId, agentId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	if err := runs.Create(ctx, &sidecar.RunFile{RunId: hooked, Harness: "claude-code"}); err != nil {
		t.Fatal(err)
	}
	// each time the run's counts moved: how many of its stand-ins had ended, and how many entries stood by then
	told := [][2]int{}
	follow, end := host.WatchPrivateCounts(func(runIds []sidecar.Id) {
		if !slices.Equal(runIds, []sidecar.Id{hooked}) {
			t.Errorf("the counts of %v moved", runIds)
			return
		}
		counts := host.RunPrivateCounts(hooked)
		told = append(told, [2]int{int(counts.InputsAnswered + counts.InputsDeclined), len(kept())})
	})
	defer end()
	follow()
	for _, call := range []struct {
		runId sidecar.Id
		own   bool
		text  string
	}{{runId: hooked, text: "fictional value"}, {runId: hooked}, {runId: unhooked, text: "fictional value"}, {runId: sidecar.NewId(), own: true, text: "fictional value"}} {
		if err := sidecar.HoldHumanInputForTest(ctx, host, memberId, call.runId, agentId, call.own, call.text); (err == nil) != (call.text != "") {
			t.Fatalf("%+v ended %v", call, err)
		}
	}
	if want := [][2]int{{0, 0}, {1, 1}, {1, 1}, {2, 2}}; !slices.Equal(told, want) {
		t.Fatalf("the counts moved at %v, want %v", told, want)
	}
	if counts := host.RunPrivateCounts(hooked); counts.InputsAsked != 2 || counts.InputsAnswered != 1 || counts.InputsDeclined != 1 {
		t.Fatalf("the run counts %+v", counts)
	}
	wants := []struct {
		runId  sidecar.Id
		state  sidecar.HarnessHumanInputState
		filled string
		why    string
	}{
		{runId: hooked, state: sidecar.HarnessHumanInputAnswered, filled: sidecar.HarnessHumanFilledTyped},
		{runId: hooked, state: sidecar.HarnessHumanInputDeclined, why: "ended"},
		{runId: unhooked, state: sidecar.HarnessHumanInputAnswered, filled: sidecar.HarnessHumanFilledTyped},
	}
	entries := kept()
	if len(entries) != len(wants) {
		t.Fatalf("%d entries for three stand-ins of two runs and one command of the person's own", len(entries))
	}
	for i, want := range wants {
		header, body, held := entries[i].header, &protocol.HookEventBody{}, &sidecar.HarnessHumanInput{}
		stored, err := sidecar.ParseStoredRecordHeader(entries[i].entry.GetHeader().GetBody())
		if err != nil {
			t.Fatal(err)
		}
		// the entry names the agent that asked, so that agent's own key signs it (D-RECORD-17)
		signed, err := sidecar.RecordAgentBodyOpen(stored, entries[i].body, entries[i].entry.GetVersion(), nil)
		if err != nil || signed.Provenance != sidecar.RecordAgentProvenanceVerified || !bytes.Equal(signed.AgentId, agentId.Bytes()) {
			t.Fatalf("entry %d's agent signature: %+v, %v", i, signed, err)
		}
		if err := proto.Unmarshal(signed.Body, body); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body.GetPayload(), held); err != nil {
			t.Fatal(err)
		}
		if sidecar.Id(header.GetRunId()) != want.runId || sidecar.Id(header.GetAgentId()) != agentId ||
			sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceObserved || body.GetEvent() != string(sidecar.HarnessEventHumanInput) ||
			held.MemberId != memberId || held.DeviceId != device.sidecarId || held.DeviceName != "dana-laptop" || held.At.IsZero() ||
			held.State != want.state || held.Why != want.why || len(held.Fields) != 1 || held.Fields[0].Filled != want.filled {
			t.Fatalf("entry %d is %v with %s", i, header, body.GetPayload())
		}
	}
}
