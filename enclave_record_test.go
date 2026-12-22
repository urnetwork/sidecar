//go:build !ios_extension && !sidecar_http && !js

// A local draft tap verifies the exact typed body and the record header's
// binding. The keeper fixture provides the sponsor's verified settings.

package sidecar

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Stop records name the cause without retaining caller text or bootstrap
// material. A stale device id cannot attribute a stop to a replacement.
func TestEnclaveLifecycleStopRecordScope(t *testing.T) {
	world := newTestKeeperWorld(t, false, "reference")
	card, err := world.keeper.Card(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	var drafts []*RecordDraft
	recorder := &EnclaveRecorder{
		Store: world.keeper.Store,
		Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
			drafts = append(drafts, draft)
			return nil, draft.check()
		},
	}
	reason := EnclaveStopRecord{Cause: EnclaveStopRun, RunId: testConfigId("recorded run"), RunName: "unrecorded name", Tainted: true}
	if err := recorder.Stop(t.Context(), card.Target, reason); err != nil || len(drafts) != 1 {
		t.Fatal("run stop", err)
	}
	first := drafts[0]
	body, ok := first.Body.(*protocol.EnclaveEntryBody)
	if !ok || first.Kind != RecordKindEnclave || first.NoSession || first.RunId == nil || *first.RunId != reason.RunId ||
		body.GetEvent() != enclaveRecordStop || body.GetCause() != recordEnclaveCauseRun ||
		!bytes.Equal(body.GetCauseRunId(), reason.RunId.Bytes()) || !body.GetCauseRunTainted() || body.GetAttestation() != nil {
		t.Fatal("wrong attribution")
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := recorder.Store.Read(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	state := saved.File.Incarnations[0]
	for _, text := range [][]byte{[]byte(reason.RunName), state.Bootstrap, state.SetupSecret, state.Nonce} {
		if len(text) == 0 || bytes.Contains(data, text) {
			t.Fatal("unexpected private field in stop record")
		}
	}
	for _, stop := range []struct {
		cause  EnclaveStopCause
		event  uint32
		number uint32
	}{
		{cause: EnclaveStopPerson, event: enclaveRecordStop, number: enclaveRecordPerson},
		{cause: EnclaveStopBalance, event: enclaveRecordStop, number: enclaveRecordBalance},
		{cause: EnclaveStopLoss, event: enclaveRecordLost, number: enclaveRecordLoss},
	} {
		if err := recorder.Stop(t.Context(), card.Target, EnclaveStopRecord{Cause: stop.cause}); err != nil {
			t.Fatal(stop.cause, err)
		}
		draft := drafts[len(drafts)-1]
		entry := draft.Body.(*protocol.EnclaveEntryBody)
		if !draft.NoSession || draft.RunId != nil || entry.Event != stop.event || entry.Cause != stop.number || entry.CauseRunTainted {
			t.Fatal("wrong non-run cause", stop.cause)
		}
	}
	changed := card.Target
	changed.SidecarId = testConfigId("another reader")
	if err := recorder.Stop(t.Context(), changed, reason); !errors.Is(err, ErrEnclaveSettingsConflict) || len(drafts) != 4 {
		t.Fatal("replaced subject", err)
	}
}

// The dedicated room has no attestation. Even a syntactically valid saved
// attestation must be refused. An unavailable search role is not running.
func TestEnclaveCathedralRecordedUnattested(t *testing.T) {
	world := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
	card, err := world.keeper.Card(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	var body *protocol.EnclaveEntryBody
	recorder := &EnclaveRecorder{
		Store: world.keeper.Store,
		Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
			body = draft.Body.(*protocol.EnclaveEntryBody)
			return nil, draft.check()
		},
	}
	ready := EnclaveReadiness{MailReceiverUp: true, SearchUp: true}
	if err := recorder.Running(t.Context(), card.Target, ready); !errors.Is(err, ErrEnclaveSettingsConflict) || body != nil {
		t.Fatal("invented attestation", err)
	}
	read, err := recorder.Store.Read(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Incarnations[0].Attestation = nil
	if _, err := recorder.Store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Running(t.Context(), card.Target, EnclaveReadiness{MailReceiverUp: true}); err == nil || body != nil {
		t.Fatal("marked running without search")
	}
	if err := recorder.Running(t.Context(), card.Target, ready); err != nil || body.GetEvent() != enclaveRecordRunning ||
		body.GetProvider() != EnclaveProviderCathedral || body.GetAttestation() != nil {
		t.Fatal("wrong dedicated host record", err)
	}
}
