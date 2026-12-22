//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"testing"
)

// What this device has not read yet, its own runs' entries among it, is read
// before a person is told how many places hold a value (HUMAN-2, SCRUB-10).
// A vault that does not answer never makes the count look complete.
func TestPreviewRedactionReadsTheNewestEntries(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	streams := &testInlineStreams{world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)},
		slot: RecordSlot{SlotId: NewEvsSlotId()}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, text := range []string{"a violet echo", "nothing"} {
		note, err := RecordSeal(env, testRecordNoteArgs(logId, text))
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, note)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.writer.identityPublicKey = world.auth.publicKey
	for _, step := range []struct {
		streams RecordStreams
		counted bool
		places  int
	}{
		{streams: RecordStreamsUnavailable{}},
		{streams: streams, counted: true, places: 1},
		// the vault is away again: what was read stays counted
		{streams: RecordStreamsUnavailable{}, places: 1},
	} {
		record.Bind(step.streams, func() RecordAuthView { return world.auth })
		preview, err := host.PreviewRedaction(t.Context(), []byte("violet"))
		if err != nil {
			t.Fatal(err)
		}
		if preview.PlacesCounted != step.counted || preview.PlaceCount != step.places || preview.RunCount != step.places {
			t.Fatalf("with %T the person is shown %+v; reading the vault: %v", step.streams, preview,
				record.readNewest(t.Context(), logId, host.settings.Ingest.Scrub.HistorySyncTimeout))
		}
	}
}
